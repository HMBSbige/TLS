using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>Starts a KeyUpdate that the application asks for; a refused call leaves the session as it was, and a failure halts it.</summary>
	public bool UpdateKeys(bool requestPeerUpdate = false)
	{
		using CallEntry entry = EnterCall();
		ThrowIfUnavailable();
		EnsureHandshakeComplete();
		if (_protocol is not Versions.V13)
		{
			throw new InvalidOperationException($"Only {(_settings.IsStream ? "TLS" : "DTLS")} 1.3 updates keys.");
		}

		if (_keyUpdates.IsClosed)
		{
			throw new InvalidOperationException("The connection is closed.");
		}

		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			return _keyUpdates.Start(requestPeerUpdate);
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	/// <summary>
	/// TLS 1.3 and DTLS 1.3 KeyUpdate in both directions.
	/// Our new write keys apply once the KeyUpdate is queued over TLS, and once it and every earlier flight are acknowledged over DTLS.
	/// </summary>
	private sealed class KeyUpdates(EngineCore session)
	{
		/// <summary>The highest epoch a sender may use (RFC 9147, Section 8).</summary>
		//= 9147-6.1-2 9147-8-7
		private const ulong MaxEpoch = (1UL << 48) - 1;

		private readonly EngineCore _session = session;
		private readonly HandshakeContext _context = session._context;

		/// <summary>TLS: requests of ours that have excused no KeyUpdate of the peer yet (<see cref="TryExcuse" />).</summary>
		private long _excuses;

		/// <summary>Prevents the KeyUpdate record from triggering another update while it is being sent.</summary>
		private bool _sending;

		/// <summary>The peer acknowledged our KeyUpdate, but the keys still wait for earlier flights to be acknowledged.</summary>
		private bool _acknowledged;

		/// <summary>DTLS: a KeyUpdate answer awaiting its first send. Packing is not sending: a smaller MTU may discard the whole queue.</summary>
		private PendingAnswer? _answer;

		/// <summary>TLS: queue offset where our last update_not_requested KeyUpdate ends.
		/// While it waits to go out, it answers incoming requests.</summary>
		private long _unrequestedEnd;

		/// <summary>TLS: queue offset where our last KeyUpdate ends.
		/// While it waits to go out, only an answer to the peer may follow, as the peer may have asked for one that ours does not give.</summary>
		private long _queuedEnd;

		/// <summary>Whether the peer has sent no KeyUpdate since we last asked for one, until when we may not ask again (RFC 9846, Section 4.7.3).</summary>
		//= 9846-4.7.3-6
		public bool AwaitsPeerUpdate { get; private set; }

		/// <summary>
		/// A KeyUpdate of ours has started but its keys are not in use yet.
		/// KeyUpdate ends its epoch's post-handshake messages, so later flights wait for key activation (draft-ietf-tls-rfc9147bis-02, Section 8).
		/// </summary>
		public bool IsPending => _session._stream is null && (_acknowledged || _session._flights.IsBusy(FlightCategory.KeyUpdate));

		/// <summary>DTLS: requests that arrive before the first transmission share the answer, and application data waits for it (RFC 9846, Section 4.7.3).</summary>
		/// <remarks>Only an answer can wait for the previous KeyUpdate. Once started, it can still be waiting for room in a transmission or for its datagram to go out.</remarks>
		//= 9846-4.7.3-5
		public bool HasUnsentAnswer => _session._flights.Waiting(FlightCategory.KeyUpdate) is not 0 || (_answer is { HandedOut: false } && _session._flights.IsBusy(FlightCategory.KeyUpdate));

		/// <summary>The caller took a datagram. The next drain counts the previous batch as sent unless the caller reported it too big.</summary>
		public void HandOut(QueuedDatagram datagram, bool first)
		{
			if (first)
			{
				EndSend(accepted: true);
			}

			if (_answer is { HandedOut: false } answer && datagram.KeyUpdate == answer.Sequence)
			{
				_answer = answer with { HandedOut = true };
			}
		}

		/// <summary>A refused first send restores the wait. Refusing a retransmission does not.</summary>
		public void EndSend(bool accepted)
		{
			if (_answer is { HandedOut: true } answer)
			{
				_answer = accepted ? null : answer with { HandedOut = false };
			}
		}

		/// <summary>Whether our keys change no more: nothing goes out after our close_notify (RFC 9846, Section 6.1), and over DTLS a KeyUpdate would wait for an ACK that never comes after the peer's.</summary>
		public bool IsClosed => _session._localClosed || (_session._peerClosed && _session._stream is null);

		//= 9147-4.2.1-1 9147-6.1-2 9147-8-4 9147-8-5 9147-8-6 9147-8-8 9147-8-9 9147-8-10 9846-4.7.3-3 9846-4.7.3-4 9846-4.7.3-5
		//= 9846-4.7.3-8 9846-4.7.3-10 9846-4.7.3-12 9846-7.2-1
		public void Handle(HandshakeMessage message)
		{
			if (message.Body is not [var request])
			{
				throw AlertException.Decode("Malformed KeyUpdate.");
			}

			if (request > 1)
			{
				throw AlertException.IllegalParameter("Unknown KeyUpdate request_update.");
			}

			AwaitsPeerUpdate = false;
			byte[] peerSecret = _context.UpdatePeerApplicationSecret();
			if (_session is { _stream: { } stream, _streamWriter: { } writer })
			{
				// TLS: the next record comes under the new keys (RFC 9846, Section 4.7.3).
				stream.InstallRead(_context.CreateKeys13(message.Epoch + 1, peerSecret), untilHandshakeCompletes: false);
				// RFC 9846, Section 4.7.3 lets one update answer several requests, so a pending update_not_requested KeyUpdate of ours answers this one.
				// Once ours has gone out, the peer may ask again, so a later request gets its own answer.
				if (request is 1 && !writer.IsWaiting(_unrequestedEnd))
				{
					Start(answersRequest: true);
				}

				return;
			}

			// No subsequent post-handshake message may use this epoch (erratum 8047 to RFC 9147; draft-ietf-tls-rfc9147bis-02, Section 8).
			_session._reassembler.EndEpoch(message.Epoch);
			// Keep the previous keys for reordered records (RFC 9147, Section 8), but none older (Section 4.2.1).
			// The handshake keys stay for a repeated final flight of the client.
			_session._readEpochs.Add(_context.CreateKeys13(message.Epoch + 1, peerSecret));
			_session._readEpochs.RemoveApplicationEpochsBefore(message.Epoch);
			if (request is 1 && !HasUnsentAnswer)
			{
				_session.SendWhenIdle(FlightCategory.KeyUpdate, () => Start(answersRequest: true));
			}
		}

		/// <summary>TLS: lets one more KeyUpdate of the peer in a row pass for the answer to a request of ours; false once each request has excused one.</summary>
		/// <remarks>
		/// An update that the peer makes of its own accord lets us ask again while its answer is still on the way (RFC 9846, Section 4.7.3), so answers can come in a row, and nothing tells them from such updates.
		/// </remarks>
		public bool TryExcuse()
		{
			if (_excuses is 0)
			{
				return false;
			}

			--_excuses;
			return true;
		}

		/// <summary>
		/// Called at the end of a write that seals a non-alert record with application keys at or above half their record limit (<see cref="WriteEpochs.KeyUpdateDue" />).
		/// </summary>
		/// <remarks>
		/// <see cref="_sending" /> keeps our own KeyUpdate records from starting another, as only one may be pending (RFC 9147, Section 8).
		/// Subsequent non-alert writes under the same application keys retry the update.
		/// </remarks>
		//= 9147-4.2.1-6 9147-4.5.3-2 9325-4.4-1 9846-5.3-2 9846-5.5-1
		public void AfterKeysHalfUsed()
		{
			if (!_sending && _session._protocol is Versions.V13 && _session.IsHandshakeComplete)
			{
				Start();
			}
		}

		/// <summary>Sends a KeyUpdate unless one is pending, as only one may be (RFC 9147, Section 8), or over TLS waits to go out, which holds back all but an answer.</summary>
		/// <remarks>
		/// DTLS can send a KeyUpdate while earlier flights await acknowledgement (RFC 9147, Section 5.8.4).
		/// Their acknowledgements gate key activation (<see cref="TryActivateNextWriteKeys" />).
		/// </remarks>
		/// <param name="requestPeerUpdate">Asks the peer to update too.
		/// Ignored after the peer's close_notify, and while an earlier request awaits the peer's KeyUpdate (<see cref="AwaitsPeerUpdate" />).</param>
		/// <param name="answersRequest">The KeyUpdate answers update_requested.</param>
		/// <returns>False, with nothing sent, when an earlier one holds it back, our keys change no more (<see cref="IsClosed" />), or the epoch limit is reached.</returns>
		//= 9147-4.2.1-7 9147-4.2.1-8 9147-5.8.4-3 9147-6.1-2 9147-8-2 9147-8-3 9147-8-7 9147-8-9 9147-8-10 9846-4.7.3-2 9846-4.7.3-5
		//= 9846-4.7.3-6 9846-4.7.3-7 9846-4.7.3-9 9846-4.7.3-11 9846-4.7.3-12 9846-7.2-1
		public bool Start(bool requestPeerUpdate = false, bool answersRequest = false)
		{
			// At the last epoch update_requested is ignored (RFC 9147, Section 8).
			if (IsPending || IsClosed || _session._writeEpochs.Application is { Epoch: >= MaxEpoch })
			{
				return false;
			}

			if (!answersRequest && _session._streamWriter is { } queue && queue.IsWaiting(_queuedEnd))
			{
				return false;
			}

			bool requested = requestPeerUpdate && !_session._peerClosed && !AwaitsPeerUpdate;
			if (requested)
			{
				AwaitsPeerUpdate = true;
				++_excuses;
			}

			OutgoingFlight flight = new(FlightCategory.KeyUpdate) { NeedsAck = true, OnAcknowledged = () => _acknowledged = true };
			ushort sequence = _session.AddMessage(flight, HandshakeType.KeyUpdate, [requested ? (byte)1 : (byte)0], _session._writeEpochs.Application?.Epoch ?? throw new InvalidOperationException());
			_answer = answersRequest && _session._stream is null ? new PendingAnswer(sequence) : null;
			_sending = true;
			try
			{
				_session.SendFlight(flight);
			}
			finally
			{
				_sending = false;
			}

			if (_session._streamWriter is { } writer)
			{
				_queuedEnd = writer.Queued;
				if (!requested)
				{
					_unrequestedEnd = writer.Queued;
				}

				// TLS: the KeyUpdate is the last record under the old keys (RFC 9846, Section 4.7.3), with no acknowledgement to wait for.
				// Nothing is resent over a stream, so the old keys go at once (Section 7.2).
				_acknowledged = true;
				TryActivateNextWriteKeys();
				_session.ReleaseUnusedWriteKeys();
			}

			return true;
		}

		/// <summary>Switches to the next write keys once the peer has acknowledged our KeyUpdate and every earlier flight, or over TLS once it goes out.</summary>
		/// <remarks>
		/// draft-ietf-tls-rfc9147bis-02, Section 8 (erratum 8047) waits for "the KeyUpdate and all preceding messages".
		/// Any outstanding flight predates the KeyUpdate because subsequent post-handshake flights wait for the new keys.
		/// </remarks>
		//= 9147-7-7 9147-8-2 9846-4.7.3-2 9846-7.2-1
		public bool TryActivateNextWriteKeys()
		{
			if (!_acknowledged || _session._flights.HasUnacknowledged)
			{
				return false;
			}

			_acknowledged = false;
			byte[] ownSecret = _context.UpdateOwnApplicationSecret();
			RecordProtection previous = _session._writeEpochs.Application ?? throw new InvalidOperationException();
			RecordProtection next = _context.CreateKeys13(previous.Epoch + 1, ownSecret);
			_session.InstallWriteKeys(next);
			_session._writeEpochs.Application = next;
			return true;
		}

		/// <param name="Sequence">The message_seq, unique even if a copy of an earlier KeyUpdate is still queued.</param>
		/// <param name="HandedOut">The last datagram or batch contained the answer, but the path may yet refuse it.</param>
		private readonly record struct PendingAnswer(ushort Sequence, bool HandedOut = false);
	}
}
