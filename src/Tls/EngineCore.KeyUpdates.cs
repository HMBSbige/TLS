using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>Tests: starts a KeyUpdate now instead of at the usage limit.
	/// Failures halt the session.</summary>
	/// <param name="requestPeerUpdate">Asks the peer to update its keys too (RFC 9846, Section 4.7.3).</param>
	internal void UpdateKeys(bool requestPeerUpdate = false)
	{
		using CallEntry entry = EnterCall();
		ThrowIfUnavailable();
		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			_keyUpdates.Start(requestPeerUpdate);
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

		/// <summary>The peer asked for a KeyUpdate that our outstanding one does not answer.
		/// The response waits for the outstanding update's write keys to activate.</summary>
		private bool _owed;

		/// <summary>The pending response covers later update requests until the next application write.</summary>
		private bool _answersRequest;

		/// <summary>Prevents the KeyUpdate record from triggering another update while it is being sent.</summary>
		private bool _sending;

		/// <summary>The peer acknowledged our KeyUpdate, but the keys still wait for earlier flights to be acknowledged.</summary>
		private bool _acknowledged;

		/// <summary>TLS: queue offset where our last update_not_requested KeyUpdate ends.
		/// While it waits to go out, it answers incoming requests.</summary>
		private long _unrequestedEnd;

		/// <summary>
		/// A KeyUpdate of ours went out but its keys are not in use yet.
		/// KeyUpdate ends its epoch's post-handshake messages, so later flights wait for key activation (draft-ietf-tls-rfc9147bis-02, Section 8).
		/// </summary>
		public bool IsPending => _session._stream is null && (_acknowledged || _session._flights.IsBusy(FlightCategory.KeyUpdate));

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
			if (request is 1 && !_session._peerClosed)
			{
				AnswerRequest();
			}
		}

		/// <summary>An application write prevents the outstanding DTLS response from satisfying later KeyUpdate requests.</summary>
		//= 9846-4.7.3-5
		public void AfterApplicationData()
		{
			_answersRequest = false;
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

		/// <summary>Sends a KeyUpdate unless one is pending, as only one may be (RFC 9147, Section 8).</summary>
		/// <remarks>
		/// DTLS can send a KeyUpdate while earlier flights await acknowledgement (RFC 9147, Section 5.8.4).
		/// Their acknowledgements gate key activation (<see cref="TryActivateNextWriteKeys" />).
		/// </remarks>
		/// <param name="requestPeerUpdate">Asks the peer to update too.
		/// Ignored after the peer's close_notify.</param>
		/// <param name="answersRequest">The KeyUpdate answers update_requested.</param>
		/// <returns>False when one is pending, the epoch limit is reached, we sent close_notify, or over DTLS the peer did.</returns>
		//= 9147-4.2.1-7 9147-4.2.1-8 9147-5.8.4-3 9147-6.1-2 9147-8-2 9147-8-3 9147-8-7 9147-8-9 9147-8-10 9846-4.7.3-2 9846-4.7.3-5
		//= 9846-4.7.3-6 9846-4.7.3-7 9846-4.7.3-9 9846-4.7.3-11 9846-4.7.3-12 9846-7.2-1
		public bool Start(bool requestPeerUpdate = false, bool answersRequest = false)
		{
			// Nothing goes out after our close_notify (RFC 9846, Section 6.1).
			// At the last epoch update_requested is ignored (RFC 9147, Section 8).
			// After the peer's close_notify, TLS keys still change, but a DTLS KeyUpdate would wait for an ACK that never comes.
			if (IsPending || _session._localClosed || (_session._peerClosed && _session._stream is null) || _session._writeEpochs.Application is { Epoch: >= MaxEpoch })
			{
				return false;
			}

			bool requested = requestPeerUpdate && !_session._peerClosed;
			_answersRequest = answersRequest;
			OutgoingFlight flight = new(FlightCategory.KeyUpdate) { NeedsAck = true, OnAcknowledged = () => _acknowledged = true };
			_session.AddMessage(flight, HandshakeType.KeyUpdate, [requested ? (byte)1 : (byte)0], _session._writeEpochs.Application?.Epoch ?? throw new InvalidOperationException());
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

		/// <summary>
		/// Answers update_requested (RFC 9846, Section 4.7.3).
		/// While a KeyUpdate of ours is pending no other may go out (RFC 9147, Section 8), so the answer waits for its keys.
		/// </summary>
		/// <remarks>
		/// <para>
		/// A KeyUpdate that crossed the request does not answer it (RFC 9846, Section 4.7.3).
		/// A request that arrives while our answer to an earlier one is outstanding, with no application data since, shares that answer.
		/// </para>
		/// <para>
		/// When a request crosses an outstanding DTLS KeyUpdate, application data can be sent under the old keys before the deferred response.
		/// This ordering deviates from RFC 9846, Section 4.7.3; the peer can tell it from a request that arrived after that data only by the record numbers of the data and of our ACK of the request.
		/// Holding the data back would take a new engine status and delay sends until our KeyUpdate and the flights before it are acknowledged, for the rare request that crosses a KeyUpdate of ours.
		/// </para>
		/// <para>
		/// DTLS: a request read after the peer's close_notify gets no answer.
		/// Its keys would wait for an ACK that never comes (RFC 9147, Section 8).
		/// </para>
		/// </remarks>
		//= 9846-4.7.3-5
		private void AnswerRequest()
		{
			if (!IsPending)
			{
				Start(answersRequest: true);
				return;
			}

			_owed |= !_answersRequest;
		}

		/// <summary>
		/// Switches to the next write keys once the peer has acknowledged our KeyUpdate and every earlier flight, or over TLS once it goes out.
		/// Then sends any owed answer.
		/// </summary>
		/// <remarks>
		/// draft-ietf-tls-rfc9147bis-02, Section 8 (erratum 8047) waits for "the KeyUpdate and all preceding messages".
		/// Any outstanding flight predates the KeyUpdate because subsequent post-handshake flights wait for the new keys.
		/// </remarks>
		//= 9147-7-7 9147-8-2 9846-4.7.3-2 9846-4.7.3-5 9846-7.2-1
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
			if (_owed)
			{
				_owed = false;
				Start(answersRequest: true);
			}

			return true;
		}
	}
}
