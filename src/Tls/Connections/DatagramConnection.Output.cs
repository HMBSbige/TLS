using System.Net;
using System.Net.Sockets;

namespace Tls.Connections;

internal sealed partial class DatagramConnection
{
	protected override async Task OutboundAsync()
	{
		try
		{
			while (true)
			{
				await OutboundSignal.WaitAsync().ConfigureAwait(false);
				await StepGate.YieldIfInAnyStep();
				bool more = TakeFilled() || PrepareSend();
				while (more)
				{
					Exception? error = null;
					try
					{
						await Path.SendAsync(_currentData, _currentDestination, Lifetime).ConfigureAwait(false);
					}
					catch (Exception exception)
					{
						error = exception;
					}

					await StepGate.YieldIfInAnyStep();
					more = SendEnded(error);
				}

				if (Lifetime.IsCancellationRequested)
				{
					return;
				}
			}
		}
		catch (Exception exception)
		{
			PumpFailed(exception);
		}
	}

	/// <summary>
	/// Whether a call's step filled the send buffer while the pump was idle (<see cref="Send" />).
	/// Read outside a step: no step fills the buffer again until the pump goes idle once more.
	/// </summary>
	private bool TakeFilled()
	{
		if (Lifetime.IsCancellationRequested || !Volatile.Read(ref _filledForPump))
		{
			return false;
		}

		_filledForPump = false;
		return true;
	}

	private bool PrepareSend()
	{
		using Step step = Gate.Enter();
		if (_filledForPump && !Lifetime.IsCancellationRequested)
		{
			// The pump woke for an earlier signal, and a call's step filled the buffer since it looked.
			_filledForPump = false;
			return true;
		}

		return FillOrIdle(step);
	}

	/// <summary>
	/// The path took the datagram, or threw <paramref name="error" /> for it.
	/// A datagram for another address than the peer's is lost alone.
	/// For a datagram too big for the path, the engine fragments its flights again (RFC 9147, Section 4.4), and the send of a message or the shutdown that sent close_notify throws.
	/// Any other error fails the connection.
	/// The same step fills the next datagram.
	/// </summary>
	//= 6347-4.1.1.1-10 9147-4.4-8 9147-4.4-13
	private bool SendEnded(Exception? error)
	{
		using Step step = Gate.Enter();
		if (Lifetime.IsCancellationRequested)
		{
			return false;
		}

		Call<bool, ReadOnlyMemory<byte>>? call = _inFlight;
		_inFlight = null;
		switch (error)
		{
			case null:
				if (_currentKind is Outgoing.Protocol)
				{
					_engine.Core.NoteOutputDelivered();
				}

				call?.Operation.Complete(step, true);
				if (_currentKind is Outgoing.Closure)
				{
					_shutdown.Complete(step, true);
				}

				break;
			case not null when _currentDestination is { } destination && !destination.Equals(Path.Peer):
				// An injected datagram may have named the candidate's or challenger's address, perhaps one the system refuses, so a failed send there says nothing of the peer's path.
				_logger.SendOfOwnAccordFailed(error, _engine.Core.PeerEndPoint);
				if (_currentKind is Outgoing.Challenge)
				{
					_pathValidation?.ChallengeLost();
					Rearm(step);
				}

				break;
			case SocketException { SocketErrorCode: SocketError.MessageSize } tooBig:
				if (call is not null)
				{
					call.Operation.Fail(step, tooBig);
				}
				else
				{
					try
					{
						if (_engine.Core.HandleDatagramTooBig())
						{
							DropQueuedFlights();
						}
					}
					catch (Exception exception)
					{
						// The engine failed, as with a clock that throws: its alert goes out next.
						Fail(step, exception);
					}

					Settle(step);
					Rearm(step);
				}

				if (_currentKind is Outgoing.Closure)
				{
					_shutdown.Fail(step, tooBig);
				}

				break;
			default:
				// A datagram that the path may hold in part: nothing goes out after it.
				_sendsBroken = true;
				Exception failure = Path.Failure(error, sending: true);
				call?.Operation.Fail(step, failure);
				Fail(step, failure);
				break;
		}

		_currentData = default;
		_currentDestination = null;
		return FillOrIdle(step);
	}

	/// <returns>Whether the send buffer holds a datagram to send; false once disposing stopped the pump.</returns>
	private bool FillOrIdle(in Step step)
	{
		if (Lifetime.IsCancellationRequested)
		{
			return false;
		}

		if (Fill(step))
		{
			_outboundIdle = false;
			return true;
		}

		bool handshakeWaited = HandshakeAwaitsDrain;
		OutboundIdle(step);
		_outboundIdle = true;
		if (handshakeWaited)
		{
			// The timer no longer holds the handshake's last flight to the handshake's deadline.
			Rearm(step);
		}

		return false;
	}

	/// <summary>
	/// Takes the next datagram to send, in the order the record layer protected them: the addressed datagrams and the stateless answer, what the engine queued, a challenge of the return routability check, the application's next message, then the closure that was asked for.
	/// The engine's queue goes out even after a failure, as it holds the failure's alert.
	/// </summary>
	//= 5246-6.2.1-6 9846-4.7.3-5 9846-6.2-3 9853-5.4-3
	private bool Fill(in Step step)
	{
		if (_sendsBroken)
		{
			return false;
		}

		while (true)
		{
			if (_engine.Core.DroppedPendingOutput)
			{
				// The engine's fatal alert goes out alone, and what was taken out of its queue before goes with what it dropped.
				_addressed.Clear();
				_statelessAnswer = null;
			}

			if (_addressed.TryDequeue(out AddressedDatagram addressed))
			{
				_engine.Core.NoteOutputTaken(addressed.Queued);
				return Take(addressed.Queued.Datagram, addressed.Destination, Outgoing.Protocol);
			}

			if (_statelessAnswer is { } answer)
			{
				_statelessAnswer = null;
				return Take(answer, null, Outgoing.Stateless);
			}

			if (_engine.HasPendingOutput)
			{
				if (_engine.DrainPendingOutput(SendBuffer(), out int drained) is TlsEngineStatus.DestinationTooSmall)
				{
					throw new InvalidOperationException("The DTLS engine queued a datagram larger than the MTU.");
				}

				if (drained is not 0)
				{
					return Take(_sendBuffer.AsMemory(0, drained), null, Outgoing.Protocol);
				}
			}

			if (_challengeDue && _pathValidation is { } validation)
			{
				_challengeDue = false;
				int length;
				SocketAddress? destination;
				try
				{
					length = validation.WriteChallenge(SendBuffer(), out destination);
				}
				catch (Exception exception)
				{
					// The session failed to seal the challenge, or its clock threw: its alert goes out next.
					Fail(step, exception);
					continue;
				}

				if (length is not 0)
				{
					return Take(_sendBuffer.AsMemory(0, length), destination, Outgoing.Challenge);
				}

				continue;
			}

			// Leave the message queued and cancelable until the KeyUpdate answer goes out or the peer closes.
			if (Terminal is null && _sends.First is { } call && !_engine.Core.IsWriteBlocked)
			{
				if (SealMessage(step, call) is { } length)
				{
					_inFlight = call;
					return Take(_sendBuffer.AsMemory(0, length), null, Outgoing.Message);
				}

				continue;
			}

			// Giving up a negotiation ends the connection, including sends that can no longer make progress.
			if (_closure is not Closure.None && (_sends.First is null || _closure is Closure.AbandonNegotiation))
			{
				if (SealClosure(step) is var sealedLength and not 0)
				{
					return Take(_sendBuffer.AsMemory(0, sealedLength), null, Outgoing.Closure);
				}

				continue;
			}

			return false;
		}
	}

	private bool Take(ReadOnlyMemory<byte> datagram, SocketAddress? destination, Outgoing kind)
	{
		_currentData = datagram;
		_currentDestination = destination;
		_currentKind = kind;
		return true;
	}

	/// <summary>
	/// Dequeues and seals the oldest pending send into the send buffer, returning the datagram's length, or null when the call failed: its memory threw, the message does not fit, or the engine is closed for writing.
	/// An engine failure also ends the connection.
	/// </summary>
	private int? SealMessage(in Step step, Call<bool, ReadOnlyMemory<byte>> call)
	{
		_ = _sends.TryDequeue();
		ReadOnlyMemory<byte> message = call.Buffer;
		call.Buffer = default;
		try
		{
			// The span of the caller's memory, which an application MemoryManager may fail to give, is taken before the engine consumes a sequence number.
			ReadOnlySpan<byte> payload = message.Span;
			switch (_engine.Write(payload, SendBuffer(), out int written))
			{
				case TlsEngineStatus.Complete:
					// The record may start a KeyUpdate, whose flight has a timer of its own.
					Rearm(step);
					return written;
				case TlsEngineStatus.Closed:
					call.Operation.Fail(step, new InvalidOperationException(ClosedForWriting));
					return null;
				case var status:
					throw new InvalidOperationException($"Cannot send DTLS application data: {status}.");
			}
		}
		catch (Exception exception)
		{
			call.Operation.Fail(step, exception);
			if (_engine.Core.IsFaulted)
			{
				Fail(step, exception);
			}

			return null;
		}
	}

	/// <summary>
	/// Seals the closure that was asked for, after what the engine queued: close_notify, or user_canceled and close_notify during the handshake, unless the peer heard nothing yet.
	/// For a negotiation given up, close_notify, after which the engine ends the session.
	/// </summary>
	/// <returns>The bytes sealed.</returns>
	//= 5246-6.2.1-6 5246-7.2.1-2 9846-6.1-3 9846-6.1-7
	private int SealClosure(in Step step)
	{
		Closure closure = _closure;
		_closure = Closure.None;
		if (closure is Closure.CloseNotify && (_writeClosed || Terminal is not null))
		{
			_shutdown.Complete(step, true);
			return 0;
		}

		int written = 0;
		try
		{
			_ = _engine.Shutdown(SendBuffer(), out written);
		}
		catch (Exception exception)
		{
			// An engine that failed before, or that fails as it seals, as with its write keys used up: the alert of a new failure goes out next.
			if (closure is not Closure.UserCanceled)
			{
				Fail(step, exception);
			}

			return 0;
		}
		finally
		{
			Settle(step);
		}

		switch (closure)
		{
			case Closure.CloseNotify:
				_writeClosed = true;
				if (written is 0)
				{
					_shutdown.Complete(step, true);
				}

				break;
			case Closure.AbandonNegotiation:
				_writeClosed = true;
				Fail(step, _engine.Core.AbandonClientAuthentication() ?? new InvalidOperationException("The client certificate negotiation was given up, which closed the connection."));
				break;
		}

		return written;
	}

	/// <summary>The send buffer, grown to the engine's MTU, which the application may raise.</summary>
	private byte[] SendBuffer()
	{
		if (_sendBuffer.Length < _engine.DatagramMtu)
		{
			_sendBuffer = new byte[_engine.DatagramMtu];
		}

		return _sendBuffer;
	}

	/// <summary>
	/// Drops the addressed datagrams of the engine's flights, packed for a size that the path refused, as the engine drops those of its queue.
	/// Datagrams that the engine sends only once, such as answers to a path_challenge from another address, stay in order (RFC 9853, Section 5.4).
	/// </summary>
	//= 9853-5.4-2
	private void DropQueuedFlights()
	{
		for (int left = _addressed.Count; left > 0; --left)
		{
			AddressedDatagram datagram = _addressed.Dequeue();
			if (!datagram.Queued.OfFlight)
			{
				_addressed.Enqueue(datagram);
			}
		}
	}
}
