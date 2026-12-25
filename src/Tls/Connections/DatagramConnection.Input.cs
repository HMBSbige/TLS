using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Tls.Engine;

namespace Tls.Connections;

internal sealed partial class DatagramConnection
{
	/// <summary>
	/// Server: what the cookies of a new association are bound to (RFC 9147, Section 11): the client address of the options, or else a random value of this connection, which serves one peer.
	/// Null until needed.
	/// </summary>
	private SocketAddress? _cookieAddress;

	/// <summary>Whether a ClientHello of a client that starts over arrived, so its later fragments, which carry no random, are recognized.</summary>
	private bool _newClientHelloSeen;

	/// <summary>The peer's close_notify ended the data.</summary>
	private bool ReadEnded { get; set; }

	/// <summary>
	/// Server: which application components failed the check of datagrams that may start a new association.
	/// As in a DtlsListener, the first failure of each is logged at Warning and the rest at Debug.
	/// </summary>
	private RoutingFailures NewClientHelloFailures => field ??= new RoutingFailures();

	/// <summary>Server: the fragments of a client's new ClientHello that spans several datagrams, for the cookie check.</summary>
	private DtlsClientHelloAssembler NewClientHelloFragments => field ??= new DtlsClientHelloAssembler(NewClientHelloFailures.Observe(_options.TimeProvider), _logger);

	protected override async Task InboundAsync()
	{
		try
		{
			while (true)
			{
				await InboundSignal.WaitAsync().ConfigureAwait(false);
				await StepGate.YieldIfInAnyStep();
				Reading reading = Reading.On;
				while (reading is Reading.On)
				{
					int received;
					try
					{
						received = await Path.ReceiveAsync(Lifetime).ConfigureAwait(false);
					}
					catch (Exception exception)
					{
						await StepGate.YieldIfInAnyStep();
						ReceiveFailed(exception);
						return;
					}

					await StepGate.YieldIfInAnyStep();
					reading = Received(received);
				}

				if (reading is Reading.Stopped)
				{
					// The connection reads no more, as once the failure's alert no longer answers, so the path holds nothing more for it.
					Path.ReceivingStopped();
					return;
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

	/// <summary>Processes a received datagram of <paramref name="length" /> bytes, or handles end of input for -1.</summary>
	//= 9147-5.10-1 9147-5.11-1
	private Reading Received(int length)
	{
		using Step step = Gate.Enter();
		if (Lifetime.IsCancellationRequested || State is ConnectionState.Disposed or ConnectionState.Abandoned)
		{
			return Reading.Stopped;
		}

		if (length < 0)
		{
			PathEnded(step);
			return Reading.Stopped;
		}

		ReadOnlyMemory<byte> datagram = Path.Datagram;
		if (Terminal is not null)
		{
			return AnswerWithAlert(step, datagram.Span) ? Reading.On : Reading.Stopped;
		}

		if (State is ConnectionState.Handshaking)
		{
			AdvanceHandshake(step, datagram);
		}
		else if (!_readingStopped && !TakeNewAssociation(step, datagram))
		{
			ReadRecords(step, datagram);
		}

		if (ReadEnded && Terminal is null)
		{
			CheckReadingOn(step);
		}

		Rearm(step);
		return IsPaused ? Reading.Held : _readingStopped && Terminal is null ? Reading.Stopped : Reading.On;
	}

	/// <summary>Runs the handshake on <paramref name="input" />, the datagram or what is left of it.</summary>
	private void AdvanceHandshake(in Step step, ReadOnlyMemory<byte> input)
	{
		while (true)
		{
			TlsEngineStatus status;
			try
			{
				status = _engine.Handshake(input.Span, out int consumed);
				input = input.Slice(consumed);
			}
			catch (Exception exception)
			{
				Fail(step, exception);
				return;
			}

			switch (status)
			{
				case TlsEngineStatus.Complete:
					HandshakeCompleted(step);
					// The rest of the datagram belongs to the application.
					if (!input.IsEmpty)
					{
						ReadRecords(step, input);
					}

					return;
				case TlsEngineStatus.NeedMoreData:
					Settle(step);
					return;
				case TlsEngineStatus.NeedsCertificateValidation or TlsEngineStatus.CertificateRequested or TlsEngineStatus.NeedsConfiguration or TlsEngineStatus.NeedsPreSharedKey or TlsEngineStatus.NeedsStoredSession:
					Settle(step);
					try
					{
						if (Pause(status))
						{
							// The engine goes on with the rest of the datagram, such as the Finished after a CertificateVerify, once the pause is resolved.
							_held = input;
							return;
						}
					}
					catch (Exception exception)
					{
						//= 9846-6.2-2
						Fail(step, exception);
						return;
					}

					break;
				default:
					Fail(step, new InvalidOperationException($"Handshake returned {status}."));
					return;
			}
		}
	}

	/// <summary>
	/// Reads the records of <paramref name="datagram" />.
	/// Each application message goes to the first waiting receive, or to the queue.
	/// The return routability check follows the peer.
	/// The engine is also called once after a pause was resolved, even with nothing left of the datagram, to take up the resolution.
	/// </summary>
	//= 9846-6-1
	private void ReadRecords(in Step step, ReadOnlyMemory<byte> datagram)
	{
		byte[]? plaintext = null;
		// The engine decrypts any record that may be application data into the buffer, so all that was lent goes back cleared.
		int lent = 0;
		try
		{
			while (true)
			{
				if (plaintext is null)
				{
					// A record's plaintext is shorter than the datagram that carries it.
					lent = Math.Min(datagram.Length, DtlsEngine.MaxPlaintextRecordSize);
					plaintext = Messages.Rent(lent);
				}

				TlsEngineStatus status;
				int written;
				try
				{
					status = _engine.Read(datagram.Span, plaintext.AsSpan(0, lent), out int consumed, out written);
					datagram = datagram.Slice(consumed);
				}
				catch (Exception exception)
				{
					Fail(step, exception);
					return;
				}

				RecordRead?.Invoke(_engine);
				PathStep path = TrackPeer();
				Settle(step);
				TakePathStep(step, path);
				switch (status)
				{
					case TlsEngineStatus.Complete:
						Deliver(step, new Message(plaintext, written, lent));
						plaintext = null;
						break;
					case TlsEngineStatus.NeedsCertificateValidation:
						try
						{
							if (Pause(TlsEngineStatus.NeedsCertificateValidation))
							{
								_held = datagram;
								return;
							}
						}
						catch (Exception exception)
						{
							Fail(step, exception);
							return;
						}

						continue;
					case TlsEngineStatus.Closed:
						PeerClosed(step);
						break;
					default:
						CompleteNegotiationIfAnswered(step);
						return;
				}

				CompleteNegotiationIfAnswered(step);
				if (datagram.IsEmpty)
				{
					return;
				}
			}
		}
		finally
		{
			if (plaintext is not null)
			{
				Messages.Return(plaintext, lent);
			}
		}
	}

	/// <summary>Hands a message to the first waiting receive, or queues it.
	/// A full queue, or the end of the data, drops it, as the network may.</summary>
	private void Deliver(in Step step, Message message)
	{
		if (ReadEnded)
		{
			// The receives may have returned the end of the data, which nothing follows.
			Messages.Return(message.Buffer, message.Dirty);
			_logger.ApplicationDataAfterCloseNotifyDropped(_engine.Core.PeerEndPoint);
			return;
		}

		while (_receives.First is { } call)
		{
			Memory<byte> buffer = call.Buffer;
			_ = _receives.TryDequeue();
			call.Buffer = default;
			if (message.Length > buffer.Length)
			{
				call.Operation.Fail(step, new ArgumentException($"The message needs {message.Length} bytes.", "buffer"));
				continue;
			}

			Span<byte> destination;
			try
			{
				destination = buffer.Span;
			}
			catch (Exception exception)
			{
				// A failing destination buffer fails only its receive, leaving the message for the next caller.
				call.Operation.Fail(step, exception);
				continue;
			}

			message.Buffer.AsSpan(0, message.Length).CopyTo(destination);
			Messages.Return(message.Buffer, message.Dirty);
			call.Operation.Complete(step, message.Length);
			return;
		}

		if (!Messages.TryAdd(message))
		{
			_logger.ApplicationDataDropped(_engine.Core.PeerEndPoint, MessageQueue.Capacity);
		}
	}

	/// <summary>
	/// The peer's close_notify ended the data.
	/// The receives return what came before it and then -1.
	/// The connection reads on for the records that the peer numbered before it (RFC 9147, Section 5.10), such as a CertificateRequest to answer (RFC 9846, Section 4.7.2).
	/// </summary>
	private void PeerClosed(in Step step)
	{
		if (ReadEnded)
		{
			return;
		}

		ReadEnded = true;
		_readOnUntil = _engine.Core.ClosureReadDeadline;
		// The peer's close_notify can release writes without queuing output: it ends the KeyUpdate exchange.
		if (_outboundIdle && _sends.First is not null)
		{
			WakeOutbound(step);
		}

		while (_receives.TryDequeue() is { } call)
		{
			call.Buffer = default;
			call.Operation.Complete(step, -1);
		}
	}

	/// <summary>
	/// After the peer's close_notify, stops reading once the engine has no use for what comes, nor for its timers.
	/// The receive window for records numbered before close_notify ends at <see cref="EngineCore.ClosureReadDeadline" />.
	/// Outstanding CertificateRequest responses have their own deadline.
	/// </summary>
	//= 9147-5.10-4 9846-4.7.2-2
	private void CheckReadingOn(in Step step)
	{
		EngineCore core = _engine.Core;
		if (_readOnUntil is { } until && !core.IsFaulted)
		{
			try
			{
				if (core.ClosureReadDeadline is null || core.TimeProvider.GetTimestamp() >= until)
				{
					_readOnUntil = null;
				}
			}
			catch (Exception exception)
			{
				Fail(step, ClockFailure(exception));
				return;
			}
		}

		if (_readOnUntil is not null || core.HasTimersAfterPeerClosure)
		{
			return;
		}

		StopReading(step);
	}

	private void StopReading(in Step step)
	{
		if (_readingStopped)
		{
			return;
		}

		_readingStopped = true;
		_readOnUntil = null;
		Path.ReceivingStopped();
		if (IsNegotiating)
		{
			EndNegotiation(step, new IOException("The DTLS connection closed before the client certificate negotiation completed."));
		}
	}

	private void CompleteNegotiationIfAnswered(in Step step)
	{
		if (IsNegotiating && !IsPaused && !_engine.Core.IsClientAuthenticationOutstanding && Terminal is null)
		{
			NegotiationCompleted(step);
		}
	}

	/// <summary>
	/// Resends the terminal alert in response to incoming datagrams until its deadline.
	/// The engine queues it at most once per 100 ms (RFC 9147, Section 5.10; RFC 6347, Section 4.2.7).
	/// A client that starts over gets no alert of the association it left (RFC 9147, Section 5.11).
	/// </summary>
	/// <returns>Whether to read on.</returns>
	//= 6347-4.2.7-1 9147-5.10-1
	private bool AnswerWithAlert(in Step step, ReadOnlySpan<byte> datagram)
	{
		EngineCore core = _engine.Core;
		if (core.AlertResendDeadline is not { } deadline || core.TryGetTimestamp() is not { } now || now >= deadline)
		{
			return false;
		}

		if (!StartsNewAssociation(datagram))
		{
			try
			{
				_engine.Handshake(datagram, out _);
			}
			catch (Exception)
			{
				// The failed session throws its failure, having queued its alert again unless it sent it within 100 ms.
			}

			Settle(step);
		}

		return true;
	}

	/// <summary>The path ended: without close_notify, a truncation, which the application must be able to tell apart (RFC 9846, Section 6.1).</summary>
	private void PathEnded(in Step step)
	{
		if (Terminal is not null)
		{
			return;
		}

		if (ReadEnded && State is ConnectionState.Open)
		{
			// The peer closed first: what it numbered before its close_notify comes no more.
			StopReading(step);
			return;
		}

		if (State is ConnectionState.Handshaking)
		{
			Fail(step, new IOException("The transport closed during the DTLS handshake."));
			return;
		}

		_logger.InnerTransportEnded(_engine.Core.PeerEndPoint);
		Fail(step, new IOException("The transport closed before the peer's close_notify."));
	}

	private void ReceiveFailed(Exception exception)
	{
		using Step step = Gate.Enter();
		if (Lifetime.IsCancellationRequested || Terminal is not null || State is ConnectionState.Disposed)
		{
			return;
		}

		_logger.ConnectionEnded(exception, _engine.Core.PeerEndPoint);
		Fail(step, Path.Failure(exception, sending: false));
	}

	private void OnTimer()
	{
		if (StepGate.InAnyStep)
		{
			// An application clock that fires within a step, as a test clock advanced from the engine's logger does, runs the timer after that step.
			ThreadPool.UnsafeQueueUserWorkItem(static connection => connection.TimerFired(), this, preferLocal: false);
			return;
		}

		TimerFired();
	}

	/// <summary>Runs the engine's timers and the return routability check's that are due, and arms the timer again for the next.</summary>
	//= 9853-5.3-1 9853-5.3-3
	private void TimerFired()
	{
		using Step step = Gate.Enter();
		long? due = _armedFor;
		_armedFor = null;
		if (Lifetime.IsCancellationRequested || State is ConnectionState.Disposed or ConnectionState.Abandoned || Terminal is not null)
		{
			return;
		}

		EngineCore core = _engine.Core;
		long now;
		try
		{
			now = core.TimeProvider.GetTimestamp();
		}
		catch (Exception exception)
		{
			Fail(step, ClockFailure(exception));
			return;
		}

		// A timer that fires before the clock reached its deadline, as an application clock may, is only armed again.
		if (due is not { } deadline || now >= deadline)
		{
			try
			{
				_engine.HandleTimeout();
				if (HandshakeAwaitsDrain && now >= core.HandshakeDeadline)
				{
					// The path did not take the handshake's last flight in time, as when it takes none of the flights before.
					throw core.TimeOutHandshake();
				}
			}
			catch (Exception exception)
			{
				Fail(step, WithNetworkError(exception));
				return;
			}

			PathStep path = _pathValidation?.HandleTimeout() ?? PathStep.None;
			Settle(step);
			TakePathStep(step, path);
			if (ReadEnded)
			{
				CheckReadingOn(step);
			}
		}

		Rearm(step);
	}

	/// <summary>
	/// Arms the timer for the next deadline of the engine, of the return routability check, of the reading after the peer's close_notify and of a handshake that waits for its last flight to go out, when it changed.
	/// What the application's clock throws fails the session (<see cref="ClockFailure" />).
	/// </summary>
	//= 9147-4.2.1-2
	protected override void Rearm(in Step step)
	{
		if (Terminal is not null || State is ConnectionState.Disposed or ConnectionState.Abandoned || Lifetime.IsCancellationRequested)
		{
			return;
		}

		long? next = Timestamps.Earliest(Timestamps.Earliest(_engine.Core.GetNextDeadline(), _pathValidation?.NextDeadline), _readOnUntil);
		if (HandshakeAwaitsDrain)
		{
			next = Timestamps.Earliest(next, _engine.Core.HandshakeDeadline);
		}

		if (next == _armedFor)
		{
			return;
		}

		TimeProvider time = _engine.Core.TimeProvider;
		try
		{
			_timer ??= Timers.Create(time, TimerFiredCallback, this, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
			_armedFor = next;
			if (next is not { } deadline)
			{
				_timer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
				return;
			}

			TimeSpan delay = Timestamps.Until(time, deadline);
			if (delay > TimeSpan.Zero)
			{
				_timer.Change(Timers.DueTime(delay), Timeout.InfiniteTimeSpan);
				if (time.GetTimestamp() < deadline)
				{
					return;
				}
			}

			// The deadline passed before or while the timer was armed.
			// A clock that another thread moves may not fire the timer until it moves again, so the timer's work is queued.
			ThreadPool.UnsafeQueueUserWorkItem(static connection => connection.TimerFired(), this, preferLocal: false);
		}
		catch (Exception exception)
		{
			Fail(step, ClockFailure(exception));
		}
	}

	private void StopTimer()
	{
		_armedFor = null;
		try
		{
			_timer?.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
		}
		catch (Exception)
		{
			// The application's clock threw; a late firing finds no deadline to process.
		}
	}

	/// <summary>
	/// Server: handles a restarted client's ClientHello with a stateless cookie exchange outside the existing session.
	/// Only a verified cookie, which shows the client reachable, ends the association with <see cref="TlsError.AssociationReplaced" /> (RFC 9147, Section 5.11 and RFC 6347, Section 4.2.8).
	/// Only a whole datagram can start a new association: its records all belong to one (RFC 9147, Section 4), so the rest of a datagram that the session began to read is the session's.
	/// A listener routes these datagrams itself.
	/// </summary>
	/// <returns>Whether the datagram was taken.</returns>
	//= 6347-4.2.8-1 6347-4.2.8-2 6347-4.2.8-3 9147-5.11-1 9147-5.11-2 9147-5.11-3
	private bool TakeNewAssociation(in Step step, ReadOnlyMemory<byte> datagram)
	{
		if (!_isServer || Path.RoutesNewAssociations)
		{
			return false;
		}

		bool fresh = StartsNewAssociation(datagram.Span);
		byte[]? whole = null;
		if (!fresh && !TakeCandidate(datagram.Span, out whole))
		{
			return false;
		}

		if (fresh || whole is not null)
		{
			CheckNewAssociation(step, whole ?? datagram);
		}

		return true;
	}

	private void CheckNewAssociation(in Step step, ReadOnlyMemory<byte> datagram)
	{
		// The answer goes out in one datagram of the MTU of the path as it is now, which the longest answer fits.
		int mtu = _engine.DatagramMtu;
		byte[] response = ArrayPool<byte>.Shared.Rent(mtu);
		try
		{
			_cookieAddress ??= CreateCookieAddress(_options);
			DtlsClientHelloStatus? verified;
			int written;
			try
			{
				verified = _configuration.TryVerifyClientHello(datagram.Span, _cookieAddress, response.AsSpan(0, mtu), out written, null, out _);
				if (verified is DtlsClientHelloStatus.Invalid && NewClientHelloFragments.TryAssemble(datagram.Span, _cookieAddress, out byte[]? reassembled))
				{
					verified = _configuration.TryVerifyClientHello(reassembled, _cookieAddress, response.AsSpan(0, mtu), out written, null, out _);
				}
			}
			catch (Exception exception)
			{
				// A callback failure drops only this unverified datagram.
				_logger.NewClientHelloCheckFailed(NewClientHelloFailures.Classify(exception), exception, _engine.Core.PeerEndPoint);
				return;
			}
			finally
			{
				NewClientHelloFailures.EndRouting();
			}

			// Null once the configuration is disposed, which accepts no new association.
			switch (verified)
			{
				case DtlsClientHelloStatus.CookieRequested or DtlsClientHelloStatus.Rejected when _statelessAnswer is null:
					_logger.NewClientHelloAnswered(_engine.Core.PeerEndPoint, verified.Value);
					_statelessAnswer = response.AsSpan(0, written).ToArray();
					WakeOutbound(step);
					break;
				case DtlsClientHelloStatus.Accepted:
					_logger.TransportAssociationReplaced(_engine.Core.PeerEndPoint);
					Fail(step, new TlsException(TlsError.AssociationReplaced, message: "The client started a new association, which a new DtlsTransport accepts."));
					break;
			}
		}
		finally
		{
			ArrayPool<byte>.Shared.Return(response);
		}
	}

	private static SocketAddress CreateCookieAddress(DtlsEngineOptions options)
	{
		if (options.RemoteAddress is { } address)
		{
			return address;
		}

		// A per-connection random binding scopes cookies to this path when no remote address is available.
		SocketAddress token = new(AddressFamily.Unspecified, 2 + 16);
		RandomNumberGenerator.Fill(token.Buffer.Span.Slice(2));
		return token;
	}

	/// <summary>
	/// Whether a datagram starts or continues an unprotected ClientHello whose random differs from the one the association began with, as from a client that lost its state and starts over (RFC 9147, Section 5.11).
	/// The randoms compared are those sent: with Encrypted Client Hello, the ClientHelloOuter's.
	/// </summary>
	//= 9147-5.11-1
	private bool StartsNewAssociation(ReadOnlySpan<byte> datagram)
	{
		if (!ClientHelloVerifier.TryReadFragment(datagram, out ReadOnlySpan<byte> random, out bool partial))
		{
			return false;
		}

		if (random.IsEmpty)
		{
			return partial && _newClientHelloSeen;
		}

		ReadOnlySpan<byte> begun = _engine.Core.ReceivedClientRandom;
		if (begun.IsEmpty)
		{
			return false;
		}

		bool other = !random.SequenceEqual(begun);
		_newClientHelloSeen |= other;
		return other;
	}

	/// <summary>
	/// Takes a fragment of an unprotected ClientHello that carries no random into reassembly.
	/// It may belong to a ClientHello that starts over, whose first fragment was too short to carry the random.
	/// The session has no use for it after the handshake, and a DTLS 1.2 session would answer it with its last flight.
	/// <paramref name="whole" /> receives the whole ClientHello once its fragments came, when its random is not the one the association began with; null otherwise.
	/// </summary>
	/// <returns>Whether <paramref name="datagram" /> is such a fragment.</returns>
	//= 9147-5.11-1
	private bool TakeCandidate(ReadOnlySpan<byte> datagram, out byte[]? whole)
	{
		whole = null;
		ReadOnlySpan<byte> begun = _engine.Core.ReceivedClientRandom;
		if (begun.IsEmpty || !ClientHelloVerifier.TryReadFragment(datagram, out ReadOnlySpan<byte> random, out bool partial) || !random.IsEmpty || !partial)
		{
			return false;
		}

		_cookieAddress ??= CreateCookieAddress(_options);
		byte[]? reassembled;
		try
		{
			reassembled = NewClientHelloFragments.Add(datagram, _cookieAddress, candidate: true);
		}
		catch (Exception exception)
		{
			_logger.NewClientHelloCheckFailed(NewClientHelloFailures.Classify(exception), exception, _engine.Core.PeerEndPoint);
			return true;
		}
		finally
		{
			NewClientHelloFailures.EndRouting();
		}

		if (reassembled is not null && ClientHelloVerifier.TryReadFragment(reassembled, out ReadOnlySpan<byte> wholeRandom, out _) && !wholeRandom.IsEmpty && !wholeRandom.SequenceEqual(begun))
		{
			whole = reassembled;
		}

		return true;
	}

	/// <summary>What the inbound pump does after a datagram.</summary>
	private enum Reading
	{
		On,

		/// <summary>A pause holds the rest of the datagram, and nothing more is received until it is resolved.</summary>
		Held,

		Stopped
	}
}
