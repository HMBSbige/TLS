using Microsoft.Extensions.Logging;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Records;

namespace Tls.Connections;

/// <summary>
/// A TLS connection over a <see cref="StreamEdge" />.
/// Steps move records between the engine, the edge and the plaintext of the derived class, a stream's or a pipe's.
/// </summary>
/// <remarks>
/// <para>
/// Only the outbound pump flushes the edge, and records go out in the order the engine protects them (RFC 5246, Section 6.2.1).
/// The pump or an idle-pump writer drains protocol output before sealing application data so KeyUpdate replies precede the next application record (RFC 9846, Section 4.7.3).
/// Sealing pauses for a flush once <see cref="ChunkLength" /> bytes are queued.
/// </para>
/// <para>
/// Records are read only while the plaintext side wants them: a read waits, or a negotiation reads on toward the client's answer.
/// What the peer sends is then processed as the application reads, and a full read-ahead holds the peer back.
/// </para>
/// </remarks>
internal abstract class StreamConnection : Connection
{
	/// <summary>The bytes of records after which sealing stops for a flush: four full records, so a large write reaches the transport in a few sends rather than one per record.</summary>
	internal const int ChunkLength = 4 * TlsEngine.MaxPlaintextRecordSize;

	/// <summary>
	/// The most application data that a client certificate negotiation reads ahead of the application on its way to the client's answer.
	/// Past it, the negotiation reads only as the application takes data, rather than buffer all that the client sends.
	/// </summary>
	internal const int NegotiationReadAhead = 64 * 1024;

	/// <summary>The room a record takes beyond its plaintext, more than any suite adds.
	/// Should the engine find it short, a second try asks for the most a record can take.</summary>
	private const int RecordOverhead = 64;

	/// <summary>The room that close_notify takes, after user_canceled during the handshake.</summary>
	private const int ClosureLength = 2 * (RecordOverhead + 2);

	/// <summary>How much room the engine's queue is drained into at a time.</summary>
	private const int DrainLength = 4096;

	private readonly TlsConfiguration _configuration;
	private readonly RecordSizer _sizer = new();
	private readonly TlsEngine _engine;
	private readonly Operation<bool> _shutdown;

	/// <summary>Whether the inbound pump runs the step, and so decides itself whether to receive again (<see cref="Received" />).</summary>
	private bool _inPumpStep;

	/// <summary>
	/// Whether the inbound pump's last step found nothing to receive, and no step has handed it a receive since.
	/// Until one does, the pump touches the edge only in steps, so a call's step may prepare the receive for it (<see cref="WakeInbound" />).
	/// </summary>
	private bool _inboundIdle;

	/// <summary>Whether a call's step prepared the receive, into <see cref="_preparedInto" />, while the pump was idle.
	/// The pump then receives once woken.</summary>
	private bool _preparedForPump;
	private Memory<byte> _preparedInto;

	/// <summary>Whether to call the engine once even though no record is wanted.
	/// The engine takes up what a pause resolved at its next call.</summary>
	private bool _lookDue;

	private Closure _closure;

	/// <summary>Whether close_notify was sealed into a flush that has not ended, which the shutdown waits for.</summary>
	private bool _closureSealed;

	/// <summary>This end's close_notify was sealed, after which nothing more is written.</summary>
	private bool _writeClosed;

	/// <summary>
	/// Why nothing more of the application's is written; null while writes go on.
	/// No close_notify follows either, as it would turn what went out into the end of the data.
	/// </summary>
	private IOException? _writeAbort;

	/// <summary>Error passed to transport completion to discard pending output.</summary>
	private Exception? _writeAbortReason;

	/// <summary>The transport takes nothing more, as a pipe whose reader completed.</summary>
	private bool _takesNothingMore;

	/// <summary>Whether a send failed or was cut short, after which nothing more goes out, not even what the transport holds.</summary>
	private bool _sendsBroken;

	/// <summary>
	/// Whether the outbound pump's last step found nothing to send, and no step has handed it anything since.
	/// Until one does, the pump touches the edge only in steps, so a call's step may fill the edge for it (<see cref="Send" />).
	/// </summary>
	private bool _outboundIdle;

	/// <summary>Whether a call's step filled the edge while the pump was idle.
	/// The pump then flushes it once woken.</summary>
	private bool _filledForPump;

	/// <summary>Whether the running step ended a send that the sizer has not counted yet (<see cref="FlushEnded" />).</summary>
	private bool _sendEndUncounted;

	protected StreamConnection(object owner, TlsConfiguration configuration, TlsEngineOptions? options, StreamEdge edge)
		: base(owner, StepGate.ReenteredOverTls)
	{
		_configuration = configuration;
		_engine = new TlsEngine(configuration, options);
		_engine.Core.RecordPool = StreamBufferPool.Instance;
		_shutdown = new Operation<bool>(this);
		Edge = edge;
	}

	public StreamEdge Edge { get; }

	/// <inheritdoc cref="TlsStream.SizesRecords" />
	public bool SizesRecords { get; set; } = true;

	/// <summary>The peer's close_notify ended the data.</summary>
	protected bool ReadEnded { get; private set; }

	/// <summary>
	/// Whether the peer reads nothing more that this end writes: the transport takes nothing more, as a pipe's flush reports with IsCompleted, or in TLS 1.2 the engine answered the peer's close_notify with its own.
	/// </summary>
	protected bool PeerReadsNoMore => _takesNothingMore || (!_writeClosed && _writeAbort is null && !_sendsBroken && EngineClosedForWriting);

	/// <summary>Whether the engine takes no more writes, after this end's close_notify or in TLS 1.2 the peer's.
	/// False once it failed: the failure then tells.</summary>
	private bool EngineClosedForWriting => !_engine.Core.IsFaulted && _engine.Core.IsClosedForWriting();

	protected override TlsEngineBase Engine => _engine;

	protected override ILogger Logger => _configuration.StreamLogger;

	/// <summary>Whether the application wants records now: a read waits, or the read-ahead has room.</summary>
	protected abstract bool WantsRecords { get; }

	/// <summary>The application data that was delivered and that the application has not taken.</summary>
	protected abstract long PlaintextHeld { get; }

	protected abstract bool HasPlaintext { get; }

	/// <summary>Whether records are read: the application wants them, or a negotiation reads on toward the client's answer within <see cref="NegotiationReadAhead" />.</summary>
	private bool ReadsRecords => WantsRecords || (IsNegotiating && PlaintextHeld < NegotiationReadAhead);

	/// <summary>Tests: runs <paramref name="action" /> on the engine in a step.</summary>
	public void WithCore(Action<EngineCore> action)
	{
		using Step step = Gate.Enter();
		action(_engine.Core);
	}

	/// <summary>Whether this end's close_notify is on its way: asked for, or sealed into a flush that has not ended.</summary>
	protected bool IsClosing => State is ConnectionState.Open && (_closure is Closure.CloseNotify || _closureSealed);

	/// <summary>
	/// Sends close_notify after what was written, and completes once the transport took it.
	/// A close_notify on its way that no call waits for, as after a call that was canceled once it was sealed, is waited for too; once the write side closed, a call completes at once.
	/// Reading goes on until the peer's close_notify.
	/// Canceling before close_notify was sealed leaves the write side open.
	/// </summary>
	/// <exception cref="NotSupportedException">Another call waits for the close_notify.</exception>
	//= 5246-7.2.1-2 9846-6.1-7
	public ValueTask CloseAsync(CancellationToken cancellationToken)
	{
		using Step step = Gate.Enter();
		return Close(step, cancellationToken);
	}

	/// <summary><see cref="CloseAsync" />, in a step.</summary>
	protected ValueTask Close(in Step step, CancellationToken cancellationToken)
	{
		ThrowIfNotOpen();
		if (cancellationToken.IsCancellationRequested)
		{
			return ValueTask.FromCanceled(cancellationToken);
		}

		if (Terminal is { } terminal)
		{
			return ValueTask.FromException(terminal);
		}

		bool sealedBefore = _closureSealed;
		if (!sealedBefore)
		{
			if (_writeClosed || PeerReadsNoMore)
			{
				return default;
			}

			if (WriteFailure() is { } failure)
			{
				return ValueTask.FromException(failure);
			}
		}

		if (!_shutdown.TryRent())
		{
			throw new NotSupportedException("A shutdown is in progress already.");
		}

		_shutdown.Park(cancellationToken);
		_shutdown.RegisterCancellation();
		if (!sealedBefore)
		{
			RequestClose();
			WakeOutbound(step);
		}

		return _shutdown.AsValueTask;
	}

	/// <summary>
	/// Sends close_notify after what was written, without waiting for it, as a pipe's completion does.
	/// Asked for before the handshake completed, it follows the handshake's last messages (<see cref="Fill" />).
	/// </summary>
	protected void Close(in Step step)
	{
		if (_writeClosed || _writeAbort is not null || Terminal is not null)
		{
			return;
		}

		switch (State)
		{
			case ConnectionState.New or ConnectionState.Handshaking:
				// No wake-up: the close_notify waits for the handshake, whose completion wakes the outbound pump.
				RequestClose();
				break;
			case ConnectionState.Open:
				RequestClose();
				WakeOutbound(step);
				break;
		}
	}

	/// <summary>
	/// Ends the write side with <paramref name="reason" />: nothing more of the application's goes out, nor close_notify once the handshake completed, so the peer sees a truncation.
	/// A shutdown whose close_notify is not sealed yet throws; reads go on.
	/// </summary>
	public void AbortWrites(in Step step, Exception reason)
	{
		if (_writeAbort is not null)
		{
			return;
		}

		_writeAbortReason = reason;
		_writeAbort = reason as IOException ?? new IOException("The TLS connection sends nothing more of the application's: a write was given up partway, or the output was completed with an error.", reason);
		if (_closure is Closure.CloseNotify)
		{
			_closure = Closure.None;
			_shutdown.Fail(step, _writeAbort);
		}

		WritesEnded(step);
	}

	/// <summary>
	/// What a write throws now, or null while writes go on.
	/// Writes end with disposal, the connection's failure, a write given up partway, this end's close_notify, or in TLS 1.2 the peer's.
	/// </summary>
	protected Exception? WriteFailure()
	{
		if (State is ConnectionState.Disposed)
		{
			return Disposed();
		}

		if (Terminal is { } terminal)
		{
			return terminal;
		}

		if (_writeAbort is { } abort)
		{
			return abort;
		}

		return _writeClosed || _sendsBroken || EngineClosedForWriting ? new IOException("The TLS connection is closed for writing.") : null;
	}

	protected override void WakeOutbound(in Step step)
	{
		_outboundIdle = false;
		step.Wake(OutboundSignal);
	}

	/// <summary>Schedules outgoing data and fills the edge in this step if the outbound pump is idle.</summary>
	protected void Send(in Step step)
	{
		if (_outboundIdle)
		{
			_outboundIdle = false;
			if (!FillOrIdle(step))
			{
				return;
			}

			Volatile.Write(ref _filledForPump, true);
		}

		step.Wake(OutboundSignal);
	}

	/// <summary>Wakes the inbound pump when records are wanted, preparing its receive in this step while the pump is idle.</summary>
	protected void WakeInbound(in Step step)
	{
		if (!WantsInbound())
		{
			return;
		}

		if (_inboundIdle)
		{
			_inboundIdle = false;
			_preparedInto = Edge.PrepareReceive();
			Volatile.Write(ref _preparedForPump, true);
		}

		step.Wake(InboundSignal);
	}

	/// <summary>
	/// Processes what was received, the handshake and then records, until a pause, the end of the data, a failure, or nothing more is wanted.
	/// Then has the inbound pump receive if more is wanted.
	/// </summary>
	protected void ProcessInbound(in Step step)
	{
		if (State is ConnectionState.Handshaking && Terminal is null && !IsPaused)
		{
			AdvanceHandshake(step);
		}

		if (State is ConnectionState.Open && Terminal is null && !IsPaused && !ReadEnded && _closure is not Closure.AbandonNegotiation)
		{
			ReadRecords(step);
		}

		if (!_inPumpStep)
		{
			ReadingDone(step);
			WakeInbound(step);
		}
	}

	protected override void ContinueHandshake(in Step step)
	{
		ProcessInbound(step);
	}

	protected override void PauseResolved(in Step step)
	{
		// The engine takes up what the pause resolved at its next call, whatever the plaintext side wants.
		_lookDue = true;
		ProcessInbound(step);
	}

	protected override void NegotiationStarted(in Step step)
	{
		ProcessInbound(step);
	}

	protected override PausePoints.Pause? StartPause(TlsEngineStatus status)
	{
		return PausePoints.Start<PauseSource, TlsConfiguration>(new PauseSource(this), status);
	}

	protected override TlsConnectionInfoBase CreateInfo(EngineCore core)
	{
		return new TlsConnectionInfo(core);
	}

	public override void Cancel(in Step step, Operation operation)
	{
		if (operation != _shutdown)
		{
			base.Cancel(step, operation);
			return;
		}

		// Canceling before close_notify is sealed withdraws it, and the write side stays open.
		if (_closure is Closure.CloseNotify)
		{
			_closure = Closure.None;
		}

		_shutdown.Fail(step, new OperationCanceledException(operation.Token));
	}

	protected override void Abandon(in Step step)
	{
		_closure = Closure.UserCanceled;
		WakeOutbound(step);
	}

	protected override void AbandonNegotiation(in Step step)
	{
		_closure = Closure.AbandonNegotiation;
		WakeOutbound(step);
	}

	protected override void Failed(in Step step, Exception failure)
	{
		_closure = Closure.None;
		_shutdown.Fail(step, failure);
		ReadsEnded(step);
		WritesEnded(step);
	}

	protected override void Disposing(in Step step, ConnectionState before, ObjectDisposedException disposed)
	{
		_shutdown.Fail(step, disposed);
		PlaintextDisposing(step, disposed);
		if (Terminal is null)
		{
			switch (before)
			{
				case ConnectionState.Handshaking:
					_closure = Closure.UserCanceled;
					break;
				case ConnectionState.Open when _closure is Closure.None && !_writeClosed && _writeAbort is null:
					_closure = Closure.CloseNotify;
					break;
			}
		}

		WakeOutbound(step);
	}

	protected override ValueTask StopTransportAsync()
	{
		return Edge.StopAsync();
	}

	protected override ValueTask ReleaseTransportAsync(bool pumpsEnded)
	{
		return Edge.ReleaseAsync(_writeAbortReason ?? (_sendsBroken ? new IOException("A send to the transport was cut short.") : null), pumpsEnded);
	}

	/// <summary>
	/// Room for the next record, with up to <paramref name="contentLength" /> bytes of content and <paramref name="openedLength" /> bytes including its inner type and padding.
	/// False when the plaintext side takes none after all.
	/// </summary>
	protected abstract bool TryGetDestination(scoped in Step step, int openedLength, int contentLength, out Span<byte> destination);

	/// <summary>The engine wrote <paramref name="written" /> bytes of application data into the destination.</summary>
	protected abstract void Delivered(in Step step, int written);

	/// <summary>The data ended, by the peer's close_notify (<see cref="ReadEnded" />) or a failure (<see cref="Connection.Terminal" />).</summary>
	protected abstract void ReadsEnded(in Step step);

	/// <summary>The end of a round of processing, which may complete a read.</summary>
	protected abstract void ReadingDone(in Step step);

	/// <summary>The plaintext that waits to be sealed, from where the last fill left it.
	/// False when none does, or when its memory threw, which failed its write.</summary>
	protected abstract bool TryGetPlaintext(scoped in Step step, out ReadOnlySpan<byte> plaintext);

	/// <summary><paramref name="length" /> bytes of <see cref="TryGetPlaintext" />'s plaintext were sealed.</summary>
	protected abstract void PlaintextSealed(in Step step, int length);

	/// <summary>A flush ended: what was sealed before it went out.</summary>
	protected abstract void Flushed(in Step step);

	/// <summary>The write side ended (<see cref="WriteFailure" />, <see cref="PeerReadsNoMore" />): what waits to be written is dropped.</summary>
	protected abstract void WritesEnded(in Step step);

	/// <summary>The dispose step: fails what is pending with <paramref name="disposed" />.
	/// A write given up partway ends the write side.</summary>
	protected abstract void PlaintextDisposing(in Step step, ObjectDisposedException disposed);

	private void RequestClose()
	{
		if (_closure is Closure.None)
		{
			_closure = Closure.CloseNotify;
		}
	}

	private bool WantsInbound()
	{
		if (Terminal is not null || IsPaused || ReadEnded || Edge.Ended)
		{
			return false;
		}

		return State switch
		{
			ConnectionState.Handshaking => true,
			ConnectionState.Open => _closure is not Closure.AbandonNegotiation && ReadsRecords,
			_ => false
		};
	}

	private void AdvanceHandshake(in Step step)
	{
		while (true)
		{
			TlsEngineStatus status;
			int consumed;
			try
			{
				status = _engine.Handshake(Edge.Received, out consumed);
				Edge.Consume(consumed);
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
					return;
				case TlsEngineStatus.NeedMoreData when consumed is not 0:
					// An edge that views one record at a time has more of them after it.
					Settle(step);
					continue;
				case TlsEngineStatus.NeedMoreData:
					Settle(step);
					if (Edge.Ended)
					{
						Fail(step, new IOException("The connection ended during the TLS handshake."));
					}

					return;
				case TlsEngineStatus.NeedsCertificateValidation or TlsEngineStatus.CertificateRequested or TlsEngineStatus.NeedsConfiguration or TlsEngineStatus.NeedsPreSharedKey or TlsEngineStatus.NeedsStoredSession:
					Settle(step);
					try
					{
						if (Pause(status))
						{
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
	/// Reads the records received while the plaintext side wants them.
	/// The engine also sees a partial record, to check its header, and is called once after a pause was resolved, to take up the resolution.
	/// A transport that ended with no whole record left is a truncation (RFC 9846, Section 6.1).
	/// </summary>
	//= 5246-7.2.1-C1 9846-6-1 9846-6.1-9
	private void ReadRecords(in Step step)
	{
		while (true)
		{
			bool wants = ReadsRecords;
			if (!wants && !_lookDue)
			{
				// What arrived waits for the application's reads, which holds the peer back.
				break;
			}

			ReadOnlySpan<byte> received = Edge.Received;
			bool whole = StreamEdge.IsWholeRecord(received, out int fragment);
			_lookDue = false;
			Span<byte> destination = default;
			bool delivering = whole && wants;
			if (delivering)
			{
				received = received.Slice(0, RecordProtection.TlsHeaderSize + fragment);
				int openedLength = _engine.Core.GetStreamOpenedLength(received.Length, out int contentLength);
				if (!TryGetDestination(step, Math.Min(openedLength, StreamRecords.MaxPlaintextLength + 1), Math.Min(contentLength, StreamRecords.MaxPlaintextLength), out destination))
				{
					continue;
				}
			}

			TlsEngineStatus status;
			int consumed;
			int written;
			try
			{
				status = _engine.Read(received, destination, out consumed, out written);
			}
			catch (Exception exception)
			{
				Fail(step, exception);
				return;
			}

			Edge.Consume(consumed);
			if (delivering)
			{
				Delivered(step, written);
			}

			Settle(step);
			if (IsNegotiating && !IsPaused && !_engine.Core.IsClientAuthenticationOutstanding)
			{
				NegotiationCompleted(step);
			}

			switch (status)
			{
				case TlsEngineStatus.Complete:
				case TlsEngineStatus.NeedMoreData or TlsEngineStatus.DestinationTooSmall when consumed is not 0:
					continue;
				case TlsEngineStatus.NeedMoreData or TlsEngineStatus.DestinationTooSmall:
					break;
				case TlsEngineStatus.Closed:
					ReadEnded = true;
					if (IsNegotiating)
					{
						EndNegotiation(step, new IOException("The peer's close_notify ended the data before the client answered the certificate request."));
					}

					ReadsEnded(step);
					return;
				case TlsEngineStatus.NeedsCertificateValidation:
					try
					{
						if (Pause(TlsEngineStatus.NeedsCertificateValidation))
						{
							return;
						}
					}
					catch (Exception exception)
					{
						Fail(step, exception);
						return;
					}

					continue;
				default:
					Fail(step, new InvalidOperationException($"Read returned {status}."));
					return;
			}

			break;
		}

		if (Edge.Ended && !StreamEdge.IsWholeRecord(Edge.Received, out _))
		{
			if (IsNegotiating)
			{
				// No answer can come: the negotiation ends with the truncation, and the connection closes.
				EndNegotiation(step, new IOException("The connection ended without close_notify before the client answered the certificate request."));
				return;
			}

			Fail(step, new IOException("The connection ended without close_notify."));
		}
	}

	/// <summary>
	/// Puts into the edge, in order, the engine's queue, the plaintext up to a chunk, and the closure that was asked for.
	/// The engine's queue goes out even after a failure, as it holds the failure's alert.
	/// </summary>
	/// <returns>Whether the edge holds anything to flush.</returns>
	private bool Fill(in Step step)
	{
		if (_sendsBroken || _takesNothingMore)
		{
			return false;
		}

		try
		{
			Drain();
			bool sealedPlaintext = false;
			if (Terminal is null && State is ConnectionState.Open or ConnectionState.Disposed && _writeAbort is null && !_writeClosed)
			{
				while (Edge.Unsent < ChunkLength && TryGetPlaintext(step, out ReadOnlySpan<byte> plaintext))
				{
					int sealedLength = Seal(plaintext, out bool closed);
					PlaintextSealed(step, sealedLength);
					sealedPlaintext |= sealedLength is not 0;
					if (closed)
					{
						WritesEnded(step);
						break;
					}
				}
			}

			// The closure waits until the plaintext before it went out, so a transport that refused that plaintext gets no close_notify either.
			// A close_notify asked for during the handshake waits for the handshake to complete, to follow its last messages.
			if (_closure is not Closure.None && State is not ConnectionState.Handshaking && !sealedPlaintext && !HasPlaintext)
			{
				SealClosure(step);
			}
		}
		catch (Exception exception)
		{
			Fail(step, exception);
			try
			{
				// The alert of an engine that failed as it sealed goes out after the records sealed before it.
				Drain();
			}
			catch (Exception)
			{
				_sendsBroken = true;
			}
		}

		return Edge.Unsent is not 0;
	}

	/// <summary>
	/// Seals <paramref name="plaintext" /> into records until the chunk is full, draining the engine's queue before each record.
	/// <paramref name="closed" /> receives whether the engine is closed for writing, after this end's close_notify or, in TLS 1.2, the peer's.
	/// </summary>
	/// <returns>The bytes of <paramref name="plaintext" /> sealed.</returns>
	//= 5246-6.2.1-6 9846-5.1-14
	private int Seal(ReadOnlySpan<byte> plaintext, out bool closed)
	{
		int consumed = 0;
		closed = false;
		while (consumed < plaintext.Length && Edge.Unsent < ChunkLength)
		{
			Drain();
			// Checked before the clock is read, as the engine does.
			if (_engine.Core.IsClosedForWriting())
			{
				closed = true;
				break;
			}

			long now = ReadClockForRecordSize();
			if (_sendEndUncounted)
			{
				// A flush completed in this step, so transport backpressure does not count as idle time.
				_sendEndUncounted = false;
				_sizer.Sent(now);
			}

			int overhead = _engine.Core.ApplicationRecordOverhead;
			int limit = SizesRecords ? _sizer.Next(_engine.Core.TimeProvider, now, overhead) : TlsEngine.MaxPlaintextRecordSize;
			int length = Math.Min(Math.Min(plaintext.Length - consumed, _engine.MaxApplicationDataSize), limit);
			int before = Edge.Unsent;
			// A stream coalesces records in a batch, which it sizes as it rents or grows its buffer. A pipe only needs a contiguous span for this record.
			int batch = Edge.Room < length + overhead ? _sizer.Measure(plaintext.Length - consumed, _engine.MaxApplicationDataSize, overhead, ChunkLength - before, SizesRecords) : 0;
			Span<byte> destination = TransportSpan(length + overhead, batch);
			TlsEngineStatus status;
			int written;
			try
			{
				status = _engine.Write(plaintext.Slice(consumed, length), destination, out written);
			}
			catch
			{
				// The cipher may have copied the inner plaintext before failing to encrypt it.
				CryptographicOperations.ZeroMemory(destination.Slice(0, length + overhead));
				throw;
			}

			if (status is TlsEngineStatus.Closed)
			{
				closed = true;
				break;
			}

			if (status is not TlsEngineStatus.Complete)
			{
				throw new InvalidOperationException($"Write returned {status}.");
			}

			HandOver(written);
			_sizer.Sealed(Edge.Unsent - before, now);
			consumed += length;
		}

		// What the records started, such as a KeyUpdate once the keys reach half their record limit.
		Drain();
		return consumed;
	}

	/// <summary>
	/// Seals the closure that was asked for, after what the engine queued: close_notify, or user_canceled and close_notify during the handshake, unless the peer heard nothing yet.
	/// For a negotiation given up, close_notify, unless a write was given up partway, and then the engine ends the session.
	/// </summary>
	/// <remarks>The engine is asked with no room first, so a closure that seals nothing takes no room of the transport.</remarks>
	//= 5246-6.2.1-6 9846-6.1-3 9846-6.1-7
	private void SealClosure(in Step step)
	{
		Closure closure = _closure;
		_closure = Closure.None;
		if (closure is Closure.CloseNotify && (_writeClosed || _writeAbort is not null || Terminal is not null))
		{
			return;
		}

		// After a write given up partway, a negotiation given up ends the session without close_notify, which would turn what went out into the end of the data, so the peer sees the truncation.
		// A handshake sent no data, so its user_canceled still goes out.
		if (closure is not Closure.AbandonNegotiation || _writeAbort is null)
		{
			TlsEngineStatus status = _engine.Shutdown(Span<byte>.Empty, out int written);
			if (status is TlsEngineStatus.DestinationTooSmall)
			{
				status = _engine.Shutdown(TransportSpan(ClosureLength), out written);
			}

			if (status is TlsEngineStatus.DestinationTooSmall)
			{
				_ = _engine.Shutdown(TransportSpan(2 * StreamEdge.MaxRecordLength), out written);
			}

			HandOver(written);
			Settle(step);
		}

		switch (closure)
		{
			case Closure.CloseNotify:
				_writeClosed = true;
				_closureSealed = true;
				WritesEnded(step);
				break;
			case Closure.AbandonNegotiation:
				_writeClosed = true;
				Fail(step, _engine.Core.AbandonClientAuthentication() ?? new InvalidOperationException("The client certificate negotiation was given up, which closed the connection."));
				break;
		}
	}

	/// <remarks>The bytes are records, which hold secrets only in protected form, so the transport may keep them uncleared.</remarks>
	private void Drain()
	{
		while (_engine.HasPendingOutput)
		{
			// A stream sizes its buffer to all that waits, rather than grow it a drain at a time.
			_engine.DrainPendingOutput(TransportSpan(DrainLength, _engine.Core.PendingStreamOutput), out int written);
			HandOver(written);
		}
	}

	/// <summary>Room in the edge.
	/// What the transport throws, as a completed pipe writer does, fails the connection as the transport's failure.</summary>
	private Span<byte> TransportSpan(int sizeHint, int batchHint = 0)
	{
		try
		{
			return Edge.GetSpan(sizeHint, batchHint);
		}
		catch (Exception exception)
		{
			throw new IOException("The transport failed as it gave room for a record.", exception);
		}
	}

	/// <summary>
	/// Hands what the engine sealed to the edge.
	/// The record's sequence number is used up, so a record that the transport fails to take fails the connection, and nothing goes out after a record that the peer may never get whole.
	/// </summary>
	private void HandOver(int bytes)
	{
		if (bytes is 0)
		{
			return;
		}

		try
		{
			Edge.Advance(bytes);
		}
		catch (Exception exception)
		{
			_sendsBroken = true;
			throw new IOException("The transport failed as it took a record, which it may hold in part.", exception);
		}
	}

	/// <summary>
	/// Reads the engine's clock for the size of the next record.
	/// What the application's clock throws fails the session with internal_error, as within an engine call, and is thrown as the session's failure (<see cref="EngineCore.HaltCallback" />).
	/// </summary>
	//= 9846-6.2-2
	private long ReadClockForRecordSize()
	{
		try
		{
			return _engine.Core.TimeProvider.GetTimestamp();
		}
		catch (Exception exception)
		{
			throw _engine.Core.HaltCallback(exception);
		}
	}

	protected override async Task InboundAsync()
	{
		try
		{
			while (true)
			{
				await InboundSignal.WaitAsync().ConfigureAwait(false);
				await StepGate.YieldIfInAnyStep();
				bool more = TakePrepared(out Memory<byte> into) || PrepareReceive(out into);
				while (more)
				{
					int received;
					try
					{
						received = await Edge.ReceiveAsync(into, Lifetime).ConfigureAwait(false);
					}
					catch (Exception exception)
					{
						await StepGate.YieldIfInAnyStep();
						ReceiveFailed(exception);
						return;
					}

					await StepGate.YieldIfInAnyStep();
					bool alive = Received(received, out more, out into, out Operation? completed);
					Exception? releaseFailure = null;
					try
					{
						if (alive)
						{
							Edge.ReleaseReceived();
						}
					}
					catch (Exception exception)
					{
						releaseFailure = exception;
					}
					finally
					{
						// Only once the transport took back what the receive returned, so it can receive again while the application takes what was read.
						StepGate.Fire(completed);
					}

					if (!alive)
					{
						return;
					}

					if (releaseFailure is not null)
					{
						ReceiveFailed(releaseFailure);
						return;
					}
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

	private bool PrepareReceive(out Memory<byte> into)
	{
		using Step step = Gate.Enter();
		return PrepareOrIdle(out into);
	}

	/// <summary>
	/// Whether a call's step prepared the receive while the pump was idle (<see cref="WakeInbound" />).
	/// Read outside a step: no step prepares a receive again until the pump goes idle once more, so the value cannot change before the pump takes it, here or in <see cref="PrepareOrIdle" />.
	/// </summary>
	private bool TakePrepared(out Memory<byte> into)
	{
		if (Lifetime.IsCancellationRequested || !Volatile.Read(ref _preparedForPump))
		{
			into = default;
			return false;
		}

		into = TakePreparedInto();
		return true;
	}

	private Memory<byte> TakePreparedInto()
	{
		_preparedForPump = false;
		Memory<byte> into = _preparedInto;
		_preparedInto = default;
		return into;
	}

	/// <returns>Whether the pump is to receive into <paramref name="into" />; false once disposing stopped the pump.</returns>
	private bool PrepareOrIdle(out Memory<byte> into)
	{
		into = default;
		if (Lifetime.IsCancellationRequested)
		{
			return false;
		}

		if (_preparedForPump)
		{
			// A call's step prepared the receive while the pump was waking for an earlier call.
			// Preparing another would leave the call's to a later wake-up, after the edge moved on, which would then read no bytes, as at the transport's end, or into a buffer that went back.
			into = TakePreparedInto();
			return true;
		}

		if (!WantsInbound())
		{
			_inboundIdle = true;
			return false;
		}

		// The pump receives, so no call's step may prepare a receive meanwhile, even one that woke a pump it saw idle.
		_inboundIdle = false;
		into = Edge.PrepareReceive();
		return true;
	}

	/// <summary>
	/// Processes what a receive returned, ends the round of reading, and prepares the next receive while more is wanted.
	/// What the step completed, such as the read, goes to <paramref name="completed" /> for the pump to fire.
	/// </summary>
	/// <returns>False once disposing stopped the pump.</returns>
	private bool Received(int received, out bool more, out Memory<byte> into, out Operation? completed)
	{
		Step step = Gate.Enter();
		bool returned = false;
		try
		{
			more = false;
			into = default;
			if (Lifetime.IsCancellationRequested)
			{
				returned = true;
				return false;
			}

			Edge.CompleteReceive(received);
			_inPumpStep = true;
			try
			{
				ProcessInbound(step);
			}
			finally
			{
				_inPumpStep = false;
				Edge.EndProcessing();
			}

			ReadingDone(step);
			more = PrepareOrIdle(out into);
			returned = true;
			return true;
		}
		finally
		{
			completed = step.EndHoldingCompletions();
			if (!returned)
			{
				// The step threw, and the pump fails the connection for it: fire the completions here, as the pump will not.
				StepGate.Fire(completed);
				completed = null;
			}
		}
	}

	private void ReceiveFailed(Exception exception)
	{
		using Step step = Gate.Enter();
		if (!Lifetime.IsCancellationRequested)
		{
			Fail(step, new IOException("The transport failed as the connection received.", exception));
		}
	}

	protected override async Task OutboundAsync()
	{
		try
		{
			while (true)
			{
				await OutboundSignal.WaitAsync().ConfigureAwait(false);
				await StepGate.YieldIfInAnyStep();
				bool more = TakeFilled() || PrepareFlush();
				while (more)
				{
					bool taken;
					try
					{
						taken = await Edge.FlushAsync(Lifetime).ConfigureAwait(false);
					}
					catch (Exception exception)
					{
						await StepGate.YieldIfInAnyStep();
						SendFailed(exception);
						more = PrepareFlush();
						continue;
					}

					await StepGate.YieldIfInAnyStep();
					more = FlushEnded(taken);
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

	/// <returns>Whether the edge holds anything to flush.</returns>
	private bool PrepareFlush()
	{
		using Step step = Gate.Enter();
		return FillOrIdle(step);
	}

	/// <summary>
	/// Whether a call's step filled the edge while the pump was idle (<see cref="Send" />).
	/// Read outside a step: no step fills the edge again until the pump goes idle once more, so the value cannot change before the pump takes it.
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

	/// <returns>Whether the edge holds anything to flush; false once disposing stopped the pump.</returns>
	private bool FillOrIdle(in Step step)
	{
		if (Lifetime.IsCancellationRequested)
		{
			return false;
		}

		_filledForPump = false;
		if (Fill(step))
		{
			// The pump flushes what was filled, so no call's step may fill the edge meanwhile, even one that woke a pump it saw idle.
			_outboundIdle = false;
			return true;
		}

		OutboundIdle(step);
		_outboundIdle = true;
		return false;
	}

	/// <summary>Refills the edge in the step that processes flush completion.</summary>
	/// <returns>Whether the edge holds anything to flush.</returns>
	private bool FlushEnded(bool taken)
	{
		using Step step = Gate.Enter();
		if (Lifetime.IsCancellationRequested)
		{
			return false;
		}

		if (_closureSealed || !taken)
		{
			// A transport that takes nothing more ends the write side as close_notify would: nothing more reaches the peer.
			_closureSealed = false;
			_shutdown.Complete(step, true);
		}

		if (!taken)
		{
			_takesNothingMore = true;
			if (State is ConnectionState.Handshaking || IsNegotiating || IsNegotiationClosing)
			{
				// What the peer is to answer cannot reach it, nor the close_notify of a negotiation that was ended.
				Fail(step, new IOException("The transport takes nothing more, so the peer cannot get the messages that the connection waits for it to answer."));
			}

			WritesEnded(step);
		}

		Flushed(step);
		// The connection was busy, not idle, until the send ended now (RFC 5681, Section 4.1), even when the flush returned at once, as over a stream whose writes block.
		// The first record this step seals counts the end with the clock it reads anyway; otherwise the end of the step reads the clock.
		// A clock that throws there costs only the sizing, since the end of a flush may run within any call; the next seal reads the clock again and fails the session.
		_sendEndUncounted = true;
		bool filled = FillOrIdle(step);
		if (_sendEndUncounted)
		{
			_sendEndUncounted = false;
			if (_engine.Core.TryGetTimestamp() is { } now)
			{
				_sizer.Sent(now);
			}
		}

		return filled;
	}

	/// <summary>
	/// A send failed or was cut short, which may have left part of a record behind: nothing more goes out, and the connection fails.
	/// When disposing ended the send, the transport is completed instead, so it drops what it holds.
	/// </summary>
	private void SendFailed(Exception exception)
	{
		using Step step = Gate.Enter();
		_sendsBroken = true;
		_closureSealed = false;
		Edge.DiscardUnsent();
		if (!Lifetime.IsCancellationRequested)
		{
			Fail(step, new IOException("The transport failed as the connection sent.", exception));
		}
	}

	private readonly struct PauseSource(StreamConnection connection) : IPauseSource<TlsConfiguration>
	{
		public TlsEngineBase Engine => connection._engine;

		public ILogger Logger => connection._configuration.StreamLogger;

		public string NoConfigurationSelector => "The client needs certificate authentication, and the server configuration has neither a certificate nor a ServerConfigurationSelector.";

		public Func<CancellationToken, ValueTask<TlsConfiguration?>>? SelectConfiguration(TlsClientHelloInfo clientHello)
		{
			return connection._configuration.ConfigurationSelector is { } selector ? token => selector(clientHello, token) : null;
		}
	}
}
