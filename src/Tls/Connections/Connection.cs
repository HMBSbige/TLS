using Microsoft.Extensions.Logging;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using Tls.Engine;

namespace Tls.Connections;

/// <summary>Connection lifecycle state, tracked separately from the terminal exception.</summary>
internal enum ConnectionState
{
	New,
	Handshaking,
	Open,

	/// <summary>The caller abandoned the handshake and requested closure alerts.</summary>
	Abandoned,

	Disposed
}

/// <summary>
/// Shared TLS and DTLS connection state, including the serialized engine steps, I/O pumps, pending operations, session writes, and published <see cref="TlsConnectionInfoBase" />.
/// A derived class owns the transport, does its I/O in the pumps only, and drives the engine from its steps.
/// </summary>
/// <remarks>
/// <para>
/// The state changes only in steps.
/// The transport sees only <see cref="Lifetime" />, which disposal cancels after waiting up to <see cref="ClosingTimeout" /> for the closing alerts.
/// A caller's token cancels only its own operation.
/// </para>
/// <para>
/// <see cref="Fail" /> records the terminal exception for pending and subsequent operations.
/// Reads first deliver buffered data, and an already-ended negotiation retains its original reason.
/// The engine queued its alert, which goes out like any other output, for at most <see cref="ClosingTimeout" /> once disposing began.
/// </para>
/// </remarks>
internal abstract class Connection : IOperationOwner
{
	/// <summary>How long disposing waits for close_notify, user_canceled or the alert of a failure to go out, and for the pumps to end once canceled.</summary>
	internal static readonly TimeSpan ClosingTimeout = TimeSpan.FromSeconds(1);

	/// <summary>
	/// The default execution context, in which the pumps start, so a pump that a caller's thread resumes carries nothing of the caller's flow into the connection's lifetime.
	/// </summary>
	private static readonly ExecutionContext PumpContext = CaptureEmptyContext();

	private static readonly ContextCallback StartPumpsCallback = static connection => ((Connection)connection!).StartPumps();

	private static readonly Action<Task, object?> PauseEndedCallback = static (ended, state) => ((PauseWait)state!).Connection?.ResolvePause(ended);

	private static readonly TimerCallback NegotiationEndDueCallback = static state => ((Connection)state!).NegotiationEndDue();

	private readonly string? _ownerName;
	private readonly CancellationTokenSource _lifetime = new();
	private readonly Operation<bool> _handshake;
	private readonly Operation<bool> _negotiation;
	private ExceptionDispatchInfo? _terminal;
	private volatile ConnectionState _state;
	private volatile TlsConnectionInfoBase? _info;
	private volatile bool _exportComplete;
	private PauseWait? _pause;
	private Task _storeWrites = Task.CompletedTask;
	private Task? _inboundPump;
	private Task? _outboundPump;
	private bool _handshakeStarted;
	private TaskCompletionSource? _drained;
	private TaskCompletionSource? _disposed;

	/// <summary>What an ended negotiation throws once its close_notify is sealed; null unless that close_notify is still to be sealed.</summary>
	private Exception? _negotiationEnd;

	/// <summary>Fails an ended negotiation with <see cref="_negotiationEnd" /> once <see cref="ClosingTimeout" /> passed; null while none waits.</summary>
	private ITimer? _negotiationEndBound;

	/// <param name="owner">The object that the application holds, whose type an <see cref="ObjectDisposedException" /> names.</param>
	/// <param name="reentered">What a mutating call throws from code that a step of the connection runs.</param>
	protected Connection(object owner, string reentered)
	{
		_ownerName = owner.GetType().FullName;
		Gate = new StepGate(reentered);
		_handshake = new Operation<bool>(this);
		_negotiation = new Operation<bool>(this);
	}

	public StepGate Gate { get; }

	public ConnectionState State => _state;

	public bool IsDisposed => _state is ConnectionState.Disposed;

	/// <summary>What the handshake negotiated, republished after a post-handshake authentication; null until the handshake completes.</summary>
	public TlsConnectionInfoBase? Info => _info;

	public bool IsKeyingMaterialExportComplete => _exportComplete;

	/// <summary>Test callback invoked in a step for each alert dropped from the engine's queue, so it must not call the connection.</summary>
	internal Action<TlsAlert>? AlertObserved { get; set; }

	/// <summary>
	/// The clock of the waits that <see cref="ClosingTimeout" /> bounds: the system's, as the application's may stand still, and its timers fire on the thread pool, never within a step.
	/// Tests set one that they move.
	/// </summary>
	internal TimeProvider ClosingClock { get; set; } = TimeProvider.System;

	/// <summary>Used in steps only.</summary>
	protected abstract TlsEngineBase Engine { get; }

	/// <summary>The only token that the transport sees.</summary>
	protected CancellationToken Lifetime => _lifetime.Token;

	protected Exception? Terminal => _terminal?.SourceException;

	protected bool IsPaused => _pause is not null;

	/// <summary>Whether the engine completed the handshake, whose call still waits for what the engine queued to go out.</summary>
	protected bool HandshakeAwaitsDrain { get; private set; }

	/// <summary>Whether a negotiation waits for the client's answer.
	/// An ended negotiation waits only for its close_notify.</summary>
	protected bool IsNegotiating => _negotiation.IsPending && _negotiationEnd is null;

	/// <summary>Whether the close_notify of an ended negotiation is still to be sealed, whether or not the negotiation returned (<see cref="EndNegotiation" />).</summary>
	protected bool IsNegotiationClosing => _negotiationEnd is not null;

	protected AsyncSignal InboundSignal { get; } = new();

	protected AsyncSignal OutboundSignal { get; } = new();

	protected abstract ILogger Logger { get; }

	/// <summary>Tests: wakes a pump from a step, as a call does, whether or not the pumps started.</summary>
	internal void WakePump(bool outbound)
	{
		using Step step = Gate.Enter();
		step.Wake(outbound ? OutboundSignal : InboundSignal);
	}

	/// <summary>Runs the handshake, once.
	/// Canceling it gives it up and tells the peer (<see cref="Abandon" />), or completes it once the engine completed the handshake (<see cref="Cancel" />).</summary>
	//= 9846-6.1-3 9846-6.1-7 9846-E.1-4
	public ValueTask HandshakeAsync(CancellationToken cancellationToken)
	{
		using (Step step = Gate.Enter())
		{
			ThrowIfDisposed();
			if (_state is not ConnectionState.New)
			{
				throw new InvalidOperationException("The handshake runs only once.");
			}

			if (cancellationToken.IsCancellationRequested)
			{
				return ValueTask.FromCanceled(cancellationToken);
			}

			_handshake.TryRent();
			_handshake.Park(cancellationToken);
			_handshakeStarted = true;
			_state = ConnectionState.Handshaking;
			ExecutionContext.Run(PumpContext, StartPumpsCallback, this);
			ContinueHandshake(step);
			_handshake.RegisterCancellation();
		}

		return _handshake.AsValueTask;
	}

	/// <summary>
	/// Server, TLS 1.3 and DTLS 1.3: requests a client certificate after the handshake, and completes once the engine took the client's certificate.
	/// Whatever ends it early, a cancellation included, closes the connection, as the request is in the session (<see cref="EndNegotiation" />).
	/// </summary>
	//= 9846-4.7.2-7
	public ValueTask NegotiateClientCertificateAsync(CancellationToken cancellationToken)
	{
		using (Step step = Gate.Enter())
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

			if (_negotiationEnd is not null)
			{
				return ValueTask.FromException(new InvalidOperationException("The client certificate negotiation was given up, which closes the connection."));
			}

			if (!_negotiation.TryRent())
			{
				throw new NotSupportedException("A client certificate negotiation is in progress already.");
			}

			try
			{
				Engine.RequestClientCertificate();
			}
			catch (Exception exception) when (Engine.Core.IsFaulted)
			{
				// The session queued its alert, for which Fail wakes the outbound pump.
				_negotiation.Return();
				Fail(step, exception);
				return ValueTask.FromException(exception);
			}
			catch (Exception)
			{
				_negotiation.Return();
				throw;
			}

			_negotiation.Park(cancellationToken);
			Settle(step);
			NegotiationStarted(step);
			_negotiation.RegisterCancellation();
		}

		return _negotiation.AsValueTask;
	}

	/// <summary><see cref="TlsEngineBase.UpdateKeys" />, and what sends the KeyUpdate without another write.</summary>
	public bool UpdateKeys(bool requestPeerUpdate)
	{
		return Change(() => Engine.UpdateKeys(requestPeerUpdate));
	}

	/// <summary>Makes a call on the engine that may queue output, and starts what that output needs; a failure of the session fails the connection, and any other refusal leaves it as it was.</summary>
	protected bool Change(Func<bool> call)
	{
		using Step step = Gate.Enter();
		ThrowIfNotOpen();
		_terminal?.Throw();
		bool changed;
		try
		{
			changed = call();
		}
		catch (Exception exception) when (Engine.Core.IsFaulted)
		{
			Fail(step, exception);
			throw;
		}

		Settle(step);
		Rearm(step);
		return changed;
	}

	/// <summary>Arms the timers for the engine's next deadline; TLS has none.</summary>
	protected virtual void Rearm(in Step step)
	{
	}

	//= 9846-F.1.4-1
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
	{
		using Step step = Gate.Enter();
		ThrowIfDisposed();
		Engine.ExportKeyingMaterial(label, destination);
	}

	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
	{
		using Step step = Gate.Enter();
		ThrowIfDisposed();
		Engine.ExportKeyingMaterial(label, context, destination);
	}

	//= 9846-F.1.4-1
	public void CompleteKeyingMaterialExport()
	{
		using Step step = Gate.Enter();
		ThrowIfDisposed();
		Engine.CompleteKeyingMaterialExport();
		_exportComplete = Engine.IsKeyingMaterialExportComplete;
	}

	/// <summary>
	/// Disposes once, however often it is called: fails pending operations with an <see cref="ObjectDisposedException" />, sends close_notify or user_canceled, cancels <see cref="Lifetime" />, stops the transport, waits for the pumps and the session store, releases the transport and disposes the engine.
	/// The waits for the alerts, for the cancellation handlers and for the pumps are each bounded by <see cref="ClosingTimeout" />.
	/// </summary>
	/// <exception cref="Exception">What disposing an owned transport threw, or what a pump threw rather than end, whichever came first, thrown once every step of disposing ran.
	/// A later or concurrent call throws nothing.</exception>
	public async ValueTask DisposeAsync()
	{
		(TaskCompletionSource disposed, bool first) = StartDisposing();
		if (!first)
		{
			await disposed.Task.ConfigureAwait(false);
			return;
		}

		try
		{
			await DisposeCoreAsync().ConfigureAwait(false);
		}
		finally
		{
			disposed.SetResult();
		}
	}

	/// <summary>Enters the disposed state once and shares completion with concurrent callers.</summary>
	private (TaskCompletionSource Disposed, bool First) StartDisposing()
	{
		using Step step = Gate.Enter();
		if (_disposed is { } running)
		{
			return (running, false);
		}

		_disposed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
		ConnectionState before = _state;
		_state = ConnectionState.Disposed;
		ObjectDisposedException disposed = Disposed();
		AbandonPause();
		_handshake.Fail(step, disposed);
		_negotiation.Fail(step, TakeNegotiationEnd() ?? disposed);
		HandshakeAwaitsDrain = false;
		if (_inboundPump is not null)
		{
			_drained = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
		}

		Disposing(step, before, disposed);
		return (_disposed, true);
	}

	private async ValueTask DisposeCoreAsync()
	{
		if (_drained is { } drained)
		{
			await drained.Task.WaitAsync(ClosingTimeout, ClosingClock).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
		}

		// The transport's cancellation handlers run in the background, which observes what they throw, and disposing waits for them at most ClosingTimeout.
		// Only then is the transport stopped, which would end what they wait for and unregister them; those registered without an ExecutionContext of their own run in none of the disposal's.
		Task canceled = ExecutionFlow.Suppressed(static lifetime => lifetime.CancelAsync(), _lifetime);
		ApplicationCall.Observe(canceled);
		await canceled.WaitAsync(ClosingTimeout, ClosingClock).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
		// Disposing holds no step as it calls the transport and as it enters the step that disposes the engine (StepGate.YieldIfInAnyStep).
		// It may have been called within a step of another connection, and code that a step of this one runs may end a call of the transport's that it waits for.
		await StepGate.YieldIfInAnyStep();
		ExceptionDispatchInfo? failure = await DisposingSteps.RunAsync(StopTransportAsync, null).ConfigureAwait(false);
		Task pumps = StopPumps();
		await pumps.WaitAsync(ClosingTimeout, ClosingClock).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
		// A pump that threw rather than end has ended all the same, so the transport is released as after one that returned, and what it threw waits for the steps that are left.
		bool pumpsEnded = pumps.IsCompleted;
		if (pumps.Exception is { } thrown)
		{
			failure ??= ExceptionDispatchInfo.Capture(thrown.InnerExceptions[0]);
		}

		await _storeWrites.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
		await StepGate.YieldIfInAnyStep();
		failure = await DisposingSteps.RunAsync(() => ReleaseTransportAsync(pumpsEnded), failure).ConfigureAwait(false);
		await StepGate.YieldIfInAnyStep();
		DisposeEngine();
		failure?.Throw();
	}

	/// <summary>Wakes the pumps, which end as they find <see cref="Lifetime" /> canceled.</summary>
	/// <returns>What completes once both ended, with what a pump threw rather than end.</returns>
	private Task StopPumps()
	{
		if (_inboundPump is not { } inbound || _outboundPump is not { } outbound)
		{
			return Task.CompletedTask;
		}

		InboundSignal.Set();
		OutboundSignal.Set();
		return Task.WhenAll(inbound, outbound);
	}

	private void DisposeEngine()
	{
		using Step step = Gate.Enter();
		try
		{
			try
			{
				if (_handshakeStarted)
				{
					// A handshake given up is logged as abandoned even when the transport did not take its alerts in time.
					Engine.Core.AbandonHandshake();
				}

				Released(step);
			}
			finally
			{
				Engine.Dispose();
			}
		}
		catch (Exception)
		{
			// Disposing throws only the failures of the transport and of the pumps.
			// The engine erases its secrets before it throws, as when the application's clock throws as a cache of the configuration stops its timer.
		}
	}

	/// <summary>The cancellation of a parked operation's caller, in a step.</summary>
	public virtual void Cancel(in Step step, Operation operation)
	{
		if (operation == _handshake && _state is ConnectionState.Open)
		{
			// The engine completed the handshake, whose last flight is on its way.
			HandshakeAwaitsDrain = false;
			_handshake.Complete(step, true);
		}
		else if (operation == _handshake)
		{
			// An abandoned handshake tells the peer with user_canceled and close_notify rather than leave it waiting (RFC 9846, Section 6.1).
			_handshake.Fail(step, new OperationCanceledException(operation.Token));
			AbandonPause();
			HandshakeAwaitsDrain = false;
			if (_state is ConnectionState.Handshaking)
			{
				_state = ConnectionState.Abandoned;
				Abandon(step);
			}
		}
		else if (operation == _negotiation)
		{
			EndNegotiation(step, new OperationCanceledException(operation.Token));
		}
	}

	/// <summary>
	/// Ends client certificate negotiation with <paramref name="reason" /> when canceled or when no answer can arrive.
	/// The connection closes with close_notify, as the request is in the session; after a write given up partway it ends without one, so the peer sees the truncation.
	/// </summary>
	/// <remarks>
	/// The negotiation throws <paramref name="reason" /> once the closure failed the connection (<see cref="Fail" />), or once <see cref="ClosingTimeout" /> passed, as when the close_notify waits behind data that the transport does not take; the connection goes on closing.
	/// </remarks>
	protected void EndNegotiation(in Step step, Exception reason)
	{
		if (_negotiationEnd is not null)
		{
			// A cancellation while the close_notify waits keeps the first reason and its bound.
			return;
		}

		// Failing it here would let the negotiation return before a busy outbound pump sealed the close_notify.
		_negotiationEnd = reason;
		_negotiationEndBound = Timers.Create(ClosingClock, NegotiationEndDueCallback, this, ClosingTimeout, Timeout.InfiniteTimeSpan);
		AbandonPause();
		AbandonNegotiation(step);
	}

	/// <summary>The bound of an ended negotiation passed: it throws its reason, though its close_notify is still to be sealed.</summary>
	private void NegotiationEndDue()
	{
		using Step step = Gate.Enter();
		if (_negotiationEnd is { } reason)
		{
			_negotiationEndBound?.Dispose();
			_negotiationEndBound = null;
			_negotiation.Fail(step, reason);
		}
	}

	/// <summary>Takes what an ended negotiation throws, once its close_notify was sealed or the connection ended; null when none was ended.</summary>
	private Exception? TakeNegotiationEnd()
	{
		_negotiationEndBound?.Dispose();
		_negotiationEndBound = null;
		Exception? reason = _negotiationEnd;
		_negotiationEnd = null;
		return reason;
	}

	/// <summary>
	/// Records the first terminal failure and fails pending operations with it, unless disposal has started.
	/// The engine's alert, if any, goes out like any other queued output.
	/// A failure that the engine did not see fails a handshake under way in the engine too, which forgets its secrets at once (<see cref="EngineCore.FailOutsideSession" />).
	/// </summary>
	protected void Fail(in Step step, Exception failure)
	{
		if (_terminal is not null || _state is ConnectionState.Disposed)
		{
			return;
		}

		_terminal = ExceptionDispatchInfo.Capture(failure);
		// The engine logs and ends the session for its own failures, but not for one it did not see, such as a failed transport.
		Engine.Core.FailOutsideSession(failure);

		AbandonPause();
		HandshakeAwaitsDrain = false;
		_handshake.Fail(step, failure);
		_negotiation.Fail(step, TakeNegotiationEnd() ?? failure);
		Failed(step, failure);
		Settle(step);
	}

	/// <summary>
	/// Drains logged alerts, refreshes stale connection information, starts pending session store writes, and wakes the outbound pump for queued output.
	/// </summary>
	//= 9846-6.2-6
	protected void Settle(in Step step)
	{
		TlsEngineBase engine = Engine;
		while (engine.TryDequeueAlert(out TlsAlert alert))
		{
			AlertObserved?.Invoke(alert);
		}

		if (engine.Core.IsConnectionInfoStale(_info))
		{
			_info = CreateInfo(engine.Core);
		}

		_storeWrites = SessionStoreCalls.StartWrites(engine, _storeWrites, Logger);
		if (engine.HasPendingOutput)
		{
			WakeOutbound(step);
		}
	}

	/// <summary>The connection opens, and the handshake completes once what the engine queued went out.</summary>
	protected void HandshakeCompleted(in Step step)
	{
		_state = ConnectionState.Open;
		Settle(step);
		HandshakeAwaitsDrain = true;
		WakeOutbound(step);
	}

	protected void NegotiationCompleted(in Step step)
	{
		Settle(step);
		_negotiation.Complete(step, true);
	}

	/// <summary>Starts the application code that the engine waits for at <paramref name="status" />.
	/// False when the pause was resolved at once.</summary>
	/// <exception cref="Exception">The session's failure, which the caller fails the connection with.</exception>
	protected bool Pause(TlsEngineStatus status)
	{
		if (StartPause(status) is not { } pause)
		{
			return false;
		}

		PauseWait wait = new(this, pause);
		_pause = wait;
		// On the thread pool, as the call may end on a thread that runs a step of this connection, and in no ExecutionContext of the step, as the pumps run in none.
		_ = ExecutionFlow.Suppressed(static state => state.Ended.ContinueWith(PauseEndedCallback, state.wait, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default), (pause.Ended, wait));
		return true;
	}

	/// <summary>Starts what resolves the pause at <paramref name="status" /> (<see cref="PausePoints.Start{TSource, TConfiguration}" />).</summary>
	protected abstract PausePoints.Pause? StartPause(TlsEngineStatus status);

	/// <summary>The outbound side has nothing more to send, which the handshake and disposing wait for.</summary>
	protected void OutboundIdle(in Step step)
	{
		if (HandshakeAwaitsDrain)
		{
			HandshakeAwaitsDrain = false;
			_handshake.Complete(step, true);
		}

		_drained?.TrySetResult();
	}

	protected void ThrowIfDisposed()
	{
		if (_state is ConnectionState.Disposed)
		{
			throw Disposed();
		}
	}

	/// <summary>
	/// Throws once disposing began, or while the handshake has not completed and the connection has not failed.
	/// A failure is not thrown here: the operation that finds it ends with it instead.
	/// </summary>
	protected void ThrowIfNotOpen()
	{
		ThrowIfDisposed();
		if (_state is not ConnectionState.Open && _terminal is null)
		{
			throw new InvalidOperationException("The TLS handshake has not completed: call HandshakeAsync first.");
		}
	}

	protected ObjectDisposedException Disposed()
	{
		return new ObjectDisposedException(_ownerName);
	}

	/// <summary>A step of a pump threw, as application code that it runs may: the connection fails, so nothing is left waiting for the pump.</summary>
	protected void PumpFailed(Exception exception)
	{
		using Step step = Gate.Enter();
		Fail(step, exception);
	}

	private void ResolvePause(Task ended)
	{
		using Step step = Gate.Enter();
		if (_pause is not { Pause: { } pause } || pause.Ended != ended)
		{
			return;
		}

		_pause = null;
		try
		{
			pause.Resolve(Engine);
		}
		catch (Exception exception)
		{
			Fail(step, exception);
			return;
		}

		Settle(step);
		PauseResolved(step);
	}

	/// <summary>Captures the default execution context, which no API returns, on a thread started without its creator's context.</summary>
	private static ExecutionContext CaptureEmptyContext()
	{
		StrongBox<ExecutionContext?> captured = new();
		Thread thread = new(static box => ((StrongBox<ExecutionContext?>)box!).Value = ExecutionContext.Capture());
		thread.UnsafeStart(captured);
		thread.Join();
		return captured.Value ?? throw new InvalidOperationException("A thread that started without its creator's context captured none.");
	}

	/// <summary>Starts the pumps, in the step that starts the handshake, in <see cref="PumpContext" />.</summary>
	private void StartPumps()
	{
		_inboundPump = InboundAsync();
		_outboundPump = OutboundAsync();
	}

	private void AbandonPause()
	{
		if (_pause is { Pause: { } pause } wait)
		{
			_pause = null;
			wait.Detach();
			pause.Abandon();
		}
	}

	protected abstract TlsConnectionInfoBase CreateInfo(EngineCore core);

	/// <summary>Receives while <see cref="InboundSignal" /> wakes it, until <see cref="Lifetime" /> is canceled.</summary>
	protected abstract Task InboundAsync();

	/// <summary>Sends while <see cref="OutboundSignal" /> wakes it, until <see cref="Lifetime" /> is canceled.</summary>
	protected abstract Task OutboundAsync();

	/// <summary>Drives the engine's handshake as far as what was received takes it.</summary>
	protected abstract void ContinueHandshake(in Step step);

	/// <summary>Resumes handshake or application record processing after a pause.</summary>
	protected abstract void PauseResolved(in Step step);

	/// <summary>The negotiation's request is in the engine's queue: the client's answer is to be read.</summary>
	protected abstract void NegotiationStarted(in Step step);

	/// <summary>Requests user_canceled and close_notify for an abandoned handshake.</summary>
	protected abstract void Abandon(in Step step);

	/// <summary>Closes the connection once a negotiation whose request is in the session was given up (<see cref="EndNegotiation" />).</summary>
	protected abstract void AbandonNegotiation(in Step step);

	/// <summary>Fails what the derived class holds pending with <paramref name="failure" />.</summary>
	protected abstract void Failed(in Step step, Exception failure);

	/// <summary>The dispose step: fails what the derived class holds pending, and asks for what tells the peer, as the state was <paramref name="before" />.</summary>
	protected abstract void Disposing(in Step step, ConnectionState before, ObjectDisposedException disposed);

	protected abstract void WakeOutbound(in Step step);

	/// <summary>Runs once <see cref="Lifetime" /> is canceled.
	/// Unblocks transport calls that heed no token, for example by disposing an owned stream.</summary>
	protected abstract ValueTask StopTransportAsync();

	/// <summary>Completes the transport and gives back the buffers, except those that a pump that did not end may still use.</summary>
	protected abstract ValueTask ReleaseTransportAsync(bool pumpsEnded);

	/// <summary>The last step: gives back the plaintext buffers.
	/// Those the application still holds go back once it lets go of them.</summary>
	protected abstract void Released(in Step step);

	/// <summary>
	/// A pause that the connection waits for, which the end of its application call reaches the connection through.
	/// It forgets the connection and the pause once the connection gives the pause up, so that a call that never ends, such as a validator that ignores its token, keeps neither a disposed connection nor the call's token.
	/// </summary>
	private sealed class PauseWait(Connection connection, PausePoints.Pause pause)
	{
		private Connection? _connection = connection;

		/// <summary>The pause, until the connection gives it up, under its lock.</summary>
		public PausePoints.Pause? Pause { get; private set; } = pause;

		public Connection? Connection => Volatile.Read(ref _connection);

		public void Detach()
		{
			Pause = null;
			Volatile.Write(ref _connection, null);
		}
	}

	/// <summary>What is asked to go out once the data sent before it did.</summary>
	private protected enum Closure
	{
		None,
		CloseNotify,

		/// <summary>user_canceled and close_notify, for a handshake given up (RFC 9846, Section 6.1).</summary>
		UserCanceled,

		/// <summary>close_notify for a negotiation given up, after which the engine ends the session (RFC 9846, Section 6.1).</summary>
		AbandonNegotiation
	}
}
