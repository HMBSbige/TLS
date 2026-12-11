using System.Runtime.CompilerServices;

namespace Tls.Connections;

/// <summary>
/// Serializes the steps of one connection.
/// Every change of the connection's state runs in a <see cref="Step" />, which never awaits, does no transport I/O and runs no continuation: what it completes or wakes fires once its lock is released.
/// </summary>
/// <remarks>
/// <para>
/// A mutating call of the same connection from code that its step runs, such as the engine's logger or clock, the transport's GetSpan or the caller's memory, is refused rather than see the connection halfway through a change.
/// </para>
/// <para>
/// A cancellation callback that fires inside a step of its own connection is deferred to the end of that step (<see cref="Defer" />).
/// Cancellation from another connection's step and wake-ups from nested steps run on the thread pool to avoid holding the outer lock during dispatch.
/// </para>
/// <para>
/// What the library awaits outside steps may end within one, as code that the step runs sets a signal or ends a call of the transport's, of the session store or of the certificate validator.
/// What follows the await holds no step, of any connection, as it enters a step or calls the application's code that is to run outside the lock, the transport above all.
/// A pump's turn, the next call of an edge and the rest of disposing go on from the thread pool first (<see cref="YieldIfInAnyStep" />), and what follows a call of the session store or of the validator, in a layer that knows no steps, leaves the thread that ended the call whatever it runs (<see cref="Engine.ApplicationCall.LeaveEndingThread" />).
/// A call that the application makes within a step is not moved: <see cref="Enter" /> refuses at once one of the step's own connection.
/// </para>
/// </remarks>
internal sealed class StepGate(string reentered = StepGate.ReenteredOverTls)
{
	public const string ReenteredOverTls = "The TLS connection takes no call that changes it from code that runs within one of its own steps, such as its logger, its clock, the GetSpan or Advance of its transport or the memory of a buffer it was given: make the call once that code returned.";

	/// <summary>The gate whose step the current thread runs, the innermost when steps nest; null outside steps.</summary>
	[ThreadStatic]
	private static StepGate? _current;

	private readonly Lock _lock = new();

	private Operation? _completions;
	private Operation? _lastCompletion;
	private Operation? _deferred;
	private AsyncSignal? _wake;
	private AsyncSignal? _wakeAlso;

	/// <summary>Whether the current thread runs a step of any connection, where nothing may block.</summary>
	public static bool InAnyStep => _current is not null;

	public bool IsCurrent => _current == this;

	/// <summary>Whether a step of this gate encloses the current code, also when a step of another gate nests within it.</summary>
	public bool IsHeld => _lock.IsHeldByCurrentThread;

	/// <exception cref="InvalidOperationException">The current thread already runs a step of this gate.</exception>
	public Step Enter()
	{
		ThrowIfCurrent();
		_lock.Enter();
		StepGate? outer = _current;
		_current = this;
		return new Step(this, outer);
	}

	/// <summary>For a mutating call that does not enter a step at once.</summary>
	public void ThrowIfCurrent()
	{
		// Not IsCurrent, which names the innermost step only.
		if (IsHeld)
		{
			throw new InvalidOperationException(reentered);
		}
	}

	/// <summary>For a call that blocks.</summary>
	public static void ThrowIfInAnyStep()
	{
		if (_current is not null)
		{
			throw new InvalidOperationException("A blocking call of a TLS connection was made from code that runs within a step of a connection, such as its logger or clock, where nothing may block.");
		}
	}

	/// <summary>
	/// For what follows an await to await in turn, before it enters a step or calls the transport: within a step, of any connection, it goes on from the thread pool, as it can enter no step of its own there and does its transport I/O outside them all.
	/// A signal set before the pumps started ends their first wait within the step that starts them, and code that a step runs may end a call of the transport's, as the application's clock does once it fires a timer that the transport waits for.
	/// </summary>
	public static ConfiguredTaskAwaitable YieldIfInAnyStep()
	{
		// Forced, the continuation goes to the thread pool whatever SynchronizationContext the thread has, as none is asked for.
		return Task.CompletedTask.ConfigureAwait(InAnyStep ? ConfigureAwaitOptions.ForceYielding : ConfigureAwaitOptions.None);
	}

	/// <summary>Defers cancellation until the current step exits.</summary>
	internal void Defer(Operation operation)
	{
		operation.NextDeferred = _deferred;
		_deferred = operation;
	}

	internal void AddCompletion(Operation operation)
	{
		if (_lastCompletion is { } last)
		{
			last.NextCompletion = operation;
		}
		else
		{
			_completions = operation;
		}

		_lastCompletion = operation;
	}

	internal void AddWake(AsyncSignal signal)
	{
		if (_wake is null || _wake == signal)
		{
			_wake = signal;
		}
		else if (_wakeAlso is null || _wakeAlso == signal)
		{
			_wakeAlso = signal;
		}
		else
		{
			// Beyond the two slots, a wake-up goes to the thread pool at once: the pump it wakes takes the lock before it looks at anything.
			Post(signal);
		}
	}

	internal void Exit(StepGate? outer)
	{
		Fire(ExitHolding(outer));
	}

	/// <summary>Ends a step as <see cref="Exit" /> does, wake-ups included, but leaves the completions it recorded to the caller to <see cref="Fire" />.</summary>
	internal Operation? ExitHolding(StepGate? outer)
	{
		while (_deferred is { } deferred)
		{
			_deferred = deferred.NextDeferred;
			deferred.NextDeferred = null;
			deferred.CancelInStep(new Step(this, outer));
		}

		Operation? completions = _completions;
		AsyncSignal? wake = _wake;
		AsyncSignal? wakeAlso = _wakeAlso;
		_completions = _lastCompletion = null;
		_wake = _wakeAlso = null;
		_current = outer;
		_lock.Exit();

		// Wake-ups first, so a pump that waits for one, such as the outbound pump for a failure's alert, runs here before the operations the step ended hear of it; a pump still busy, or one woken from a step within another, gets to it later.
		if (outer is null)
		{
			wake?.Set();
			wakeAlso?.Set();
		}
		else
		{
			Post(wake);
			Post(wakeAlso);
		}

		return completions;
	}

	internal static void Fire(Operation? completions)
	{
		while (completions is { } completion)
		{
			completions = completion.NextCompletion;
			completion.NextCompletion = null;
			completion.Fire();
		}
	}

	private static void Post(AsyncSignal? signal)
	{
		if (signal is not null)
		{
			ThreadPool.UnsafeQueueUserWorkItem(static signal => signal.Set(), signal, preferLocal: false);
		}
	}
}

/// <summary>One step of a <see cref="StepGate" />, which <see cref="Dispose" /> ends.</summary>
internal readonly ref struct Step(StepGate gate, StepGate? outer)
{
	/// <summary>Fires <paramref name="operation" />'s completion once the step ends.</summary>
	public void Complete(Operation operation)
	{
		gate.AddCompletion(operation);
	}

	/// <summary>Sets <paramref name="signal" /> once the step ends, which runs a waiting pump on this thread when no other step encloses this one.</summary>
	public void Wake(AsyncSignal signal)
	{
		gate.AddWake(signal);
	}

	public void Dispose()
	{
		gate.Exit(outer);
	}

	/// <summary>Ends the step in place of <see cref="Dispose" />, and returns what it completed, for <see cref="StepGate.Fire" /> once the caller is ready.</summary>
	public Operation? EndHoldingCompletions()
	{
		return gate.ExitHolding(outer);
	}
}
