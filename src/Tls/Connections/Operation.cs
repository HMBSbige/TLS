using System.Threading.Tasks.Sources;

namespace Tls.Connections;

/// <summary>What a parked <see cref="Operation" /> belongs to, which handles its cancellation in a step.</summary>
internal interface IOperationOwner
{
	StepGate Gate { get; }

	/// <summary>The caller canceled the token of <paramref name="operation" />, which is still parked.</summary>
	void Cancel(in Step step, Operation operation);
}

/// <summary>
/// An outstanding application call whose slot can be reused once the caller consumes the result.
/// </summary>
/// <remarks>
/// The caller's token cancels only this operation, is unregistered without waiting when the result is consumed, and never reaches the transport.
/// Continuations run asynchronously, as one run on the completing thread, such as a pump's, could block it there, and forever if it waits for the next read of the same connection.
/// </remarks>
internal abstract class Operation(IOperationOwner owner)
{
	private static readonly Action<object?, CancellationToken> CanceledCallback = static (state, token) => ((Operation)state!).OnCanceled(token);

	private CancellationTokenRegistration _registration;
	private int _inUse;

	internal Operation? NextCompletion;
	internal Operation? NextDeferred;

	/// <summary>Whether the operation is parked: started and not completed.
	/// Read and changed in steps only.</summary>
	public bool IsPending { get; private set; }

	public CancellationToken Token { get; private set; }

	/// <summary>Whether a caller holds the operation, from <see cref="TryRent" /> until it took the result.</summary>
	public bool InUse => Volatile.Read(ref _inUse) is not 0;

	public bool TryRent()
	{
		return Interlocked.CompareExchange(ref _inUse, 1, 0) is 0;
	}

	/// <summary>Gives the operation back without parking it, as a call that completed at once does.</summary>
	public void Return()
	{
		Volatile.Write(ref _inUse, 0);
	}

	/// <summary>Parks the operation in a step; <see cref="RegisterCancellation" /> registers the cancellation of <paramref name="token" />.</summary>
	public void Park(CancellationToken token)
	{
		IsPending = true;
		Token = token;
	}

	/// <summary>Registers cancellation in the parking step if the operation remains pending.</summary>
	public void RegisterCancellation()
	{
		if (IsPending && Token.CanBeCanceled)
		{
			// Registration can invoke cancellation inline, so the step defers it until exit.
			_registration = Token.UnsafeRegister(CanceledCallback, this);
		}
	}

	/// <summary>Ends the parked state before the result is recorded; false when the operation was not pending.</summary>
	protected bool TryEnd()
	{
		if (!IsPending)
		{
			return false;
		}

		IsPending = false;
		return true;
	}

	/// <summary>Publishes the recorded result after the completing step releases its lock.</summary>
	internal abstract void Fire();

	internal void CancelInStep(in Step step)
	{
		if (IsPending)
		{
			owner.Cancel(step, this);
		}
	}

	protected void Release()
	{
		_registration.Unregister();
		_registration = default;
		Token = default;
		Volatile.Write(ref _inUse, 0);
	}

	private void OnCanceled(CancellationToken token)
	{
		StepGate gate = owner.Gate;
		if (gate.IsCurrent)
		{
			gate.Defer(this);
			return;
		}

		if (StepGate.InAnyStep)
		{
			// Another connection's step runs here, whose lock must not be held while this one's is taken.
			ThreadPool.UnsafeQueueUserWorkItem(static state => state.operation.CancelIfStill(state.token), (operation: this, token), preferLocal: false);
			return;
		}

		CancelIfStill(token);
	}

	private void CancelIfStill(CancellationToken token)
	{
		using Step step = owner.Gate.Enter();
		// A late callback of a token from an earlier use of the operation may find it taken by another call.
		if (IsPending && Token == token)
		{
			owner.Cancel(step, this);
		}
	}
}

/// <summary>An <see cref="Operation" /> whose caller awaits a <typeparamref name="T" />, or nothing as a <see cref="ValueTask" />.</summary>
internal sealed class Operation<T>(IOperationOwner owner) : Operation(owner), IValueTaskSource<T>, IValueTaskSource where T : struct
{
	private ManualResetValueTaskSourceCore<T> _core = new() { RunContinuationsAsynchronously = true };
	private T _result;
	private Exception? _error;

	public ValueTask<T> Task => new(this, _core.Version);

	public ValueTask AsValueTask => new(this, _core.Version);

	/// <summary>Completes the parked operation with <paramref name="result" /> once <paramref name="step" /> ends; nothing when it is not pending.</summary>
	public void Complete(in Step step, T result)
	{
		if (TryEnd())
		{
			_result = result;
			step.Complete(this);
		}
	}

	/// <summary>Fails the parked operation with <paramref name="error" /> once <paramref name="step" /> ends; nothing when it is not pending.</summary>
	public void Fail(in Step step, Exception error)
	{
		if (TryEnd())
		{
			_error = error;
			step.Complete(this);
		}
	}

	internal override void Fire()
	{
		if (_error is { } error)
		{
			_error = null;
			_core.SetException(error);
		}
		else
		{
			T result = _result;
			_result = default;
			_core.SetResult(result);
		}
	}

	public T GetResult(short token)
	{
		// A stale token, as of a ValueTask awaited twice, or a premature read throws here without releasing the operation, which another call may hold.
		if (_core.GetStatus(token) is ValueTaskSourceStatus.Pending)
		{
			throw new InvalidOperationException("The operation has not completed.");
		}

		try
		{
			return _core.GetResult(token);
		}
		finally
		{
			_core.Reset();
			Release();
		}
	}

	void IValueTaskSource.GetResult(short token)
	{
		GetResult(token);
	}

	public ValueTaskSourceStatus GetStatus(short token)
	{
		return _core.GetStatus(token);
	}

	public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
	{
		_core.OnCompleted(continuation, state, token, flags);
	}
}
