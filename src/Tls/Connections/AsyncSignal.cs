using System.Threading.Tasks.Sources;

namespace Tls.Connections;

/// <summary>
/// An auto-reset signal for one pump with a single waiter.
/// <see cref="Set" /> runs the continuation of a pump that awaits the signal on the setting thread, so a call that finds its pump waiting does the pump's I/O itself, in the pump's context (<see cref="Connection.StartPumps" />) rather than the caller's; a pump that is yet to await finds the signal set and goes on in its own thread.
/// </summary>
internal sealed class AsyncSignal : IValueTaskSource
{
	private const int Idle = 0;
	private const int Signaled = 1;
	private const int Waiting = 2;

	private ManualResetValueTaskSourceCore<bool> _core;
	private int _state;

	public ValueTask WaitAsync()
	{
		if (Interlocked.CompareExchange(ref _state, Idle, Signaled) is Signaled)
		{
			return default;
		}

		_core.Reset();
		if (Interlocked.CompareExchange(ref _state, Waiting, Idle) is Idle)
		{
			return new ValueTask(this, _core.Version);
		}

		// Consume the signal that arrived between the two exchanges.
		Volatile.Write(ref _state, Idle);
		return default;
	}

	public void Set()
	{
		while (true)
		{
			switch (Volatile.Read(ref _state))
			{
				case Signaled:
					return;
				case Idle when Interlocked.CompareExchange(ref _state, Signaled, Idle) is Idle:
					return;
				case Waiting when Interlocked.CompareExchange(ref _state, Idle, Waiting) is Waiting:
					_core.SetResult(true);
					return;
			}
		}
	}

	void IValueTaskSource.GetResult(short token)
	{
		_core.GetResult(token);
	}

	ValueTaskSourceStatus IValueTaskSource.GetStatus(short token)
	{
		return _core.GetStatus(token);
	}

	void IValueTaskSource.OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
	{
		_core.OnCompleted(continuation, state, token, flags);
	}
}
