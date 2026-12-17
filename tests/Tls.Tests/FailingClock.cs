namespace Tls.Tests;

/// <summary>
/// A manual clock injects failures in readings, frequency lookup and timer operations.
/// Timers fire on the thread that advances it.
/// </summary>
internal sealed class FailingClock : TimeProvider
{
	private readonly ManualTimeProvider _time = new();
	private readonly Lock _sync = new();

	/// <summary>
	/// -1 while readings go through, 0 once they throw, otherwise the readings left before they do; one state under <see cref="_sync" />, so no reader sees the count of <see cref="FailAfter" /> end without the failure.
	/// </summary>
	private int _readingsBeforeFailing = -1;

	private Action? _beforeNextReading;

	/// <summary>Whether readings throw; setting it ends any count of <see cref="FailAfter" />.</summary>
	public bool Fails
	{
		get
		{
			lock (_sync)
			{
				return _readingsBeforeFailing is 0;
			}
		}
		set
		{
			lock (_sync)
			{
				_readingsBeforeFailing = value ? 0 : -1;
			}
		}
	}

	/// <summary>Creates the exception to inject: a <see cref="ClockFailure" /> by default, or one of a type the library throws itself.</summary>
	public Func<Exception> Failure
	{
		get => Volatile.Read(ref field);
		set => Volatile.Write(ref field, value);
	} = static () => new ClockFailure();

	/// <summary>Whether <see cref="TimestampFrequency" /> throws, as for a clock whose source went away after the library took it in.</summary>
	public bool FailsFrequency
	{
		get => Volatile.Read(ref field);
		set => Volatile.Write(ref field, value);
	}

	public bool FailsToCreateTimers
	{
		get => Volatile.Read(ref field);
		set => Volatile.Write(ref field, value);
	}

	/// <summary>Whether <see cref="ITimer.Change" /> throws.</summary>
	public bool FailsToSetTimers
	{
		get => Volatile.Read(ref field);
		set => Volatile.Write(ref field, value);
	}

	/// <summary>Whether disposing a timer throws, after stopping it.</summary>
	public bool FailsToStopTimers
	{
		get => Volatile.Read(ref field);
		set => Volatile.Write(ref field, value);
	}

	public override long TimestampFrequency => FailsFrequency ? throw Failure() : _time.TimestampFrequency;

	public void Advance(TimeSpan delta)
	{
		_time.Advance(delta);
	}

	/// <inheritdoc cref="ManualTimeProvider.IsArmedFor" />
	public bool IsArmedFor(TimeSpan delay)
	{
		return _time.IsArmedFor(delay);
	}

	/// <summary>Lets the next <paramref name="readings" /> through and then sets <see cref="Fails" />, for a clock that fails partway through a call.</summary>
	public void FailAfter(int readings)
	{
		ArgumentOutOfRangeException.ThrowIfNegative(readings);
		lock (_sync)
		{
			_readingsBeforeFailing = readings;
		}
	}

	/// <summary>
	/// Runs once at the start of the next reading, as an application's clock that calls the library back from within the call that reads it; what it throws, the reading throws.
	/// </summary>
	public Action? BeforeNextReading
	{
		get => Volatile.Read(ref _beforeNextReading);
		set => Volatile.Write(ref _beforeNextReading, value);
	}

	/// <summary>
	/// Has the next reading run <paramref name="call" /> on another thread and wait up to five seconds for it, as a clock that hands its reading to a thread of its own; the task tells whether the call returned in time, which a lock the reader holds across the reading prevents.
	/// </summary>
	public Task<bool> WaitAtTheNextReadingFor(Action call)
	{
		TaskCompletionSource<bool> returned = new(TaskCreationOptions.RunContinuationsAsynchronously);
		BeforeNextReading = () =>
		{
			// Thread-pool starvation must not look like a lock held across the clock reading.
			Task callback = Task.Factory.StartNew(call, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
			returned.TrySetResult(callback.Wait(TimeSpan.FromSeconds(5)));
		};
		return returned.Task;
	}

	public override long GetTimestamp()
	{
		ThrowIfFailing();
		return _time.GetTimestamp();
	}

	public override DateTimeOffset GetUtcNow()
	{
		ThrowIfFailing();
		return _time.GetUtcNow();
	}

	private void ThrowIfFailing()
	{
		Interlocked.Exchange(ref _beforeNextReading, null)?.Invoke();
		lock (_sync)
		{
			if (_readingsBeforeFailing < 0)
			{
				return;
			}

			if (_readingsBeforeFailing > 0)
			{
				--_readingsBeforeFailing;
				return;
			}
		}

		throw Failure();
	}

	public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
	{
		return FailsToCreateTimers ? throw Failure() : new FailingTimer(this, _time.CreateTimer(callback, state, dueTime, period));
	}

	private sealed class FailingTimer(FailingClock clock, ITimer inner) : ITimer
	{
		public bool Change(TimeSpan dueTime, TimeSpan period)
		{
			return clock.FailsToSetTimers ? throw clock.Failure() : inner.Change(dueTime, period);
		}

		public void Dispose()
		{
			inner.Dispose();
			if (clock.FailsToStopTimers)
			{
				throw clock.Failure();
			}
		}

		public ValueTask DisposeAsync()
		{
			Dispose();
			return ValueTask.CompletedTask;
		}
	}
}

/// <summary>What <see cref="FailingClock" /> throws by default: none of the exceptions the library takes for its own.</summary>
internal sealed class ClockFailure() : Exception("The clock failed.");
