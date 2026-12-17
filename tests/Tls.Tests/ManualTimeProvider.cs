namespace Tls.Tests;

/// <summary>A clock that moves only when advanced; timestamps and timers follow it.</summary>
/// <remarks>Safe to advance while a transport's threads arm and stop timers; timer callbacks run on the advancing thread, outside the lock.</remarks>
internal sealed class ManualTimeProvider : TimeProvider
{
	/// <summary>The longest due time or period that a timer takes, about 49.7 days, beyond which those of <see cref="TimeProvider.System" /> throw.</summary>
	public static readonly TimeSpan LongestTimerDelay = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

	private readonly Lock _sync = new();
	private readonly DateTimeOffset _start = DateTimeOffset.UtcNow;
	private readonly List<ManualTimer> _timers = [];
	private TaskCompletionSource? _timersChanged;
	private TimeSpan _elapsed;

	private TimeSpan _afterNextRead;

	public override long TimestampFrequency => TimeSpan.TicksPerSecond;

	public int ArmedTimers
	{
		get
		{
			lock (_sync)
			{
				return _timers.Count(static timer => timer.Due is not null);
			}
		}
	}

	/// <summary>
	/// Completes when a timer is armed or stopped.
	/// Reading it before checking a condition such as <see cref="IsArmedFor" /> lets no change slip in between.
	/// </summary>
	public Task TimersChanged
	{
		get
		{
			lock (_sync)
			{
				return (_timersChanged ??= new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
			}
		}
	}

	/// <summary>Whether a timer is set to fire exactly <paramref name="delay" /> from now.</summary>
	/// <remarks>
	/// A thread arms a timer relative to a clock reading it took first, so advancing the clock in between delays the timer.
	/// A test that waits for the timer before advancing the clock keeps to the schedule however slowly the thread runs.
	/// </remarks>
	public bool IsArmedFor(TimeSpan delay)
	{
		lock (_sync)
		{
			TimeSpan due = _elapsed + delay;
			return _timers.Exists(timer => timer.Due == due);
		}
	}

	/// <summary>Waits up to ten seconds for a timer to be armed for exactly <paramref name="delay" />.</summary>
	public async Task WaitUntilArmedAsync(TimeSpan delay, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		timeout.CancelAfter(TimeSpan.FromSeconds(10));
		try
		{
			while (true)
			{
				Task changed = TimersChanged;
				if (IsArmedFor(delay))
				{
					return;
				}

				await changed.WaitAsync(timeout.Token);
			}
		}
		catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
		{
			throw new TimeoutException($"No timer was armed for {delay}.");
		}
	}

	/// <summary>Moves the clock, firing the timers that come due on the way in the order of their due times.</summary>
	public void Advance(TimeSpan delta)
	{
		lock (_sync)
		{
			_elapsed += delta;
		}

		while (true)
		{
			ManualTimer? due;
			lock (_sync)
			{
				due = _timers.MinBy(static timer => timer.Due);
				if (due?.Due is not { } deadline || deadline > _elapsed)
				{
					return;
				}

				due.Advance();
			}

			due.Fire();
		}
	}

	/// <summary>
	/// Moves the clock by <paramref name="delta" /> during the next <see cref="GetTimestamp" />, after it reads the time it returns, as if another thread moved it between two readings; timers that come due fire on the reading thread.
	/// </summary>
	public void AdvanceAfterNextRead(TimeSpan delta)
	{
		lock (_sync)
		{
			_afterNextRead = delta;
		}
	}

	public override long GetTimestamp()
	{
		long now;
		TimeSpan move;
		lock (_sync)
		{
			now = _elapsed.Ticks;
			move = _afterNextRead;
			_afterNextRead = TimeSpan.Zero;
		}

		if (move > TimeSpan.Zero)
		{
			Advance(move);
		}

		return now;
	}

	public override DateTimeOffset GetUtcNow()
	{
		lock (_sync)
		{
			return _start + _elapsed;
		}
	}

	public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
	{
		ThrowIfTooLong(dueTime, period);
		ManualTimer timer = new(this, callback, state);
		lock (_sync)
		{
			_timers.Add(timer);
		}

		timer.Change(dueTime, period);
		return timer;
	}

	private void NotifyTimerChange()
	{
		_timersChanged?.TrySetResult();
		_timersChanged = null;
	}

	private static void ThrowIfTooLong(TimeSpan dueTime, TimeSpan period)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThan(dueTime, LongestTimerDelay);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(period, LongestTimerDelay);
	}

	private sealed class ManualTimer(ManualTimeProvider time, TimerCallback callback, object? state) : ITimer
	{
		private TimeSpan _period;

		/// <summary>The clock's elapsed time at which the timer fires; null when stopped.
		/// Guarded by the clock's lock.</summary>
		public TimeSpan? Due { get; private set; }

		public bool Change(TimeSpan dueTime, TimeSpan period)
		{
			ThrowIfTooLong(dueTime, period);
			lock (time._sync)
			{
				Due = dueTime == Timeout.InfiniteTimeSpan ? null : time._elapsed + dueTime;
				_period = period;
				time.NotifyTimerChange();
			}

			return true;
		}

		/// <summary>Moves the due time past a firing.
		/// Call under the clock's lock.</summary>
		public void Advance()
		{
			Due = _period == Timeout.InfiniteTimeSpan || _period == TimeSpan.Zero ? null : Due + _period;
		}

		public void Fire()
		{
			callback(state);
		}

		public void Dispose()
		{
			lock (time._sync)
			{
				Due = null;
				if (time._timers.Remove(this))
				{
					time.NotifyTimerChange();
				}
			}
		}

		public ValueTask DisposeAsync()
		{
			Dispose();
			return ValueTask.CompletedTask;
		}
	}
}
