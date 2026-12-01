using Tls.Protocol;

namespace Tls.Engine;

/// <summary>Evicts expired entries of a cache or key ring without waiting for a handshake to look them up.</summary>
/// <remarks>
/// It holds the cache weakly, so an undisposed context or ring can still be collected.
/// It keeps nothing of the handshake that first scheduled it (<see cref="Timers" />).
/// </remarks>
/// <param name="cache">The cache or key ring.</param>
/// <param name="sync">The cache's lock; callers hold it around every call, and the timer takes it around <paramref name="expire" />.</param>
/// <param name="expire">Removes what expired by the given time, read before the lock, and reschedules the timer for what is left.</param>
internal sealed class ExpiryTimer<TCache>(TCache cache, Lock sync, Action<TCache, TimeProvider, DateTimeOffset> expire) : IDisposable where TCache : class
{
	/// <summary>The shortest wait, so a clock that does not move with real time cannot keep the timer firing.</summary>
	private static readonly TimeSpan MinDelay = TimeSpan.FromSeconds(1);

	/// <summary>
	/// The longest wait, as no cache entry lives longer (RFC 9846, Section 4.7.1).
	/// A ring key that does, or a clock set back, only makes the timer fire early and wait again.
	/// </summary>
	private static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(NewSessionTicketMessage.MaxLifetimeSeconds);

	private readonly WeakReference<TCache> _cache = new(cache);
	private TimeProvider? _time;
	private ITimer? _timer;
	private bool _disposed;

	/// <summary>Sets the timer to fire after <paramref name="delay" /> on the clock of <paramref name="time" />, or stops it for null.</summary>
	/// <remarks>
	/// <para>
	/// <see cref="ApplicationClock.AreOne" /> recognizes engine-specific wrappers around the same application clock so they can share a timer.
	/// </para>
	/// <para>
	/// A different clock takes over only once its timer is created and set; if that throws, the old timer stays armed.
	/// The old timer is disposed after the new one is in place, so a failure there leaves the new one running.
	/// </para>
	/// </remarks>
	public void Schedule(TimeProvider time, TimeSpan? delay)
	{
		if (delay is not { } wait)
		{
			_timer?.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
			return;
		}

		TimeSpan due = TimeSpan.FromTicks(Math.Clamp(wait.Ticks, MinDelay.Ticks, MaxDelay.Ticks));
		if (_time is { } current && ApplicationClock.AreOne(current, time) && _timer is { } timer)
		{
			timer.Change(due, Timeout.InfiniteTimeSpan);
			return;
		}

		ITimer replacement = Timers.Create(time, static state => (state as ExpiryTimer<TCache>)?.Expire(), this, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
		try
		{
			replacement.Change(due, Timeout.InfiniteTimeSpan);
		}
		catch
		{
			// Throw the failure from setting the timer, not one from disposing it.
			_ = DisposingSteps.Run(replacement.Dispose, null);
			throw;
		}

		ITimer? replaced = _timer;
		_timer = replacement;
		_time = time;
		replaced?.Dispose();
	}

	/// <remarks>
	/// The application's clock is read outside the cache lock, so a clock that waits for a thread using the cache cannot deadlock with it.
	/// The reading is used only if the timer still runs on that clock.
	/// </remarks>
	private void Expire()
	{
		if (!_cache.TryGetTarget(out TCache? target) || Volatile.Read(ref _time) is not { } time)
		{
			return;
		}

		DateTimeOffset now;
		try
		{
			now = time.GetUtcNow();
		}
		catch (Exception)
		{
			lock (sync)
			{
				if (!_disposed && ReferenceEquals(_time, time))
				{
					LookAgainShortly();
				}
			}

			return;
		}

		lock (sync)
		{
			if (_disposed || !ReferenceEquals(_time, time))
			{
				return;
			}

			try
			{
				expire(target, time, now);
			}
			catch (Exception)
			{
				LookAgainShortly();
			}
		}
	}

	/// <summary>Retries after <see cref="MinDelay" /> when the application's clock or the expiry threw.
	/// Call under the cache lock.</summary>
	/// <remarks>
	/// An unhandled exception in a system timer callback ends the process.
	/// </remarks>
	private void LookAgainShortly()
	{
		try
		{
			_timer?.Change(MinDelay, Timeout.InfiniteTimeSpan);
		}
		catch (Exception)
		{
			// A later cache update can rearm the timer.
		}
	}

	public void Dispose()
	{
		_disposed = true;
		_timer?.Dispose();
		_timer = null;
	}
}
