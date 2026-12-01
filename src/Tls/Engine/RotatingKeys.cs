//= 5077-5.5-1
using System.Diagnostics.CodeAnalysis;

namespace Tls.Engine;

/// <summary>A current and a previous key that rotate every period: each key issues for one period and still verifies what it issued through the next.</summary>
/// <remarks>
/// Callers lock <c>sync</c> around every call.
/// A timer takes it too, to retire expired keys even when nothing uses them (RFC 9325, Section 3.4).
/// The timer references the keys weakly so an undisposed owner can be collected (<see cref="Timers" />).
/// </remarks>
internal sealed class RotatingKeys<T> : IDisposable where T : class
{
	private readonly TimeProvider _time;
	private readonly long _periodTicks;
	private readonly Func<T> _create;
	private readonly Action<T> _retire;
	private readonly Lock _sync;
	private readonly ITimer _timer;
	private T _current;
	private T _previous;
	private long _period;
	private bool _disposed;

	public RotatingKeys(long periodMilliseconds, Func<T> create, Action<T> retire, Lock sync, TimeProvider? time = null)
	{
		_time = time ?? TimeProvider.System;
		_periodTicks = Timestamps.ToTicks(_time, TimeSpan.FromMilliseconds(periodMilliseconds));
		_create = create;
		_retire = retire;
		_sync = sync;
		_current = create();
		_previous = create();
		_period = _time.GetTimestamp() / _periodTicks;
		_timer = Timers.Create(_time, OnTimer, new WeakReference<RotatingKeys<T>>(this), Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
		_timer.Change(UntilNextPeriod(), Timeout.InfiniteTimeSpan);
	}

	/// <summary>Returns the key to issue with and its period, which the issued data carries.</summary>
	//= 9147-5.1-5
	public T GetCurrent(out uint period)
	{
		Rotate();
		period = (uint)_period;
		return _current;
	}

	/// <summary>Returns the current key and the previous one, which still verifies what it issued.</summary>
	public void GetKeys(out T current, out T previous)
	{
		Rotate();
		current = _current;
		previous = _previous;
	}

	/// <summary>Finds the key of a period, unless it has been retired.</summary>
	//= 9147-5.1-5
	public bool TryGet(uint period, [NotNullWhen(true)] out T? key)
	{
		Rotate();
		key = period == (uint)_period ? _current : period == (uint)(_period - 1) ? _previous : null;
		return key is not null;
	}

	//= 9325-3.4-4
	private static void OnTimer(object? state)
	{
		if (state is not WeakReference<RotatingKeys<T>> reference || !reference.TryGetTarget(out RotatingKeys<T>? keys))
		{
			return;
		}

		lock (keys._sync)
		{
			if (!keys._disposed)
			{
				keys.Rotate();
				keys._timer.Change(keys.UntilNextPeriod(), Timeout.InfiniteTimeSpan);
			}
		}
	}

	/// <summary>The time until the next period, plus a margin so the timer fires after the period has started.</summary>
	private TimeSpan UntilNextPeriod()
	{
		return Timestamps.Until(_time, (_time.GetTimestamp() / _periodTicks + 1) * _periodTicks) + TimeSpan.FromMilliseconds(10);
	}

	//= 9325-3.4-3 9325-3.4-4
	private void Rotate()
	{
		long period = _time.GetTimestamp() / _periodTicks;
		if (period == _period)
		{
			return;
		}

		_retire(_previous);
		if (period == _period + 1)
		{
			_previous = _current;
		}
		else
		{
			_retire(_current);
			_previous = _create();
		}

		_current = _create();
		_period = period;
	}

	public void Dispose()
	{
		if (_disposed)
		{
			return;
		}

		_disposed = true;
		_timer.Dispose();
		_retire(_current);
		_retire(_previous);
	}
}
