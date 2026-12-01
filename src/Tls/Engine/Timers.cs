namespace Tls.Engine;

/// <summary>Creates the library's timers without capturing an ExecutionContext.</summary>
/// <remarks>
/// Capturing the creator's ExecutionContext retains its AsyncLocal values for the timer's lifetime.
/// A cache or key ring can outlive the request, logging scope or Activity that created its timer.
/// </remarks>
internal static class Timers
{
	private static readonly TimeSpan LongestDelay = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

	/// <summary>The due time for <paramref name="delay" />, or infinite beyond the longest one a timer takes, about 49 days.</summary>
	public static TimeSpan DueTime(TimeSpan delay)
	{
		return delay > LongestDelay ? Timeout.InfiniteTimeSpan : delay;
	}

	public static ITimer Create(TimeProvider time, TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
	{
		if (ExecutionContext.IsFlowSuppressed())
		{
			return time.CreateTimer(callback, state, dueTime, period);
		}

		using (ExecutionContext.SuppressFlow())
		{
			return time.CreateTimer(callback, state, dueTime, period);
		}
	}
}
