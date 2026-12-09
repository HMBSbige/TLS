namespace Tls.Engine;

/// <summary>Creates the library's timers without capturing an ExecutionContext (<see cref="ExecutionFlow" />).</summary>
/// <remarks>A cache or key ring can outlive the request, logging scope or Activity that created its timer.</remarks>
internal static class Timers
{
	private static readonly TimeSpan LongestDelay = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

	/// <summary>The due time for <paramref name="delay" />, at most the longest one a timer takes, about 49 days, after which the caller arms the timer again for the rest.</summary>
	public static TimeSpan DueTime(TimeSpan delay)
	{
		return delay > LongestDelay ? LongestDelay : delay;
	}

	public static ITimer Create(TimeProvider time, TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
	{
		return ExecutionFlow.Suppressed(static timer => timer.time.CreateTimer(timer.callback, timer.state, timer.dueTime, timer.period), (time, callback, state, dueTime, period));
	}
}
