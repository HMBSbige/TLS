namespace Tls.Engine;

/// <summary>Arithmetic on <see cref="TimeProvider" /> timestamps, which count <see cref="TimeProvider.TimestampFrequency" /> ticks per second, not TimeSpan ticks.</summary>
internal static class Timestamps
{
	/// <summary>Half the positive range, so that a timestamp up to it plus the longest delay stays in range; about 146 years at 1 GHz.</summary>
	private const long MaxTicks = long.MaxValue / 2;

	/// <remarks>Saturates at 2^62, <see cref="MaxTicks" /> rounded to a double, as for a timeout of <see cref="TimeSpan.MaxValue" />.</remarks>
	public static long ToTicks(TimeProvider time, TimeSpan value)
	{
		return (long)Math.Min(value.TotalSeconds * time.TimestampFrequency, MaxTicks);
	}

	/// <summary>The earlier of two deadlines, either of which may be absent.</summary>
	public static long? Earliest(long? first, long? second)
	{
		return first is { } a && second is { } b ? Math.Min(a, b) : first ?? second;
	}

	public static long After(TimeProvider time, TimeSpan delay)
	{
		return time.GetTimestamp() + ToTicks(time, delay);
	}

	/// <summary>Returns zero once <paramref name="deadline" /> has passed.</summary>
	public static TimeSpan Until(TimeProvider time, long deadline)
	{
		return Until(time, time.GetTimestamp(), deadline);
	}

	public static TimeSpan Until(TimeProvider time, long now, long deadline)
	{
		return deadline <= now ? TimeSpan.Zero : time.GetElapsedTime(now, deadline);
	}
}
