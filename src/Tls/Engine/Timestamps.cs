namespace Tls.Engine;

/// <summary>Arithmetic on <see cref="TimeProvider" /> timestamps, which count <see cref="TimeProvider.TimestampFrequency" /> ticks per second, not TimeSpan ticks.</summary>
internal static class Timestamps
{
	/// <summary>Half the positive range, so that a timestamp up to it plus the longest delay stays in range; about 146 years at 1 GHz.</summary>
	private const long MaxTicks = long.MaxValue / 2;

	/// <remarks>
	/// Rounds up, so that a deadline that a delay sets comes no sooner than the delay, even on a clock of coarse ticks; saturates at <see cref="MaxTicks" />.
	/// </remarks>
	public static long ToTicks(TimeProvider time, TimeSpan value)
	{
		return (long)Int128.Min(CeilingTicks(time, value), MaxTicks);
	}

	/// <summary>The ticks of a timeout as <see cref="ToTicks" /> gives them, or null for one that reaches <see cref="MaxTicks" />, such as <see cref="TimeSpan.MaxValue" />, which never runs out.</summary>
	public static long? TimeoutTicks(TimeProvider time, TimeSpan timeout)
	{
		Int128 ticks = CeilingTicks(time, timeout);
		return ticks < MaxTicks ? (long)ticks : null;
	}

	private static Int128 CeilingTicks(TimeProvider time, TimeSpan value)
	{
		return ((Int128)value.Ticks * time.TimestampFrequency + (TimeSpan.TicksPerSecond - 1)) / TimeSpan.TicksPerSecond;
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

	/// <summary>How long to wait for <paramref name="deadline" />; zero once it has passed.</summary>
	public static TimeSpan Until(TimeProvider time, long deadline)
	{
		return Until(time, time.GetTimestamp(), deadline);
	}

	/// <inheritdoc cref="Until(TimeProvider, long)" />
	/// <remarks>Rounds up, so that a wait of that long reaches the deadline, even on a clock of coarse ticks; GetElapsedTime, which measures, rounds down.</remarks>
	public static TimeSpan Until(TimeProvider time, long now, long deadline)
	{
		if (deadline <= now)
		{
			return TimeSpan.Zero;
		}

		Int128 ticks = (((Int128)deadline - now) * TimeSpan.TicksPerSecond + (time.TimestampFrequency - 1)) / time.TimestampFrequency;
		return TimeSpan.FromTicks((long)Int128.Min(ticks, TimeSpan.MaxValue.Ticks));
	}
}
