namespace Tls.Engine;

/// <summary>The value of the retransmission timer, which every flight of a session shares (RFC 9147, Section 5.8.2; RFC 6347, Section 4.2.4.1).</summary>
internal sealed class RetransmissionTimer(TimeProvider time, TimeSpan initial)
{
	/// <summary>RFC 9147, Section 5.8.2: the timer doubles "up to no less than 60 seconds".
	/// A longer initial value is cut to it too.</summary>
	//= 6347-4.2.4.1-1 7925-11-1 9147-5.8.2-1
	public static readonly TimeSpan Max = TimeSpan.FromSeconds(60);

	/// <summary>The shortest value that a measured round trip sets, unless the initial value is shorter still.</summary>
	public static readonly TimeSpan MinMeasured = TimeSpan.FromMilliseconds(100);

	/// <summary>RFC 9147, Section 5.8.2: the timer may be reset after "no less than 10 times the current timer value" without a flight.</summary>
	//= 9147-5.8.2-9
	private const int IdleTimers = 10;

	//= 9147-5.8.2-9
	private readonly TimeSpan _floor = initial < MinMeasured ? initial : MinMeasured;

	/// <summary>The value of the session's first flight, which long idleness restores.</summary>
	//= 9147-5.8.2-9
	private TimeSpan _initial = Capped(initial);

	/// <summary>Null while a flight waits for the timer, and before the first acknowledgement.</summary>
	//= 9147-5.8.2-9
	private long? _idleSince;

	/// <summary>The current value.
	/// A retransmission doubles it up to <see cref="Max" />, and a flight acknowledged without one sets it to 1.5 times the round trip, bounded by <see cref="_floor" /> and <see cref="Max" />.</summary>
	//= 9147-5.8.2-7
	public TimeSpan Value { get; private set; } = Capped(initial);

	/// <summary>The last round trip measured by a flight acknowledged without a retransmission.</summary>
	public TimeSpan? RoundTrip { get; private set; }

	/// <summary>When a timer started at <paramref name="now" /> fires; null reads the clock.</summary>
	public long Deadline(long? now = null)
	{
		return (now ?? time.GetTimestamp()) + Timestamps.ToTicks(time, Value);
	}

	/// <summary>Notes that no flight waits for the timer, as the last one was acknowledged.</summary>
	//= 9147-5.8.2-9
	public void Idle()
	{
		_idleSince ??= time.GetTimestamp();
	}

	/// <summary>Undoes <see cref="Idle" /> for a flight that waits for the timer again without being resent.</summary>
	//= 9147-5.8.2-9
	public void CancelIdle()
	{
		_idleSince = null;
	}

	/// <summary>Resumes the timer for a flight sent at <paramref name="now" />, after <see cref="Refresh" />.</summary>
	//= 9147-5.8.2-9
	public void Resume(long now)
	{
		Refresh(now);
		_idleSince = null;
	}

	/// <summary>
	/// After idleness of at least 10 timer values, resets the value to the initial one if that is shorter (RFC 9147, Section 5.8.2).
	/// </summary>
	/// <remarks>
	/// The reset undoes the backoff of earlier losses.
	/// An idle reset preserves a measured value below the initial one.
	/// The initial value is the capped configured interval or the bounded estimate from a resumed ticket (<see cref="Assume" />).
	/// <see cref="RoundTrip" /> is kept for callers that want a measurement.
	/// </remarks>
	/// <param name="now">A clock reading that the caller took; null reads the clock.</param>
	//= 9147-5.8.2-9
	public void Refresh(long? now = null)
	{
		if (_idleSince is { } since && Value > _initial && time.GetElapsedTime(since, now ?? time.GetTimestamp()) >= Value * IdleTimers)
		{
			Value = _initial;
		}
	}

	/// <summary>Doubles the value after a retransmission, up to <see cref="Max" />.</summary>
	//= 6347-4.2.4.1-1 7925-11-1 9147-5.8.2-1 9147-5.8.2-7
	public void BackOff()
	{
		Value = Capped(Value * 2);
	}

	/// <summary>Takes the round trip of a flight acknowledged without a retransmission, and sets the value to 1.5 times it, within bounds (RFC 9147, Section 5.8.2).</summary>
	//= 6347-4.2.4.1-1 9147-5.8.2-7 9147-5.8.2-8
	public void Measure(TimeSpan roundTrip)
	{
		RoundTrip = roundTrip;
		SetFromRoundTrip(roundTrip);
	}

	/// <summary>
	/// Before the first flight, sets the value and the initial value to 1.5 times a round trip known from elsewhere, such as an earlier connection to the same server, within bounds (RFC 9147, Section 5.8.2).
	/// </summary>
	//= 6347-4.2.4.1-1 9147-5.8.2-6 9147-5.8.2-7 9147-5.8.2-8 9147-5.8.2-9
	public void Assume(TimeSpan roundTrip)
	{
		SetFromRoundTrip(roundTrip);
		_initial = Value;
	}

	private void SetFromRoundTrip(TimeSpan roundTrip)
	{
		TimeSpan value = roundTrip * 1.5;
		Value = value < _floor ? _floor : Capped(value);
	}

	private static TimeSpan Capped(TimeSpan value)
	{
		return value < Max ? value : Max;
	}
}
