namespace Tls.BogoShim;

/// <summary>The shim's clock, which moves only when the runner simulates a timeout or before a delayed resumption; timestamps follow it too.</summary>
/// <remarks>
/// The runner generates certificates valid from one hour before generation to one hour after, so the clock starts at UTC wall time.
/// It keeps the total in nanoseconds, so steps finer than a tick add up exactly, and reports timestamps in whole ticks of that total.
/// </remarks>
internal sealed class ManualClock : TimeProvider
{
	private const long NanosecondsPerTick = 1_000_000_000 / TimeSpan.TicksPerSecond;

	private readonly DateTimeOffset _start = DateTimeOffset.UtcNow;
	private long _elapsedNanoseconds;

	public override long TimestampFrequency => TimeSpan.TicksPerSecond;

	public void Advance(TimeSpan delta)
	{
		_elapsedNanoseconds = checked(_elapsedNanoseconds + delta.Ticks * NanosecondsPerTick);
	}

	public void AdvanceNanoseconds(ulong delta)
	{
		_elapsedNanoseconds = checked(_elapsedNanoseconds + (long)delta);
	}

	public override long GetTimestamp()
	{
		return _elapsedNanoseconds / NanosecondsPerTick;
	}

	public override DateTimeOffset GetUtcNow()
	{
		return _start + TimeSpan.FromTicks(GetTimestamp());
	}
}
