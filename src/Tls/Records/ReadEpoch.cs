namespace Tls.Records;

/// <summary>An epoch whose records the peer may still send: its keys and its anti-replay window (RFC 9147, Section 4.5.1).</summary>
internal sealed class ReadEpoch(RecordProtection keys, int windowSize) : IDisposable
{
	//= 6347-4.1.2.6-2 9147-4.5.1-1 9147-4.5.1-2
	public ReplayWindow Window { get; } = new(windowSize);

	public RecordProtection Keys { get; } = keys;

	public ulong Epoch => Keys.Epoch;

	/// <summary>When the keys are released, as a later epoch has taken over; null while they stay.</summary>
	public long? RetireAt { get; set; }

	public void Dispose()
	{
		Keys.Dispose();
	}
}
