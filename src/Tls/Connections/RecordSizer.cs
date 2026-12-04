namespace Tls.Connections;

/// <summary>
/// Records of application data start at one TCP segment and grow by a segment with each record, up to full records once <see cref="BoostThreshold" /> bytes were sealed.
/// They start from one segment again after <see cref="IdleReset" /> in which nothing was sealed or sent.
/// </summary>
/// <remarks>
/// A record is decrypted only once it has arrived whole, so a large one that waits for the window of a starting or idle-restarted TCP connection (RFC 5681, Section 4.1) delays the peer's first byte by round trips.
/// Small records cost a header, a tag and an AEAD operation each, over the first bytes only.
/// </remarks>
internal sealed class RecordSizer
{
	/// <summary>The IPv6 minimum MTU of 1280 bytes, less 40 of the IPv6 header and 32 of TCP's with its options.</summary>
	internal const int TcpSegmentEstimate = 1208;

	internal const int BoostThreshold = 128 * 1024;

	/// <summary>The idleness since the last seal or completed send after which TCP restarts its window (RFC 5681, Section 4.1), so the records start from one segment again.</summary>
	/// <remarks>
	/// Half a second rather than the second that RFC 6298, Section 2.4 rounds the timeout up to, since Linux does not: its timeout is the smoothed round trip plus a variance of at least TCP_RTO_MIN, 200 ms (include/net/tcp.h and net/ipv4/tcp_input.c of v6.12), so over a 50 ms round trip its window restarts after some 250 ms of idleness.
	/// Past a round trip of some 300 ms the records start small before the window does, which costs only more records over the first 128 KiB.
	/// </remarks>
	internal static readonly TimeSpan IdleReset = TimeSpan.FromMilliseconds(500);

	private int _records;
	private long _bytes;
	private long _last;

	/// <summary>
	/// The most plaintext that the next record, sealed at <paramref name="now" />, takes.
	/// <paramref name="overhead" /> is what a record of the current keys adds to its plaintext.
	/// </summary>
	public int Next(TimeProvider time, long now, int overhead)
	{
		if (_records is not 0 && time.GetElapsedTime(_last, now) >= IdleReset)
		{
			_records = 0;
			_bytes = 0;
		}

		return Limit(_records, _bytes, overhead);
	}

	/// <summary>
	/// The bytes on the wire of the records that take <paramref name="plaintext" /> bytes from here, each of at most <paramref name="largest" />, sealed for as long as they come to less than <paramref name="room" />: the last may pass it.
	/// With <paramref name="sized" /> false, every record is of full size.
	/// </summary>
	/// <remarks>Leaves out the idleness that <see cref="Next" /> checks, as the records are sealed in one go.</remarks>
	public int Measure(long plaintext, int largest, int overhead, int room, bool sized)
	{
		int records = _records;
		long bytes = sized ? _bytes : BoostThreshold;
		int total = 0;
		while (plaintext > 0 && total < room)
		{
			int length = (int)Math.Min(plaintext, Math.Min(largest, Limit(records, bytes, overhead)));
			plaintext -= length;
			total += length + overhead;
			bytes += length + overhead;
			++records;
		}

		return total;
	}

	private static int Limit(int records, long bytes, int overhead)
	{
		if (bytes >= BoostThreshold)
		{
			return TlsEngine.MaxPlaintextRecordSize;
		}

		int step = Math.Max(1, TcpSegmentEstimate - overhead);
		return (int)Math.Min(TlsEngine.MaxPlaintextRecordSize, (long)step * (records + 1));
	}

	/// <summary>Counts a record of <paramref name="length" /> bytes on the wire.</summary>
	public void Sealed(int length, long now)
	{
		++_records;
		_bytes += length;
		_last = now;
	}

	/// <summary>Measures idleness from send completion so transport backpressure does not reset record sizing.</summary>
	public void Sent(long now)
	{
		_last = now;
	}
}
