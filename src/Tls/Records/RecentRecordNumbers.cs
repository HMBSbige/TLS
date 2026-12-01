namespace Tls.Records;

/// <summary>
/// The last distinct record numbers received in epoch 0, which replace a sliding window there (RFC 9147, Section 4.5.1; RFC 6347, Section 4.1.2.6).
/// </summary>
/// <remarks>
/// Anyone can send unprotected records under any number.
/// A sliding window would move on to one forged record far ahead, or a stale one from an earlier association, and then discard every genuine record as a replay.
/// Here a number among the last <c>capacity</c> is a duplicate and any other is new.
/// A forger can still claim a number before the peer uses it, or evict genuine numbers so that a repeat counts as new.
/// </remarks>
/// <param name="capacity">How many record numbers it keeps; the oldest goes when a new one comes.</param>
//= 6347-4.1.2.6-3 9147-4.5.1-3
internal sealed class RecentRecordNumbers(int capacity)
{
	private readonly HashSet<ulong> _numbers = new(SeededComparer.Instance);
	private readonly Queue<ulong> _order = new();

	/// <summary>Returns false for a duplicate.
	/// A duplicate keeps its place in the order.</summary>
	//= 6347-4.1.2.6-3 9147-4.5.1-3
	public bool TryAdd(ulong sequence)
	{
		if (!_numbers.Add(sequence))
		{
			return false;
		}

		if (_order.Count == capacity)
		{
			_numbers.Remove(_order.Dequeue());
		}

		_order.Enqueue(sequence);
		return true;
	}

	/// <summary>
	/// Hashes all 64 bits with the per-process seed of <see cref="HashCode" />, as the peer picks the numbers and <see cref="ulong.GetHashCode" /> XORs the halves together, which makes colliding numbers easy to pick.
	/// </summary>
	private sealed class SeededComparer : IEqualityComparer<ulong>
	{
		public static readonly SeededComparer Instance = new();

		public bool Equals(ulong x, ulong y)
		{
			return x == y;
		}

		public int GetHashCode(ulong obj)
		{
			return HashCode.Combine((uint)obj, (uint)(obj >> 32));
		}
	}
}
