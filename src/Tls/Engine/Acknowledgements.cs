using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Tls.Engine;

/// <summary>The handshake records to acknowledge, and when the next ACK goes out (RFC 9147, Section 7).</summary>
/// <remarks>
/// <para>
/// During the handshake the list holds the records of the peer's current flight; our next flight acknowledges them implicitly and clears it.
/// Records stay listed after an ACK and can appear again if they fit in a later ACK.
/// </para>
/// <para>
/// After the handshake, records are held before they are listed.
/// A record that carries a KeyUpdate or a client-authentication Finished, whose ACK means more than arrival, waits until its messages are processed.
/// Any other goes into the next ACK (Section 7.1), unless the flight that answers it acknowledges it first (<see cref="ForgetAnswered" />).
/// </para>
/// </remarks>
internal sealed class Acknowledgements
{
	private readonly List<(ulong Epoch, ulong Sequence)> _records = [];

	/// <summary>Post-handshake records not listed yet.</summary>
	private readonly List<(ulong Epoch, ulong Sequence, ushort FirstMessage, ushort LastMessage, bool WaitsForProcessing)> _held = [];

	/// <summary>Whether records that wait for processing are acknowledged at once when processed, rather than on the timer.</summary>
	private bool _hurryHeld;

	/// <summary>When the ACK timer fires; null while it is stopped.</summary>
	public long? Due { get; private set; }

	/// <summary>Whether an ACK goes out once the input is processed, rather than on the timer.</summary>
	public bool IsUrgent { get; private set; }

	/// <summary>Whether a record was added to the list since the pending ACK flags were cleared.</summary>
	public bool HasUnsent { get; private set; }

	public long? LastSentAt { get; private set; }

	/// <summary>Lists a record, keeping at most the newest <paramref name="limit" />.</summary>
	/// <remarks>
	/// A duplicate is ignored, so an ACK lists each record once (RFC 9147, Section 7).
	/// Epoch 0 keeps only recent record numbers (<see cref="Records.RecentRecordNumbers" />), so a copy of an older record can be accepted again.
	/// </remarks>
	//= 9147-7-4 9147-7.1-8 9147-7.1-9 9147-7.1-10
	public void Add(ulong epoch, ulong sequence, int limit)
	{
		if (_records.Contains((epoch, sequence)))
		{
			return;
		}

		if (_records.Count >= limit)
		{
			_records.RemoveRange(0, _records.Count - limit + 1);
		}

		_records.Add((epoch, sequence));
		HasUnsent = true;
	}

	/// <summary>
	/// Holds a record until the next ACK or, when <paramref name="waitsForProcessing" />, until messages up to <paramref name="lastMessage" /> are processed.
	/// </summary>
	//= 9147-7-3
	public void Hold(ulong epoch, ulong sequence, ushort firstMessage, ushort lastMessage, bool waitsForProcessing, int limit)
	{
		if (_held.Count >= limit)
		{
			_held.RemoveRange(0, _held.Count - limit + 1);
		}

		_held.Add((epoch, sequence, firstMessage, lastMessage, waitsForProcessing));
	}

	/// <summary>Whether a held record waits only for the next ACK.</summary>
	public bool HoldsBuffered => _held.Exists(static record => !record.WaitsForProcessing);

	/// <summary>
	/// Drops held records that carry only <paramref name="message" />, which our immediate answer acknowledges, as for a post-handshake CertificateRequest (RFC 9147, Section 7.1).
	/// The timer stops when nothing else needs it.
	/// </summary>
	//= 9147-7-3 9147-7.1-5
	public void ForgetAnswered(ushort message)
	{
		_held.RemoveAll(record => record.FirstMessage == message && record.LastMessage == message);
		if (!HasUnsent && !HoldsBuffered)
		{
			Due = null;
			IsUrgent = false;
		}
	}

	/// <summary>Lists the held records whose messages all come before <paramref name="firstUnprocessed" />; true when it lists any.</summary>
	//= 9147-7-3
	public bool ListProcessed(int firstUnprocessed, int limit)
	{
		bool listed = false;
		for (int index = 0; index < _held.Count;)
		{
			(ulong epoch, ulong sequence, _, ushort lastMessage, _) = _held[index];
			if (lastMessage >= firstUnprocessed)
			{
				++index;
				continue;
			}

			_held.RemoveAt(index);
			Add(epoch, sequence, limit);
			listed = true;
		}

		if (listed && _hurryHeld)
		{
			IsUrgent = true;
		}

		_hurryHeld &= _held.Exists(static record => record.WaitsForProcessing);
		return listed;
	}

	/// <summary>Lists the held records that wait only for the next ACK, so the peer learns which parts of a flight arrived (RFC 9147, Section 7).</summary>
	//= 9147-7-3 9147-7.1-3
	public void ListBuffered(int limit)
	{
		for (int index = 0; index < _held.Count;)
		{
			(ulong epoch, ulong sequence, _, _, bool waitsForProcessing) = _held[index];
			if (waitsForProcessing)
			{
				++index;
				continue;
			}

			_held.RemoveAt(index);
			Add(epoch, sequence, limit);
		}
	}

	/// <summary>Starts the ACK timer unless it is running or no record awaits an ACK.</summary>
	//= 9147-7.1-3
	public void Schedule(long due)
	{
		if (HasUnsent || HoldsBuffered)
		{
			Due ??= due;
		}
	}

	/// <summary>Marks pending acknowledgements urgent, including held records once their messages are processed.</summary>
	//= 9147-7-3
	public void Hurry()
	{
		IsUrgent |= HasUnsent || HoldsBuffered;
		_hurryHeld |= _held.Exists(static record => record.WaitsForProcessing);
	}

	/// <summary>Forgets the records, which the next flight acknowledges implicitly (RFC 9147, Section 7), and stops the timer.</summary>
	public void Clear()
	{
		_records.Clear();
		Cancel();
	}

	/// <summary>Stops the timer and clears pending ACK flags while retaining the record lists.</summary>
	public void Cancel()
	{
		Due = null;
		IsUrgent = false;
		HasUnsent = false;
	}

	/// <summary>The length of the ACK that <see cref="Take" /> writes when <paramref name="capacity" /> entries bound it.</summary>
	public int GetLength(int capacity)
	{
		return 2 + AckRecordNumbers.Size * Math.Min(_records.Count, capacity);
	}

	/// <summary>
	/// Writes up to <paramref name="capacity" /> of the highest record numbers in increasing order (RFC 9147, Section 7.1) and stops the timer.
	/// </summary>
	/// <remarks>It sorts a pooled copy, so the list keeps arrival order and evicts the oldest first when full.</remarks>
	//= 9147-7.1-8 9147-7.1-9 9147-7.1-10
	public int Take(Span<byte> destination, int capacity, long now)
	{
		ReadOnlySpan<(ulong Epoch, ulong Sequence)> listed = CollectionsMarshal.AsSpan(_records);
		(ulong Epoch, ulong Sequence)[] sorted = ArrayPool<(ulong Epoch, ulong Sequence)>.Shared.Rent(listed.Length);
		Span<(ulong Epoch, ulong Sequence)> records = sorted.AsSpan(0, listed.Length);
		listed.CopyTo(records);
		records.Sort();
		records = records.Slice(records.Length - Math.Min(records.Length, capacity));
		int length = 2 + AckRecordNumbers.Size * records.Length;
		BinaryPrimitives.WriteUInt16BigEndian(destination, (ushort)(length - 2));
		Span<byte> entry = destination.Slice(2, length - 2);
		foreach ((ulong epoch, ulong sequence) in records)
		{
			BinaryPrimitives.WriteUInt64BigEndian(entry, epoch);
			BinaryPrimitives.WriteUInt64BigEndian(entry.Slice(8), sequence);
			entry = entry.Slice(AckRecordNumbers.Size);
		}

		ArrayPool<(ulong Epoch, ulong Sequence)>.Shared.Return(sorted);
		Cancel();
		LastSentAt = now;
		return length;
	}
}
