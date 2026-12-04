using System.Buffers;

namespace Tls.Records;

/// <summary>
/// Pools stream buffers at the TLS record and batch boundaries, where a few bytes of framing would otherwise double the array size.
/// Only these sizes need their own cache. Other sizes use the shared array pool.
/// </summary>
/// <remarks>
/// Each generation 2 collection lets go of the arrays that no rental needed since the one before, as the shared pool trims its own, so what a burst of connections left behind does not stay for the life of the process.
/// </remarks>
internal sealed class StreamBufferPool : ArrayPool<byte>
{
	private const int RecordCapacity = RecordProtection.TlsHeaderSize + StreamRecords.MaxCiphertextLength;
	private const int BatchCapacity = 4 * RecordCapacity;

	private readonly Bucket _records = new(RecordCapacity, Math.Min(64 * Environment.ProcessorCount, 1024));
	private readonly Bucket _batches = new(BatchCapacity, Math.Min(4 * Environment.ProcessorCount, 64));

	public static StreamBufferPool Instance { get; } = new(trims: true);

	/// <param name="trims">Whether collections trim the pool; a test that trims by hand passes false.</param>
	internal StreamBufferPool(bool trims)
	{
		if (trims)
		{
			// Unrooted, so that each collection of its generation finalizes it.
			_ = new Trimmer(this);
		}
	}

	public override byte[] Rent(int minimumLength)
	{
		return minimumLength switch
		{
			> StreamRecords.MaxPlaintextLength and <= RecordCapacity => _records.Rent(),
			> 4 * StreamRecords.MaxPlaintextLength and <= BatchCapacity => _batches.Rent(),
			_ => Shared.Rent(minimumLength)
		};
	}

	public override void Return(byte[] array, bool clearArray = false)
	{
		switch (array.Length)
		{
			case RecordCapacity:
				_records.Return(array, clearArray);
				break;
			case BatchCapacity:
				_batches.Return(array, clearArray);
				break;
			default:
				Shared.Return(array, clearArray);
				break;
		}
	}

	internal void Trim()
	{
		_records.Trim();
		_batches.Trim();
	}

	private sealed class Bucket(int length, int capacity)
	{
		private readonly Lock _sync = new();
		private readonly byte[]?[] _available = new byte[capacity][];
		private int _count;

		/// <summary>The fewest arrays available since the last trim: that many went unused.</summary>
		private int _unused;

		public byte[] Rent()
		{
			lock (_sync)
			{
				_unused = Math.Min(_unused, Math.Max(0, _count - 1));
				if (_count is not 0 && _available[--_count] is { } array)
				{
					_available[_count] = null;
					return array;
				}
			}

			// Every user writes a buffer before it reads it, and those that go back are not cleared either.
			return GC.AllocateUninitializedArray<byte>(length);
		}

		public void Return(byte[] array, bool clearArray)
		{
			if (clearArray)
			{
				Array.Clear(array);
			}

			lock (_sync)
			{
				if (_count < _available.Length)
				{
					_available[_count++] = array;
				}
			}
		}

		public void Trim()
		{
			lock (_sync)
			{
				// The oldest go: rentals take the newest, whose memory the processor has at hand.
				int kept = _count - _unused;
				_available.AsSpan(_unused, kept).CopyTo(_available);
				_available.AsSpan(kept, _unused).Clear();
				_count = _unused = kept;
			}
		}
	}

	/// <summary>
	/// Trims the pool at each collection of the generation it has reached, which is generation 2 once it survived two.
	/// The runtime offers no callback for a collection; an object that registers for finalization again as it is finalized gets one.
	/// </summary>
	private sealed class Trimmer(StreamBufferPool pool)
	{
		~Trimmer()
		{
			pool.Trim();
			GC.ReRegisterForFinalize(this);
		}
	}
}
