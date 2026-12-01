using System.Runtime.CompilerServices;

namespace Tls.Protocol;

/// <summary>
/// A set of 16-bit values that checks a peer's list for duplicates in linear time, where pairwise comparison would be quadratic: a list not yet checked by a cookie can hold thousands of entries.
/// </summary>
/// <remarks>
/// The first <see cref="ComparedCount" /> distinct values use pairwise comparisons to avoid initializing an 8 KiB bitmap for short lists.
/// The next insertion initializes the bitmap, so callers can supply uninitialized stack storage under <see cref="SkipLocalsInitAttribute" />.
/// </remarks>
internal ref struct UInt16Set
{
	public const int Words = (ushort.MaxValue + 1) / 64;

	private const int ComparedCount = 8;

	private readonly Span<ulong> _bits;
	private Compared _compared;
	private int _count;

	/// <param name="bits"><see cref="Words" /> words, which the set clears once it needs them.</param>
	public UInt16Set(Span<ulong> bits)
	{
		if (bits.Length != Words)
		{
			throw new ArgumentException($"A set of 16-bit values takes {Words} words.", nameof(bits));
		}

		_bits = bits;
	}

	/// <summary>Adds a value; returns false when the set already held it.</summary>
	public bool Add(ushort value)
	{
		if (_count < ComparedCount)
		{
			if (((ReadOnlySpan<ushort>)_compared).Slice(0, _count).Contains(value))
			{
				return false;
			}

			_compared[_count++] = value;
			return true;
		}

		if (_count == ComparedCount)
		{
			_bits.Clear();
			foreach (ushort earlier in _compared)
			{
				Mark(earlier);
			}

			++_count;
		}

		return Mark(value);
	}

	public readonly bool Contains(ushort value)
	{
		return _count <= ComparedCount ? ((ReadOnlySpan<ushort>)_compared).Slice(0, _count).Contains(value) : (_bits[value >> 6] & (1UL << value)) is not 0;
	}

	private readonly bool Mark(ushort value)
	{
		ref ulong word = ref _bits[value >> 6];
		// A ulong shift uses only the low six bits of the count: the bit index within the word.
		ulong bit = 1UL << value;
		bool added = (word & bit) is 0;
		word |= bit;
		return added;
	}

	[InlineArray(ComparedCount)]
	private struct Compared
	{
		private ushort _element;
	}
}
