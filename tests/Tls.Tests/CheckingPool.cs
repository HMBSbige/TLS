using System.Buffers;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;

namespace Tls.Tests;

/// <summary>Rents fresh arrays and counts returns that contain nonzero bytes.</summary>
internal sealed class CheckingPool : ArrayPool<byte>
{
	private readonly ConcurrentDictionary<byte[], bool> _out = new(ReferenceEqualityComparer.Instance);
	private int _rented;
	private int _returned;
	private int _returnedDirty;
	private int _largestRent;

	public int Rented => _rented;

	/// <summary>The largest length asked for, which each array rented has exactly.</summary>
	public int LargestRent => _largestRent;

	public int Returned => _returned;

	public int ReturnedDirty => _returnedDirty;

	public long HeldBytes => _out.Keys.Sum(static array => (long)array.Length);

	/// <summary>Returns whether <paramref name="memory" /> belongs to an outstanding rental.</summary>
	public bool IsOut(ReadOnlyMemory<byte> memory)
	{
		return MemoryMarshal.TryGetArray(memory, out ArraySegment<byte> segment) && segment.Array is { } array && _out.ContainsKey(array);
	}

	public override byte[] Rent(int minimumLength)
	{
		byte[] array = new byte[minimumLength];
		_out[array] = true;
		Interlocked.Increment(ref _rented);
		int largest;
		do
		{
			largest = _largestRent;
		}
		while (minimumLength > largest && Interlocked.CompareExchange(ref _largestRent, minimumLength, largest) != largest);

		return array;
	}

	public override void Return(byte[] array, bool clearArray = false)
	{
		if (!_out.TryRemove(array, out _))
		{
			throw new InvalidOperationException("An array went back twice, or was never rented.");
		}

		if (array.AsSpan().ContainsAnyExcept((byte)0))
		{
			Interlocked.Increment(ref _returnedDirty);
		}

		Interlocked.Increment(ref _returned);
	}
}
