using System.Buffers;
using System.Runtime.CompilerServices;

namespace Tls.Benchmarks;

/// <summary>The internals of TlsPipe that the benchmarks use, which are not visible to this assembly.</summary>
internal static class TlsPipeInternals
{
	[UnsafeAccessor(UnsafeAccessorKind.Method, Name = "get_BlocksHeld")]
	public static extern int BlocksHeld(TlsPipe pipe);

	[UnsafeAccessor(UnsafeAccessorKind.Method, Name = "set_BlockPool")]
	public static extern void SetBlockPool(TlsPipe pipe, ArrayPool<byte> pool);
}

/// <summary>The shared pool, tracking a connection's peak outstanding rentals and largest rented array.</summary>
internal sealed class CountingArrayPool : ArrayPool<byte>
{
	private readonly Lock _lock = new();
	private readonly Dictionary<byte[], int> _requested = new(ReferenceEqualityComparer.Instance);
	private long _bytes;
	private long _requestedBytes;
	private int _arrays;

	/// <summary>Peak outstanding bytes requested before the pool rounds up rental sizes.</summary>
	public long PeakRequestedBytes { get; private set; }

	public long PeakBytes { get; private set; }

	public int PeakArrays { get; private set; }

	public int LargestArray { get; private set; }

	public override byte[] Rent(int minimumLength)
	{
		byte[] array = Shared.Rent(minimumLength);
		lock (_lock)
		{
			_bytes += array.Length;
			_requestedBytes += minimumLength;
			_requested[array] = minimumLength;
			_arrays++;
			PeakRequestedBytes = Math.Max(PeakRequestedBytes, _requestedBytes);
			PeakBytes = Math.Max(PeakBytes, _bytes);
			PeakArrays = Math.Max(PeakArrays, _arrays);
			LargestArray = Math.Max(LargestArray, array.Length);
		}

		return array;
	}

	public override void Return(byte[] array, bool clearArray = false)
	{
		lock (_lock)
		{
			_bytes -= array.Length;
			_requestedBytes -= _requested.Remove(array, out int requested) ? requested : array.Length;
			_arrays--;
		}

		Shared.Return(array, clearArray);
	}
}
