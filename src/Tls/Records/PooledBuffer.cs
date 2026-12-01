using System.Buffers;
using System.Security.Cryptography;

namespace Tls.Records;

/// <summary>
/// A pooled byte queue that rents its backing array on the first nonempty reservation.
/// It holds no array before then or after <see cref="Release" />.
/// </summary>
/// <remarks>Clears every rented array before returning it, including arrays replaced during growth, so the next renter cannot read connection data.</remarks>
/// <param name="minimumCapacity">The least size of a rented array.</param>
/// <param name="pool">The array pool, or null for <see cref="ArrayPool{T}.Shared" />; tests pass their own to count allocations.</param>
internal sealed class PooledBuffer(int minimumCapacity = 0, ArrayPool<byte>? pool = null)
{
	private readonly ArrayPool<byte> _pool = pool ?? ArrayPool<byte>.Shared;

	/// <summary>The pending bytes lie in [_start, _end); the empty array stands for no rented buffer.</summary>
	private byte[] _buffer = [];
	private int _start;
	private int _end;

	private bool _releaseWhenEmpty;

	public bool IsEmpty => _start == _end;

	public ReadOnlySpan<byte> Pending => _buffer.AsSpan(_start, _end - _start);

	public int Capacity => _buffer.Length;

	/// <summary>
	/// Returns room for <paramref name="length" /> bytes after the pending ones, compacting or growing the buffer as needed.
	/// <see cref="Advance" /> commits what was written there.
	/// </summary>
	public Span<byte> Reserve(int length)
	{
		if (_buffer.Length - _end < length)
		{
			int pending = _end - _start;
			if (_buffer.Length - pending < length)
			{
				byte[] larger = _pool.Rent(Math.Max(Math.Max(minimumCapacity, 2 * _buffer.Length), pending + length));
				_buffer.AsSpan(_start, pending).CopyTo(larger);
				Return(_buffer);
				_buffer = larger;
			}
			else
			{
				_buffer.AsSpan(_start, pending).CopyTo(_buffer);
			}

			_start = 0;
			_end = pending;
		}

		return _buffer.AsSpan(_end, length);
	}

	public void Advance(int length)
	{
		_end += length;
	}

	public void Add(ReadOnlySpan<byte> data)
	{
		data.CopyTo(Reserve(data.Length));
		_end += data.Length;
	}

	/// <summary>Keeps the first <paramref name="length" /> pending bytes and zeroes the rest.</summary>
	public void Truncate(int length)
	{
		int end = _start + length;
		CryptographicOperations.ZeroMemory(_buffer.AsSpan(end, _end - end));
		_end = end;
	}

	public void Consume(int length)
	{
		_start += length;
		if (_start == _end)
		{
			_start = _end = 0;
			if (_releaseWhenEmpty)
			{
				Release();
			}
		}
	}

	/// <summary>Releases the buffer whenever it empties, including immediately if already empty.</summary>
	public void ReleaseWhenEmpty()
	{
		_releaseWhenEmpty = true;
		if (IsEmpty)
		{
			Release();
		}
	}

	/// <summary>Returns the buffer to the pool, discarding any pending bytes.</summary>
	public void Release()
	{
		Return(_buffer);
		_buffer = [];
		_start = _end = 0;
	}

	private void Return(byte[] buffer)
	{
		if (buffer.Length is 0)
		{
			return;
		}

		CryptographicOperations.ZeroMemory(buffer);
		_pool.Return(buffer);
	}
}
