using System.Buffers.Binary;

namespace Tls.Protocol;

/// <summary>Writes big-endian protocol fields into a growable buffer.</summary>
internal sealed class BufferWriter(int capacity = 256)
{
	/// <summary>2^24-1, the longest vector a 24-bit length allows, such as a handshake message body (RFC 9846, Section 4).</summary>
	public const int MaxUInt24 = 0xffffff;

	private byte[] _buffer = new byte[capacity];

	public int Length { get; private set; }

	public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, Length);

	public byte[] ToArray()
	{
		return WrittenSpan.ToArray();
	}

	/// <summary>
	/// Transfers the backing array, which the written bytes must fill exactly, to the caller, who must stop using the writer.
	/// Secrets use it with an exact capacity rather than <see cref="ToArray" />, so no copy or outgrown buffer escapes the caller's erasure.
	/// </summary>
	/// <exception cref="InvalidOperationException">The written bytes do not fill the buffer, because the capacity was too large or the buffer grew.</exception>
	public byte[] TakeBuffer()
	{
		return Length == _buffer.Length ? _buffer : throw new InvalidOperationException($"{Length} bytes were written into a buffer of {_buffer.Length}.");
	}

	public void WriteUInt8(byte value)
	{
		Reserve(1)[0] = value;
	}

	//= 9147-2-C1
	public void WriteUInt16(ushort value)
	{
		BinaryPrimitives.WriteUInt16BigEndian(Reserve(2), value);
	}

	/// <exception cref="EncodingLimitException"><paramref name="value" /> exceeds 24 bits.</exception>
	public void WriteUInt24(uint value)
	{
		ThrowIfLonger(value, MaxUInt24);
		WriteUInt24(Reserve(3), value);
	}

	/// <exception cref="EncodingLimitException"><paramref name="value" /> exceeds 24 bits.</exception>
	public static void WriteUInt24(Span<byte> destination, uint value)
	{
		ThrowIfLonger(value, MaxUInt24);
		destination[0] = (byte)(value >> 16);
		destination[1] = (byte)(value >> 8);
		destination[2] = (byte)value;
	}

	//= 9147-2-C1
	public void WriteUInt32(uint value)
	{
		BinaryPrimitives.WriteUInt32BigEndian(Reserve(4), value);
	}

	//= 9147-2-C1
	public void WriteUInt64(ulong value)
	{
		BinaryPrimitives.WriteUInt64BigEndian(Reserve(8), value);
	}

	public void WriteBytes(ReadOnlySpan<byte> value)
	{
		value.CopyTo(Reserve(value.Length));
	}

	public void WriteVector8(ReadOnlySpan<byte> value)
	{
		ThrowIfLonger(value.Length, byte.MaxValue);
		WriteUInt8((byte)value.Length);
		WriteBytes(value);
	}

	public void WriteVector16(ReadOnlySpan<byte> value)
	{
		ThrowIfLonger(value.Length, ushort.MaxValue);
		WriteUInt16((ushort)value.Length);
		WriteBytes(value);
	}

	public void WriteVector24(ReadOnlySpan<byte> value)
	{
		ThrowIfLonger(value.Length, MaxUInt24);
		WriteUInt24((uint)value.Length);
		WriteBytes(value);
	}

	/// <summary>Reserves a length prefix of <paramref name="lengthSize" /> bytes; pass the result to <see cref="EndVector" />.</summary>
	public int BeginVector(int lengthSize)
	{
		Reserve(lengthSize).Clear();
		return Length;
	}

	public void EndVector(int start, int lengthSize)
	{
		WriteLength(_buffer.AsSpan(start - lengthSize, lengthSize), Length - start);
	}

	/// <summary>Encodes <paramref name="value" /> after a <paramref name="lengthSize" />-byte length prefix.</summary>
	public static byte[] EncodeVector(ReadOnlySpan<byte> value, int lengthSize = 2)
	{
		byte[] vector = new byte[lengthSize + value.Length];
		WriteLength(vector.AsSpan(0, lengthSize), value.Length);
		value.CopyTo(vector.AsSpan(lengthSize));
		return vector;
	}

	private static void WriteLength(Span<byte> prefix, int length)
	{
		switch (prefix.Length)
		{
			case 1:
				ThrowIfLonger(length, byte.MaxValue);
				prefix[0] = (byte)length;
				break;
			case 2:
				ThrowIfLonger(length, ushort.MaxValue);
				BinaryPrimitives.WriteUInt16BigEndian(prefix, (ushort)length);
				break;
			case 3:
				ThrowIfLonger(length, MaxUInt24);
				WriteUInt24(prefix, (uint)length);
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(prefix));
		}
	}

	private static void ThrowIfLonger(long length, int limit)
	{
		if (length > limit)
		{
			throw new EncodingLimitException(length, limit);
		}
	}

	/// <summary>Advances by <paramref name="count" /> bytes. Fill them before the next write, which may grow the buffer.</summary>
	public Span<byte> Reserve(int count)
	{
		if (Length + count > _buffer.Length)
		{
			Array.Resize(ref _buffer, Math.Max(_buffer.Length * 2, Length + count));
		}

		Span<byte> span = _buffer.AsSpan(Length, count);
		Length += count;
		return span;
	}
}
