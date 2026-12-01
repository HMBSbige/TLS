using System.Buffers.Binary;

namespace Tls.Protocol;

/// <summary>Reads big-endian fields and raises decode_error on underflow or when <see cref="EnsureEmpty" /> finds trailing data.</summary>
internal ref struct BufferReader(ReadOnlySpan<byte> buffer)
{
	private readonly ReadOnlySpan<byte> _buffer = buffer;

	public int Position { get; private set; }

	public readonly int Remaining => _buffer.Length - Position;

	public readonly bool IsEmpty => Position == _buffer.Length;

	public byte ReadUInt8()
	{
		return ReadBytes(1)[0];
	}

	public ushort ReadUInt16()
	{
		return BinaryPrimitives.ReadUInt16BigEndian(ReadBytes(2));
	}

	public uint ReadUInt24()
	{
		ReadOnlySpan<byte> bytes = ReadBytes(3);
		return (uint)(bytes[0] << 16 | bytes[1] << 8 | bytes[2]);
	}

	public uint ReadUInt32()
	{
		return BinaryPrimitives.ReadUInt32BigEndian(ReadBytes(4));
	}

	public ulong ReadUInt64()
	{
		return BinaryPrimitives.ReadUInt64BigEndian(ReadBytes(8));
	}

	//= 6066-11.1-2 9846-6-9
	public ReadOnlySpan<byte> ReadBytes(int count)
	{
		if ((uint)count > (uint)Remaining)
		{
			throw AlertException.Decode();
		}

		ReadOnlySpan<byte> bytes = _buffer.Slice(Position, count);
		Position += count;
		return bytes;
	}

	public ReadOnlySpan<byte> ReadVector8()
	{
		return ReadBytes(ReadUInt8());
	}

	public ReadOnlySpan<byte> ReadVector16()
	{
		return ReadBytes(ReadUInt16());
	}

	public ReadOnlySpan<byte> ReadVector24()
	{
		return ReadBytes((int)ReadUInt24());
	}

	public ReadOnlySpan<byte> ReadVector(int lengthSize)
	{
		return lengthSize switch
		{
			1 => ReadVector8(),
			2 => ReadVector16(),
			3 => ReadVector24(),
			_ => throw new ArgumentOutOfRangeException(nameof(lengthSize))
		};
	}

	/// <summary>Returns the contents of a vector that fills <paramref name="data" /> exactly.</summary>
	public static ReadOnlySpan<byte> ParseVector(ReadOnlySpan<byte> data, int lengthSize = 2)
	{
		BufferReader reader = new(data);
		ReadOnlySpan<byte> vector = reader.ReadVector(lengthSize);
		reader.EnsureEmpty();
		return vector;
	}

	//= 5246-7.4.1.2-12 5246-7.4.1.2-13 9846-4.2.2-19 9846-4.2.2-20 9846-4.3-2 9846-6-9
	public readonly void EnsureEmpty()
	{
		if (!IsEmpty)
		{
			throw AlertException.Decode("Unexpected trailing data.");
		}
	}
}
