using System.Buffers.Binary;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>A reassembled handshake message and the epoch it arrived in.</summary>
internal sealed record HandshakeMessage(HandshakeType Type, ushort Sequence, byte[] Body, ulong Epoch)
{
	/// <summary>Size of the TLS handshake header, also used in DTLS 1.3 transcripts (RFC 9147, Section 5.2).</summary>
	public const int TlsHeaderSize = 4;

	/// <summary>Size of the DTLS handshake header (RFC 9147, Section 5.2).</summary>
	public const int HeaderSize = 12;

	/// <summary>
	/// Whether unauthenticated fragments (<see cref="Reassembler.Origin.Anyone" />) started or filled the message.
	/// The session accepts such a message only if the handshake takes it unchanged, and otherwise drops it before any handshake state changes.
	/// </summary>
	public bool Provisional { get; init; }

	public static void WriteHeader(Span<byte> destination, HandshakeType type, int length)
	{
		destination[0] = (byte)type;
		BufferWriter.WriteUInt24(destination.Slice(1), (uint)length);
	}

	public static void WriteHeader(Span<byte> destination, HandshakeType type, int length, ushort sequence, int fragmentOffset, int fragmentLength)
	{
		WriteHeader(destination, type, length);
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(4), sequence);
		BufferWriter.WriteUInt24(destination.Slice(6), (uint)fragmentOffset);
		BufferWriter.WriteUInt24(destination.Slice(9), (uint)fragmentLength);
	}

	public static HandshakeFragmentHeader ReadHeader(ref BufferReader reader)
	{
		return new HandshakeFragmentHeader((HandshakeType)reader.ReadUInt8(), (int)reader.ReadUInt24(), reader.ReadUInt16(), (int)reader.ReadUInt24(), (int)reader.ReadUInt24());
	}

	/// <summary>The lowest message_seq among the complete fragment headers of a handshake record; -1 when there are none.</summary>
	public static int LowestSequence(ReadOnlySpan<byte> record)
	{
		int lowest = -1;
		for (int offset = 0; record.Length - offset >= HeaderSize; offset += HeaderSize + (record[offset + 9] << 16 | record[offset + 10] << 8 | record[offset + 11]))
		{
			int sequence = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(offset + 4));
			lowest = lowest < 0 ? sequence : Math.Min(lowest, sequence);
		}

		return lowest;
	}

	/// <summary>Reads message_seq when the first fragment of a handshake record's content belongs to a ClientHello.</summary>
	public static bool TryPeekClientHelloSequence(ReadOnlySpan<byte> record, out ushort sequence)
	{
		if (record.Length >= HeaderSize && (HandshakeType)record[0] is HandshakeType.ClientHello)
		{
			sequence = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(4));
			return true;
		}

		sequence = 0;
		return false;
	}
}

/// <summary>A DTLSHandshake fragment header (RFC 9147, Section 5.2).</summary>
internal readonly record struct HandshakeFragmentHeader(HandshakeType Type, int Length, ushort Sequence, int FragmentOffset, int FragmentLength);
