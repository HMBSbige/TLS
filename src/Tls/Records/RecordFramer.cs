using System.Buffers.Binary;
using Tls.Protocol;

namespace Tls.Records;

/// <summary>Splits a datagram into records (RFC 9147, Section 4.1; RFC 9146, Section 4).</summary>
internal static class RecordFramer
{
	/// <summary>
	/// Frames the record at the start of <paramref name="datagram" />.
	/// <paramref name="connectionIdLength" /> is the length of the connection ID this endpoint receives, or zero when it receives none.
	/// </summary>
	/// <returns>False when the rest of the datagram cannot be framed and must be discarded.</returns>
	//= 5246-6-2 5246-E.1-5 6347-4.1.1-1 6347-4.1.1-C2 8996-5-6 9147-4-3 9147-4-4 9147-4-5 9147-4-7 9147-4-10 9147-4-C2 9147-4.1-1 9147-4.1-2 9147-4.1-3
	//= 9147-4.1-4 9147-4.3-6 9147-9.1-1 9846-5-6 9846-5.1-17 9846-E-1 9846-E.2-4 9846-E.5-6 9846-E.5-7 9846-E.5-11
	public static bool TryRead(ReadOnlySpan<byte> datagram, int connectionIdLength, out RawRecord record)
	{
		record = default;
		if (datagram.IsEmpty)
		{
			return false;
		}

		byte first = datagram[0];
		// Types 20 to 27 except the unsupported heartbeat (24) start a DTLSPlaintext or DTLS 1.2 header, return_routability_check included (RFC 9853, Section 4).
		if (first is >= 20 and <= 27 and not 24)
		{
			int cid = first is (byte)ContentType.Tls12Cid ? connectionIdLength : 0;
			if (first is (byte)ContentType.Tls12Cid && cid is 0)
			{
				return false;
			}

			int headerLength = RecordProtection.Dtls12HeaderSize + cid;
			if (datagram.Length < headerLength)
			{
				return false;
			}

			int length = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(headerLength - 2));
			if (datagram.Length - headerLength < length)
			{
				return false;
			}

			ulong recordNumber = BinaryPrimitives.ReadUInt64BigEndian(datagram.Slice(3));
			record = new RawRecord
			{
				Type = (ContentType)first,
				Version = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(1)),
				Epoch = recordNumber >> 48,
				Sequence = recordNumber & 0xFFFF_FFFF_FFFF,
				ConnectionId = datagram.Slice(11, cid),
				Header = datagram.Slice(0, headerLength),
				Payload = datagram.Slice(headerLength, length)
			};
			return true;
		}

		// Unified header bits are 001CSLEE; a connection ID can be framed only when this endpoint receives one, whose length it negotiated.
		bool hasConnectionId = (first & 0x10) is not 0;
		if ((first & 0xE0) is not 0x20 || (hasConnectionId && connectionIdLength is 0))
		{
			return false;
		}

		int cidLength = hasConnectionId ? connectionIdLength : 0;
		int sequenceLength = (first & 0x08) is not 0 ? 2 : 1;
		bool hasLength = (first & 0x04) is not 0;
		int unifiedHeaderLength = 1 + cidLength + sequenceLength + (hasLength ? 2 : 0);
		if (datagram.Length < unifiedHeaderLength)
		{
			return false;
		}

		int payloadLength = hasLength ? BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(1 + cidLength + sequenceLength)) : datagram.Length - unifiedHeaderLength;
		if (datagram.Length - unifiedHeaderLength < payloadLength)
		{
			return false;
		}

		record = new RawRecord
		{
			IsUnified = true,
			Epoch = (ulong)(first & 3),
			SequenceLength = sequenceLength,
			ConnectionId = datagram.Slice(1, cidLength),
			Header = datagram.Slice(0, unifiedHeaderLength),
			Payload = datagram.Slice(unifiedHeaderLength, payloadLength)
		};
		return true;
	}

	/// <summary>Reconstructs the full sequence number closest to the next expected one (RFC 9147, Section 4.2.2).</summary>
	//= 9147-4.2.2-1 9147-4.2.2-2 9147-4.2.2-3 9147-4.5.1-2
	public static ulong ReconstructSequence(ulong partial, int bits, ReplayWindow window)
	{
		ulong expected = window.HasValue ? window.Highest + 1 : 0;
		ulong range = 1UL << bits;
		ulong half = range >> 1;
		ulong candidate = expected & ~(range - 1) | partial;
		if (candidate > expected + half && candidate >= range)
		{
			candidate -= range;
		}
		else if (candidate + half < expected)
		{
			candidate += range;
		}

		return candidate;
	}
}
