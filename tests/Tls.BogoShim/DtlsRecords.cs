using System.Buffers.Binary;

namespace Tls.BogoShim;

/// <summary>Finds record boundaries in a datagram without opening the records.</summary>
internal static class DtlsRecords
{
	/// <summary>The length of a DTLSPlaintext or DTLS 1.2 record header, which ends with the record length.</summary>
	private const int PlaintextHeaderLength = 13;

	/// <summary>Returns the first record's size, including the header, capped at the datagram length.</summary>
	/// <remarks>A DTLS 1.3 record with a connection ID or without a length takes the rest of the datagram; the shim negotiates no connection ID, and the library always sends the length.</remarks>
	public static int FirstRecordLength(ReadOnlySpan<byte> datagram)
	{
		// The unified header is 0b001CSLEE (RFC 9147, Section 4).
		if ((datagram[0] & 0xE0) is 0x20)
		{
			int headerLength = 1 + ((datagram[0] & 0x08) is not 0 ? 2 : 1) + 2;
			if ((datagram[0] & 0x14) is not 0x04 || datagram.Length < headerLength)
			{
				return datagram.Length;
			}

			return Math.Min(datagram.Length, headerLength + BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(headerLength - 2)));
		}

		return datagram.Length < PlaintextHeaderLength ? datagram.Length : Math.Min(datagram.Length, PlaintextHeaderLength + BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(PlaintextHeaderLength - 2)));
	}
}
