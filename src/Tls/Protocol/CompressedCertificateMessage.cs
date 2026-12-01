namespace Tls.Protocol;

/// <summary>The CompressedCertificate message (RFC 8879, Section 4) and the algorithm list of the compress_certificate extension (Section 3).</summary>
internal readonly record struct CompressedCertificateMessage(ushort Algorithm, int UncompressedLength, ReadOnlyMemory<byte> CompressedCertificate)
{
	public byte[] Encode()
	{
		BufferWriter writer = new(8 + CompressedCertificate.Length);
		writer.WriteUInt16(Algorithm);
		writer.WriteUInt24((uint)UncompressedLength);
		writer.WriteVector24(CompressedCertificate.Span);
		return writer.ToArray();
	}

	//= 8879-4-7
	public static CompressedCertificateMessage Parse(byte[] body)
	{
		BufferReader reader = new(body);
		ushort algorithm = reader.ReadUInt16();
		int uncompressedLength = (int)reader.ReadUInt24();
		int compressedLength = reader.ReadVector24().Length;
		reader.EnsureEmpty();
		// opaque compressed_certificate_message<1..2^24-1>.
		if (compressedLength is 0)
		{
			throw AlertException.Decode("Empty compressed_certificate_message.");
		}

		return new CompressedCertificateMessage(algorithm, uncompressedLength, body.AsMemory(body.Length - compressedLength));
	}

	/// <summary>Writes CertificateCompressionAlgorithms: algorithms&lt;2..2^8-2&gt;.</summary>
	//= 8879-3-2
	public static byte[] WriteAlgorithms(IEnumerable<ushort> algorithms)
	{
		return ExtensionCodec.WriteUInt16List(algorithms, lengthSize: 1);
	}

	/// <summary>Reads CertificateCompressionAlgorithms; an empty or odd-length list is a decode_error.</summary>
	//= 8879-3-2
	public static List<ushort> ParseAlgorithms(ReadOnlySpan<byte> data)
	{
		return ExtensionCodec.ParseUInt16List(data, lengthSize: 1);
	}
}
