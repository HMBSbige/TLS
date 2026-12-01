namespace Tls.Protocol;

/// <summary>A signature scheme followed by a signature, as in CertificateVerify and the 1.2 ServerKeyExchange.</summary>
internal readonly record struct SignedData(ushort Scheme, byte[] Signature)
{
	public void Write(BufferWriter writer)
	{
		writer.WriteUInt16(Scheme);
		writer.WriteVector16(Signature);
	}

	public byte[] Encode()
	{
		BufferWriter writer = new(4 + Signature.Length);
		Write(writer);
		return writer.ToArray();
	}

	public static SignedData Read(ref BufferReader reader)
	{
		ushort scheme = reader.ReadUInt16();
		byte[] signature = reader.ReadVector16().ToArray();
		return new SignedData(scheme, signature);
	}

	public static SignedData Parse(ReadOnlySpan<byte> body)
	{
		BufferReader reader = new(body);
		SignedData value = Read(ref reader);
		reader.EnsureEmpty();
		return value;
	}
}
