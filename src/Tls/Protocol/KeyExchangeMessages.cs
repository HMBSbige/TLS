namespace Tls.Protocol;

/// <summary>1.2 key exchange messages (RFC 8422, Sections 5.4 and 5.7; RFC 5489, Section 2; RFC 4279, Section 2).</summary>
internal static class KeyExchangeMessages
{
	private const byte NamedCurve = 3;

	/// <summary>Writes ServerECDHParams, which the server signs in ECDHE_ECDSA and ECDHE_RSA.</summary>
	public static byte[] EncodeServerParameters(ushort group, ReadOnlySpan<byte> publicKey)
	{
		BufferWriter writer = new(4 + publicKey.Length);
		writer.WriteUInt8(NamedCurve);
		writer.WriteUInt16(group);
		writer.WriteVector8(publicKey);
		return writer.ToArray();
	}

	public static byte[] EncodeEcdheServerKeyExchange(ReadOnlySpan<byte> parameters, SignedData signature)
	{
		BufferWriter writer = new(parameters.Length + 8 + signature.Signature.Length);
		writer.WriteBytes(parameters);
		signature.Write(writer);
		return writer.ToArray();
	}

	//= 5489-2-1
	public static byte[] EncodePskServerKeyExchange(ReadOnlySpan<byte> identityHint, ReadOnlySpan<byte> parameters)
	{
		BufferWriter writer = new(2 + identityHint.Length + parameters.Length);
		writer.WriteVector16(identityHint);
		writer.WriteBytes(parameters);
		return writer.ToArray();
	}

	/// <summary>Parses ServerKeyExchange; Parameters holds the encoded ServerECDHParams, which the signature of a certificate-authenticated suite covers.</summary>
	//= 8701-3.1-16
	public static (ushort Group, byte[] PublicKey, byte[] Parameters, SignedData? Signature, byte[] IdentityHint) ParseServerKeyExchange(ReadOnlySpan<byte> body, bool psk)
	{
		BufferReader reader = new(body);
		byte[] hint = psk ? reader.ReadVector16().ToArray() : [];
		int start = reader.Position;
		if (reader.ReadUInt8() is not NamedCurve)
		{
			throw AlertException.IllegalParameter("Only named curves are supported.");
		}

		ushort group = reader.ReadUInt16();
		byte[] publicKey = reader.ReadVector8().ToArray();
		if (publicKey.Length is 0)
		{
			throw AlertException.Decode("Empty ECDH public key.");
		}

		byte[] parameters = body.Slice(start, reader.Position - start).ToArray();
		SignedData? signature = psk ? null : SignedData.Read(ref reader);
		reader.EnsureEmpty();
		return (group, publicKey, parameters, signature, hint);
	}

	//= 4279-5.3-1
	public static byte[] EncodeClientKeyExchange(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> pskIdentity, bool psk)
	{
		BufferWriter writer = new(3 + pskIdentity.Length + publicKey.Length);
		if (psk)
		{
			writer.WriteVector16(pskIdentity);
		}

		writer.WriteVector8(publicKey);
		return writer.ToArray();
	}

	/// <summary>Encodes a plain PSK ServerKeyExchange or ClientKeyExchange, which carries only an identity hint or identity (RFC 4279, Section 2).</summary>
	//= 4279-5.3-1
	public static byte[] EncodePskIdentity(ReadOnlySpan<byte> identity)
	{
		return BufferWriter.EncodeVector(identity);
	}

	//= 4279-5.3-1
	public static byte[] ParsePskIdentity(ReadOnlySpan<byte> body)
	{
		return BufferReader.ParseVector(body).ToArray();
	}

	//= 4279-5.3-1
	public static (byte[] PublicKey, byte[] PskIdentity) ParseClientKeyExchange(ReadOnlySpan<byte> body, bool psk)
	{
		BufferReader reader = new(body);
		byte[] identity = psk ? reader.ReadVector16().ToArray() : [];
		byte[] publicKey = reader.ReadVector8().ToArray();
		reader.EnsureEmpty();
		if (publicKey.Length is 0)
		{
			throw AlertException.Decode("Empty ECDH public key.");
		}

		return (publicKey, identity);
	}
}
