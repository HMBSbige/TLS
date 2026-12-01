namespace Tls.Protocol;

/// <summary>ECHClientHelloType (RFC 9849, Section 5).</summary>
internal enum EchClientHelloType : byte
{
	Outer = 0,
	Inner = 1
}

/// <summary>The inner or outer encrypted_client_hello extension in a ClientHello (RFC 9849, Section 5).</summary>
/// <remarks>
/// <paramref name="Enc" /> is the HPKE encapsulated key, empty in a ClientHelloOuter that answers a HelloRetryRequest.
/// <paramref name="Payload" /> is the sealed EncodedClientHelloInner.
/// </remarks>
internal sealed record EchClientHello(EchClientHelloType Type, EchCipherSuite CipherSuite, byte ConfigId, byte[] Enc, byte[] Payload)
{
	/// <summary>The length of the ECH acceptance confirmation in ServerHello.random or a HelloRetryRequest (RFC 9849, Sections 7.2 and 7.2.1).</summary>
	public const int ConfirmationLength = 8;

	//= 9849-5-1
	public static byte[] InnerExtension => [(byte)EchClientHelloType.Inner];

	/// <summary>The size of the outer variant ahead of the payload bytes.</summary>
	public static int GetOuterHeaderSize(int encLength)
	{
		return 1 + 4 + 1 + 2 + encLength + 2;
	}

	/// <exception cref="AlertException">decode_error for a malformed extension (RFC 9846, Section 4.3); illegal_parameter for an unknown type (RFC 9849, Section 7).</exception>
	//= 9849-7-1
	public static EchClientHello Parse(ReadOnlySpan<byte> data)
	{
		BufferReader reader = new(data);
		byte type = reader.ReadUInt8();
		switch ((EchClientHelloType)type)
		{
			case EchClientHelloType.Inner:
				reader.EnsureEmpty();
				return new EchClientHello(EchClientHelloType.Inner, default, 0, [], []);
			case EchClientHelloType.Outer:
				EchCipherSuite suite = new(reader.ReadUInt16(), reader.ReadUInt16());
				byte configId = reader.ReadUInt8();
				byte[] enc = reader.ReadVector16().ToArray();
				// opaque payload<1..2^16-1>.
				byte[] payload = reader.ReadVector16().ToArray();
				reader.EnsureEmpty();
				return payload.Length is 0 ? throw AlertException.Decode("Empty encrypted_client_hello payload.") : new EchClientHello(EchClientHelloType.Outer, suite, configId, enc, payload);
			default:
				throw AlertException.IllegalParameter($"Unknown ECHClientHelloType {type}.");
		}
	}

	public static byte[] EncodeOuter(EchCipherSuite suite, byte configId, ReadOnlySpan<byte> enc, ReadOnlySpan<byte> payload)
	{
		BufferWriter writer = new(GetOuterHeaderSize(enc.Length) + payload.Length);
		writer.WriteUInt8((byte)EchClientHelloType.Outer);
		writer.WriteUInt16(suite.Kdf);
		writer.WriteUInt16(suite.Aead);
		writer.WriteUInt8(configId);
		writer.WriteVector16(enc);
		writer.WriteVector16(payload);
		return writer.ToArray();
	}

	/// <summary>Encodes ech_outer_extensions: ExtensionType OuterExtensions&lt;2..254&gt; (RFC 9849, Section 5.1).</summary>
	public static byte[] EncodeOuterExtensions(IReadOnlyList<ushort> types)
	{
		return ExtensionCodec.WriteUInt16List(types, lengthSize: 1);
	}

	/// <exception cref="AlertException">decode_error: the list is empty or does not decode.</exception>
	//= 9849-5.1-7
	public static List<ushort> ParseOuterExtensions(ReadOnlySpan<byte> data)
	{
		return ExtensionCodec.ParseUInt16List(data, lengthSize: 1);
	}

	/// <summary>Reads the retry_configs ECHConfigList of a server that rejected ECH (RFC 9849, Section 5).</summary>
	/// <returns>The list as sent if it holds a supported version; otherwise empty, which securely disables ECH (RFC 9849, Section 6.1.6).</returns>
	/// <exception cref="AlertException">decode_error: the list does not decode (RFC 9849, Sections 6.1.6 and 6.2.1).</exception>
	//= 9849-6.1.6-4 9849-6.1.6-8
	public static byte[] ParseRetryConfigs(byte[] data)
	{
		return EchConfig.ParseList(data, out _).Count is not 0 ? data : [];
	}
}
