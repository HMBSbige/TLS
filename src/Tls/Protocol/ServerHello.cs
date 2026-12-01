//= 9846-E.5-8
namespace Tls.Protocol;

/// <summary>A ServerHello, which in 1.3 may be a HelloRetryRequest.</summary>
internal sealed class ServerHello
{
	/// <summary>SHA-256 of "HelloRetryRequest" (RFC 9846, Section 4.2.3).</summary>
	public static ReadOnlySpan<byte> HelloRetryRequestRandom =>
	[
		0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
		0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
	];

	/// <summary>The last eight bytes of a 1.3 server's random when it negotiates 1.2 (RFC 9846, Section 4.2.3).</summary>
	//= 9147-5.3-C2 9846-4.2.3-14
	public static ReadOnlySpan<byte> DowngradeSentinel12 => [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];

	/// <summary>Whether the random ends in either downgrade sentinel: for 1.2, or for older versions (RFC 9846, Section 4.2.3).</summary>
	//= 9147-5.3-C2 9846-4.2.3-16
	public bool HasDowngradeSentinel => Random.AsSpan(24, 7).SequenceEqual(DowngradeSentinel12.Slice(0, 7)) && Random[31] is 0 or 1;

	//= 6347-4.2.1-8 8996-5-4 9147-5.4-C1 9846-4.2.3-1 9846-4.3.1-11 9846-4.3.1-14
	public ushort LegacyVersion { get; init; } = ProtocolVersion.Dtls12;

	public required byte[] Random { get; init; }

	//= 5077-3.4-1 9147-5-1
	public byte[] SessionId { get; init; } = [];

	public ushort CipherSuite { get; init; }

	//= 9846-4.2.3-8
	public byte CompressionMethod { get; init; }

	public required List<Extension> Extensions { get; init; }

	//= 9846-4.2.3-12
	public bool IsHelloRetryRequest => Random.AsSpan().SequenceEqual(HelloRetryRequestRandom);

	public static ServerHello Parse(ReadOnlySpan<byte> body)
	{
		BufferReader reader = new(body);
		ushort version = reader.ReadUInt16();
		byte[] random = reader.ReadBytes(ClientHello.RandomLength).ToArray();
		ReadOnlySpan<byte> sessionId = reader.ReadVector8();
		if (sessionId.Length > 32)
		{
			throw AlertException.Decode("Session ID too long.");
		}

		ushort suite = reader.ReadUInt16();
		byte compression = reader.ReadUInt8();
		List<Extension> extensions = reader.IsEmpty ? [] : Extension.ParseList(reader.ReadVector16());
		reader.EnsureEmpty();
		return new ServerHello
		{
			LegacyVersion = version,
			Random = random,
			SessionId = sessionId.ToArray(),
			CipherSuite = suite,
			CompressionMethod = compression,
			Extensions = extensions
		};
	}

	public byte[] Encode()
	{
		BufferWriter writer = new(256);
		writer.WriteUInt16(LegacyVersion);
		writer.WriteBytes(Random);
		writer.WriteVector8(SessionId);
		writer.WriteUInt16(CipherSuite);
		writer.WriteUInt8(CompressionMethod);
		Extension.WriteList(writer, Extensions);
		return writer.ToArray();
	}

	public byte[]? FindExtension(ExtensionType type)
	{
		return Extension.Find(Extensions, type);
	}
}
