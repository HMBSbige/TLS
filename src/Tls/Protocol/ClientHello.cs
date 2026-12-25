namespace Tls.Protocol;

internal sealed class ClientHello
{
	public const int RandomLength = 32;

	//= 5246-7.4.1.2-4 7925-18-2 8996-5-3 9147-5.3-1 9325-3.1.3-1 9846-4.2.2-6 9846-E.5-8
	public ushort LegacyVersion { get; init; } = ProtocolVersion.Dtls12;

	public required byte[] Random { get; init; }

	public byte[] SessionId { get; init; } = [];

	//= 9147-5.1-3 9147-5.3-4
	public byte[] Cookie { get; set; } = [];

	/// <summary>Whether this is a TLS ClientHello, which has no cookie field (RFC 9846, Section 4.2.2).</summary>
	public bool IsStream { get; init; }

	public required List<ushort> CipherSuites { get; init; }

	//= 5246-7.4.1.2-6 5246-7.4.1.2-7 9325-3.3-1 9846-4.2.2-15
	public byte[] CompressionMethods { get; init; } = [0];

	public required List<Extension> Extensions { get; init; }

	/// <summary>The algorithm lists of a received ClientHello, whose extensions nothing changes: read at the first use, and kept for every later one.</summary>
	/// <exception cref="AlertException">decode_error: a list is malformed (<see cref="ClientHelloAlgorithms.Parse" />).</exception>
	public ClientHelloAlgorithms Algorithms => field ??= ClientHelloAlgorithms.Parse(this);

	//= 5246-7.4.1.2-11 5246-7.4.1.2-12 8701-3.2-1 8701-3.2-3 9846-4.2.2-18 9846-4.2.2-19 9846-4.5.1.1-2 9846-4.5.1.1-4 9846-9.3-5
	public static ClientHello Parse(ReadOnlySpan<byte> body, bool stream = false)
	{
		BufferReader reader = new(body);
		ClientHello hello = Read(ref reader, stream);
		reader.EnsureEmpty();
		return hello;
	}

	/// <summary>Reads a ClientHello that may be followed by other bytes, such as EncodedClientHelloInner padding (RFC 9849, Section 5.1).</summary>
	//= 5246-7.4.1.2-11 5246-7.4.1.2-12 8701-3.2-1 8701-3.2-3 9846-4.2.2-18 9846-4.2.2-19 9846-4.5.1.1-2 9846-4.5.1.1-4 9846-9.3-5
	public static ClientHello Parse(ReadOnlySpan<byte> data, out int length, bool stream = false)
	{
		BufferReader reader = new(data);
		ClientHello hello = Read(ref reader, stream);
		length = reader.Position;
		return hello;
	}

	private static ClientHello Read(ref BufferReader reader, bool stream)
	{
		ushort version = reader.ReadUInt16();
		byte[] random = reader.ReadBytes(RandomLength).ToArray();
		ReadOnlySpan<byte> sessionId = reader.ReadVector8();
		if (sessionId.Length > 32)
		{
			throw AlertException.Decode("Session ID too long.");
		}

		byte[] cookie = stream ? [] : reader.ReadVector8().ToArray();
		List<ushort> cipherSuites = ExtensionCodec.ReadUInt16Items<ushort>(reader.ReadVector16(), "Invalid cipher suite list.");
		byte[] compression = reader.ReadVector8().ToArray();
		if (compression.Length is 0)
		{
			throw AlertException.Decode("Empty compression method list.");
		}

		List<Extension> extensions = reader.IsEmpty ? [] : Extension.ParseList(reader.ReadVector16());
		foreach (Extension extension in extensions)
		{
			// These extensions carry no data (RFC 9846, Section 4.3.6; RFC 7627, Section 5.1; RFC 9853, Section 3); leftover data is a decode_error (RFC 9846, Section 4.3).
			if (extension.Data.Length is not 0 && extension.Type is (ushort)ExtensionType.PostHandshakeAuth or (ushort)ExtensionType.ExtendedMasterSecret or (ushort)ExtensionType.ReturnRoutabilityCheck)
			{
				throw AlertException.Decode($"Extension {extension.Type} must be empty.");
			}
		}

		return new ClientHello
		{
			LegacyVersion = version,
			Random = random,
			SessionId = sessionId.ToArray(),
			Cookie = cookie,
			CipherSuites = cipherSuites,
			CompressionMethods = compression,
			Extensions = extensions,
			IsStream = stream
		};
	}

	/// <summary>The length of what <see cref="Encode" /> writes, once every list fits its length prefix.</summary>
	public int EncodedLength => sizeof(ushort) + RandomLength + 1 + SessionId.Length + (IsStream ? 0 : 1 + Cookie.Length) + sizeof(ushort) + (sizeof(ushort) * CipherSuites.Count) + 1 + CompressionMethods.Length + sizeof(ushort) + Extension.GetListSize(Extensions);

	//= 9846-E.5-5
	public byte[] Encode()
	{
		BufferWriter writer = new(EncodedLength);
		writer.WriteUInt16(LegacyVersion);
		writer.WriteBytes(Random);
		writer.WriteVector8(SessionId);
		if (!IsStream)
		{
			writer.WriteVector8(Cookie);
		}

		ExtensionCodec.WriteUInt16List(writer, CipherSuites);
		writer.WriteVector8(CompressionMethods);
		Extension.WriteList(writer, Extensions);
		return writer.TakeBuffer();
	}

	public byte[]? FindExtension(ExtensionType type)
	{
		return Extension.Find(Extensions, type);
	}

	/// <summary>
	/// Finds the data of the <paramref name="type" /> extension in <paramref name="body" />, an already parsed ClientHello body, to read in place rather than as the copy <see cref="FindExtension" /> returns.
	/// Returns (-1, 0) when absent.
	/// <paramref name="stream" /> marks a TLS ClientHello, which has no cookie field.
	/// </summary>
	public static (int Offset, int Length) LocateExtension(ReadOnlySpan<byte> body, ExtensionType type, bool stream)
	{
		BufferReader reader = new(body);
		reader.ReadBytes(2 + RandomLength);
		reader.ReadVector8();
		if (!stream)
		{
			reader.ReadVector8();
		}

		reader.ReadVector16();
		reader.ReadVector8();
		return reader.IsEmpty ? (-1, 0) : Extension.Locate(ref reader, type);
	}
}
