using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>
/// Derives TLS_AES_128_GCM_SHA256 secrets independently from the PSK and the psk_ke handshake transcript (RFC 9846, Section 7.1).
/// </summary>
internal abstract class PskOnlySecrets(string labelPrefix)
{
	public static readonly byte[] Psk = "an external PSK of 32 bytes ...."u8.ToArray();

	public abstract List<(HandshakeType Type, byte[] Body)> ClientMessages { get; }

	public abstract List<(HandshakeType Type, byte[] Body)> ServerMessages { get; }

	/// <summary>The exporter_secret (RFC 9846, Section 7.1); known once the server sent its Finished.</summary>
	public byte[] ExporterSecret => DeriveSecret(MainSecret, "exp master", ServerFinishedTranscript);

	/// <summary>The client's handshake traffic secret; known once the server sent its ServerHello.</summary>
	protected byte[] ClientHandshakeSecret => DeriveSecret(HandshakeSecret, "c hs traffic", HelloTranscript);

	protected byte[] ServerHandshakeSecret => DeriveSecret(HandshakeSecret, "s hs traffic", HelloTranscript);

	/// <summary>The client's first application traffic secret; known once the server sent its Finished.</summary>
	protected byte[] ClientApplicationSecret => DeriveSecret(MainSecret, "c ap traffic", ServerFinishedTranscript);

	protected byte[] ServerApplicationSecret => DeriveSecret(MainSecret, "s ap traffic", ServerFinishedTranscript);

	// RFC 9846, Section 7.1, with no (EC)DHE: the zero IKM takes the place of the shared secret.
	private byte[] HandshakeSecret => HKDF.Extract(HashAlgorithmName.SHA256, new byte[32], DeriveSecret(HKDF.Extract(HashAlgorithmName.SHA256, Psk, new byte[32]), "derived", SHA256.HashData([])));

	private byte[] MainSecret => HKDF.Extract(HashAlgorithmName.SHA256, new byte[32], DeriveSecret(HandshakeSecret, "derived", SHA256.HashData([])));

	private byte[] HelloTranscript => TranscriptHash([ClientMessages[0], ServerMessages[0]]);

	/// <summary>The transcript hash up to the server's Finished: in psk_ke, ServerHello, EncryptedExtensions and Finished follow the ClientHello.</summary>
	private byte[] ServerFinishedTranscript => TranscriptHash([ClientMessages[0], .. ServerMessages.Take(3)]);

	/// <summary>HKDF-Expand-Label (RFC 9846, Section 7.1) with a label prefix: "tls13 ", or the "dtls13" of RFC 9147, Section 5.9.</summary>
	protected static byte[] ExpandLabel(string prefix, byte[] secret, string label, ReadOnlySpan<byte> context, int length)
	{
		byte[] fullLabel = Encoding.ASCII.GetBytes(prefix + label);
		byte[] info = [(byte)(length >> 8), (byte)length, (byte)fullLabel.Length, .. fullLabel, (byte)context.Length, .. context];
		return HKDF.Expand(HashAlgorithmName.SHA256, secret, length, info);
	}

	/// <summary>The nonce of a record: its 64-bit sequence number, left-padded to the IV length, XORed with the IV (RFC 9846, Section 5.3).</summary>
	public static byte[] Nonce(byte[] iv, ulong sequence)
	{
		byte[] nonce = (byte[])iv.Clone();
		for (int i = 0; i < 8; ++i)
		{
			nonce[nonce.Length - 1 - i] ^= (byte)(sequence >> (8 * i));
		}

		return nonce;
	}

	/// <summary>The type and content of a TLSInnerPlaintext, whose type is its last non-zero byte (RFC 9846, Section 5.4); null for zeros alone.</summary>
	public static (ContentType Type, byte[] Content)? SplitInnerPlaintext(byte[] inner)
	{
		int end = inner.Length;
		while (end > 0 && inner[end - 1] is 0)
		{
			--end;
		}

		return end is 0 ? null : ((ContentType)inner[end - 1], inner.AsSpan(0, end - 1).ToArray());
	}

	private byte[] DeriveSecret(byte[] secret, string label, byte[] transcriptHash)
	{
		return ExpandLabel(labelPrefix, secret, label, transcriptHash, 32);
	}

	/// <summary>The hash of handshake messages with 4-byte headers (RFC 9846, Section 4.1), as DTLS 1.3 hashes them too (RFC 9147, Section 5.2).</summary>
	private static byte[] TranscriptHash(IEnumerable<(HandshakeType Type, byte[] Body)> messages)
	{
		using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
		foreach ((HandshakeType type, byte[] body) in messages)
		{
			hash.AppendData([(byte)type, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length]);
			hash.AppendData(body);
		}

		return hash.GetHashAndReset();
	}
}

/// <summary>
/// A DTLS 1.3 client and server of psk_ke and TLS_AES_128_GCM_SHA256, whose traffic secrets a test computes independently, to read or forge records of either side.
/// </summary>
internal sealed class PskOnlyConnection : PskOnlySecrets, IDisposable
{
	private readonly DtlsConfiguration _clientContext;
	private readonly DtlsConfiguration _serverContext;

	public PskOnlyConnection(DtlsEngineOptions? clientOptions = null, DtlsEngineOptions? serverOptions = null, Action<DtlsClientOptions>? configureClient = null, Action<DtlsServerOptions>? configureServer = null)
		: base("dtls13")
	{
		DtlsClientOptions client = new()
		{
			EnabledProtocols = DtlsProtocols.Dtls13,
			PskIdentity = "psk-only"u8.ToArray(),
			PskKey = Psk,
			UsePskWithoutForwardSecrecy = true,
			CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256]
		};
		configureClient?.Invoke(client);
		_clientContext = DtlsConfiguration.CreateClient(client);
		DtlsServerOptions options = new()
		{
			EnabledProtocols = DtlsProtocols.Dtls13,
			PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(Psk),
			AllowPskWithoutForwardSecrecy = true,
			// A HelloRetryRequest would put a message_hash in the transcript; the client's empty key share needs none.
			CookieRequired = false,
			CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256]
		};
		configureServer?.Invoke(options);
		_serverContext = DtlsConfiguration.CreateServer(options);
		Client = new DtlsEngine(_clientContext, clientOptions);
		Server = new DtlsEngine(_serverContext, serverOptions);
		ClientMessages = HandshakeEdits.RecordMessages(Client);
		ServerMessages = HandshakeEdits.RecordMessages(Server);
	}

	public DtlsEngine Client { get; }

	public DtlsEngine Server { get; }

	public override List<(HandshakeType Type, byte[] Body)> ClientMessages { get; }

	public override List<(HandshakeType Type, byte[] Body)> ServerMessages { get; }

	/// <summary>The client's handshake traffic keys, epoch 2; known once the server sent its ServerHello.</summary>
	public TrafficKeys ClientHandshakeKeys => new(ClientHandshakeSecret, 2);

	public TrafficKeys ServerHandshakeKeys => new(ServerHandshakeSecret, 2);

	/// <summary>The client's first application traffic keys, epoch 3; known once the server sent its Finished.</summary>
	public TrafficKeys ClientApplicationKeys => new(ClientApplicationSecret, 3);

	public TrafficKeys ServerApplicationKeys => new(ServerApplicationSecret, 3);

	/// <summary>Runs the handshake to its end, ACKs included when <paramref name="time" /> is given.</summary>
	public SessionPump Handshake(ManualTimeProvider? time = null)
	{
		SessionPump pump = new(Client, Server) { Time = time };
		pump.Handshake();
		return pump;
	}

	/// <summary>HKDF-Expand-Label with the "dtls13" prefix of RFC 9147, Section 5.9.</summary>
	public static byte[] ExpandLabel(byte[] secret, string label, ReadOnlySpan<byte> context, int length)
	{
		return ExpandLabel("dtls13", secret, label, context, length);
	}

	public void Dispose()
	{
		Client.Dispose();
		Server.Dispose();
		_clientContext.Dispose();
		_serverContext.Dispose();
	}
}

/// <summary>The AES-128-GCM keys of one DTLS 1.3 epoch, derived and applied as RFC 9147, Sections 4 and 4.2.3 define them.</summary>
internal sealed class TrafficKeys(byte[] secret, ulong epoch)
{
	private readonly byte[] _key = PskOnlyConnection.ExpandLabel(secret, "key", [], 16);
	private readonly byte[] _iv = PskOnlyConnection.ExpandLabel(secret, "iv", [], 12);
	private readonly byte[] _snKey = PskOnlyConnection.ExpandLabel(secret, "sn", [], 16);

	public ulong Epoch { get; } = epoch;

	/// <summary>The keys of the next epoch, after a KeyUpdate (RFC 9846, Section 7.2).</summary>
	public TrafficKeys Next()
	{
		return new TrafficKeys(PskOnlyConnection.ExpandLabel(secret, "traffic upd", [], 32), Epoch + 1);
	}

	/// <summary>Protects one record with a unified header (RFC 9147, Section 4).</summary>
	/// <remarks>
	/// <paramref name="withLength" /> sets the L bit and writes the length field; without it the record runs to the end of its datagram.
	/// <paramref name="connectionId" />, which may be empty, sets the C bit and is written in the header; null leaves the C bit clear.
	/// <paramref name="shortSequence" /> clears the S bit and writes the low 8 bits of the sequence number, rather than the low 16.
	/// </remarks>
	public byte[] Seal(ContentType type, ReadOnlySpan<byte> content, ulong sequence, bool withLength = true, byte[]? connectionId = null, bool shortSequence = false)
	{
		byte[] inner = [.. content, (byte)type];
		int cid = connectionId?.Length ?? 0;
		int sequenceLength = shortSequence ? 1 : 2;
		byte[] header = new byte[1 + cid + sequenceLength + (withLength ? 2 : 0)];
		// 001 C S L, then the low epoch bits.
		header[0] = (byte)(0x20 | (connectionId is null ? 0 : 0x10) | (shortSequence ? 0 : 0x08) | (withLength ? 0x04 : 0) | (int)(Epoch & 3));
		connectionId?.CopyTo(header, 1);
		if (shortSequence)
		{
			header[1 + cid] = (byte)sequence;
		}
		else
		{
			BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(1 + cid), (ushort)sequence);
		}

		if (withLength)
		{
			BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(1 + cid + sequenceLength), (ushort)(inner.Length + 16));
		}

		byte[] ciphertext = new byte[inner.Length + 16];
		using (AesGcm aes = new(_key, 16))
		{
			aes.Encrypt(PskOnlySecrets.Nonce(_iv, sequence), inner, ciphertext.AsSpan(0, inner.Length), ciphertext.AsSpan(inner.Length), header);
		}

		byte[] mask = Mask(ciphertext);
		for (int i = 0; i < sequenceLength; ++i)
		{
			header[1 + cid + i] ^= mask[i];
		}

		return [.. header, .. ciphertext];
	}

	/// <summary>
	/// Deprotects the record that starts <paramref name="datagram" />; null when it is another epoch's or does not open.
	/// <paramref name="sequenceHigh" /> supplies the bits above the 8 or 16 sequence number bits carried in the header.
	/// </summary>
	public OpenedRecord? TryOpen(ReadOnlySpan<byte> datagram, int connectionIdLength = 0, ulong sequenceHigh = 0)
	{
		byte first = datagram[0];
		if ((first & 0xE0) is not 0x20 || (ulong)(first & 3) != (Epoch & 3))
		{
			return null;
		}

		int cid = (first & 0x10) is not 0 ? connectionIdLength : 0;
		int sequenceLength = (first & 0x08) is not 0 ? 2 : 1;
		bool hasLength = (first & 0x04) is not 0;
		int headerLength = 1 + cid + sequenceLength + (hasLength ? 2 : 0);
		int length = hasLength ? BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(1 + cid + sequenceLength)) : datagram.Length - headerLength;
		byte[] header = datagram.Slice(0, headerLength).ToArray();
		byte[] ciphertext = datagram.Slice(headerLength, length).ToArray();
		byte[] mask = Mask(ciphertext);
		ulong sequence = 0;
		for (int i = 0; i < sequenceLength; ++i)
		{
			header[1 + cid + i] ^= mask[i];
			sequence = sequence << 8 | header[1 + cid + i];
		}

		sequence |= sequenceHigh;
		byte[] inner = new byte[ciphertext.Length - 16];
		try
		{
			using AesGcm aes = new(_key, 16);
			aes.Decrypt(PskOnlySecrets.Nonce(_iv, sequence), ciphertext.AsSpan(0, inner.Length), ciphertext.AsSpan(inner.Length), inner, header);
		}
		catch (AuthenticationTagMismatchException)
		{
			return null;
		}

		return PskOnlySecrets.SplitInnerPlaintext(inner) is var (type, content) ? new OpenedRecord(type, content, sequence, headerLength + length) : null;
	}

	/// <summary>The record numbers listed in an ACK (RFC 9147, Section 7).</summary>
	public static List<(ulong Epoch, ulong Sequence)> ParseAck(byte[] content)
	{
		List<(ulong, ulong)> numbers = [];
		for (int offset = 2; offset + 16 <= content.Length; offset += 16)
		{
			numbers.Add((BinaryPrimitives.ReadUInt64BigEndian(content.AsSpan(offset)), BinaryPrimitives.ReadUInt64BigEndian(content.AsSpan(offset + 8))));
		}

		return numbers;
	}

	public static byte[] Ack(params (ulong Epoch, ulong Sequence)[] numbers)
	{
		byte[] content = new byte[2 + 16 * numbers.Length];
		BinaryPrimitives.WriteUInt16BigEndian(content, (ushort)(16 * numbers.Length));
		for (int i = 0; i < numbers.Length; ++i)
		{
			BinaryPrimitives.WriteUInt64BigEndian(content.AsSpan(2 + 16 * i), numbers[i].Epoch);
			BinaryPrimitives.WriteUInt64BigEndian(content.AsSpan(10 + 16 * i), numbers[i].Sequence);
		}

		return content;
	}

	/// <summary>The handshake fragments in a handshake record's content, each with its 12-byte header.</summary>
	public static List<byte[]> Fragments(byte[] content)
	{
		List<byte[]> fragments = [];
		for (int offset = 0; offset + 12 <= content.Length;)
		{
			int length = 12 + (content[offset + 9] << 16 | content[offset + 10] << 8 | content[offset + 11]);
			fragments.Add(content.AsSpan(offset, length).ToArray());
			offset += length;
		}

		return fragments;
	}

	/// <summary>Opens each record of these keys' epoch in datagrams, skipping those that do not open.</summary>
	public List<OpenedRecord> OpenAll(IEnumerable<byte[]> datagrams, int connectionIdLength = 0)
	{
		List<OpenedRecord> opened = [];
		foreach (byte[] datagram in datagrams)
		{
			foreach (WireRecord record in WireRecord.Split(datagram, connectionIdLength))
			{
				if (record.IsUnified && TryOpen(record.Bytes, connectionIdLength) is { } open)
				{
					opened.Add(open);
				}
			}
		}

		return opened;
	}

	// RFC 9147, Section 4.2.3: Mask = AES-ECB(sn_key, Ciphertext[0..15]).
	private byte[] Mask(byte[] ciphertext)
	{
		using Aes aes = Aes.Create();
		aes.Key = _snKey;
		return aes.EncryptEcb(ciphertext.AsSpan(0, 16), PaddingMode.None);
	}
}

/// <summary>A deprotected DTLS 1.3 record, with its full sequence number and the bytes it took in its datagram.</summary>
internal sealed record OpenedRecord(ContentType Type, byte[] Content, ulong Sequence, int Length);

/// <summary>A record as it went over the wire, framed from the headers of RFC 9147, Section 4 alone.</summary>
internal sealed record WireRecord(bool IsUnified, byte FirstByte, ushort Version, ulong Epoch, ulong Sequence, byte[] Payload, byte[] Bytes)
{
	/// <summary>The records of a datagram: DTLSPlaintext and DTLS 1.2 records by their 13-byte header, DTLSCiphertext by its unified header.</summary>
	public static List<WireRecord> Split(byte[] datagram, int connectionIdLength = 0)
	{
		List<WireRecord> records = [];
		int offset = 0;
		while (offset < datagram.Length)
		{
			ReadOnlySpan<byte> rest = datagram.AsSpan(offset);
			byte first = rest[0];
			int length;
			if ((first & 0xE0) is 0x20)
			{
				int cid = (first & 0x10) is not 0 ? connectionIdLength : 0;
				int sequenceLength = (first & 0x08) is not 0 ? 2 : 1;
				bool hasLength = (first & 0x04) is not 0;
				int headerLength = 1 + cid + sequenceLength + (hasLength ? 2 : 0);
				length = headerLength + (hasLength ? BinaryPrimitives.ReadUInt16BigEndian(rest.Slice(1 + cid + sequenceLength)) : rest.Length - headerLength);
				records.Add(new WireRecord(true, first, 0, (ulong)(first & 3), 0, rest.Slice(headerLength, length - headerLength).ToArray(), rest.Slice(0, length).ToArray()));
			}
			else
			{
				int headerLength = 13 + (first is 25 ? connectionIdLength : 0);
				length = headerLength + BinaryPrimitives.ReadUInt16BigEndian(rest.Slice(headerLength - 2));
				ulong recordNumber = BinaryPrimitives.ReadUInt64BigEndian(rest.Slice(3));
				records.Add(new WireRecord(false, first, BinaryPrimitives.ReadUInt16BigEndian(rest.Slice(1)), recordNumber >> 48, recordNumber & 0xFFFF_FFFF_FFFF, rest.Slice(headerLength, length - headerLength).ToArray(), rest.Slice(0, length).ToArray()));
			}

			offset += length;
		}

		return records;
	}
}
