using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// A plain PSK handshake supplies a known premaster secret (RFC 4279, Section 2) and a wire transcript (RFC 5246, Section 7.4.9 and RFC 6347, Section 4.2.6).
/// The oracle recomputes Finished and record keys using the PRF and key block (RFC 5246, Sections 5 and 6.3), extended master secret (RFC 7627, Section 4) and suite-specific nonces (RFCs 5288, 6655 and 7905).
/// </summary>
public class Rfc5246KeyDerivationTests : DtlsTestBase
{
	/// <summary>An identity longer than the datagrams of DTLS, so that the ClientKeyExchange goes in fragments (RFC 6347, Section 4.2.3).</summary>
	private static readonly byte[] LongIdentity = [.. Enumerable.Range(0, 1500).Select(static i => (byte)i)];

	[Test]
	[Covers("5246-7.4.9-2")]
	[Covers("5246-7.4.9-5")]
	[Covers("6347-4.2.6-1")]
	[MatrixDataSource]
	public async Task Finished_CarriesTheFirst12BytesOfThePrfOfTheSuiteOverTheTranscriptHash(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix(TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384, TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM,
			TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM_8, TlsCipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256)] TlsCipherSuite suite)
	{
		SkipWithoutPlatformCcm(suite);
		using ProtocolPeers peers = Connect(protocol, suite);
		Oracle12 oracle = new(protocol, suite, PskKey, peers.ClientSent, peers.ServerSent);
		Message clientFinished = oracle.OpenFinished(fromClient: true);
		Message serverFinished = oracle.OpenFinished(fromClient: false);
		List<Message> transcript = oracle.TranscriptBeforeClientFinished;
		byte[] expectedClient = oracle.Prf("client finished", oracle.Hash(transcript), 12);
		byte[] expectedServer = oracle.Prf("server finished", oracle.Hash([.. transcript, clientFinished, .. oracle.ServerMessagesAfterClientFinished]), 12);

		// 5246-7.4.9-2: verify_data = PRF(master_secret, finished_label, Hash(handshake_messages)), where "For the PRF defined in Section 5, the Hash MUST be the Hash used as the basis for the PRF": SHA-384 for the SHA-384 suite, SHA-256 for the others.
		// 5246-7.4.9-5: its length "MUST be at least 12 bytes", 12 for these suites.
		// 6347-4.2.6-1: in DTLS "the Finished MAC MUST be computed as if each handshake message had been sent as a single fragment", the ClientKeyExchange too, which went in two fragments; the transcript starts at the ClientHello with the cookie (6347-4.2.6-2).
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(protocol.IsStream || oracle.ClientKeyExchangeFragments > 1).IsTrue();
		await Assert.That(clientFinished.Type).IsEqualTo(HandshakeType.Finished);
		await Assert.That(serverFinished.Type).IsEqualTo(HandshakeType.Finished);
		await Assert.That(Convert.ToHexString(clientFinished.Body)).IsEqualTo(Convert.ToHexString(expectedClient));
		await Assert.That(Convert.ToHexString(serverFinished.Body)).IsEqualTo(Convert.ToHexString(expectedServer));
	}

	[Test]
	[Covers("5246-6.2.3.3-2")]
	[MatrixDataSource]
	public async Task ProtectedRecords_TakeTheImplicitPartOfTheNonceFromTheKeyBlock(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix(TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384, TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM,
			TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM_8, TlsCipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256)] TlsCipherSuite suite)
	{
		SkipWithoutPlatformCcm(suite);
		using ProtocolPeers peers = Connect(protocol, suite);
		Oracle12 oracle = new(protocol, suite, PskKey, peers.ClientSent, peers.ServerSent);
		Record fromClient = oracle.ReadRecords(fromClient: true, [peers.Write(peers.Client, "from the client"u8)]).Single();
		Record fromServer = oracle.ReadRecords(fromClient: false, [peers.Write(peers.Server, "from the server"u8)]).Single();

		// 5246-6.2.3.3-2: "the implicit part SHOULD be derived from key_block as client_write_iv and server_write_iv": the records open under the keys and IVs that the key block gives each side (RFC 5246, Section 6.3), the four bytes of salt before the eight explicit bytes of each record for AES-GCM and AES-CCM (RFC 5288, Section 3; RFC 6655, Section 3), and the twelve bytes of nonce for ChaCha20-Poly1305 (RFC 7905, Section 2).
		await Assert.That(oracle.FixedIvLength).IsEqualTo(suite is TlsCipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256 ? 12 : 4);
		await Assert.That(Encoding.ASCII.GetString(oracle.Open(fromClient: true, fromClient))).IsEqualTo("from the client");
		await Assert.That(Encoding.ASCII.GetString(oracle.Open(fromClient: false, fromServer))).IsEqualTo("from the server");
	}

	/// <summary>The oracle opens records with the platform's AES-CCM, which macOS lacks.</summary>
	private static void SkipWithoutPlatformCcm(TlsCipherSuite suite)
	{
		if (suite is TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM or TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM_8 && !AesCcm.IsSupported)
		{
			Skip.Test("AES-CCM is not supported by the platform, which the test needs as a reference.");
		}
	}

	/// <summary>Completes a full handshake with a plain PSK suite and <see cref="LongIdentity" />.</summary>
	private static ProtocolPeers Connect(TestProtocol protocol, TlsCipherSuite suite)
	{
		DtlsClientOptions clientOptions = PskClientOptions(protocol, suite);
		clientOptions.PskIdentity = LongIdentity;
		DtlsServerOptions serverOptions = PskServerOptions(suite);
		serverOptions.PskKeyResolver = static (identity, _) => ValueTask.FromResult(identity.Span.SequenceEqual(LongIdentity) ? new ReadOnlyMemory<byte>?(PskKey) : null);
		ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		try
		{
			peers.Handshake();
			return peers;
		}
		catch
		{
			peers.Dispose();
			throw;
		}
	}

	/// <summary>An unprotected handshake message, or the plaintext of a protected one, as its transcript takes it.</summary>
	private sealed record Message(HandshakeType Type, ushort Sequence, byte[] Body);

	/// <summary>A record of one side: its content type, its sequence number as the additional data and the nonce take it (with the epoch in DTLS), and its payload.</summary>
	private sealed record Record(ContentType Type, ushort Version, ulong Sequence, bool IsProtected, byte[] Payload);

	/// <summary>The secrets and keys of a full 1.2 handshake of a plain PSK suite, recomputed from what each side sent.</summary>
	private sealed class Oracle12
	{
		private readonly TestProtocol _protocol;
		private readonly HashAlgorithmName _hash;
		private readonly AeadKind _aead;
		private readonly List<Record> _clientRecords;
		private readonly List<Record> _serverRecords;
		private readonly byte[] _clientKey;
		private readonly byte[] _serverKey;
		private readonly byte[] _clientIv;
		private readonly byte[] _serverIv;

		public Oracle12(TestProtocol protocol, TlsCipherSuite suite, byte[] psk, List<byte[]> clientSent, List<byte[]> serverSent)
		{
			_protocol = protocol;
			_hash = suite is TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
			_aead = suite switch
			{
				TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256 or TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384 => AeadKind.Gcm,
				TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM => AeadKind.Ccm,
				TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM_8 => AeadKind.Ccm8,
				_ => AeadKind.ChaCha20Poly1305
			};
			int keyLength = suite is TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256 or TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM ? 16 : 32;
			FixedIvLength = _aead is AeadKind.ChaCha20Poly1305 ? 12 : 4;
			_clientRecords = ReadRecords(fromClient: true, clientSent);
			_serverRecords = ReadRecords(fromClient: false, serverSent);
			(List<Message> client, ClientKeyExchangeFragments) = Messages(_clientRecords);
			(List<Message> server, _) = Messages(_serverRecords);

			// The transcript starts at the ClientHello that the server answered with its ServerHello, in DTLS the one with the cookie (RFC 6347, Section 4.2.1), and takes the server's first flight and the client's ClientKeyExchange; a NewSessionTicket comes after the client's Finished.
			Message clientHello = client.FindLast(static message => message.Type is HandshakeType.ClientHello) ?? throw new InvalidOperationException("No ClientHello.");
			List<Message> serverFlight = [.. server.Where(static message => message.Type is HandshakeType.ServerHello or HandshakeType.ServerKeyExchange or HandshakeType.ServerHelloDone)];
			TranscriptBeforeClientFinished = [clientHello, .. serverFlight, client.Single(static message => message.Type is HandshakeType.ClientKeyExchange)];
			ServerMessagesAfterClientFinished = [.. server.Where(static message => message.Type is HandshakeType.NewSessionTicket)];

			// RFC 4279, Section 2: other_secret is as many zero bytes as the PSK has; RFC 7627, Section 4: the extended master secret; RFC 5246, Section 6.3: client_write_key, server_write_key, client_write_IV, server_write_IV.
			byte[] premaster = [(byte)(psk.Length >> 8), (byte)psk.Length, .. new byte[psk.Length], (byte)(psk.Length >> 8), (byte)psk.Length, .. psk];
			MasterSecret = Tls12KeyDerivation.Prf(_hash, premaster, "extended master secret"u8, Hash(TranscriptBeforeClientFinished), 48);
			byte[] keyBlock = Tls12KeyDerivation.Prf(_hash, MasterSecret, "key expansion"u8, [.. serverFlight[0].Body.AsSpan(2, 32), .. clientHello.Body.AsSpan(2, 32)], 2 * (keyLength + FixedIvLength));
			_clientKey = keyBlock[..keyLength];
			_serverKey = keyBlock[keyLength..(2 * keyLength)];
			_clientIv = keyBlock[(2 * keyLength)..(2 * keyLength + FixedIvLength)];
			_serverIv = keyBlock[(2 * keyLength + FixedIvLength)..];
		}

		public byte[] MasterSecret { get; }

		public int FixedIvLength { get; }

		public int ClientKeyExchangeFragments { get; }

		/// <summary>The messages that the client's Finished covers (RFC 5246, Section 7.4.9).</summary>
		public List<Message> TranscriptBeforeClientFinished { get; }

		/// <summary>The unprotected messages of the server after the client's Finished, before its own: its NewSessionTicket (RFC 5077, Section 3.3).</summary>
		public List<Message> ServerMessagesAfterClientFinished { get; }

		/// <summary>PRF(master_secret, label, seed)[length] of the suite (RFC 5246, Section 5).</summary>
		public byte[] Prf(string label, byte[] seed, int length)
		{
			return Tls12KeyDerivation.Prf(_hash, MasterSecret, Encoding.ASCII.GetBytes(label), seed, length);
		}

		/// <summary>The hash of the suite's PRF over handshake messages, each with its header: four bytes in TLS (RFC 5246, Section 7.4), and in DTLS twelve, as one fragment (RFC 6347, Section 4.2.6).</summary>
		public byte[] Hash(IEnumerable<Message> messages)
		{
			using IncrementalHash hash = IncrementalHash.CreateHash(_hash);
			foreach (Message message in messages)
			{
				hash.AppendData(Header(message));
				hash.AppendData(message.Body);
			}

			return hash.GetHashAndReset();
		}

		/// <summary>The Finished of a side: the plaintext of its first protected record, which follows its ChangeCipherSpec.</summary>
		public Message OpenFinished(bool fromClient)
		{
			byte[] plaintext = Open(fromClient, (fromClient ? _clientRecords : _serverRecords).First(static record => record.IsProtected));
			int headerLength = _protocol.IsStream ? 4 : 12;
			int length = ReadUInt24(plaintext.AsSpan(1));
			if (plaintext.Length != headerLength + length || (!_protocol.IsStream && (ReadUInt24(plaintext.AsSpan(6)) is not 0 || ReadUInt24(plaintext.AsSpan(9)) != length)))
			{
				throw new InvalidOperationException("Not one whole handshake message.");
			}

			return new Message((HandshakeType)plaintext[0], _protocol.IsStream ? (ushort)0 : BinaryPrimitives.ReadUInt16BigEndian(plaintext.AsSpan(4)), plaintext[headerLength..]);
		}

		/// <summary>Opens a protected record of a side under the key and the IV that the key block gives it.</summary>
		public byte[] Open(bool fromClient, Record record)
		{
			byte[] key = fromClient ? _clientKey : _serverKey;
			byte[] iv = fromClient ? _clientIv : _serverIv;
			int explicitLength = _aead is AeadKind.ChaCha20Poly1305 ? 0 : 8;
			int tagLength = _aead is AeadKind.Ccm8 ? 8 : 16;
			byte[] nonce = new byte[12];
			if (_aead is AeadKind.ChaCha20Poly1305)
			{
				// RFC 7905, Section 2: the IV XOR the sequence number, padded on the left with zeros.
				iv.CopyTo(nonce, 0);
				for (int i = 0; i < 8; ++i)
				{
					nonce[^(i + 1)] ^= (byte)(record.Sequence >> (8 * i));
				}
			}
			else
			{
				// RFC 5288, Section 3; RFC 6655, Section 3: the salt of the key block, then the explicit nonce of the record.
				iv.CopyTo(nonce, 0);
				record.Payload.AsSpan(0, 8).CopyTo(nonce.AsSpan(4));
			}

			byte[] plaintext = new byte[record.Payload.Length - explicitLength - tagLength];
			// RFC 5246, Section 6.2.3.3: seq_num + TLSCompressed.type + TLSCompressed.version + TLSCompressed.length; the seq_num of DTLS has the epoch.
			byte[] associatedData = new byte[13];
			BinaryPrimitives.WriteUInt64BigEndian(associatedData, record.Sequence);
			associatedData[8] = (byte)record.Type;
			BinaryPrimitives.WriteUInt16BigEndian(associatedData.AsSpan(9), record.Version);
			BinaryPrimitives.WriteUInt16BigEndian(associatedData.AsSpan(11), (ushort)plaintext.Length);
			ReadOnlySpan<byte> ciphertext = record.Payload.AsSpan(explicitLength, plaintext.Length);
			ReadOnlySpan<byte> tag = record.Payload.AsSpan(explicitLength + plaintext.Length);
			switch (_aead)
			{
				case AeadKind.Gcm:
					using (AesGcm gcm = new(key, 16))
					{
						gcm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
					}

					break;
				case AeadKind.Ccm or AeadKind.Ccm8:
					using (AesCcm ccm = new(key))
					{
						ccm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
					}

					break;
				default:
					using (ChaCha20Poly1305 chacha = new(key))
					{
						chacha.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
					}

					break;
			}

			return plaintext;
		}

		/// <summary>
		/// The records of what a side sent: in DTLS those of each datagram, numbered by their epoch and sequence number; in TLS the records of the bytes, numbered implicitly from 0 after the ChangeCipherSpec of the side, which protects those after it (RFC 5246, Sections 6.1 and 7.1).
		/// </summary>
		/// <remarks>
		/// <paramref name="sent" /> is what the client sent when <paramref name="fromClient" />, else what the server sent.
		/// After the handshake, it holds records that follow those of <see cref="Oracle12" />, which take the numbers after them.
		/// </remarks>
		public List<Record> ReadRecords(bool fromClient, IEnumerable<byte[]> sent)
		{
			List<Record> records = [];
			if (_protocol.IsStream)
			{
				// The protected records of the handshake come first, so later ones go on from their numbers.
				List<Record>? earlier = fromClient ? _clientRecords : _serverRecords;
				ulong sequence = (ulong)(earlier?.Count(static record => record.IsProtected) ?? 0);
				bool protect = earlier is not null;
				foreach (TlsRecord record in TlsRecords(sent))
				{
					records.Add(new Record(record.Type, record.Version, protect ? sequence++ : 0, protect, record.Payload));
					protect |= record.Type is ContentType.ChangeCipherSpec;
				}

				return records;
			}

			foreach (byte[] datagram in sent)
			{
				for (int offset = 0; offset + 13 <= datagram.Length;)
				{
					ulong recordNumber = BinaryPrimitives.ReadUInt64BigEndian(datagram.AsSpan(offset + 3));
					int length = BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(offset + 11));
					records.Add(new Record((ContentType)datagram[offset], BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(offset + 1)), recordNumber, recordNumber >> 48 is not 0, datagram[(offset + 13)..(offset + 13 + length)]));
					offset += 13 + length;
				}
			}

			return records;
		}

		/// <summary>The unprotected handshake messages of records, each put together from its fragments in DTLS, and how many fragments the ClientKeyExchange took.</summary>
		private (List<Message> Messages, int ClientKeyExchangeFragments) Messages(List<Record> records)
		{
			List<byte> stream = [];
			List<Message> messages = [];
			Dictionary<ushort, (HandshakeType Type, byte[] Body, int Fragments)> fragmented = [];
			foreach (Record record in records.Where(static record => record.Type is ContentType.Handshake && !record.IsProtected))
			{
				if (_protocol.IsStream)
				{
					stream.AddRange(record.Payload);
					continue;
				}

				for (int offset = 0; offset < record.Payload.Length;)
				{
					ReadOnlySpan<byte> header = record.Payload.AsSpan(offset, 12);
					ushort sequence = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(4));
					int fragmentOffset = ReadUInt24(header.Slice(6));
					int fragmentLength = ReadUInt24(header.Slice(9));
					if (!fragmented.TryGetValue(sequence, out (HandshakeType Type, byte[] Body, int Fragments) message))
					{
						message = ((HandshakeType)header[0], new byte[ReadUInt24(header.Slice(1))], 0);
					}

					record.Payload.AsSpan(offset + 12, fragmentLength).CopyTo(message.Body.AsSpan(fragmentOffset));
					fragmented[sequence] = message with { Fragments = message.Fragments + 1 };
					offset += 12 + fragmentLength;
				}
			}

			if (!_protocol.IsStream)
			{
				messages.AddRange(fragmented.OrderBy(static entry => entry.Key).Select(static entry => new Message(entry.Value.Type, entry.Key, entry.Value.Body)));
				return (messages, fragmented.Values.Where(static message => message.Type is HandshakeType.ClientKeyExchange).Sum(static message => message.Fragments));
			}

			byte[] bytes = [.. stream];
			for (int offset = 0; offset < bytes.Length;)
			{
				int length = ReadUInt24(bytes.AsSpan(offset + 1));
				messages.Add(new Message((HandshakeType)bytes[offset], 0, bytes[(offset + 4)..(offset + 4 + length)]));
				offset += 4 + length;
			}

			return (messages, messages.Count(static message => message.Type is HandshakeType.ClientKeyExchange));
		}

		private byte[] Header(Message message)
		{
			return Tls12KeyDerivation.TranscriptHeader(_protocol.IsStream, message.Type, message.Sequence, message.Body.Length);
		}
	}

	private enum AeadKind
	{
		Gcm,
		Ccm,
		Ccm8,
		ChaCha20Poly1305
	}
}
