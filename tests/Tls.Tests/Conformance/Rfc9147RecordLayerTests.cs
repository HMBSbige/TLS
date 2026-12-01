using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using TUnit.Assertions.Enums;

namespace Tls.Tests.Conformance;

/// <summary>The record layer of RFC 9147, Section 4, with DTLS 1.3 records read and forged under keys computed apart from the library.</summary>
public class Rfc9147RecordLayerTests : DtlsTestBase
{
	[Test]
	[Covers("9147-4.2.3-C2")]
	public async Task ChaCha20RecordNumberMask_IsTheChaCha20BlockThatTheSampleNames()
	{
		// RFC 8439, Section 2.3.2: key 00..1f, nonce 00:00:00:09:00:00:00:4a:00:00:00:00 and block counter 1.
		// The sample holds the counter as a little-endian 32-bit word (Section 2.3), then the nonce.
		byte[] key = [.. Enumerable.Range(0, 32).Select(static i => (byte)i)];
		byte[] sample = Convert.FromHexString("01000000" + "000000090000004a00000000");
		using RecordNumberMask mask = RecordNumberMask.Create(AeadKind.ChaCha20Poly1305, key);
		byte[] computed = new byte[16];

		mask.Compute(sample, computed);

		// 9147-4.2.3-C2: "Mask = ChaCha20(sn_key, Ciphertext[0..3], Ciphertext[4..15])": the first bytes of the serialized block of RFC 8439, Section 2.3.2.
		// A big-endian counter, or the two fields swapped, would give another block.
		await Assert.That(Convert.ToHexString(computed)).IsEqualTo("10F1E7E4D13B5915500FDD1FA32071C4");
	}

	[Test]
	[Covers("9147-4.2.3-C2")]
	public async Task ChaCha20RecordNumberMask_AgreesWithThePlatformKeystream()
	{
		if (!ChaCha20Poly1305.IsSupported)
		{
			Skip.Test("ChaCha20-Poly1305 is not supported by the platform.");
		}

		byte[] key = [.. Enumerable.Range(0x80, 32).Select(static i => (byte)i)];
		byte[] nonce = Convert.FromHexString("0102030405060708090A0B0C");
		// ChaCha20-Poly1305 encrypts with the blocks from counter 1 on (RFC 8439, Section 2.8), so its ciphertext of zeros is the block of counter 1.
		byte[] keystream = new byte[16];
		using (ChaCha20Poly1305 aead = new(key))
		{
			aead.Encrypt(nonce, new byte[16], keystream, new byte[16]);
		}

		using RecordNumberMask mask = RecordNumberMask.Create(AeadKind.ChaCha20Poly1305, key);
		byte[] computed = new byte[16];
		mask.Compute([1, 0, 0, 0, .. nonce], computed);

		// 9147-4.2.3-C2, checked against the platform's ChaCha20 keystream rather than the library's.
		await Assert.That(Convert.ToHexString(computed)).IsEqualTo(Convert.ToHexString(keystream));
	}

	[Test]
	[Covers("9147-4.2.3-C3")]
	[Covers("9147-5.2-C2")]
	[Covers("9846-5.3-1")]
	public async Task IndependentlyDerivedKeys_OpenEveryRecordFromSequenceNumberZero()
	{
		ManualTimeProvider time = new();
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = connection.Handshake(time);
		pump.ClientDatagrams.Add(SessionPump.Write(connection.Client, "epoch 3"u8));
		connection.Client.Core.UpdateKeys();
		pump.Exchange();
		pump.ClientDatagrams.Add(SessionPump.Write(connection.Client, "epoch 4"u8));
		TrafficKeys application = connection.ClientApplicationKeys;

		List<OpenedRecord> handshake = connection.ClientHandshakeKeys.OpenAll(pump.ClientDatagrams);
		List<OpenedRecord> epoch3 = application.OpenAll(pump.ClientDatagrams);
		List<OpenedRecord> epoch4 = application.Next().OpenAll(pump.ClientDatagrams);

		// 9147-5.2-C2: the secrets come from a transcript of TLS-style messages "without the message_seq, fragment_offset, and fragment_length values"; 9147-4.2.3-C3: "[sender]_sn_key = HKDF-Expand-Label(Secret, "sn", "", key_length)" unmasks each record number.
		await Assert.That(handshake.Select(static record => record.Type)).Contains(ContentType.Handshake);
		await Assert.That(epoch3.Select(static record => record.Type)).Contains(ContentType.Handshake);
		await Assert.That(epoch4.Single().Content).IsEquivalentTo("epoch 4"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		// 9846-5.3-1: "the first record transmitted under a particular traffic key MUST use sequence number 0", and the next ones count on.
		await Assert.That(string.Join(",", handshake.Select(static record => record.Sequence))).IsEqualTo(string.Join(",", Enumerable.Range(0, handshake.Count)));
		await Assert.That(epoch3[0].Sequence).IsEqualTo(0UL);
		await Assert.That(epoch4[0].Sequence).IsEqualTo(0UL);
	}

	[Test]
	[Covers("9147-4-5")]
	[Covers("9147-4-7")]
	public async Task RecordsWithoutALengthField_AreReadAmongRecordsWithOne()
	{
		using PskOnlyConnection connection = new();
		connection.Handshake();
		TrafficKeys keys = connection.ClientApplicationKeys;
		byte[] mixed = [.. keys.Seal(ContentType.ApplicationData, "with"u8, 100), .. keys.Seal(ContentType.ApplicationData, "without"u8, 101, withLength: false)];
		byte[] alone = keys.Seal(ContentType.ApplicationData, "alone"u8, 102, withLength: false);
		byte[] message = new byte[64];

		connection.Server.Read(mixed, message, out int consumed, out int first);
		string withLength = System.Text.Encoding.ASCII.GetString(message, 0, first);
		connection.Server.Read(mixed.AsSpan(consumed), message, out _, out int second);
		string withoutLength = System.Text.Encoding.ASCII.GetString(message, 0, second);

		// 9147-4-5: "The length field MAY be omitted by clearing the L bit", and the record then takes the rest of the datagram; 9147-4-7: "Implementations MAY mix records with and without length fields on the same connection."
		await Assert.That(withLength).IsEqualTo("with");
		await Assert.That(withoutLength).IsEqualTo("without");
		await Assert.That(SessionPump.Read(connection.Server, alone)).IsEquivalentTo("alone"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9147-4-4")]
	public async Task RecordsWithAnEightBitSequenceNumber_AreReadAmongRecordsWithSixteen()
	{
		using PskOnlyConnection connection = new();
		connection.Handshake();
		TrafficKeys keys = connection.ClientApplicationKeys;
		// The 16-bit sequence number 0xFE precedes two 8-bit encodings, 0xFF and the low byte of 0x100.
		byte[] mixed = [.. keys.Seal(ContentType.ApplicationData, "sixteen"u8, 0xFE), .. keys.Seal(ContentType.ApplicationData, "eight"u8, 0xFF, shortSequence: true)];
		byte[] wrapped = keys.Seal(ContentType.ApplicationData, "wrapped"u8, 0x100, shortSequence: true);
		byte[] message = new byte[64];

		connection.Server.Read(mixed, message, out int consumed, out int first);
		string sixteen = System.Text.Encoding.ASCII.GetString(message, 0, first);
		connection.Server.Read(mixed.AsSpan(consumed), message, out _, out int second);
		string eight = System.Text.Encoding.ASCII.GetString(message, 0, second);

		// 9147-4-4: "Implementations MAY mix sequence numbers of different lengths on the same connection": the receiver frames each record by its S bit and takes the full number, which the AEAD nonce covers, as the one closest to the next it expects (RFC 9147, Section 4.2.2).
		await Assert.That(wrapped[0] & 0x08).IsEqualTo(0);
		await Assert.That(sixteen).IsEqualTo("sixteen");
		await Assert.That(eight).IsEqualTo("eight");
		await Assert.That(SessionPump.Read(connection.Server, wrapped)).IsEquivalentTo("wrapped"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(connection.Server.HasPendingOutput).IsFalse();
	}

	[Test]
	[Covers("9147-4.1-4")]
	[Arguments((ushort)0)]
	[Arguments((ushort)3)]
	public async Task Dtls12ApplicationDataRecordInADtls13Association_IsDroppedAndTheRestOfTheDatagramRead(ushort epoch)
	{
		(DtlsEngine client, DtlsEngine server) = Connect(DtlsProtocols.Dtls13);
		using (client)
		using (server)
		{
			byte[] datagram = [.. Dtls12Record(ContentType.ApplicationData, epoch), .. SessionPump.Write(client, "after"u8)];

			byte[] message = new byte[64];
			TlsEngineStatus status = server.Read(datagram, message, out int consumed, out int written);

			// 9147-4.1-4: a first byte of 23 is none that DTLS 1.3 demultiplexes, and "the record MUST be rejected as if it had failed deprotection": dropped without an alert, in the clear or under an epoch of the association, and the record after it is still read.
			await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
			await Assert.That(message.AsMemory(0, written)).IsEquivalentTo("after"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
			await Assert.That(consumed).IsEqualTo(datagram.Length);
			await Assert.That(server.HasPendingOutput).IsFalse();
			await AssertRoundTripAsync(client, server);
		}
	}

	[Test]
	[Covers("9147-4.1-4")]
	[Arguments((byte)ContentType.Tls12Cid)]
	[Arguments((byte)0x40)]
	[Arguments((byte)0x80)]
	[Arguments((byte)0xFF)]
	public async Task UnframeableRecordInADtls13Association_DiscardsTheRestOfItsDatagram(byte first)
	{
		(DtlsEngine client, DtlsEngine server) = Connect(DtlsProtocols.Dtls13);
		using (client)
		using (server)
		{
			byte[] record = SessionPump.Write(client, "after"u8);
			// A DTLS 1.2 header but for its first byte.
			// For tls12_cid (25), locating the record length requires a connection ID length, and none was negotiated (RFC 9146, Section 4).
			byte[] forged = Dtls12Record(ContentType.ApplicationData, 3);
			forged[0] = first;
			byte[] datagram = [.. forged, .. record];

			TlsEngineStatus status = server.Read(datagram, new byte[64], out _, out int written);

			// 9147-4.1-4: the record is rejected as if it had failed deprotection; it cannot be framed, so the rest of the datagram goes with it, unread, and the record that was in it is still taken on its own.
			await Assert.That(server.LocalConnectionId.Length).IsEqualTo(0);
			await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
			await Assert.That(written).IsEqualTo(0);
			await Assert.That(server.HasPendingOutput).IsFalse();
			await Assert.That(SessionPump.Read(server, record)).IsEquivalentTo("after"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		}
	}

	[Test]
	[Covers("9147-9.1-1")]
	[Arguments(0)]
	[Arguments(4)]
	public async Task RecordWithAConnectionIdThatWasNotNegotiated_IsRejected(int connectionIdLength)
	{
		using PskOnlyConnection connection = new();
		connection.Handshake();
		TrafficKeys keys = connection.ClientApplicationKeys;
		byte[] withId = keys.Seal(ContentType.ApplicationData, "with a CID"u8, 100, connectionId: new byte[connectionIdLength]);
		byte[] withoutId = keys.Seal(ContentType.ApplicationData, "without"u8, 101);

		TlsEngineStatus status = connection.Server.Read(withId, new byte[64], out _, out _);

		// 9147-9.1-1: "If no CID is negotiated, then the receiver MUST reject any records it receives that contain a CID", though this one is protected with the right keys, its header, C bit and CID included, being what the AEAD covers.
		await Assert.That(connection.Server.LocalConnectionId.Length).IsEqualTo(0);
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(SessionPump.Read(connection.Server, withoutId)).IsEquivalentTo("without"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9147-4.2.3-1")]
	[Arguments(15)]
	[Arguments(1)]
	public async Task CiphertextShorterThan16Bytes_IsDiscardedAsIfItFailedDeprotection(int length)
	{
		// CCM_8 has an 8-byte tag, but record number decryption requires a 16-byte ciphertext sample (RFC 9147, Section 4.2.3).
		(DtlsEngine client, DtlsEngine server) = ConnectWith(DtlsProtocols.Dtls13, TlsCipherSuite.TLS_AES_128_CCM_8_SHA256);
		using (client)
		using (server)
		{
			byte[] record = SessionPump.Write(client, "a record of more than sixteen bytes"u8);
			// The 5-byte unified header with its length field cut down, then that much ciphertext.
			byte[] shortened = [.. record.AsSpan(0, 3), (byte)(length >> 8), (byte)length, .. record.AsSpan(5, length)];

			TlsEngineStatus status = server.Read(shortened, new byte[64], out _, out _);

			// 9147-4.2.3-1: "Receivers MUST reject shorter records as if they had failed deprotection": dropped, and the session goes on.
			await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
			await Assert.That(server.HasPendingOutput).IsFalse();
			await Assert.That(SessionPump.Read(server, record)).IsEquivalentTo("a record of more than sixteen bytes"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		}
	}

	[Test]
	[Covers("9147-4.5.1-6")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task RecordThatFailsDeprotection_LeavesItsNumberToTheGenuineRecord(DtlsProtocols protocol)
	{
		(DtlsEngine client, DtlsEngine server) = Connect(protocol);
		using (client)
		using (server)
		{
			// Longer than the 16 bytes that DTLS 1.3 samples to encrypt the record number, so that breaking the tag keeps the number.
			byte[] record = SessionPump.Write(client, "the genuine record"u8);
			byte[] forged = (byte[])record.Clone();
			forged[^1] ^= 1;

			TlsEngineStatus forgery = server.Read(forged, new byte[64], out _, out _);
			byte[] genuine = SessionPump.Read(server, record);

			// 9147-4.5.1-6: "The window MUST NOT be updated due to a received record until that record has been deprotected successfully", so the forgery that came first does not make the genuine record a replay.
			await Assert.That(forgery).IsEqualTo(TlsEngineStatus.NeedMoreData);
			await Assert.That(genuine).IsEquivalentTo("the genuine record"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		}
	}

	[Test]
	[Covers("9147-4-2")]
	[Covers("9846-5.1-15")]
	[Covers("9846-5.1-16")]
	[Covers("9846-5.1-21")]
	[Covers("9846-E-4")]
	[Covers("9846-E.5-5")]
	[Covers("9846-E.5-10")]
	public async Task EveryRecordButThoseOfTheInitialClientHello_SaysDtls12()
	{
		List<WireRecord> initial = [];
		List<WireRecord> others = [];
		foreach (DtlsProtocols protocol in new[] { DtlsProtocols.Dtls13, DtlsProtocols.Dtls12 })
		{
			using DtlsConfiguration serverContext = ServerContext();
			using DtlsEngine client = ClientEngine(protocol);
			using DtlsEngine server = new(serverContext);
			SessionPump pump = new(client, server);
			pump.Handshake();
			await AssertRoundTripAsync(client, server);
			// The stateless answer of VerifyClientHello, a HelloRetryRequest or HelloVerifyRequest.
			byte[] stateless = new byte[1500];
			serverContext.VerifyClientHello(pump.ClientDatagrams[0], new IPEndPoint(IPAddress.Loopback, 5684).Serialize(), stateless, out int written);
			foreach (WireRecord record in Plaintext(pump.ClientDatagrams))
			{
				// The ClientHello that answers the HelloVerifyRequest of DTLS 1.2 is an initial one too; that which answers a HelloRetryRequest is not.
				(IsClientHello(record) && (protocol is DtlsProtocols.Dtls12 || MessageSequence(record) is 0) ? initial : others).Add(record);
			}

			others.AddRange(Plaintext([.. pump.ServerDatagrams, stateless.AsSpan(0, written).ToArray()]));
		}

		// 9147-4-2: legacy_record_version "MUST be set to {254, 253} for all records other than the initial ClientHello (i.e., one not generated after a HelloRetryRequest), where it may also be {254, 255}", which it is: the first ClientHello of each handshake, and the one after the HelloVerifyRequest.
		// Every other record says {254, 253}: the ClientHello after the HelloRetryRequest, the DTLS 1.2 handshake's protected records and the rest of its first epoch, the server's HelloRetryRequest, HelloVerifyRequest and ServerHello, stateless or not.
		await Assert.That(initial).Count().IsEqualTo(3);
		await Assert.That(initial).All(static record => record.Version is ProtocolVersion.Dtls10);
		await Assert.That(others).Any(IsClientHello);
		await Assert.That(others.Count(static record => record.Epoch is not 0)).IsGreaterThan(0);
		await Assert.That(others).All(static record => record.Version is ProtocolVersion.Dtls12);
		// 9846-E.5-5: no SSL 2.0 CLIENT-HELLO; the ClientHello goes in a DTLS handshake record (content type 22), message type 1.
		await Assert.That(initial[0].FirstByte).IsEqualTo((byte)ContentType.Handshake);
		await Assert.That(initial[0].Payload[0]).IsEqualTo((byte)HandshakeType.ClientHello);
	}

	[Test]
	[Covers("9147-4-2")]
	[Covers("9846-5.1-16")]
	[Arguments(DtlsProtocols.Dtls13)]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(AllProtocols)]
	public async Task InitialClientHello_SaysDtls10InEachFragmentAndRetransmission(DtlsProtocols protocols)
	{
		DtlsClientOptions options = ClientOptions(protocols);
		options.ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = 600 };
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(options);
		ManualTimeProvider time = new();
		// The smallest MTU spreads the padded ClientHello over several records, whatever the versions it offers.
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time });
		client.Handshake([], out _);
		List<WireRecord> first = Plaintext(SessionPump.Drain(client));
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		client.HandleTimeout();
		List<WireRecord> again = Plaintext(SessionPump.Drain(client));

		// 9147-4-2: the initial ClientHello "may also be {254, 255}", in every record that carries a fragment of it, and when it goes out again.
		await Assert.That(first).Count().IsGreaterThan(1);
		await Assert.That(again).Count().IsEqualTo(first.Count);
		await Assert.That(first.Concat(again)).All(static record => IsClientHello(record) && record.Version is ProtocolVersion.Dtls10);
	}

	[Test]
	[Covers("9147-4-2")]
	[Covers("9846-5.1-21")]
	public async Task ClientHelloAfterAHelloRetryRequest_SaysDtls12InEachFragmentAndRetransmission()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		List<byte[]> hello = SessionPump.Drain(client);
		SessionPump.Receive(server, hello);
		List<byte[]> retry = SessionPump.Drain(server);
		SessionPump.Receive(client, retry);
		List<WireRecord> second = Plaintext(SessionPump.Drain(client));
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		client.HandleTimeout();
		List<WireRecord> again = Plaintext(SessionPump.Drain(client));

		// 9147-4-2: a ClientHello "generated after a HelloRetryRequest" is no initial one, so its records say {254, 253}, as do those of the HelloRetryRequest; the first ClientHello said {254, 255}.
		await Assert.That(Plaintext(hello)).All(static record => record.Version is ProtocolVersion.Dtls10);
		await Assert.That(Plaintext(retry)).All(static record => record.Version is ProtocolVersion.Dtls12 && record.Payload[0] is (byte)HandshakeType.ServerHello);
		await Assert.That(second).Count().IsGreaterThan(1);
		await Assert.That(again).Count().IsEqualTo(second.Count);
		await Assert.That(second.Concat(again)).All(static record => IsClientHello(record) && MessageSequence(record) is 1 && record.Version is ProtocolVersion.Dtls12);
	}

	[Test]
	[Covers("9147-4-2")]
	[Covers("9846-5.1-16")]
	[Covers("9846-E-4")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(AllProtocols)]
	public async Task ClientHelloAfterAHelloVerifyRequest_SaysDtls10_AndTheRecordsAfterTheServerHelloDtls12(DtlsProtocols clientProtocols)
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientProtocols, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time });
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls12, new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> verifyRequest = SessionPump.Drain(server);
		SessionPump.Receive(client, verifyRequest);
		List<byte[]> second = SessionPump.Drain(client);
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		client.HandleTimeout();
		List<WireRecord> again = Plaintext(SessionPump.Drain(client));
		SessionPump pump = new(client, server);
		List<byte[]> toServer = pump.DeliverTo(client, pump.DeliverTo(server, second));
		for (int round = 0; round < 16 && toServer.Count is not 0; ++round)
		{
			toServer = pump.DeliverTo(client, pump.DeliverTo(server, toServer));
		}

		List<WireRecord> later = Plaintext(pump.ClientDatagrams);

		// 9147-4-2: the ClientHello that answers a HelloVerifyRequest is not "generated after a HelloRetryRequest", so it is an initial one and says {254, 255}, when it goes out again too.
		// 9846-E-4: the records from the ServerHello on, of either side, say the DTLS 1.2 negotiated, both the client's in the clear and its protected ones, as does the HelloVerifyRequest.
		await Assert.That(client.IsHandshakeComplete && server.IsHandshakeComplete).IsTrue();
		await Assert.That(Plaintext(verifyRequest)).All(static record => record.Version is ProtocolVersion.Dtls12 && record.Payload[0] is (byte)HandshakeType.HelloVerifyRequest);
		await Assert.That(Plaintext(second).Concat(again)).All(static record => IsClientHello(record) && MessageSequence(record) is 1 && record.Version is ProtocolVersion.Dtls10);
		await Assert.That(later).Any(static record => record.Epoch is 0);
		await Assert.That(later).Any(static record => record.Epoch is 1);
		await Assert.That(later.Concat(Plaintext(pump.ServerDatagrams))).All(static record => record.Version is ProtocolVersion.Dtls12);
	}

	[Test]
	[Covers("9147-4-2")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task AlertsBeforeTheServerHello_SayDtls12(bool shutdown)
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		client.Handshake([], out _);
		List<WireRecord> hello = Plaintext(SessionPump.Drain(client));
		List<WireRecord> alerts;
		if (shutdown)
		{
			// user_canceled and close_notify, as the client gives the handshake up.
			byte[] closure = new byte[1500];
			client.Shutdown(closure, out int written);
			alerts = WireRecord.Split(closure.AsSpan(0, written).ToArray());
		}
		else
		{
			// unexpected_message, as a client that offers DTLS 1.3 alone takes no HelloVerifyRequest.
			byte[] verifyRequest = ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, 0, HelloVerifyRequest.Encode([1, 2, 3, 4]), 0);
			await Assert.That(() => client.Handshake(verifyRequest, out _)).Throws<TlsException>();
			alerts = Plaintext(SessionPump.Drain(client));
		}

		// 9147-4-2: only the initial ClientHello may say {254, 255}; the alerts that follow it in the clear say {254, 253}.
		await Assert.That(hello).All(static record => record.Version is ProtocolVersion.Dtls10);
		await Assert.That(alerts).Count().IsEqualTo(shutdown ? 2 : 1);
		await Assert.That(alerts).All(static record => record is { IsUnified: false, Epoch: 0, FirstByte: (byte)ContentType.Alert, Version: ProtocolVersion.Dtls12 });
	}

	/// <summary>The records of the datagrams that are not DTLSCiphertext: DTLSPlaintext, and the protected records of DTLS 1.2.</summary>
	private static List<WireRecord> Plaintext(IEnumerable<byte[]> datagrams)
	{
		return [.. datagrams.SelectMany(static datagram => WireRecord.Split(datagram)).Where(static record => !record.IsUnified)];
	}

	private static bool IsClientHello(WireRecord record)
	{
		return record is { IsUnified: false, Epoch: 0, FirstByte: (byte)ContentType.Handshake, Payload: [(byte)HandshakeType.ClientHello, ..] };
	}

	/// <summary>The message_seq of the handshake fragment that the record starts with (RFC 9147, Section 5.2).</summary>
	private static ushort MessageSequence(WireRecord record)
	{
		return BinaryPrimitives.ReadUInt16BigEndian(record.Payload.AsSpan(4));
	}

	[Test]
	[Covers("9147-4.2.3-C4")]
	public async Task PlaintextRecordNumbers_GoInTheClear()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		SessionPump pump = new(client, server);

		pump.Handshake();

		List<ulong> clientNumbers = Numbers(pump.ClientDatagrams);
		List<ulong> serverNumbers = Numbers(pump.ServerDatagrams);

		// 9147-4.2.3-C4: "sequence number encryption is only applied to the DTLSCiphertext structure and not to the DTLSPlaintext structure": the client's ClientHello records are 0, 1, ... of epoch 0 in the clear, and the server's HelloRetryRequest and ServerHello records start at the number of the ClientHello and go up (RFC 6347, Section 4.2.1).
		await Assert.That(string.Join(",", clientNumbers)).IsEqualTo(string.Join(",", Enumerable.Range(0, clientNumbers.Count)));
		await Assert.That(serverNumbers[0]).IsEqualTo(0UL);
		await Assert.That(serverNumbers.Zip(serverNumbers.Skip(1))).All(static pair => pair.Second > pair.First);
		await Assert.That(serverNumbers).Count().IsGreaterThanOrEqualTo(2);

		static List<ulong> Numbers(List<byte[]> datagrams)
		{
			return [.. datagrams.SelectMany(static datagram => WireRecord.Split(datagram)).Where(static record => !record.IsUnified).Select(static record => record.Epoch << 48 | record.Sequence)];
		}
	}

	[Test]
	[Covers("9147-4-3")]
	[Covers("9846-5.1-17")]
	[Covers("9846-E-1")]
	[Covers("9846-E.2-4")]
	[Arguments(DtlsProtocols.Dtls13, (ushort)0x0000)]
	[Arguments(DtlsProtocols.Dtls13, (ushort)0x0300)]
	[Arguments(DtlsProtocols.Dtls13, (ushort)0x1234)]
	[Arguments(DtlsProtocols.Dtls12, (ushort)0x0000)]
	[Arguments(DtlsProtocols.Dtls12, (ushort)0xFEFF)]
	public async Task LegacyRecordVersionOfPlaintextRecords_IsIgnored(DtlsProtocols protocol, ushort version)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		int edited = 0;

		// Every unprotected record either side sends, ClientHellos, HelloRetryRequest or HelloVerifyRequest, ServerHello and in DTLS 1.2 the rest of the hellos, ChangeCipherSpec included, arrives with another version.
		// DTLS 1.2 protects the version of later records.
		client.Handshake([], out _);
		List<byte[]> toServer = SessionPump.Drain(client);
		for (int round = 0; round < 8 && !(client.IsHandshakeComplete && server.IsHandshakeComplete); ++round)
		{
			SessionPump.Receive(server, toServer.Select(Edit));
			List<byte[]> toClient = SessionPump.Drain(server);
			SessionPump.Receive(client, toClient.Select(Edit));
			toServer = SessionPump.Drain(client);
		}

		SessionPump.Receive(server, toServer);

		// 9147-4-3: legacy_record_version "MUST be ignored for all purposes"; 9846-5.1-17, 9846-E-1 and 9846-E.2-4 say the same of TLS.
		await Assert.That(edited).IsGreaterThanOrEqualTo(protocol is DtlsProtocols.Dtls13 ? 4 : 8);
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(protocol);
		await AssertRoundTripAsync(client, server);

		byte[] Edit(byte[] datagram)
		{
			byte[] copy = (byte[])datagram.Clone();
			int offset = 0;
			foreach (WireRecord record in WireRecord.Split(datagram))
			{
				if (!record.IsUnified && record.Epoch is 0)
				{
					BinaryPrimitives.WriteUInt16BigEndian(copy.AsSpan(offset + 1), version);
					++edited;
				}

				offset += record.Bytes.Length;
			}

			return copy;
		}
	}

	[Test]
	[Covers("9147-4.4-7")]
	public async Task RepeatedDatagramTooBig_ShrinksRecordsNoFurtherThan548Bytes()
	{
		// A hybrid key share makes a ClientHello of more than 1200 bytes.
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768];
		using DtlsEngine client = ClientEngine(options, new DtlsEngineOptions { DatagramMtu = 1400 });
		client.Handshake([], out _);
		int before = SessionPump.Drain(client).Max(static datagram => datagram.Length);

		// Reports that the path takes less, as forged ICMP messages could make them; the API takes no size, so none can name one below the minimum.
		for (int report = 0; report < 8; ++report)
		{
			client.HandleDatagramTooBig();
		}

		List<byte[]> after = SessionPump.Drain(client);

		// 9147-4.4-7: "implementations SHOULD ignore any such messages that indicate PMTUs below the IPv4 and IPv6 minimums of 576 and 1280 bytes": the datagrams stay at 548 bytes, the payload of a 576-byte IPv4 packet.
		await Assert.That(before).IsGreaterThan(1200);
		await Assert.That(after.Max(static datagram => datagram.Length)).IsLessThanOrEqualTo(548);
		await Assert.That(after.Max(static datagram => datagram.Length)).IsGreaterThan(500);
	}

	/// <summary>A record with a DTLS 1.2 header and no connection ID, over 32 bytes that could be ciphertext.</summary>
	private static byte[] Dtls12Record(ContentType type, ushort epoch)
	{
		byte[] record = new byte[13 + 32];
		record[0] = (byte)type;
		BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(1), ProtocolVersion.Dtls12);
		BinaryPrimitives.WriteUInt64BigEndian(record.AsSpan(3), (ulong)epoch << 48 | 7);
		BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(11), 32);
		return record;
	}

	private (DtlsEngine Client, DtlsEngine Server) ConnectWith(DtlsProtocols protocol, TlsCipherSuite suite)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [suite];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [suite];
		DtlsEngine client = ClientEngine(clientOptions);
		DtlsEngine server = ServerEngine(serverOptions);
		new SessionPump(client, server).Handshake();
		return (client, server);
	}
}
