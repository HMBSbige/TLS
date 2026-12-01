using System.Globalization;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>The record layer, KeyUpdate, alert and exporter rules of RFC 9846, Sections 4.7.3, 5, 6 and 7.5, in TLS and as DTLS 1.3 (RFC 9147) applies them.</summary>
public class Rfc9846RecordLayerTests : DtlsTestBase
{
	[Test]
	[Covers("9846-4.7.3-1")]
	public async Task KeyUpdateBeforeTheFinished_IsRefusedWithUnexpectedMessage()
	{
		using PskOnlyConnection connection = new();
		connection.Client.Handshake([], out _);
		Receive(connection.Server, SessionPump.Drain(connection.Client));
		WireRecord serverHello = SessionPump.Drain(connection.Server).SelectMany(static datagram => WireRecord.Split(datagram)).First(static record => !record.IsUnified);
		SessionPump.Receive(connection.Client, [serverHello.Bytes]);
		// A KeyUpdate under the server's handshake keys, as message_seq 1, where the EncryptedExtensions belongs.
		byte[] keyUpdate = new byte[HandshakeMessage.HeaderSize + 1];
		HandshakeMessage.WriteHeader(keyUpdate, HandshakeType.KeyUpdate, 1, 1, 0, 1);

		TlsAlertDescription? alert = Refusal(() => connection.Client.Handshake(connection.ServerHandshakeKeys.Seal(ContentType.Handshake, keyUpdate, 50), out _));

		// 9846-4.7.3-1: "Implementations that receive a KeyUpdate message prior to receiving a Finished message MUST terminate the connection with an "unexpected_message" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-4.7.3-8")]
	public async Task RecordUnderTheNextKeys_IsReadOnlyAfterTheKeyUpdate()
	{
		ManualTimeProvider time = new();
		using PskOnlyConnection connection = new(new DtlsEngineOptions { TimeProvider = time }, new DtlsEngineOptions { TimeProvider = time });
		connection.Handshake(time);
		byte[] early = connection.ClientApplicationKeys.Next().Seal(ContentType.ApplicationData, "next keys"u8, 0);

		TlsEngineStatus beforeKeyUpdate = connection.Server.Read(early, new byte[64], out _, out _);
		connection.Client.Core.UpdateKeys();
		SessionPump.Receive(connection.Server, SessionPump.Drain(connection.Client));
		byte[] afterKeyUpdate = SessionPump.Read(connection.Server, early);

		// 9846-4.7.3-8: "both sides MUST enforce that a KeyUpdate with the old key is received before accepting any messages encrypted with the new key": the record of epoch 4 that overtakes the KeyUpdate is dropped, and read once the KeyUpdate is in.
		await Assert.That(beforeKeyUpdate).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(afterKeyUpdate).IsEquivalentTo("next keys"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[RunsTls]
	[Covers("9846-4.7.3-1")]
	public async Task KeyUpdateBeforeTheFinishedOfTls_IsRefusedWithUnexpectedMessage()
	{
		using TlsPskOnlyConnection connection = new();
		ProtocolPeers peers = connection.Peers;
		byte[] serverFlight = [.. peers.DeliverTo(peers.Server, peers.Start()).SelectMany(static bytes => bytes)];
		// The ServerHello and the ChangeCipherSpec of middlebox compatibility mode, without the protected records that follow them.
		List<TlsRecord> clear = [.. ConformanceHandshake.TlsRecords([serverFlight]).TakeWhile(static record => record.Type is not ContentType.ApplicationData)];
		byte[] hellos = serverFlight.AsSpan(0, clear.Sum(static record => TlsRecord.HeaderLength + record.Payload.Length)).ToArray();
		// A KeyUpdate in the first record under the server's handshake keys, where the EncryptedExtensions belongs.
		byte[] keyUpdate = connection.ServerHandshakeKeys.Seal(ContentType.Handshake, [(byte)HandshakeType.KeyUpdate, 0, 0, 1, 0], 0);

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [hellos, keyUpdate]));

		// 9846-4.7.3-1: "Implementations that receive a KeyUpdate message prior to receiving a Finished message MUST terminate the connection with an "unexpected_message" alert."
		await Assert.That(clear[0].Type).IsEqualTo(ContentType.Handshake);
		await Assert.That(clear[0].Payload[0]).IsEqualTo((byte)HandshakeType.ServerHello);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[RunsTls]
	[Covers("9846-4.7.3-8")]
	public async Task RecordOfTlsUnderTheNextKeys_IsReadOnlyAfterTheKeyUpdate()
	{
		using TlsPskOnlyConnection early = new();
		using TlsPskOnlyConnection inOrder = new();
		early.Peers.Handshake();
		inOrder.Peers.Handshake();
		// The first record under the client's keys after a KeyUpdate, which counts records from 0.
		byte[] overtaking = early.ClientApplicationKeys.Next().Seal(ContentType.ApplicationData, "next keys"u8, 0);

		TlsAlertDescription? alert = Refusal(() => early.Peers.Receive(early.Peers.Server, overtaking));
		inOrder.Peers.Client.Core.UpdateKeys();
		inOrder.Peers.DeliverTo(inOrder.Peers.Server, inOrder.Peers.Drain(inOrder.Peers.Client));
		byte[] afterKeyUpdate = inOrder.Peers.Read(inOrder.Peers.Server, inOrder.ClientApplicationKeys.Next().Seal(ContentType.ApplicationData, "next keys"u8, 0));

		// 9846-4.7.3-8 requires receiving KeyUpdate under the old key before accepting records under the new key.
		// An early record fails authentication under the old key with bad_record_mac (RFC 9846, Section 5.2).
		// On a separate connection, a record sealed with the updated keys decrypts after KeyUpdate.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.BadRecordMac);
		await Assert.That(afterKeyUpdate).IsEquivalentTo("next keys"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9846-5-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ProtectedChangeCipherSpec_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record = peers.Client.Core.ProtectRecord(ContentType.ChangeCipherSpec, [1]);

		TlsAlertDescription? alert = Refusal(() => peers.Receive(peers.Server, record));

		// 9846-5-3: "An implementation which receives [...] a protected change_cipher_spec record MUST abort the handshake with an "unexpected_message" alert"; the record hides its type, as application_data in TLS (RFC 9846, Section 5.2) and behind a unified header in DTLS (RFC 9147, Section 4).
		await Assert.That(protocol.IsStream ? record[0] is (byte)ContentType.ApplicationData : (record[0] & 0xE0) is 0x20).IsTrue();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9147-4.5.2-3")]
	[Covers("9846-5.1-10")]
	[Covers("9846-5.1-11")]
	[Covers("9846-6-6")]
	public async Task AlertsSent_AreFatalAndOneToARecord()
	{
		// An unprotected alert: the server refuses a DTLS 1.3 ClientHello with a legacy_cookie.
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine refusing = ServerEngine();
		client.Handshake([], out _);
		byte[] hello = EditClientHello(SessionPump.Drain(client).Single(), static hello => new ClientHello
		{
			LegacyVersion = hello.LegacyVersion,
			Random = hello.Random,
			SessionId = hello.SessionId,
			Cookie = [1],
			CipherSuites = hello.CipherSuites,
			CompressionMethods = hello.CompressionMethods,
			Extensions = hello.Extensions
		});
		Refusal(() => refusing.Handshake(hello, out _));
		List<WireRecord> plaintext = [.. SessionPump.Drain(refusing).SelectMany(static datagram => WireRecord.Split(datagram))];
		// A protected alert: the server ends an established session for an empty handshake record.
		using PskOnlyConnection connection = new();
		connection.Handshake();
		Refusal(() => connection.Server.Read(connection.ClientApplicationKeys.Seal(ContentType.Handshake, [], 100), new byte[64], out _, out _));
		List<OpenedRecord> protectedAlerts = connection.ServerApplicationKeys.OpenAll(SessionPump.Drain(connection.Server));

		// 9846-5.1-10, 9846-5.1-11: alerts "MUST NOT be fragmented across records" and "multiple alert messages MUST NOT be coalesced into a single TLSPlaintext record": each record holds one alert, two bytes; 9147-4.5.2-3: the alerts of a failure are fatal, level 2.
		await Assert.That(plaintext.Single().FirstByte).IsEqualTo((byte)ContentType.Alert);
		await Assert.That(Convert.ToHexString(plaintext.Single().Payload)).IsEqualTo("02" + ((byte)TlsAlertDescription.IllegalParameter).ToString("X2"));
		await Assert.That(protectedAlerts.Single().Type).IsEqualTo(ContentType.Alert);
		await Assert.That(Convert.ToHexString(protectedAlerts.Single().Content)).IsEqualTo("02" + ((byte)TlsAlertDescription.UnexpectedMessage).ToString("X2"));
	}

	[Test]
	[Covers("9846-5.1-10")]
	[Covers("9846-5.1-11")]
	[Covers("9846-6-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FailureAlerts_ReachThePeerWithLevelFatal(TestProtocol protocol)
	{
		bool version13 = protocol.Versions is DtlsProtocols.Dtls13;
		// In the clear: the server refuses the ClientHello for its ALPN.
		DtlsClientOptions clientOptions = GcmClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a")];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		using ProtocolPeers otherPeers = new(protocol, GcmClientOptions(protocol), ServerOptions());
		(TlsAlert unprotected, AlertRecord unprotectedRecord) = DeliverFailureAlert(peers, refusing: peers.Server);
		// Protected: the client refuses the server's Finished, which it reads under the keys that then protect its alert.
		otherPeers.Server.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.Finished ? [(byte)(body[0] ^ 1), .. body.AsSpan(1)] : body;
		(TlsAlert @protected, AlertRecord protectedRecord) = DeliverFailureAlert(otherPeers, refusing: otherPeers.Client);

		// 9846-6-6: "All the alerts listed in Section 6.2 MUST be sent with AlertLevel=fatal": the level byte that the peer reads, after it decrypts the record if protected, is 2.
		// 9846-5.1-10, 9846-5.1-11: an alert is neither "fragmented across records" nor "coalesced" with another: the alert goes alone in one record, two bytes in the clear, and under AES-GCM two bytes of content with the explicit nonce of 1.2 or the content type of 1.3 and the tag.
		await Assert.That(unprotectedRecord.IsProtected).IsFalse();
		await Assert.That(ConformanceHandshake.Hex(unprotectedRecord.Payload)).IsEqualTo("02" + ((byte)TlsAlertDescription.NoApplicationProtocol).ToString("X2"));
		await Assert.That(unprotected).IsEqualTo(new TlsAlert(TlsAlertLevel.Fatal, TlsAlertDescription.NoApplicationProtocol, IsReceived: true));
		await Assert.That(protectedRecord.IsProtected).IsTrue();
		await Assert.That(protectedRecord.Payload.Length).IsEqualTo((version13 ? 1 : 8) + 2 + 16);
		await Assert.That(@protected).IsEqualTo(new TlsAlert(TlsAlertLevel.Fatal, TlsAlertDescription.DecryptError, IsReceived: true));
	}

	/// <summary>Options of a client of <paramref name="protocol" /> that offers the AES-128-GCM suite of each version alone, so that the length of a protected record shows its content.</summary>
	private DtlsClientOptions GcmClientOptions(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		return options;
	}

	[Test]
	[Covers("9846-7.5-1")]
	public async Task Exporter_DerivesFromTheExporterSecretAndTakesNoContextAsAnEmptyOne()
	{
		using PskOnlyConnection connection = new();
		connection.Handshake();
		byte[] withoutContext = new byte[40];
		byte[] withEmptyContext = new byte[40];
		byte[] withContext = new byte[40];
		connection.Client.ExportKeyingMaterial("EXPORTER-Test-Label"u8, withoutContext);
		connection.Server.ExportKeyingMaterial("EXPORTER-Test-Label"u8, [], withEmptyContext);
		connection.Server.ExportKeyingMaterial("EXPORTER-Test-Label"u8, "context"u8, withContext);

		// RFC 9846, Section 7.5: TLS-Exporter(label, context_value, key_length) = HKDF-Expand-Label(Derive-Secret(Secret, label, ""), "exporter", Hash(context_value), key_length), with the "dtls13" prefix of RFC 9147, Section 5.9.
		byte[] emptyHash = SHA256.HashData([]);
		byte[] labelSecret = PskOnlyConnection.ExpandLabel(connection.ExporterSecret, "EXPORTER-Test-Label", emptyHash, 32);
		string expected = Convert.ToHexString(PskOnlyConnection.ExpandLabel(labelSecret, "exporter", emptyHash, 40));
		string expectedWithContext = Convert.ToHexString(PskOnlyConnection.ExpandLabel(labelSecret, "exporter", SHA256.HashData("context"u8), 40));

		// 9846-7.5-1: "Implementations MUST use the exporter_secret unless explicitly specified by the application".
		// No context hashes as an empty one, so the two give the same keys, unlike in RFC 5705.
		await Assert.That(Convert.ToHexString(withoutContext)).IsEqualTo(expected);
		await Assert.That(Convert.ToHexString(withEmptyContext)).IsEqualTo(expected);
		await Assert.That(Convert.ToHexString(withContext)).IsEqualTo(expectedWithContext);
	}

	[Test]
	[RunsTls]
	[Covers("9846-7.5-1")]
	public async Task ExporterOfTls_DerivesFromTheExporterSecretAndTakesNoContextAsAnEmptyOne()
	{
		using TlsPskOnlyConnection connection = new();
		connection.Peers.Handshake();
		byte[] withoutContext = new byte[40];
		byte[] withEmptyContext = new byte[40];
		byte[] withContext = new byte[40];
		connection.Peers.Client.ExportKeyingMaterial("EXPORTER-Test-Label"u8, withoutContext);
		connection.Peers.Server.ExportKeyingMaterial("EXPORTER-Test-Label"u8, [], withEmptyContext);
		connection.Peers.Server.ExportKeyingMaterial("EXPORTER-Test-Label"u8, "context"u8, withContext);

		// RFC 9846, Section 7.5: TLS-Exporter(label, context_value, key_length) = HKDF-Expand-Label(Derive-Secret(Secret, label, ""), "exporter", Hash(context_value), key_length), with the "tls13 " prefix of Section 7.1.
		byte[] emptyHash = SHA256.HashData([]);
		byte[] labelSecret = TlsPskOnlyConnection.ExpandLabel(connection.ExporterSecret, "EXPORTER-Test-Label", emptyHash, 32);
		string expected = Convert.ToHexString(TlsPskOnlyConnection.ExpandLabel(labelSecret, "exporter", emptyHash, 40));
		string expectedWithContext = Convert.ToHexString(TlsPskOnlyConnection.ExpandLabel(labelSecret, "exporter", SHA256.HashData("context"u8), 40));

		// 9846-7.5-1: "Implementations MUST use the exporter_secret unless explicitly specified by the application".
		// No context hashes as an empty one, so the two give the same keys, unlike in RFC 5705.
		await Assert.That(Convert.ToHexString(withoutContext)).IsEqualTo(expected);
		await Assert.That(Convert.ToHexString(withEmptyContext)).IsEqualTo(expected);
		await Assert.That(Convert.ToHexString(withContext)).IsEqualTo(expectedWithContext);
	}

	[Test]
	[RunsTls]
	[Covers("9846-5.3-1")]
	public async Task IndependentlyDerivedKeysOfTls_OpenEveryRecordFromSequenceNumberZero()
	{
		using TlsPskOnlyConnection connection = new();
		ProtocolPeers peers = connection.Peers;
		peers.Handshake();
		List<byte[]> sent = [.. peers.ClientSent];
		sent.Add(peers.Write(peers.Client, "epoch 3"u8));
		peers.Client.Core.UpdateKeys();
		sent.AddRange(peers.Drain(peers.Client));
		sent.Add(peers.Write(peers.Client, "epoch 4"u8));
		List<TlsRecord> records = [.. ConformanceHandshake.TlsRecords(sent).Where(static record => record.Type is ContentType.ApplicationData)];
		TlsTrafficKeys handshake = connection.ClientHandshakeKeys;
		TlsTrafficKeys application = connection.ClientApplicationKeys;

		// The client's protected records, in order: its Finished under the handshake keys, then data and its KeyUpdate under the first application keys, then data under the next ones.
		(ContentType Type, byte[] Content)?[] opened = [handshake.TryOpen(records[0], 0), application.TryOpen(records[1], 0), application.TryOpen(records[2], 1), application.Next().TryOpen(records[3], 0)];

		// 9846-5.3-1: "the first record transmitted under a particular traffic key MUST use sequence number 0", and the next ones count on: each record opens under the number that counts it from the first record of its keys, and under no other.
		await Assert.That(records).Count().IsEqualTo(4);
		await Assert.That(string.Join(",", opened.Select(static record => record?.Type))).IsEqualTo("Handshake,ApplicationData,Handshake,ApplicationData");
		await Assert.That(opened[0]?.Content[0]).IsEqualTo((byte)HandshakeType.Finished);
		await Assert.That(opened[1]?.Content).IsEquivalentTo("epoch 3"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(opened[2]?.Content[0]).IsEqualTo((byte)HandshakeType.KeyUpdate);
		await Assert.That(opened[3]?.Content).IsEquivalentTo("epoch 4"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(handshake.TryOpen(records[0], 1)).IsNull();
		await Assert.That(application.TryOpen(records[1], 1)).IsNull();
		await Assert.That(application.Next().TryOpen(records[3], 1)).IsNull();
	}

	[Test]
	[RunsTls]
	[Covers("9846-5.5-3")]
	public async Task RecordsOfTlsBeyondTheSendersLimit_AreRead()
	{
		using TlsPskOnlyConnection connection = new();
		ProtocolPeers peers = connection.Peers;
		peers.Handshake();
		RecordProtection readKeys = StreamReadKeys(peers.Server);
		ulong limit = readKeys.SequenceLimit;
		// The server reads on from just below the limit, as if the client had sent that many records.
		// The client's own keys refuse to seal there (RFC 9846, Section 5.5), so the records are sealed apart from the library, under the numbers that the server counts.
		readKeys.NextSequence = limit - 2;
		TlsTrafficKeys keys = connection.ClientApplicationKeys;
		List<string> read = [];
		for (ulong sequence = limit - 2; sequence < limit + 3; ++sequence)
		{
			read.Add(Encoding.ASCII.GetString(peers.Read(peers.Server, keys.Seal(ContentType.ApplicationData, Encoding.ASCII.GetBytes(sequence.ToString(CultureInfo.InvariantCulture)), sequence))));
		}

		// 9846-5.5-3: "Receiving implementations SHOULD NOT enforce these limits": 2^24.5 records is where an AES-GCM sender stops, and the receiver reads on past it.
		await Assert.That(limit).IsEqualTo(23_726_566UL);
		await Assert.That(string.Join(",", read)).IsEqualTo(string.Join(",", Enumerable.Range(0, 5).Select(offset => (limit - 2 + (ulong)offset).ToString(CultureInfo.InvariantCulture))));
		await Assert.That(readKeys.NextSequence).IsEqualTo(limit + 3);
	}

	[Test]
	[RunsTls]
	[Covers("9846-5.3-2")]
	public async Task RecordOfTlsUnderTheLastSequenceNumber_EndsTheConnectionRatherThanWrap()
	{
		using TlsPskOnlyConnection connection = new();
		ProtocolPeers peers = connection.Peers;
		peers.Handshake();
		RecordProtection readKeys = StreamReadKeys(peers.Server);
		ulong closeNotifySequence = ApplicationWriteKeys(peers.Server).NextSequence;
		// The server reads on from the last implicit sequence number, after which the count would wrap to 0.
		// The record is sealed apart from the library, under that number, so that it would open there.
		readKeys.NextSequence = ulong.MaxValue;
		byte[] record = connection.ClientApplicationKeys.Seal(ContentType.ApplicationData, "last"u8, ulong.MaxValue);

		TlsException? failure = await Assert.That(() => peers.Receive(peers.Server, record)).Throws<TlsException>();
		(ContentType Type, byte[] Content)? closing = connection.ServerApplicationKeys.TryOpen(TlsRecords(peers.Drain(peers.Server)).Single(), closeNotifySequence);

		// 9846-5.3-2: "If a TLS implementation would need to wrap a sequence number, it MUST either rekey (Section 4.7.3) or terminate the connection": the server ends the connection with close_notify rather than open the record and count on from 0.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(readKeys.NextSequence).IsEqualTo(ulong.MaxValue);
		await Assert.That(closing?.Type).IsEqualTo(ContentType.Alert);
		await Assert.That(closing?.Content).IsEquivalentTo(new byte[] { 1, (byte)TlsAlertDescription.CloseNotify }, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9846-6.1-2")]
	public async Task CloseNotify_IsSentAsAWarning()
	{
		using PskOnlyConnection connection = new();
		connection.Handshake();
		byte[] datagram = new byte[64];
		connection.Client.Shutdown(datagram, out int written);

		OpenedRecord? closeNotify = connection.ClientApplicationKeys.TryOpen(datagram.AsSpan(0, written));

		// 9846-6.1-2: close_notify "MUST be sent with AlertLevel=warning", level 1.
		await Assert.That(closeNotify?.Type).IsEqualTo(ContentType.Alert);
		await Assert.That(Convert.ToHexString(closeNotify?.Content ?? [])).IsEqualTo("0100");
	}

	[Test]
	[Covers("9846-5.1-12")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RecordOfTwoAlerts_IsRefusedWithDecodeError(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte handshakeFailure = (byte)TlsAlertDescription.HandshakeFailure;
		byte[] record = peers.Client.Core.ProtectRecord(ContentType.Alert, [2, handshakeFailure, 2, handshakeFailure]);

		TlsAlertDescription? alert = Refusal(() => peers.Receive(peers.Server, record));

		// 9846-5.1-12: "a record with an Alert type MUST contain exactly one message"; one that holds two does not decode.
		// 1.2 lets a record hold several (RFC 5246, Section 6.2.1), which Rfc5246RecordInterleavingTests checks.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("5246-6.2.1-4")]
	[Covers("9846-5.1-13")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ZeroLengthApplicationData_IsSentAndDelivered(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record = peers.Write(peers.Client, []);
		(TlsEngineStatus read, byte[] delivered) = peers.Receive(peers.Server, record);

		// 9846-5.1-13 (5246-6.2.1-4 for 1.2): "Zero-length fragments of Application Data [...] MAY be sent", and the receiver takes them: a record of application data with no content, which the read delivers as such, and the connection goes on.
		await Assert.That(record.Length).IsGreaterThan(0);
		await Assert.That(read).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(delivered.Length).IsEqualTo(0);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-6.2.1-2")]
	[Covers("9846-5.1-19")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task TlsPlaintextRecordOfMoreThan2To14Bytes_EndsTheConnectionWithRecordOverflow(TestProtocol protocol)
	{
		// A ClientHello of 2^14 + 1 bytes, longer than a record holds, which the client writes in two records.
		using ProtocolPeers whole = new(protocol, ClientOptions(protocol), ServerOptions());
		using ProtocolPeers overflowing = new(protocol, ClientOptions(protocol), ServerOptions());
		whole.Client.Core.OutgoingMessageFilter = Lengthen;
		overflowing.Client.Core.OutgoingMessageFilter = Lengthen;
		List<byte[]> flight = overflowing.Start();
		List<TlsRecord> records = ConformanceHandshake.TlsRecords(flight);
		byte[] message = [.. records.SelectMany(static record => record.Payload)];
		byte[] oneRecord = [(byte)ContentType.Handshake, (byte)(records[0].Version >> 8), (byte)records[0].Version, (byte)(message.Length >> 8), (byte)message.Length, .. message];

		TlsAlertDescription? alert = Refusal(() => overflowing.DeliverTo(overflowing.Server, [oneRecord]));
		whole.Handshake();

		// 9846-5.1-19: "An endpoint that receives a record that exceeds this length", 2^14 bytes, "MUST terminate the connection with a "record_overflow" alert" (5246-6.2.1-2 in 1.2).
		// The server takes the ClientHello in two records, and the same bytes in one record end the connection.
		await Assert.That(message.Length).IsEqualTo(StreamRecords.MaxPlaintextLength + 1);
		await Assert.That(string.Join(",", records.Select(static record => record.Payload.Length))).IsEqualTo($"{StreamRecords.MaxPlaintextLength},1");
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.RecordOverflow);
		await Assert.That(whole.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await AssertRoundTripAsync(whole);

		// Pads the ClientHello to 2^14 + 1 bytes, its header included, with an extension of an unassigned type.
		static byte[] Lengthen(HandshakeType type, byte[] body)
		{
			if (type is not HandshakeType.ClientHello)
			{
				return body;
			}

			ClientHello hello = ClientHello.Parse(body, stream: true);
			int padding = StreamRecords.MaxPlaintextLength + 1 - 4 - body.Length - 4;
			return HandshakeEdits.With(hello, extensions: HandshakeEdits.Insert(hello.Extensions, new Extension((ExtensionType)0xFE01, new byte[padding]))).Encode();
		}
	}

	[Test]
	[Covers("9846-5.1-15")]
	[Covers("9846-5.1-21")]
	[Covers("9846-E-4")]
	[Covers("9846-E.5-5")]
	[Covers("9846-E.5-10")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task EveryTlsRecordAfterTheInitialClientHello_SaysTls12(TestProtocol protocol)
	{
		// In 1.3 a server of secp256r1 alone sends a HelloRetryRequest, so the client sends a second ClientHello.
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = protocol.Versions is DtlsProtocols.Dtls13 ? [TlsKeyExchangeGroup.Secp256r1] : null;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		peers.Handshake();
		List<byte[]> fromClient = [.. peers.ClientSent, peers.Write(peers.Client, "data"u8)];
		List<byte[]> fromServer = [.. peers.ServerSent, peers.Write(peers.Server, "data"u8)];
		fromClient.Add(peers.Client.Shutdown());
		fromServer.Add(peers.Server.Shutdown());
		List<TlsRecord> initial = ConformanceHandshake.TlsRecords([fromClient[0]]);
		List<TlsRecord> later = [.. ConformanceHandshake.TlsRecords(fromClient.Skip(1)), .. ConformanceHandshake.TlsRecords(fromServer)];
		int clientHellos = ConformanceHandshake.TlsRecords(fromClient).Count(static record => record.Type is ContentType.Handshake && record.Payload[0] is (byte)HandshakeType.ClientHello);

		// 9846-5.1-15: legacy_record_version "MUST be set to 0x0303 for all records generated by a TLS 1.3 implementation other than an initial ClientHello", which may say 0x0301; 9846-5.1-21: a second ClientHello and a ServerHello too; 9846-E-4: an implementation that negotiates 1.2 sets the version of 1.2 from the ServerHello on; 9846-E.5-10: none says less than 0x0300.
		// The records are the handshake, application data and close_notify of both sides, the dummy ChangeCipherSpecs of 1.3 included.
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(clientHellos).IsEqualTo(protocol.Versions is DtlsProtocols.Dtls13 ? 2 : 1);
		await Assert.That(later.Select(static record => record.Type).Distinct()).Count().IsGreaterThanOrEqualTo(3);
		await Assert.That(later).All(static record => record.Version is 0x0303);
		await Assert.That(initial).All(static record => record.Version is 0x0301 or 0x0303);
		// 9846-E.5-5: no SSL 2.0 CLIENT-HELLO; the ClientHello goes in a TLS handshake record (content type 22), message type 1.
		await Assert.That(initial[0].Type).IsEqualTo(ContentType.Handshake);
		await Assert.That(initial[0].Payload[0]).IsEqualTo((byte)HandshakeType.ClientHello);
	}

	[Test]
	[Covers("5246-6.2.3.3-4")]
	[Covers("9846-E-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task LegacyRecordVersionOfProtectedRecords_IsAuthenticated(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] record = peers.Write(peers.Client, "ping"u8);
		// The version is the second and third bytes of the header of a TLS record and of a DTLS 1.2 one alike: 0x0302 in place of 0x0303, and 0xFEFC in place of 0xFEFD.
		byte[] altered = [.. record];
		altered[2] ^= 1;

		// 9846-E-2: TLSCiphertext.legacy_record_version "is included in the additional data for deprotection".
		// TLS 1.3 authenticates the record header.
		// TLS and DTLS 1.2 include the received version in the AEAD additional data (RFC 5246, Section 6.2.3.3 and RFC 6347, Section 4.1.2.1).
		// An altered version causes bad_record_mac in TLS (5246-6.2.3.3-4).
		// DTLS discards that record and accepts the original (RFC 6347, Section 4.1.2.7).
		if (protocol.IsStream)
		{
			await Assert.That(Refusal(() => peers.Receive(peers.Server, altered))).IsEqualTo(TlsAlertDescription.BadRecordMac);
			return;
		}

		(TlsEngineStatus status, byte[] delivered) = peers.Receive(peers.Server, altered);
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(delivered).IsEmpty();
		await Assert.That(peers.Read(peers.Server, record)).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9846-5.1-17")]
	[Covers("9846-E-1")]
	[Covers("9846-E.2-4")]
	[MatrixDataSource]
	public async Task LegacyRecordVersionOfTlsPlaintextRecords_IsIgnored([Matrix(TestProtocol.Tls12, TestProtocol.Tls13)] TestProtocol protocol, [Matrix((ushort)0x0000, (ushort)0x0300, (ushort)0x1234, (ushort)0xFEFD)] ushort version)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		int edited = 0;
		bool clientProtects = false;
		bool serverProtects = false;

		// Every unprotected record either side sends, the ClientHello, ServerHello, the rest of the hellos of 1.2 and the ChangeCipherSpecs, arrives with another version.
		// A record of 1.3 under keys goes as application_data, and one of 1.2 after the ChangeCipherSpec of its sender.
		List<byte[]> flight = peers.Start();
		for (int round = 0; round < 8 && !(peers.Client.IsHandshakeComplete && peers.Server.IsHandshakeComplete); ++round)
		{
			List<byte[]> answer = peers.DeliverTo(peers.Server, Edit(flight, ref clientProtects));
			flight = peers.DeliverTo(peers.Client, Edit(answer, ref serverProtects));
		}

		// 9846-5.1-17: legacy_record_version "is deprecated and MUST be ignored for all purposes"; 9846-E-1 and 9846-E.2-4 say the same, the latter of servers.
		await Assert.That(edited).IsGreaterThanOrEqualTo(protocol.Versions is DtlsProtocols.Dtls13 ? 4 : 6);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await AssertRoundTripAsync(peers);

		List<byte[]> Edit(List<byte[]> sent, ref bool protects)
		{
			byte[] bytes = [.. sent.SelectMany(static chunk => chunk)];
			int offset = 0;
			foreach (TlsRecord record in ConformanceHandshake.TlsRecords([bytes]))
			{
				if (!protects && record.Type is not ContentType.ApplicationData)
				{
					bytes[offset + 1] = (byte)(version >> 8);
					bytes[offset + 2] = (byte)version;
					++edited;
				}

				protects |= record.Type is ContentType.ChangeCipherSpec && protocol.Versions is DtlsProtocols.Dtls12;
				offset += TlsRecord.HeaderLength + record.Payload.Length;
			}

			return bytes.Length is 0 ? [] : [bytes];
		}
	}

	[Test]
	[Covers("9846-5.1-19")]
	public async Task PlaintextRecordOfMoreThan2To14Bytes_IsDropped()
	{
		// A P-256 share keeps the ServerHello in one record.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<WireRecord> flight = [.. SessionPump.Drain(server).SelectMany(static datagram => WireRecord.Split(datagram))];
		WireRecord serverHello = flight[0];
		// The ServerHello fragment, repeated as a retransmission would, until the record carries more than 2^14 bytes.
		int copies = DtlsEngine.MaxPlaintextRecordSize / serverHello.Payload.Length + 1;
		byte[] payload = [.. Enumerable.Repeat(serverHello.Payload, copies).SelectMany(static fragment => fragment)];
		byte[] oversized = [.. serverHello.Bytes.AsSpan(0, 11), (byte)(payload.Length >> 8), (byte)payload.Length, .. payload];
		List<byte[]> rest = [.. flight.Skip(1).Select(static record => record.Bytes)];

		SessionPump.Receive(client, [oversized, .. rest]);
		bool completed = client.IsHandshakeComplete;
		SessionPump.Receive(client, [serverHello.Bytes, .. rest]);

		// 9846-5.1-19: a record that exceeds 2^14 bytes is an error; DTLS drops it (RFC 9147, Section 4.5.2), so the ServerHello in it does not count, and the one in a record of the right size does.
		await Assert.That(serverHello.FirstByte).IsEqualTo((byte)ContentType.Handshake);
		await Assert.That(payload.Length).IsGreaterThan(DtlsEngine.MaxPlaintextRecordSize);
		await Assert.That(completed).IsFalse();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("9846-5.4-5")]
	[Covers("9846-5.4-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task InnerPlaintextOfZerosAlone_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		// Content type 0 and no content: the inner plaintext and its padding are all zeros.
		byte[] record = peers.Client.Core.ProtectRecord(0, []);
		// The rest of the caller's buffer holds bytes that would pass for the application_data content type; it is long enough for the record to open into it.
		byte[] destination = [.. Enumerable.Repeat((byte)ContentType.ApplicationData, 64)];

		TlsAlertDescription? alert = Refusal(() => peers.Server.Read(record, destination, out _, out _));

		// 9846-5.4-6: "If a receiving implementation does not find a non-zero octet in the cleartext, it MUST terminate the connection with an "unexpected_message" alert"; 9846-5.4-5: it "MUST limit [its] scanning to the cleartext returned from the AEAD decryption".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-5.5-3")]
	public async Task RecordsBeyondTheSendersLimit_AreRead()
	{
		using PskOnlyConnection connection = new();
		connection.Handshake();
		TrafficKeys keys = connection.ClientApplicationKeys;
		// 2^24.5 records is where an AES-GCM sender stops (RFC 9846, Section 5.5); steps of 30,000 keep each number within reach of the 16 bits in the header (RFC 9147, Section 4.2.2).
		const ulong limit = 23_726_566;
		int read = 0;
		ulong sequence = 30_000;
		for (; sequence < limit + 30_000; sequence += 30_000)
		{
			read += connection.Server.Read(keys.Seal(ContentType.ApplicationData, "x"u8, sequence), new byte[64], out _, out _) is TlsEngineStatus.Complete ? 1 : 0;
		}

		// 9846-5.5-3: "Receiving implementations SHOULD NOT enforce these limits".
		await Assert.That(sequence).IsGreaterThan(limit);
		await Assert.That(read).IsEqualTo((int)(limit / 30_000) + 1);
	}

	[Test]
	[Covers("9846-6-4")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	public async Task FailedConnection_ForgetsItsKeyShare(TestProtocol protocol, bool server)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false));
		List<byte[]> flight = peers.Start();
		// The client of 1.3 holds its key share from its ClientHello until the ServerHello.
		TlsEngineBase failing = peers.Client;
		if (server)
		{
			// The server of 1.2 holds its key share from its ServerKeyExchange until the ClientKeyExchange.
			peers.DeliverTo(peers.Server, flight);
			failing = peers.Server;
		}

		bool heldBefore = failing.Core.HoldsEphemeralKey;
		// A fatal handshake_failure arrives in the clear before the peer's key share.
		byte[] alertRecord = protocol.IsStream
			? [21, 3, 3, 0, 2, 2, (byte)TlsAlertDescription.HandshakeFailure]
			: [21, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 40, 0, 2, 2, (byte)TlsAlertDescription.HandshakeFailure];
		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(failing, [alertRecord]));

		// 9846-6-4: "Servers and clients MUST forget the secret values and keys established in failed connections".
		await Assert.That(heldBefore).IsTrue();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(failing.Core.HoldsEphemeralKey).IsFalse();
	}

	/// <summary>
	/// Runs a handshake that <paramref name="refusing" /> ends, hands what it sends then to the other peer, and returns the alert that peer reads and the record it came in.
	/// </summary>
	/// <remarks>A TLS 1.3 peer may send the ChangeCipherSpec of middlebox compatibility mode before its first protected record, which is passed over.</remarks>
	private static (TlsAlert Alert, AlertRecord Record) DeliverFailureAlert(ProtocolPeers peers, TlsEngineBase refusing)
	{
		TlsEngineBase peer = refusing == peers.Client ? peers.Server : peers.Client;
		ConformanceHandshake.Refusal(peers, refusing);
		List<byte[]> sent = peers.Drain(refusing);
		Refusal(() => peers.DeliverTo(peer, sent));
		TlsAlert? received = null;
		while (peer.TryDequeueAlert(out TlsAlert alert))
		{
			received ??= alert.IsReceived ? alert : null;
		}

		AlertRecord record;
		if (peers.Protocol.IsStream)
		{
			// The alert is the last record that the refusing peer sent.
			// A TLS 1.3 record is protected when it goes as application_data (RFC 9846, Section 5.2), a TLS 1.2 one when its sender has sent its ChangeCipherSpec before it (RFC 5246, Section 7.1).
			TlsRecord tlsRecord = ConformanceHandshake.TlsRecords(sent).Single(static tlsRecord => tlsRecord.Type is not ContentType.ChangeCipherSpec);
			List<TlsRecord> all = ConformanceHandshake.TlsRecords(refusing == peers.Client ? peers.ClientSent : peers.ServerSent);
			bool afterChangeCipherSpec = all.Take(all.Count - 1).Any(static earlier => earlier.Type is ContentType.ChangeCipherSpec);
			record = new AlertRecord(tlsRecord.Type is ContentType.ApplicationData || afterChangeCipherSpec, tlsRecord.Payload);
		}
		else
		{
			WireRecord wireRecord = sent.SelectMany(static datagram => WireRecord.Split(datagram)).Single();
			record = new AlertRecord(wireRecord.IsUnified || wireRecord.Epoch is not 0, wireRecord.Payload);
		}

		return (received ?? throw new InvalidOperationException("No alert received."), record);
	}

	/// <summary>The record that carried an alert: whether keys protected it, and its payload after the record header, the ciphertext if protected.</summary>
	private sealed record AlertRecord(bool IsProtected, byte[] Payload);
}
