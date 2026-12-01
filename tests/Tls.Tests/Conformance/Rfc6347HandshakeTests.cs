using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// The DTLS 1.2 handshake rules of RFC 6347, Section 4.2, and those of RFC 5246, Section 7.4, that it keeps; the tests of the rules that TLS 1.2 keeps as well take a <see cref="TestProtocol" />, and those of the cookie exchange, epochs and message_seq keep to DTLS.
/// </summary>
public class Rfc6347HandshakeTests : DtlsTestBase
{
	[Test]
	[Covers("6347-4.2.1-3")]
	[Covers("6347-4.2.1-10")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task HelloVerifyRequest_MirrorsTheClientHelloSequenceNumbersAndSaysDtls10(bool stateless)
	{
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		ClientHello hello = FirstClientHello(client);
		// A client that sent other records before, so that its record sequence number is not the server's own next one.
		byte[] datagram = ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, 0, hello.Encode(), 7);

		List<byte[]> answer;
		if (stateless)
		{
			byte[] buffer = new byte[1500];
			DtlsClientHelloStatus status = serverContext.VerifyClientHello(datagram, new IPEndPoint(IPAddress.Loopback, 5684).Serialize(), buffer, out int written);
			await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
			answer = [buffer.AsSpan(0, written).ToArray()];
		}
		else
		{
			using DtlsEngine server = new(serverContext);
			server.Handshake(datagram, out _);
			answer = SessionPump.Drain(server);
		}

		WireMessage verifyRequest = PlaintextMessages(answer).Single();

		// 6347-4.2.1-10: "the server MUST use the record sequence number in the ClientHello as the record sequence number in the HelloVerifyRequest", and the message_seq of the ClientHello too (Section 4.2.2).
		await Assert.That(verifyRequest.Type).IsEqualTo(HandshakeType.HelloVerifyRequest);
		await Assert.That(verifyRequest.RecordSequence).IsEqualTo(7UL);
		await Assert.That(verifyRequest.MessageSequence).IsEqualTo((ushort)0);
		// 6347-4.2.1-3: "DTLS 1.2 server implementations SHOULD use DTLS version 1.0 regardless of the version of TLS that is expected to be negotiated" in server_version, {254, 255}.
		await Assert.That(Convert.ToHexString(verifyRequest.Body.AsSpan(0, 2))).IsEqualTo("FEFF");
	}

	[Test]
	[Covers("6347-4.2.1-20")]
	public async Task SecondHelloVerifyRequest_GetsAnotherClientHelloWithItsCookie()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		ClientHello first = FirstClientHello(client);
		SessionPump.Receive(client, [ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, 0, HelloVerifyRequest.Encode([1, 1, 1, 1]), 0)]);
		ClientHelloVerifier.InitialHello second = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");

		// The server lost its cookie secret, say, and asks again for the ClientHello that carries the first cookie.
		SessionPump.Receive(client, [ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, 1, HelloVerifyRequest.Encode([2, 2, 2, 2, 2]), 1)]);
		ClientHelloVerifier.InitialHello third = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");

		// 6347-4.2.1-20: "Clients SHOULD handle this by sending a new ClientHello with a cookie in response to the new HelloVerifyRequest."
		await Assert.That(Convert.ToHexString(second.Hello.Cookie)).IsEqualTo("01010101");
		await Assert.That(third.MessageSequence).IsEqualTo((ushort)2);
		await Assert.That(Convert.ToHexString(third.Hello.Cookie)).IsEqualTo("0202020202");
		// The rest of the ClientHello stays that of the first (Section 4.2.1).
		await Assert.That(Convert.ToHexString(third.Hello.Random)).IsEqualTo(Convert.ToHexString(first.Random));
	}

	[Test]
	[Covers("5246-7.4.9-1")]
	[Arguments(TestProtocol.Tls12, true, false)]
	[Arguments(TestProtocol.Tls12, false, false)]
	[Arguments(TestProtocol.Tls12, true, true)]
	[Arguments(TestProtocol.Tls12, false, true)]
	[Arguments(TestProtocol.Dtls12, true, false)]
	[Arguments(TestProtocol.Dtls12, false, false)]
	[Arguments(TestProtocol.Dtls12, true, true)]
	[Arguments(TestProtocol.Dtls12, false, true)]
	public async Task TamperedFinishedOf12_IsRefusedWithDecryptError(TestProtocol protocol, bool serverTampers, bool abbreviated)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		if (abbreviated)
		{
			endpoints.Connect().Dispose();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		bool echoed = false;
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			// The server echoes the session ID of the ClientHello when it takes the ticket (RFC 5077, Section 3.4).
			echoed |= type is HandshakeType.ServerHello && ServerHello.Parse(body).SessionId.Length is not 0;
			return serverTampers ? Tamper(type, body) : body;
		};
		if (!serverTampers)
		{
			peers.Client.Core.OutgoingMessageFilter = Tamper;
		}

		TlsAlertDescription? alert = Refusal(peers, serverTampers ? peers.Client : peers.Server);

		// 5246-7.4.9-1: "Recipients of Finished messages MUST verify that the contents are correct", and a wrong verify_data is decrypt_error (RFC 5246, Section 7.2.2), whether the Finished ends a full or an abbreviated handshake.
		await Assert.That(echoed).IsEqualTo(abbreviated);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("5246-7.4-1")]
	[Arguments(TestProtocol.Tls12, (byte)HandshakeType.ServerHello, (byte)HandshakeType.Certificate)]
	[Arguments(TestProtocol.Tls12, (byte)HandshakeType.Certificate, (byte)HandshakeType.ServerKeyExchange)]
	[Arguments(TestProtocol.Tls12, (byte)HandshakeType.ServerKeyExchange, (byte)HandshakeType.ServerHelloDone)]
	[Arguments(TestProtocol.Dtls12, (byte)HandshakeType.ServerHello, (byte)HandshakeType.Certificate)]
	[Arguments(TestProtocol.Dtls12, (byte)HandshakeType.Certificate, (byte)HandshakeType.ServerKeyExchange)]
	[Arguments(TestProtocol.Dtls12, (byte)HandshakeType.ServerKeyExchange, (byte)HandshakeType.ServerHelloDone)]
	public async Task ServerFlightOutOfOrder_IsRefusedWithUnexpectedMessage(TestProtocol protocol, byte earlier, byte later)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false));
		List<byte[]> flight = peers.DeliverTo(peers.Server, peers.Start());
		byte[] reordered = Swap(protocol, PlaintextMessages(protocol, flight), (HandshakeType)earlier, (HandshakeType)later);

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [reordered]));

		// 5246-7.4-1: "The handshake protocol messages are presented below in the order they MUST be sent"; the receiver refuses a message out of that order, though in DTLS it comes at the next message_seq, with unexpected_message (RFC 5246, Section 7.2.2).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("5246-7.4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientFlightOutOfOrder_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptionsTrusting(clientCertificate, required: true), cookieRequired: false);
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), serverOptions);
		List<byte[]> flight = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start()));
		// The CertificateVerify where the ClientKeyExchange belongs; the protected Finished is left out.
		byte[] reordered = Swap(protocol, PlaintextMessages(protocol, flight), HandshakeType.ClientKeyExchange, HandshakeType.CertificateVerify);

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [reordered]));

		// 5246-7.4-1: the client's flight goes Certificate, ClientKeyExchange, CertificateVerify, and the server refuses another order.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("5246-7.4.1.3-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerRandom_IsIndependentOfTheClientRandom(TestProtocol protocol)
	{
		ClientHello hello = With(FirstClientHello(protocol, ClientOptions(protocol)), random: new byte[32]);
		byte[] sent = EncodePlaintextMessage(protocol, HandshakeType.ClientHello, hello.Encode());

		List<string> randoms = [];
		for (int i = 0; i < 2; ++i)
		{
			using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(protocol.Versions), cookieRequired: false));
			randoms.Add(Convert.ToHexString(ServerHello.Parse(LastMessage(protocol, peers.DeliverTo(peers.Server, [sent]), HandshakeType.ServerHello)).Random));
		}

		// 5246-7.4.1.3-1: the server random "MUST be independently generated from the ClientHello.random", so the same ClientHello gets two different randoms, neither of them the client's.
		await Assert.That(randoms[0]).IsNotEqualTo(randoms[1]);
		await Assert.That(randoms).DoesNotContain(Convert.ToHexString(hello.Random));
	}

	[Test]
	[Covers("5246-7.4.1.2-11")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task ClientHelloWithoutExtensions_IsReadAndRefusedForTheMissingExtendedMasterSecret(TestProtocol protocol, bool emptyBlock)
	{
		byte[] body = With(FirstClientHello(protocol, ClientOptions(protocol)), extensions: []).Encode();
		// Without the block, the ClientHello ends after compression_methods; with it, an empty extensions list follows.
		body = emptyBlock ? body : body.AsSpan(0, body.Length - 2).ToArray();
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(protocol.Versions), cookieRequired: false));

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [EncodePlaintextMessage(protocol, HandshakeType.ClientHello, body)]));

		// 5246-7.4.1.2-11: "A server MUST accept ClientHello messages both with and without the extensions field", so neither is a decode_error; this server then refuses either for lacking extended_master_secret, with handshake_failure (RFC 7627, Section 5.2).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5246-7.4.1.4-3")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task HelloExtensionsInReverseOrder_AreAccepted(TestProtocol protocol, bool serverHello)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		EditHelloExtensions(peers, serverHello, static extensions => [.. Enumerable.Reverse(extensions)]);

		peers.Handshake();

		// 5246-7.4.1.4-3: "the extensions MAY appear in any order"; only pre_shared_key, which 1.2 does not have, must come last (RFC 9846, Section 4.3).
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.1.4-4")]
	[Arguments(TestProtocol.Tls12, false, (ushort)ExtensionType.SupportedGroups)]
	[Arguments(TestProtocol.Tls12, false, (ushort)0x7a7a)]
	[Arguments(TestProtocol.Tls12, true, (ushort)ExtensionType.ExtendedMasterSecret)]
	[Arguments(TestProtocol.Tls12, true, (ushort)ExtensionType.SupportedGroups)]
	[Arguments(TestProtocol.Dtls12, false, (ushort)ExtensionType.SupportedGroups)]
	[Arguments(TestProtocol.Dtls12, false, (ushort)0x7a7a)]
	[Arguments(TestProtocol.Dtls12, true, (ushort)ExtensionType.ExtendedMasterSecret)]
	[Arguments(TestProtocol.Dtls12, true, (ushort)ExtensionType.SupportedGroups)]
	public async Task HelloWithADuplicateExtension_IsRefused(TestProtocol protocol, bool serverHello, ushort type)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// A second copy of an extension the hello has, or two copies of one that it lacks: an unknown one, or supported_groups in a ServerHello.
		EditHelloExtensions(peers, serverHello, extensions => Extension.Find(extensions, (ExtensionType)type) is { } data ? [.. extensions, new Extension(type, data)] : [.. extensions, new Extension(type, []), new Extension(type, [])]);

		TlsAlertDescription? alert = Refusal(peers, serverHello ? peers.Client : peers.Server);

		// 5246-7.4.1.4-4: "There MUST NOT be more than one extension of the same type", known or not; the receiver refuses the hello, with illegal_parameter as RFC 9846, Section 4.3 has it.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("5246-7.4.1.4.1-6")]
	[Covers("5246-7.4.1.4-4")]
	[Covers("9846-4.3.7-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task HellosOf12_CarryEachExtensionOnce(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Handshake();

		ClientHello clientHello = ClientHello.Parse(LastMessage(protocol, peers.ClientSent, HandshakeType.ClientHello), protocol.IsStream);
		ServerHello serverHello = ServerHello.Parse(LastMessage(protocol, peers.ServerSent, HandshakeType.ServerHello));

		// 5246-7.4.1.4-4, for what this library sends; 5246-7.4.1.4.1-6: of signature_algorithms, "Servers MUST NOT send this extension."; and supported_groups, which only a 1.3 server sends (9846-4.3.7-C1), though the ClientHello has it.
		await Assert.That(clientHello.Extensions).IsNotEmpty();
		await Assert.That(clientHello.Extensions.DistinctBy(static extension => extension.Type)).Count().IsEqualTo(clientHello.Extensions.Count);
		await Assert.That(serverHello.Extensions).IsNotEmpty();
		await Assert.That(serverHello.Extensions.DistinctBy(static extension => extension.Type)).Count().IsEqualTo(serverHello.Extensions.Count);
		await Assert.That(serverHello.FindExtension(ExtensionType.SignatureAlgorithms)).IsNull();
		await Assert.That(clientHello.FindExtension(ExtensionType.SupportedGroups)).IsNotNull();
		await Assert.That(serverHello.FindExtension(ExtensionType.SupportedGroups)).IsNull();
	}

	[Test]
	[Covers("5246-7.4.1.4.1-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerHelloWithSignatureAlgorithms_IsRefused(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = EditServerHelloExtensions(static extensions => [.. extensions, new Extension(ExtensionType.SignatureAlgorithms, [0, 2, 4, 3])]);

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 5246-7.4.1.4.1-6: "Servers MUST NOT send this extension", so a ServerHello that does is broken, and the client does not go on with it.
		await Assert.That(alert).IsNotNull();
	}

	[Test]
	[Covers("5246-7.4.1.4.1-4")]
	[Covers("9846-4.3.3-19")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ClientHelloWithoutSignatureAlgorithms_GetsOnlyAPskSuite(bool psk)
	{
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls12);
		serverOptions.PskKeyResolver = PskServerOptions().PskKeyResolver;
		using DtlsConfiguration clientContext = psk ? DtlsConfiguration.CreateClient(PskClientOptions(TestProtocol.Dtls)) : ClientContext(DtlsProtocols.Dtls12);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = ServerEngine(serverOptions);
		client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Without(extensions, ExtensionType.SignatureAlgorithms));

		TlsAlertDescription? alert = Refusal(new SessionPump(client, server), server);

		// Without signature_algorithms, TLS 1.2 assumes SHA-1 (5246-7.4.1.4.1-4), which RFC 9155, Section 4 prohibits.
		// So a server that would sign refuses with handshake_failure, while ECDHE_PSK, which signs nothing, is negotiated.
		await Assert.That(alert).IsEqualTo(psk ? null : TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5246-7.4.3-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloWithOnlyRsaSchemes_GetsNoEcdsaSuite(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// rsa_pss_rsae_sha256 and rsa_pkcs1_sha256 alone, while the server's key is ECDSA.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Replace(extensions, new Extension(ExtensionType.SignatureAlgorithms, [0, 4, 0x08, 0x04, 0x04, 0x01])), protocol.IsStream);

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 5246-7.4.3-3: "the server MUST check any candidate cipher suites against the "signature_algorithms" extension before selecting them"; no ECDHE_ECDSA suite can be signed for this client, so none is selected.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5246-7.4.1.1-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerOf12_NeverSendsAHelloRequest(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		peers.Handshake();
		await AssertRoundTripAsync(peers);

		// 5246-7.4.1.1-2: "Servers SHOULD NOT send a HelloRequest immediately upon the client's initial connection": none goes on the wire in the clear, nor among the messages that the server protects.
		await Assert.That(PlaintextMessages(protocol, peers.ServerSent).Select(static message => message.Type)).Contains(HandshakeType.ServerHello).And.DoesNotContain(HandshakeType.HelloRequest);
		await Assert.That(sent.Select(static message => message.Type)).Contains(HandshakeType.Finished).And.DoesNotContain(HandshakeType.HelloRequest);
	}

	[Test]
	[Covers("5246-E.1-5")]
	[Covers("8996-5-6")]
	[Arguments(TestProtocol.Tls12, (ushort)0x0300)]
	[Arguments(TestProtocol.Tls12, (ushort)0x0301)]
	[Arguments(TestProtocol.Tls12, (ushort)0x0302)]
	[Arguments(TestProtocol.Tls12, (ushort)0x0303)]
	[Arguments(TestProtocol.Dtls12, (ushort)0xFEFF)]
	[Arguments(TestProtocol.Dtls12, (ushort)0xFEFD)]
	[Arguments(TestProtocol.Dtls12, (ushort)0xFE00)]
	[Arguments(TestProtocol.Dtls12, (ushort)0x0300)]
	public async Task ClientHelloRecordVersion_IsNotChecked(TestProtocol protocol, ushort version)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		byte[] sent = peers.Start().Single();
		sent[1] = (byte)(version >> 8);
		sent[2] = (byte)version;

		List<WireMessage> answer = PlaintextMessages(protocol, peers.DeliverTo(peers.Server, [sent]));

		// 5246-E.1-5, 8996-5-6: servers "MUST accept any value {03,XX} (including {03,00}) as the record layer version number for ClientHello", {254,XX} in DTLS; the answer is the flight of an accepted ClientHello, which starts with the ServerHello, or in DTLS its HelloVerifyRequest alone.
		await Assert.That(protocol.IsStream ? answer[0].Type : answer.Single().Type).IsEqualTo(protocol.IsStream ? HandshakeType.ServerHello : HandshakeType.HelloVerifyRequest);
		await Assert.That(peers.Server.Core.IsFaulted).IsFalse();
	}

	/// <summary>Has the server rewrite the extensions of its ServerHello, or the client those of its ClientHello.</summary>
	private static void EditHelloExtensions(ProtocolPeers peers, bool serverHello, Func<List<Extension>, List<Extension>> edit)
	{
		if (serverHello)
		{
			peers.Server.Core.OutgoingMessageFilter = EditServerHelloExtensions(edit);
		}
		else
		{
			peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(edit, peers.Protocol.IsStream);
		}
	}

	/// <summary>Flips a bit of the verify_data of a Finished.</summary>
	private static byte[] Tamper(HandshakeType type, byte[] body)
	{
		return type is HandshakeType.Finished ? [.. body.AsSpan(0, body.Length - 1), (byte)(body[^1] ^ 1)] : body;
	}

	[Test]
	[Covers("5246-7.2.2-8")]
	[Covers("5246-7.2.2-9")]
	[Covers("5246-7.2.2-10")]
	[Covers("7925-6-1")]
	[Covers("7925-6-4")]
	// Engines of both protocols send their alerts with a TlsAlertDescription, which the test reads, with no protocol.
	[RunsTls]
	[RunsDtls]
	public async Task AlertDescriptions_HaveNoReservedValue()
	{
		// 5246-7.2.2-8, -9, -10, 7925-6-1: decryption_failed_RESERVED (21), no_certificate_RESERVED (41) and export_restriction_RESERVED (60) "MUST NOT be sent by compliant implementations"; 7925-6-4: nor decompression_failure (30), without compression.
		// An alert is sent only with a TlsAlertDescription, which has none of them.
		byte[] reserved = [21, 30, 41, 60];

		await Assert.That(Enum.GetValues<TlsAlertDescription>().Select(static value => (byte)value).Intersect(reserved)).IsEmpty();
	}

	[Test]
	[Covers("6347-4.1-1")]
	[Covers("6347-4.1-9")]
	public async Task RenegotiatingClientHello_IsRefusedAndTheEpochStaysOne()
	{
		(DtlsEngine client, DtlsEngine server) = Connect(DtlsProtocols.Dtls12);
		using (client)
		using (server)
		{
			using DtlsEngine other = ClientEngine(DtlsProtocols.Dtls12);
			byte[] body = FirstClientHello(other).Encode();
			byte[] message = new byte[HandshakeMessage.HeaderSize + body.Length];
			HandshakeMessage.WriteHeader(message, HandshakeType.ClientHello, body.Length, 0, 0, body.Length);
			body.CopyTo(message, HandshakeMessage.HeaderSize);

			server.Read(client.Core.ProtectRecord(ContentType.Handshake, message), new byte[64], out _, out _);
			List<WireRecord> answer = [.. SessionPump.Drain(server).SelectMany(static datagram => WireRecord.Split(datagram))];
			byte[] next = SessionPump.Write(server, "after"u8);

			// 6347-4.1-1 and 6347-4.1-9: no epoch is used twice and none wraps, as there is no epoch after 1: a ClientHello that would renegotiate gets a no_renegotiation alert in epoch 1 (RFC 5246, Section 7.2.2), and records go on in epoch 1.
			await Assert.That(answer.Single().FirstByte).IsEqualTo((byte)ContentType.Alert);
			await Assert.That(answer.Single().Epoch).IsEqualTo(1UL);
			await Assert.That(WireRecord.Split(next).Single().Epoch).IsEqualTo(1UL);
			await Assert.That(SessionPump.Read(client, next)).IsEquivalentTo("after"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		}
	}

	[Test]
	[Covers("5246-7.2.1-1")]
	[Covers("9846-6.1-2")]
	[Covers("9846-6.1-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CloseNotifyDuringTheHandshake_IsAnsweredWithCloseNotify(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<byte[]> flight = peers.Start();
		if (!protocol.IsStream)
		{
			// Through the DTLS cookie exchange.
			flight = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, flight));
		}

		// To the server's flight, which leaves the server waiting for the client's.
		List<byte[]> answer = peers.DeliverTo(peers.Server, flight);
		if (protocol is TestProtocol.Tls13)
		{
			// The client takes the ServerHello first, whose handshake keys it protects its close_notify with (RFC 9846, Appendix A.1); the alerts of a client that has not, in the clear, are read too (Rfc9846UnprotectedAlertTests).
			TlsRecord serverHello = TlsRecords(answer)[0];
			peers.DeliverTo(peers.Client, [[(byte)serverHello.Type, (byte)(serverHello.Version >> 8), (byte)serverHello.Version, (byte)(serverHello.Payload.Length >> 8), (byte)serverHello.Payload.Length, .. serverHello.Payload]]);
		}

		byte[] closing = peers.Client.Shutdown();
		if (protocol.IsStream)
		{
			// The alerts of the client, user_canceled and close_notify (RFC 5246, Section 7.2.1): in the clear in TLS 1.2, which has no keys yet; protected in TLS 1.3, whose protected records all go as application_data (RFC 9846, Section 5.2).
			List<TlsRecord> records = TlsRecords([closing]);
			await Assert.That(records).IsNotEmpty();
			await Assert.That(records).All(record => record.Type == (protocol is TestProtocol.Tls13 ? ContentType.ApplicationData : ContentType.Alert));
		}

		peers.Server.DequeueAlerts();
		TlsAlertDescription? failure = Refusal(() => peers.DeliverTo(peers.Server, [closing]));
		List<TlsAlert> sent = [.. (peers.Server.DequeueAlerts() ?? []).Where(static alert => !alert.IsReceived)];

		// 5246-7.2.1-1: "The other party MUST respond with a close_notify alert of its own and close down the connection immediately"; in 1.3 the handshake that ends closes the write side, which RFC 9846, Section 6.1 precedes with a close_notify too.
		await Assert.That(failure).IsEqualTo(TlsAlertDescription.CloseNotify);
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(sent).HasSingleItem();
		await Assert.That(sent[0]).IsEqualTo(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, IsReceived: false));
		await Assert.That(peers.Server.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.1-4")]
	[Covers("6347-4.2.1-5")]
	[Arguments((ushort)0xFEFF)]
	[Arguments((ushort)0xFEFD)]
	public async Task HelloVerifyRequestVersion_OnlyFramesTheMessage(ushort version)
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine();
		List<ClientHello> hellos = [];
		client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ClientHello)
			{
				hellos.Add(ClientHello.Parse(body));
			}

			return body;
		};
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		WireMessage verifyRequest = PlaintextMessages(SessionPump.Drain(server)).Single();
		// The server's HelloVerifyRequest with server_version set to DTLS 1.0 ({254, 255}) or DTLS 1.2 ({254, 253}).
		byte[] body = [(byte)(version >> 8), (byte)version, .. verifyRequest.Body.AsSpan(2)];

		SessionPump.Receive(client, [ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, verifyRequest.MessageSequence, body, verifyRequest.RecordSequence)]);
		new SessionPump(client, server).Exchange();

		// 6347-4.2.1-4 and 6347-4.2.1-5 make the HelloVerifyRequest version a formatting hint.
		// Both DTLS 1.0 and 1.2 use the same format, so a 1.0 hint permits negotiation of 1.2.
		// The second ClientHello repeats the first with the cookie, and DTLS 1.2 is negotiated.
		await Assert.That(verifyRequest.Type).IsEqualTo(HandshakeType.HelloVerifyRequest);
		await Assert.That(hellos).Count().IsEqualTo(2);
		await Assert.That(hellos[1].Cookie).IsNotEmpty();
		await Assert.That(Describe(hellos[1])).IsEqualTo(Describe(hellos[0]));
		await Assert.That(client.IsHandshakeComplete && server.IsHandshakeComplete).IsTrue();
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(DtlsProtocols.Dtls12);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.1-4")]
	public async Task Dtls12EpochZeroMessageAfterTheChangeCipherSpec_IsTakenUntilTheHandshakeCompletes()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine();
		// Through the cookie exchange and both full flights, to the server's last flight: NewSessionTicket and ChangeCipherSpec in epoch 0, Finished in epoch 1 (RFC 5077, Section 3.3).
		client.Handshake([], out _);
		for (int flight = 0; flight < 2; ++flight)
		{
			SessionPump.Receive(server, SessionPump.Drain(client));
			SessionPump.Receive(client, SessionPump.Drain(server));
		}

		SessionPump.Receive(server, SessionPump.Drain(client));
		List<WireRecord> records = [.. SessionPump.Drain(server).SelectMany(static datagram => WireRecord.Split(datagram))];
		WireRecord ticket = records.Single(static record => record is { FirstByte: (byte)ContentType.Handshake, Epoch: 0 });
		WireRecord changeCipherSpec = records.Single(static record => record.FirstByte is (byte)ContentType.ChangeCipherSpec);
		WireRecord finished = records.Single(static record => record.Epoch is 1);

		// Reordered on the way: the ChangeCipherSpec and the epoch 1 Finished come first, and the NewSessionTicket of epoch 0 last.
		SessionPump.Receive(client, [changeCipherSpec.Bytes, finished.Bytes]);
		bool completeBefore = client.IsHandshakeComplete;
		SessionPump.Receive(client, [ticket.Bytes]);

		// 6347-4.1-4: "Until the handshake has completed, implementations MUST accept packets from the old epoch."
		// The Finished waits for the NewSessionTicket that comes before it, which the client takes from epoch 0 after it has moved to epoch 1.
		await Assert.That((HandshakeType)ticket.Payload[0]).IsEqualTo(HandshakeType.NewSessionTicket);
		await Assert.That(completeBefore).IsFalse();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("5246-7.4.1.4-1")]
	[Covers("5746-3.6-8")]
	[Arguments(TestProtocol.Tls12, (ushort)11, false)]
	[Arguments(TestProtocol.Tls12, (ushort)16, false)]
	[Arguments(TestProtocol.Tls12, (ushort)28, false)]
	[Arguments(TestProtocol.Tls12, (ushort)35, false)]
	[Arguments(TestProtocol.Tls12, (ushort)11, true)]
	[Arguments(TestProtocol.Tls12, (ushort)16, true)]
	[Arguments(TestProtocol.Dtls12, (ushort)11, false)]
	[Arguments(TestProtocol.Dtls12, (ushort)16, false)]
	[Arguments(TestProtocol.Dtls12, (ushort)14, false)]
	[Arguments(TestProtocol.Dtls12, (ushort)28, false)]
	[Arguments(TestProtocol.Dtls12, (ushort)35, false)]
	[Arguments(TestProtocol.Dtls12, (ushort)54, false)]
	[Arguments(TestProtocol.Dtls12, (ushort)11, true)]
	[Arguments(TestProtocol.Dtls12, (ushort)16, true)]
	public async Task ServerHelloOf12_AnswersOnlyExtensionsOfTheClientHello(TestProtocol protocol, ushort omitted, bool scsv)
	{
		// ec_point_formats, ALPN, record_size_limit and session_ticket, and in DTLS use_srtp and connection_id, each of which the server answers when the client sends it; with scsv the ClientHello also replaces renegotiation_info with TLS_EMPTY_RENEGOTIATION_INFO_SCSV.
		List<ushort> answered = Answers12(protocol, omitted: null, scsv: false, out _);
		List<ushort> answeredWithout = Answers12(protocol, omitted, scsv, out List<ushort> offered);

		// 5246-7.4.1.4-1: "An extension type MUST NOT appear in the ServerHello unless the same extension type appeared in the corresponding ClientHello."
		// 5746-3.6-8: with the SCSV the server answers renegotiation_info, and "TLS implementations MUST continue to comply with Section 7.4.1.4 for all other extensions".
		await Assert.That(answered).Contains(omitted);
		await Assert.That(offered).DoesNotContain(omitted);
		await Assert.That(answeredWithout).Contains((ushort)ExtensionType.RenegotiationInfo);
		await Assert.That(answeredWithout.Except([.. offered, (ushort)ExtensionType.RenegotiationInfo])).IsEmpty();
		await Assert.That(offered.Contains((ushort)ExtensionType.RenegotiationInfo)).IsEqualTo(!scsv);
	}

	/// <summary>
	/// The extension types of the ServerHello of a server of 1.2, with one type left out of each ClientHello and, with <paramref name="scsv" />, the SCSV in place of renegotiation_info; in DTLS the peers negotiate DTLS-SRTP and connection IDs too, which TLS does not have.
	/// </summary>
	private List<ushort> Answers12(TestProtocol protocol, ushort? omitted, bool scsv, out List<ushort> offered)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("coap")];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("coap")];
		DtlsEngineOptions? clientEngineOptions = null;
		DtlsEngineOptions? serverEngineOptions = null;
		if (!protocol.IsStream)
		{
			clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
			serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
			clientEngineOptions = new DtlsEngineOptions { ConnectionId = new byte[] { 1, 2, 3 } };
			serverEngineOptions = new DtlsEngineOptions { ConnectionId = new byte[] { 4, 5, 6 } };
		}

		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		using ProtocolPeers peers = endpoints.CreatePeers(clientEngineOptions, serverEngineOptions);
		List<ClientHello> sent = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ClientHello)
			{
				return body;
			}

			ClientHello hello = ClientHello.Parse(body, protocol.IsStream);
			List<Extension> extensions = [.. hello.Extensions.Where(extension => extension.Type != omitted && !(scsv && extension.Type is (ushort)ExtensionType.RenegotiationInfo))];
			sent.Add(With(hello, extensions: extensions, cipherSuites: scsv ? [.. hello.CipherSuites, 0x00FF] : null));
			return sent[^1].Encode();
		};
		List<ServerHello> answers = [];
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ServerHello)
			{
				answers.Add(ServerHello.Parse(body));
			}

			return body;
		};

		peers.Handshake();
		offered = [.. sent[^1].Extensions.Select(static extension => extension.Type)];
		return [.. answers.Single().Extensions.Select(static extension => extension.Type)];
	}

	/// <summary>A ClientHello without its cookie: legacy_version, random, session ID, cipher suites, compression methods and extensions.</summary>
	private static string Describe(ClientHello hello)
	{
		return $"{hello.LegacyVersion:X4} {Hex(hello.Random)} {Hex(hello.SessionId)} {string.Join(",", hello.CipherSuites)} {Hex(hello.CompressionMethods)} {string.Join(",", hello.Extensions.Select(static extension => $"{extension.Type}={Hex(extension.Data)}"))}";
	}

	/// <summary>
	/// The unprotected messages of a flight with two of them swapped, each in a record of its own: in DTLS one datagram, where each takes the other's message_seq; in TLS bytes, where the records carry no numbers.
	/// </summary>
	private static byte[] Swap(TestProtocol protocol, List<WireMessage> flight, HandshakeType earlier, HandshakeType later)
	{
		int first = flight.FindIndex(message => message.Type == earlier);
		int second = flight.FindIndex(message => message.Type == later);
		if (first < 0 || second < first)
		{
			throw new InvalidOperationException($"No {earlier} before a {later}.");
		}

		List<WireMessage> swapped = [.. flight];
		(swapped[first], swapped[second]) = (flight[second], flight[first]);
		return [.. swapped.SelectMany((message, i) => EncodePlaintextMessage(protocol, message.Type, message.Body, flight[i].MessageSequence, flight[0].RecordSequence + (ulong)i))];
	}
}
