using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;
using static Tls.Tests.Conformance.StreamFlights;

namespace Tls.Tests.Conformance;

/// <summary>
/// The versions of TLS before 1.2 are neither offered, chosen nor accepted, a Hello of one is refused with protocol_version, and a ClientHello in a record of any {03,XX} is read (RFC 8996, Sections 4, 5 and 6; RFC 9325, Section 3.1.1).
/// These rules concern the TLS wire values; RFC 8996, Section 5 applied to DTLS 1.0 is checked by <see cref="ProtocolVersionConformanceTests" />.
/// </summary>
public class Rfc8996VersionDeprecationTests : DtlsTestBase
{
	private const ushort Ssl30 = 0x0300;
	private const ushort Tls10 = 0x0301;
	private const ushort Tls11 = 0x0302;

	[Test]
	[Covers("8996-4-1")]
	[Covers("8996-4-3")]
	[Covers("8996-6-1")]
	[Covers("8996-6-2")]
	[Covers("9325-3.1.1-3")]
	[Covers("9325-3.1.1-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls)]
	public async Task ClientHello_SaysTls12_AndOffersNoEarlierVersion(TestProtocol protocol)
	{
		ClientHello hello = FirstClientHello(protocol, ClientOptions(protocol));

		// 8996-4-3: "clients MUST NOT send a ClientHello with ClientHello.client_version set to {03,01}": legacy_version is TLS 1.2 whatever the client enables, and supported_versions, when a client of 1.3 sends it, lists 1.3 and 1.2 alone, so that no server can negotiate TLS 1.0 or 1.1 with it.
		await Assert.That(hello.LegacyVersion).IsEqualTo(ProtocolVersion.Tls12);
		if (hello.FindExtension(ExtensionType.SupportedVersions) is { } versions)
		{
			await Assert.That(ExtensionCodec.ParseUInt16List(versions, lengthSize: 1)).All(static version => version is ProtocolVersion.Tls12 or ProtocolVersion.Tls13);
		}
	}

	[Test]
	[Covers("8996-4-1")]
	[Covers("8996-6-1")]
	[Covers("8996-6-2")]
	[Covers("9325-3.1.1-3")]
	[Covers("9325-3.1.1-4")]
	[RunsTls]
	public async Task TlsProtocols_EnablesTls12And13Alone()
	{
		TlsClientOptions client = new() { TargetHost = "localhost", CertificateValidator = Trusting(Cert), EnabledProtocols = (TlsProtocols)4 };
		TlsServerOptions server = new() { ServerCertificateContexts = [TestCredentials.Context(Cert)], EnabledProtocols = (TlsProtocols)4 };

		// 8996-4-1: "TLS 1.0 MUST NOT be used"; 8996-6-1, 8996-6-2: implementations "MUST NOT negotiate" TLS 1.0 or 1.1.
		// No value of TlsProtocols names a version below 1.2, and a configuration refuses any other bit, so that neither side can enable one.
		await Assert.That(string.Join(",", Enum.GetValues<TlsProtocols>())).IsEqualTo("None,Tls12,Tls13");
		await Assert.That(() => TlsConfiguration.CreateClient(client)).Throws<ArgumentException>().WithParameterName(nameof(TlsClientOptions.EnabledProtocols));
		await Assert.That(() => TlsConfiguration.CreateServer(server)).Throws<ArgumentException>().WithParameterName(nameof(TlsServerOptions.EnabledProtocols));
	}

	[Test]
	[Covers("8996-4-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task ServerHello_SaysTls12_WhicheverVersionItNegotiates(TestProtocol serverProtocol)
	{
		// A client of 1.2 and 1.3, whose ClientHello says TLS 1.2 in legacy_version, as one with another value gets protocol_version (RFC 9846, Section 4.2.2), and offers both in supported_versions, which decides the version (Section 4.3.1).
		using ProtocolPeers peers = new(serverProtocol, ClientOptions(TestProtocol.Tls), ServerOptions(serverProtocol.Versions));
		peers.Handshake();
		WireMessage message = PlaintextMessages(serverProtocol, peers.ServerSent).Single(static message => message.Type is HandshakeType.ServerHello);
		ServerHello hello = ServerHello.Parse(message.Body);

		// 8996-4-4: "servers MUST NOT send a ServerHello with ServerHello.server_version set to {03,01}": it says TLS 1.2 whether it negotiates 1.2 or 1.3, the latter in supported_versions, and in a record of TLS 1.2.
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(serverProtocol);
		await Assert.That(hello.LegacyVersion).IsEqualTo(ProtocolVersion.Tls12);
		await Assert.That(message.RecordVersion).IsEqualTo(ProtocolVersion.Tls12);
		await Assert.That(hello.FindExtension(ExtensionType.SupportedVersions) is { } selected ? ExtensionCodec.ParseUInt16(selected) : (ushort?)null)
			.IsEqualTo(serverProtocol is TestProtocol.Tls13 ? ProtocolVersion.Tls13 : null);
	}

	[Test]
	[Covers("8996-4-1")]
	[Covers("8996-4-2")]
	[Covers("8996-4-5")]
	[Covers("8996-6-1")]
	[Covers("8996-6-2")]
	[Covers("9325-3.1.1-2")]
	[Covers("9325-3.1.1-3")]
	[Covers("9325-3.1.1-4")]
	[MatrixDataSource]
	public async Task ClientHelloOfAVersionBefore12_IsRefusedWithProtocolVersion(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Tls)] TestProtocol serverProtocol,
		[Matrix(Ssl30, Tls10, Tls11)] ushort version,
		[Matrix("none", "that version", "1.3 and 1.2")] string supportedVersions)
	{
		// SSL 3.0, TLS 1.0 or TLS 1.1 in legacy_version, and no supported_versions, which came with TLS 1.3: a client of that version alone; or one that lists that version alone; or one that lists TLS 1.3 and 1.2, which the server would negotiate if it took no version from legacy_version.
		ClientHello offer = FirstClientHello(TestProtocol.Tls12, ClientOptions(TestProtocol.Tls12));
		List<Extension> extensions = Without(offer.Extensions, ExtensionType.SupportedVersions);
		if (supportedVersions is not "none")
		{
			List<ushort> versions = supportedVersions is "that version" ? [version] : [ProtocolVersion.Tls13, ProtocolVersion.Tls12];
			extensions.Add(new Extension(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16List(versions, lengthSize: 1)));
		}

		byte[] body = With(offer, extensions: extensions, version: version).Encode();
		using ProtocolPeers peers = new(serverProtocol, ClientOptions(TestProtocol.Tls12), ServerOptions(serverProtocol.Versions));

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [EncodePlaintextMessage(serverProtocol, HandshakeType.ClientHello, body)]));
		string sent = RecordContents(peers.Drain(peers.Server));

		// 8996-4-5: "Any party receiving a Hello message with the protocol version set to {03,01} MUST respond with a "protocol_version" alert message and close the connection", as 8996-5-5 has it for {03,02}, whatever supported_versions offers (RFC 9846, Section 4.2.2); 8996-4-2, 8996-6-1, 8996-6-2 and 9325-3.1.1-2 to -4: none of SSL 3.0, TLS 1.0 and 1.1 is negotiated.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(sent).IsEqualTo($"21:02{(byte)TlsAlertDescription.ProtocolVersion:X2}");
	}

	[Test]
	[Covers("8996-4-2")]
	[Covers("8996-4-5")]
	[Covers("8996-6-1")]
	[Covers("8996-6-2")]
	[Covers("9325-3.1.1-2")]
	[Covers("9325-3.1.1-3")]
	[Covers("9325-3.1.1-4")]
	[MatrixDataSource]
	public async Task ServerHelloOfAVersionBefore12_IsRefusedWithProtocolVersion(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls)] TestProtocol clientProtocol,
		[Matrix(Ssl30, Tls10, Tls11)] ushort version)
	{
		// A server of 1.2 alone, which sends no supported_versions, whose ServerHello says an earlier version.
		using ProtocolPeers peers = new(clientProtocol, ClientOptions(clientProtocol), ServerOptions(DtlsProtocols.Dtls12));

		TlsAlertDescription? alert = ClientRefusal(peers, hello => new ServerHello
		{
			LegacyVersion = version,
			Random = hello.Random,
			SessionId = hello.SessionId,
			CipherSuite = hello.CipherSuite,
			CompressionMethod = hello.CompressionMethod,
			Extensions = hello.Extensions
		});
		string sent = RecordContents(peers.Drain(peers.Client));

		// 8996-4-5: the client too responds "with a "protocol_version" alert message and close[s] the connection", and so negotiates none of these versions (8996-4-2, 8996-6-1, 8996-6-2, 9325-3.1.1-2 to -4).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(peers.Client.IsHandshakeComplete).IsFalse();
		await Assert.That(sent).IsEqualTo($"21:02{(byte)TlsAlertDescription.ProtocolVersion:X2}");
	}

	[Test]
	[Covers("8996-4-6")]
	[MatrixDataSource]
	public async Task ClientHelloInARecordOfAny03XX_IsRead_AndNoVersionBefore12IsNegotiated(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls)] TestProtocol serverProtocol,
		[Matrix(Ssl30, Tls10, Tls11, ProtocolVersion.Tls12, ProtocolVersion.Tls13, (ushort)0x03FF)] ushort recordVersion)
	{
		using ProtocolPeers peers = new(serverProtocol, ClientOptions(TestProtocol.Tls), ServerOptions(serverProtocol.Versions));
		List<byte[]> clientHello = [WithRecordVersion(peers.Start()[0], recordVersion)];

		Complete(peers, clientHello);

		// 8996-4-6: "TLS servers MUST accept any value {03,XX} (including {03,00}) as the record layer version number for ClientHello, but they MUST NOT negotiate TLS 1.0": the handshake completes, with 1.3 where the server enables it and 1.2 otherwise.
		await Assert.That(string.Join(",", TlsRecords(clientHello).Select(static record => record.Version).Distinct())).IsEqualTo(recordVersion.ToString());
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(serverProtocol is TestProtocol.Tls ? TestProtocol.Tls13 : TestProtocol.Tls12);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(peers.Server.NegotiatedProtocol);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9325-3.1.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls)]
	public async Task Ssl2ClientHello_IsRefusedAtItsFirstByte(TestProtocol serverProtocol)
	{
		// An SSL 2.0 CLIENT-HELLO (RFC 6101, Appendix E.1; RFC 5246, Appendix E.2): a two-byte header with the high bit set, msg_type 1, version 0x0002, one cipher spec, no session ID and a challenge of 16 bytes.
		byte[] message = [1, 0x00, 0x02, 0, 3, 0, 0, 0, 16, 0x01, 0x00, 0x80, .. new byte[16]];
		byte[] record = [(byte)(0x80 | message.Length >> 8), (byte)message.Length, .. message];
		using ProtocolPeers peers = new(serverProtocol, ClientOptions(serverProtocol), ServerOptions(serverProtocol.Versions));

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [record]));
		byte[] sent = [.. peers.Drain(peers.Server).SelectMany(static bytes => bytes)];

		// 9325-3.1.1-1: "Implementations MUST NOT negotiate SSL version 2".
		// A record of SSL 2.0 starts with no content type of TLS, so the server ends the connection at its first byte with unexpected_message, and answers with nothing but an alert of TLS, never an SSL 2.0 SERVER-HELLO.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(sent.Length is 0 || TlsRecords([sent]).All(static record => record.Type is ContentType.Alert)).IsTrue();
	}

	[Test]
	[Covers("9325-3.1.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls)]
	public async Task Ssl2ServerHello_IsRefusedAtItsFirstByte(TestProtocol clientProtocol)
	{
		// An SSL 2.0 SERVER-HELLO: msg_type 4, no session ID hit, an X.509 certificate type, version 0x0002, an empty certificate, one cipher spec and a connection ID of 16 bytes.
		byte[] message = [4, 0, 1, 0x00, 0x02, 0, 0, 0, 3, 0, 16, 0x01, 0x00, 0x80, .. new byte[16]];
		byte[] record = [(byte)(0x80 | message.Length >> 8), (byte)message.Length, .. message];
		using ProtocolPeers peers = new(clientProtocol, ClientOptions(clientProtocol), ServerOptions());
		List<byte[]> clientHello = peers.Start();

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [record]));

		// 9325-3.1.1-1: the client, which offered no SSL 2.0, refuses an answer of it at its first byte.
		await Assert.That(TlsRecords(clientHello)[0].Type).IsEqualTo(ContentType.Handshake);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(peers.Client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Covers("9325-3.1.1-5")]
	[Covers("9325-3.1.1-6")]
	[Covers("9325-3.1.1-7")]
	[Arguments(true, TlsProtocols.Tls12 | TlsProtocols.Tls13, TlsProtocols.Tls13)]
	[Arguments(true, TlsProtocols.Tls12, TlsProtocols.Tls12)]
	[Arguments(false, TlsProtocols.Tls12 | TlsProtocols.Tls13, TlsProtocols.Tls13)]
	[Arguments(false, TlsProtocols.Tls12, TlsProtocols.Tls12)]
	[RunsTls]
	public async Task DefaultConfigurations_SupportTls12_AndNegotiateTls13WhenBothSidesEnableIt(bool defaultClient, TlsProtocols peerProtocols, TlsProtocols expected)
	{
		TlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = Trusting(Cert) };
		TlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(Cert)] };
		TlsProtocols defaults = defaultClient ? clientOptions.EnabledProtocols : serverOptions.EnabledProtocols;
		if (defaultClient)
		{
			serverOptions.EnabledProtocols = peerProtocols;
		}
		else
		{
			clientOptions.EnabledProtocols = peerProtocols;
		}

		using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(clientOptions);
		using TlsConfiguration serverConfiguration = TlsConfiguration.CreateServer(serverOptions);
		using TlsEngine clientEngine = new(clientConfiguration);
		using TlsEngine serverEngine = new(serverConfiguration);

		TlsPeers.Connect(clientEngine, serverEngine, new TlsWire(), new TlsWire());

		// 9325-3.1.1-5 through 9325-3.1.1-7 require TLS 1.2 support, recommend TLS 1.3 support and require preference for 1.3 when available.
		// The defaults negotiate the highest common version.
		await Assert.That(defaults).IsEqualTo(TlsProtocols.Tls12 | TlsProtocols.Tls13);
		await Assert.That(clientEngine.NegotiatedProtocol).IsEqualTo(expected);
		await Assert.That(serverEngine.NegotiatedProtocol).IsEqualTo(expected);
	}

	[Test]
	[Covers("9325-3.1.1-7")]
	[Arguments(TestProtocol.Tls)]
	public async Task Server_Negotiates13_EvenWhenTheClientLists12First(TestProtocol protocol)
	{
		ClientHello offer = FirstClientHello(protocol, ClientOptions(protocol));
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(
			static extensions => Replace(extensions, new Extension(ExtensionType.SupportedVersions, [4, 0x03, 0x03, 0x03, 0x04])), stream: true);

		peers.Handshake();
		ServerHello hello = ServerHello.Parse(LastMessage(protocol, peers.ServerSent, HandshakeType.ServerHello));

		// 9325-3.1.1-7: an implementation of TLS 1.3 "MUST prefer to negotiate TLS 1.3 over earlier versions of TLS".
		// The client lists 1.3 first, and the server picks 1.3 from a list that puts 1.2 first as well.
		await Assert.That(string.Join(",", ExtensionCodec.ParseUInt16List(offer.FindExtension(ExtensionType.SupportedVersions) ?? [], lengthSize: 1).Select(static version => version.ToString("X4")))).IsEqualTo("0304,0303");
		await Assert.That(ExtensionCodec.ParseUInt16(hello.FindExtension(ExtensionType.SupportedVersions) ?? [])).IsEqualTo(ProtocolVersion.Tls13);
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(TestProtocol.Tls13);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(TestProtocol.Tls13);
	}
}
