using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>A server refuses server names its certificate does not name (RFC 9325, Section 3.7; RFC 6066, Section 3).</summary>
public class ServerNameTests : DtlsTestBase
{
	[Test]
	[Covers("6066-3-4")]
	[Covers("9325-3.7-2")]
	[Covers("9325-3.7-3")]
	[Covers("9325-3.7-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerNameTheCertificateDoesNotName_IsRefusedWithUnrecognizedName(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, AcceptingClientOptions(protocol, "other.example"), ServerOptions());

		TlsException? refused = await Assert.That(peers.Handshake).Throws<TlsException>();
		TlsException? received = await Assert.That(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server))).Throws<TlsException>();

		// The certificate names localhost, and the client asks for other.example: the server would serve another site (ALPACA).
		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.UnrecognizedName);
		await Assert.That(received?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.UnrecognizedName);
	}

	[Test]
	[Covers("9325-3.7-2")]
	[Arguments("a.example.com", true)]
	[Arguments("A.Example.COM", true)]
	[Arguments("example.com", false)]
	[Arguments("a.b.example.com", false)]
	public async Task ServerName_MatchesTheCertificateAsAClientWould(string serverName, bool recognized)
	{
		// RFC 9525, Section 6.3: the wildcard stands for the whole leftmost label, and names compare without regard to case.
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned("CN=example.com", static names => names.AddDnsName("*.example.com"));
		using DtlsEngine client = ClientEngine(AcceptingClientOptions(DtlsProtocols.Dtls13, serverName));
		using DtlsEngine server = ServerEngine(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] });

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => new SessionPump(client, server).Handshake());

		await Assert.That(alert).IsEqualTo(recognized ? null : TlsAlertDescription.UnrecognizedName);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerNameInAnotherCase_IsTakenInLowercase(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(
			extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName("LocalHost"))), protocol.IsStream);

		peers.Handshake();

		// Host names compare case-insensitively (RFC 4343), so the server lowercases the name: TargetHostName and a ServerConfigurationSelector see one string for one name, whatever the client's case.
		await Assert.That(peers.Server.TargetHostName).IsEqualTo("localhost");
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ClientWithoutServerName_IsServed(DtlsProtocols protocol)
	{
		// An IP address goes without server_name (RFC 6066, Section 3).
		using DtlsEngine client = ClientEngine(AcceptingClientOptions(protocol, "127.0.0.1"));
		using DtlsEngine server = ServerEngine();

		new SessionPump(client, server).Handshake();

		await Assert.That(server.TargetHostName).IsNull();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6066-3-4")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task AllowUnrecognizedServerName_ContinuesTheHandshake(DtlsProtocols protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.AllowUnrecognizedServerName = true;
		using DtlsEngine client = ClientEngine(AcceptingClientOptions(protocol, "other.example"));
		using DtlsEngine server = ServerEngine(serverOptions);

		new SessionPump(client, server).Handshake();

		await Assert.That(server.TargetHostName).IsEqualTo("other.example");
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9325-3.7-2")]
	public async Task ContextFromTheSelector_IsHeldToItsOwnCertificate()
	{
		// A selector that falls back to a default context for names it does not know.
		using DtlsConfiguration fallback = ServerContext();
		using DtlsEngine client = ClientEngine(AcceptingClientOptions(DtlsProtocols.Dtls13, "other.example"));
		using DtlsEngine server = ServerEngine(new DtlsServerOptions());

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => new SessionPump(client, server) { SelectedConfiguration = fallback }.Handshake());

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnrecognizedName);
	}

	[Test]
	public async Task ServerNameThatIsNoHostName_IsRefusedWithUnrecognizedName()
	{
		using DtlsEngine client = ClientEngine(AcceptingClientOptions(DtlsProtocols.Dtls13, "localhost"));
		using DtlsEngine server = ServerEngine();
		// A name with an empty label, which no certificate holds; the client refuses to send one itself.
		client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(static extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName("local..host"))));

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => new SessionPump(client, server).Handshake());

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnrecognizedName);
	}

	/// <summary>Client options for a server name that accept whatever certificate the server presents, so that only the server judges the name.</summary>
	private DtlsClientOptions AcceptingClientOptions(DtlsProtocols protocol, string serverName)
	{
		return Accepting(ClientOptions(protocol), serverName);
	}

	/// <summary>Options of a client of <paramref name="protocol" /> that asks for <paramref name="serverName" /> and accepts any certificate.</summary>
	private DtlsClientOptions AcceptingClientOptions(TestProtocol protocol, string serverName)
	{
		return Accepting(ClientOptions(protocol), serverName);
	}

	private static DtlsClientOptions Accepting(DtlsClientOptions options, string serverName)
	{
		options.TargetHost = serverName;
		options.CertificateValidator = TestValidators.AcceptAny;
		return options;
	}
}
