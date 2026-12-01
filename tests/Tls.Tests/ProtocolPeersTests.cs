using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Protocol;
using Tls.Tests.Conformance;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>What <see cref="ProtocolPeers" /> makes of one set of options over each protocol.</summary>
public class ProtocolPeersTests : ProtocolTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Handshake_NegotiatesTheVersionOfTheProtocol_AndCarriesData(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);

		(byte[] atServer, byte[] atClient) = peers.Exchange("data"u8);

		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(peers.Client is TlsEngine).IsEqualTo(protocol.IsStream);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await Assert.That(Encoding.ASCII.GetString(atServer)).IsEqualTo("data");
		await Assert.That(Encoding.ASCII.GetString(atClient)).IsEqualTo("data");
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientCertificate_IsSentAndValidated(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));

		peers.Handshake();

		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls13));
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	public async Task OptionThatTlsDoesNotHave_FailsOverTls_AndNotOverDtls()
	{
		DtlsClientOptions options = ClientOptions(TestProtocol.Tls);
		options.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];

		using TlsConfigurationBase dtls = ProtocolPeers.CreateClientConfiguration(TestProtocol.Dtls, options);

		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(TestProtocol.Tls, options)).Throws<ArgumentException>().WithMessageContaining("DtlsClientOptions.SrtpProfiles");
	}

	[Test]
	public async Task ToTls_CarriesTheOptionsOver_UnderTheirTlsNames()
	{
		DtlsServerOptions options = ServerOptions();
		options.EnabledProtocols = DtlsProtocols.Dtls13;
		options.AllowShortPskKey = true;
		options.TicketsPerHandshake = 5;
		options.ApplicationProtocols = [new SslApplicationProtocol("coap")];

		TlsServerOptions tls = ProtocolPeers.ToTls(options);

		await Assert.That(tls.EnabledProtocols).IsEqualTo(TlsProtocols.Tls13);
		await Assert.That(tls.AllowShortPskKey).IsTrue();
		await Assert.That(tls.TicketsPerHandshake).IsEqualTo(5);
		await Assert.That(tls.ApplicationProtocols).IsSameReferenceAs(options.ApplicationProtocols);
		await Assert.That(tls.ServerCertificateContexts).IsSameReferenceAs(options.ServerCertificateContexts);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SecondConnectionOfTheEndpoints_ResumesFromTheTicket_WithoutACertificate(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		bool firstResumed;
		using (ProtocolPeers first = endpoints.Connect())
		{
			firstResumed = first.Client.IsResumed || first.Server.IsResumed;
		}

		int cached = endpoints.CachedTickets;
		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(peers.Server);
		peers.Handshake();
		ClientHello hello = ClientHello.Parse(offered.Last(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);

		// The first handshake issues two post-handshake tickets in 1.3 or one handshake ticket in 1.2.
		// The server accepts the offered ticket and sends no certificate, so the second handshake resumed rather than ran in full.
		await Assert.That(firstResumed).IsFalse();
		await Assert.That(cached).IsEqualTo(protocol.Versions is DtlsProtocols.Dtls13 ? 2 : 1);
		await Assert.That(peers.Client is TlsEngine).IsEqualTo(protocol.IsStream);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(hello.FindExtension(protocol.Versions is DtlsProtocols.Dtls13 ? ExtensionType.PreSharedKey : ExtensionType.SessionTicket)?.Length ?? 0).IsGreaterThan(0);
		await Assert.That(answered).DoesNotContain(static message => message.Type is HandshakeType.Certificate or HandshakeType.CertificateVerify);
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ConnectionWithAnotherServer_DoesNotResume(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();
		using TlsConfigurationBase otherServer = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		using ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, otherServer);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();

		// The resumption of the endpoints rests on what both configurations keep: a server of another configuration cannot open the ticket.
		await Assert.That(peers.Client.IsResumed || peers.Server.IsResumed).IsFalse();
		await Assert.That(answered).Any(static message => message.Type is HandshakeType.Certificate);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task SecondConnectionOfTheEndpoints_ResumesByTheSessionIdOfAServerWithoutTickets(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketsPerHandshake = 0;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		byte[] given;
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(first.Server);
			first.Handshake();
			given = ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello)).SessionId;
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(peers.Server);
		peers.Handshake();
		ClientHello hello = ClientHello.Parse(offered.Last(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);

		// The session cache of the server's configuration keeps the session under the ID it gave, which the client offers again and the server echoes.
		await Assert.That(given.Length).IsEqualTo(32);
		await Assert.That(hello.SessionId).IsEquivalentTo(given, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)?.Length ?? 0).IsEqualTo(0);
		await Assert.That(ServerHello.Parse(HandshakeEdits.Single(answered, HandshakeType.ServerHello)).SessionId).IsEquivalentTo(given, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(answered).DoesNotContain(static message => message.Type is HandshakeType.Certificate or HandshakeType.NewSessionTicket);
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task SessionInTheStoreOfTheServerConfiguration_ResumesOnAnotherServerOfTheStore(TestProtocol protocol)
	{
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using TlsResumptionKeyRing ring = new([TlsResumptionKey.Generate(now, now + TimeSpan.FromDays(1), now + TimeSpan.FromDays(2))]);
		TlsMemorySessionStore store = new();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ResumptionKeys = ring;
		serverOptions.ResumptionScope = "tests-v1"u8.ToArray();
		serverOptions.SessionStore = store;
		serverOptions.TicketsPerHandshake = 0;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		endpoints.Connect().Dispose();
		int stored = store.Count;

		// The restarted server shares only the store and keys, so a successful resumption exercises the external store.
		using TlsConfigurationBase otherServer = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		using ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, otherServer);
		peers.Handshake();

		await Assert.That(stored).IsEqualTo(1);
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task EngineOptionsOfEachSide_GoToItsOwnEngine(TestProtocol protocol)
	{
		ManualTimeProvider clientTime = new();
		ManualTimeProvider serverTime = new();
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());

		using ProtocolPeers peers = endpoints.Connect(new DtlsEngineOptions { TimeProvider = clientTime }, new DtlsEngineOptions { TimeProvider = serverTime });

		await Assert.That(peers.Client.Core.TimeProvider.Application).IsSameReferenceAs(clientTime);
		await Assert.That(peers.Server.Core.TimeProvider.Application).IsSameReferenceAs(serverTime);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	public async Task DeliverPending_FailsOnAnExchangeThatDoesNotEnd(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		// Forcing update_requested on every reply creates a TLS KeyUpdate loop.
		// DTLS answers a request with the KeyUpdate it has outstanding, so only TLS loops.
		peers.Client.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.KeyUpdate ? [1] : body;
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.KeyUpdate ? [1] : body;
		peers.Client.Core.UpdateKeys(requestPeerUpdate: true);

		await Assert.That(peers.DeliverPending).Throws<InvalidOperationException>().WithMessageContaining("did not end within 16 rounds");
	}

	[Test]
	public async Task PlaintextMessages_PassesOverUnifiedHeaderRecordsAfterTheServerHello()
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CookieRequired = false;
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using ProtocolPeers peers = new(TestProtocol.Dtls13, ClientOptions(TestProtocol.Dtls13), serverOptions);
		peers.Handshake();

		// A DTLS 1.3 server packs protected records of unified headers after its ServerHello, which the reader must pass over, not parse.
		List<WireMessage> messages = ConformanceHandshake.PlaintextMessages(peers.ServerSent);

		await Assert.That(string.Join(", ", messages.Select(static message => message.Type))).IsEqualTo(nameof(HandshakeType.ServerHello));
	}
}
