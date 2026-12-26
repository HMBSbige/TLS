using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>The snapshot of what a handshake negotiated that a <see cref="DtlsTransport" />, a <see cref="TlsStream" /> or a <see cref="TlsPipe" /> publishes.</summary>
public class ConnectionInfoTests : ProtocolTestBase
{
	private readonly X509Certificate2 _clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();

	[After(Test)]
	public void DisposeClientCertificate()
	{
		_clientCertificate.Dispose();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ConnectionInfo_IsNullUntilTheHandshakeCompletes_ThenHoldsWhatItNegotiated(TestProtocol protocol, CancellationToken cancellationToken)
	{
		byte[] sent = [];
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());
		transports.Client.WithCore(core => core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? sent = body : body);
		TlsConnectionInfoBase? clientBefore = transports.Client.ConnectionInfo;
		TlsConnectionInfoBase? serverBefore = transports.Server.ConnectionInfo;

		await transports.HandshakeAsync(cancellationToken);
		TlsConnectionInfoBase client = transports.Client.ConnectionInfo ?? throw new InvalidOperationException("The client published nothing.");
		TlsConnectionInfoBase server = transports.Server.ConnectionInfo ?? throw new InvalidOperationException("The server published nothing.");

		await Assert.That(clientBefore).IsNull();
		await Assert.That(serverBefore).IsNull();
		await Assert.That(transports.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(transports.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(client.CipherSuite).IsNotEqualTo(TlsCipherSuite.TLS_NULL_WITH_NULL_NULL);
		await Assert.That(server.CipherSuite).IsEqualTo(client.CipherSuite);
		await Assert.That(client.ServerName).IsEqualTo("localhost");
		await Assert.That(server.ServerName).IsEqualTo("localhost");
		await Assert.That(client.RemoteCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await Assert.That(client.RemoteSignatureScheme).IsEqualTo(TlsSignatureScheme.EcdsaSecp256r1Sha256);
		await Assert.That(server.LocalCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await Assert.That(server.LocalSignatureScheme).IsEqualTo(TlsSignatureScheme.EcdsaSecp256r1Sha256);
		await Assert.That(server.RemoteCertificate).IsNull();
		await Assert.That(server.RemoteSignatureScheme ?? client.LocalSignatureScheme).IsNull();
		await Assert.That(client.UsesExtendedMainSecret && server.UsesExtendedMainSecret).IsTrue();
		// The last ClientHello that the client sent, which only a server receives.
		await Assert.That(server.ClientHello).IsSequenceEqualTo(sent);
		await Assert.That(client.ClientHello.Length + client.ClientHelloOuter.Length + server.ClientHelloOuter.Length).IsEqualTo(0);
		// Its lists reach the server as they went out; the server asked for no certificate, so it told the client none.
		ClientHello hello = ClientHello.Parse(sent, protocol.IsStream);
		await Assert.That((server.PeerAdvertisedSignatureAlgorithms ?? []).Select(static scheme => (ushort)scheme)).IsSequenceEqualTo(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithms)));
		await Assert.That((server.PeerAdvertisedCertificateSignatureAlgorithms ?? []).Select(static scheme => (ushort)scheme)).IsSequenceEqualTo(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert)));
		await Assert.That(client.PeerAdvertisedSignatureAlgorithms ?? client.PeerAdvertisedCertificateSignatureAlgorithms).IsNull();
		await Assert.That(client.PskIdentity ?? server.PskIdentity).IsNull();
		// Nothing changed since, so a read gives the same instance.
		await Assert.That(transports.Client.ConnectionInfo).IsSameReferenceAs(client);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ConnectionInfo_AfterAClientAuthenticationAfterTheHandshake_IsPublishedAnewOnBothSides(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateIssuers = [_clientCertificate.IssuerName.RawData];
		serverOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		serverOptions.AcceptedCertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions, timeout.Token);
		TlsConnectionInfoBase clientBefore = transports.Client.ConnectionInfo ?? throw new InvalidOperationException("The client published nothing.");
		TlsConnectionInfoBase serverBefore = transports.Server.ConnectionInfo ?? throw new InvalidOperationException("The server published nothing.");

		// A TLS client takes the request as it reads, which a DtlsTransport does in the background.
		_ = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(timeout.Token));
		await transports.Server.NegotiateClientCertificateAsync(timeout.Token);
		TlsConnectionInfoBase server = transports.Server.ConnectionInfo ?? throw new InvalidOperationException("The server published nothing.");
		TlsConnectionInfoBase client = transports.Client.ConnectionInfo ?? throw new InvalidOperationException("The client published nothing.");

		// The server publishes the validated certificate at completion.
		// The client publishes the issuer names and algorithms of the request and its selected certificate.
		// Earlier snapshots retain their original values.
		await Assert.That(server).IsNotSameReferenceAs(serverBefore);
		await Assert.That(server.RemoteCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await Assert.That(serverBefore.RemoteCertificate).IsNull();
		await Assert.That(server.CipherSuite).IsEqualTo(serverBefore.CipherSuite);
		await Assert.That(client).IsNotSameReferenceAs(clientBefore);
		await Assert.That(client.LocalCertificate?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await Assert.That(client.AcceptableIssuers?.Count).IsEqualTo(1);
		await Assert.That(client.PeerAdvertisedSignatureAlgorithms ?? []).IsSequenceEqualTo(serverOptions.AcceptedSignatureAlgorithms);
		await Assert.That(client.PeerAdvertisedCertificateSignatureAlgorithms ?? []).IsSequenceEqualTo(serverOptions.AcceptedCertificateSignatureAlgorithms);
		await Assert.That(clientBefore.LocalCertificate).IsNull();
		await Assert.That(clientBefore.AcceptableIssuers).IsNull();
		await Assert.That(clientBefore.PeerAdvertisedSignatureAlgorithms ?? clientBefore.PeerAdvertisedCertificateSignatureAlgorithms).IsNull();
		// The engine chooses its credentials by the same lists, so nobody can write to them through the snapshot.
		await Assert.That(() => ((IList<TlsSignatureScheme>?)client.PeerAdvertisedSignatureAlgorithms)?[0] = default).Throws<NotSupportedException>();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ConnectionInfo_OnceDisposed_StaysAsItWasPublished(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		TlsConnectionInfoBase server = transports.Server.ConnectionInfo ?? throw new InvalidOperationException("The server published nothing.");
		byte[] hello = server.ClientHello.ToArray();
		TlsConnectionInfoBase client = transports.Client.ConnectionInfo ?? throw new InvalidOperationException("The client published nothing.");

		await transports.DisposeAsync();

		// Disposing releases the engines, but neither replaces nor clears what was published: the memory it gives is the engine's, which it never writes.
		await Assert.That(transports.Server.ConnectionInfo).IsSameReferenceAs(server);
		await Assert.That(transports.Client.ConnectionInfo).IsSameReferenceAs(client);
		await Assert.That(server.ClientHello).IsSequenceEqualTo(hello);
		await Assert.That(client.RemoteCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
	}

	[Test]
	public async Task TargetHostName_OfTheEngineOptions_ThatNoClientTakes_IsRefusedAsTheConnectionIsMade()
	{
		using TlsConfiguration tls = TlsConfiguration.CreateClient(ProtocolPeers.ToTls(ClientOptions(TestProtocol.Tls)));
		using DtlsConfiguration dtls = DtlsConfiguration.CreateClient(ClientOptions(TestProtocol.Dtls));
		(MemoryDuplexStream stream, MemoryDuplexStream other) = MemoryDuplexStream.CreatePair();
		await using (other)
		await using (stream)
		{
			(IDatagramTransport datagrams, _) = ChannelDatagramTransport.CreatePair();

			await Assert.That(() => new TlsStream(stream, tls, leaveInnerStreamOpen: true, new TlsEngineOptions { TargetHostName = "host:443" })).Throws<ArgumentException>();
			await Assert.That(() => new DtlsTransport(datagrams, dtls, new DtlsEngineOptions { TargetHostName = "a..b" })).Throws<ArgumentException>();
		}
	}
}
