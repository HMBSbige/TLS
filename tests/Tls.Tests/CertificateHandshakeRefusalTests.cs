namespace Tls.Tests;

/// <summary>
/// A server with no certificate at all, such as one with external PSKs alone, refuses at NeedsConfiguration a handshake that needs certificate authentication, with handshake_failure (RFC 9846, Section 4.2.1).
/// </summary>
public class CertificateHandshakeRefusalTests : ProtocolTestBase
{
	[Test]
	[Covers("9846-4.2.1-4")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task ServerWithExternalPsksAlone_RefusesAClientWithoutAnAcceptablePskWithHandshakeFailure(TestProtocol protocol, bool pskWithoutForwardSecrecy)
	{
		// Rejecting psk_ke leaves certificate authentication as the only option.
		DtlsClientOptions clientOptions = pskWithoutForwardSecrecy ? ClientOptionsWithPsk(protocol) : ClientOptions(protocol);
		using ProtocolPeers peers = new(protocol, clientOptions, PskServerOptions()) { RefusesCertificateHandshakes = true };

		TlsException? refused = await Assert.That(peers.Handshake).Throws<TlsException>();
		TlsException? received = await Assert.That(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server))).Throws<TlsException>();

		// The client sent server_name, which does not change the alert, as no context with a certificate serves any name.
		await Assert.That(peers.Server.TargetHostName).IsEqualTo("localhost");
		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(refused?.Message).IsEqualTo("The client needs certificate authentication, and the server has no certificate.");
		await Assert.That(received?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerWithExternalPsksAlone_RefusingTheServerName_SendsUnrecognizedName(TestProtocol protocol)
	{
		// RejectConfiguration says that no context serves this name, a refusal other than having no certificate for any name.
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), PskServerOptions());

		TlsException? refused = await Assert.That(peers.Handshake).Throws<TlsException>();
		TlsException? received = await Assert.That(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server))).Throws<TlsException>();

		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.UnrecognizedName);
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.UnrecognizedName);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RejectCertificateHandshake_OutsideNeedsConfiguration_Throws(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());

		await Assert.That(peers.Server.RejectCertificateHandshake).Throws<InvalidOperationException>();
		peers.Handshake();

		await Assert.That(peers.Server.RejectCertificateHandshake).Throws<InvalidOperationException>();
		await AssertRoundTripAsync(peers);
	}
}
