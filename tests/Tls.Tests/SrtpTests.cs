namespace Tls.Tests;

/// <summary>DTLS-SRTP when an endpoint does not accept the fallback to the DTLS cipher suite alone (RFC 5764, Section 4.1.1).</summary>
public class SrtpTests : DtlsTestBase
{
	[Test]
	[Covers("5764-4.1.1-6")]
	[MatrixDataSource]
	public async Task ServerRequiringSrtp_RefusesAClientWithoutACommonProfile([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(true, false)] bool offersSrtp)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = offersSrtp ? [DtlsSrtpProfile.Aes128CmHmacSha1_80] : null;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		serverOptions.SrtpRequired = true;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);

		TlsException? refused = await Assert.That(() => new SessionPump(client, server).Handshake()).Throws<TlsException>();
		TlsException? received = await Assert.That(() => SessionPump.Receive(client, SessionPump.Drain(server))).Throws<TlsException>();

		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(received?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5764-4.1.1-6")]
	[Covers("9846-4.2.2-21")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ClientRequiringSrtp_RefusesAServerThatSelectsNoProfile(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		clientOptions.SrtpRequired = true;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine();

		TlsException? refused = await Assert.That(() => new SessionPump(client, server).Handshake()).Throws<TlsException>();

		// The server does not use SRTP, so its ServerHello carries no use_srtp.
		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task EndpointsRequiringSrtp_NegotiateASharedProfile(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm, DtlsSrtpProfile.Aes128CmHmacSha1_80];
		clientOptions.SrtpRequired = true;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.Aes128CmHmacSha1_80];
		serverOptions.SrtpRequired = true;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);

		new SessionPump(client, server).Handshake();

		await Assert.That(client.NegotiatedSrtpProfile).IsEqualTo(DtlsSrtpProfile.Aes128CmHmacSha1_80);
		await Assert.That(server.NegotiatedSrtpProfile).IsEqualTo(DtlsSrtpProfile.Aes128CmHmacSha1_80);
	}

	[Test]
	public async Task SrtpRequiredWithoutProfiles_IsRejected()
	{
		DtlsClientOptions clientOptions = ClientOptions();
		clientOptions.SrtpRequired = true;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [];
		serverOptions.SrtpRequired = true;

		await Assert.That(() => DtlsConfiguration.CreateClient(clientOptions)).Throws<ArgumentException>();
		await Assert.That(() => DtlsConfiguration.CreateServer(serverOptions)).Throws<ArgumentException>();
	}
}
