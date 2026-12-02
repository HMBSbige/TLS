using System.Net.Security;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// Both sides require the extended master secret in TLS 1.2 and DTLS 1.2, for full and abbreviated handshakes (RFC 7627, Sections 4 and 5; RFC 9325, Section 3.5).
/// A client with AllowLegacyMainSecret alone takes a full handshake without it, under the limits of Sections 5.3 and 5.4.
/// </summary>
public class Rfc7627ExtendedMasterSecretTests : DtlsTestBase
{
	[Test]
	[CoversIndirectly("5246-7.4.1.2-9")]
	[Covers("7627-5.2-1")]
	[Covers("7925-16-1")]
	[Covers("9325-3.5-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloOf12_OffersAnEmptyExtendedMasterSecret(TestProtocol protocol)
	{
		ClientHello hello = FirstClientHello(protocol, ClientOptions(protocol));

		// 9325-3.5-4, 7925-16-1: "TLS 1.2 implementations MUST support the extended_master_secret extension"; RFC 7627, Section 5.1: its extension_data is empty.
		await Assert.That(hello.FindExtension(ExtensionType.ExtendedMasterSecret)).IsNotNull().And.IsEmpty();
	}

	[Test]
	[Covers("7627-5.1-1")]
	[MatrixDataSource]
	public async Task EcdheCertificateSuite_DerivesTheExtendedMasterSecretOfSection4(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)] TlsCipherSuite suite)
	{
		byte[]? premaster = null;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [suite];
		// Allowing a server without the extension changes nothing with a server that has it.
		clientOptions.AllowLegacyMainSecret = true;
		// The ECDHE shared secret, which is the premaster secret (RFC 8422, Section 5.10).
		// The client holds it from the ServerKeyExchange until its ClientKeyExchange, which follows the validation of the server's certificate.
		TlsEngineBase? validated = null;
		clientOptions.CertificateValidator = new TestValidators.Wrapping(Trusting(Cert), (_, result) =>
		{
			HandshakeContext context = HandshakeContextOf(validated ?? throw new InvalidOperationException("No client."));
			premaster = SharedSecret12Of(context)?.ToArray();
			return result;
		});
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [suite];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		validated = peers.Client;
		peers.Handshake();
		byte[] fromClient = new byte[64];
		byte[] fromServer = new byte[64];
		peers.Client.ExportKeyingMaterial("EXPORTER-Test-Label"u8, fromClient);
		peers.Server.ExportKeyingMaterial("EXPORTER-Test-Label"u8, fromServer);

		// The master secret computed here as RFC 7627, Section 4 has it, PRF(pre_master_secret, "extended master secret", session_hash) with the session hash of the messages on the wire up to the ClientKeyExchange, Certificate and ServerKeyExchange included, yields the keys that both sides export (RFC 5705, Section 4).
		byte[] expected = Rfc5705ExporterTests.ExpectedExport(peers, suite is TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256, premaster ?? throw new InvalidOperationException("No premaster secret."), "EXPORTER-Test-Label"u8.ToArray(), null, 64);

		// 7627-5.1-1: "both client and server MUST use the extended master secret derivation algorithm, as defined in Section 4".
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(Convert.ToHexString(fromClient)).IsEqualTo(Convert.ToHexString(expected));
		await Assert.That(Convert.ToHexString(fromServer)).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("7627-5.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task FullHandshakeServerHello_AnswersWithAnEmptyExtendedMasterSecret(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// 7627-5.2-2: "If a server implementing this document receives the "extended_master_secret" extension, it MUST include the extension in its ServerHello message", with empty extension_data (Section 5.1).
		await Assert.That(peers.Server.IsResumed).IsFalse();
		await Assert.That(Extension.Find(answered, ExtensionType.ExtendedMasterSecret)).IsNotNull().And.IsEmpty();
	}

	[Test]
	[Covers("7627-5.3-3")]
	[Covers("7627-5.3-8")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task AbbreviatedHandshake_CarriesAnEmptyExtendedMasterSecretBothWays(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> offered = RecordMessages(peers.Client);
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();
		List<ClientHello> hellos = ClientHellos(protocol, offered);

		// 7627-5.3-3 and 7627-5.3-8 require extended_master_secret in each ClientHello offering resumption and in the ServerHello accepting it.
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(hellos).IsNotEmpty();
		foreach (ClientHello hello in hellos)
		{
			await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)).IsNotNull().And.IsNotEmpty();
			await Assert.That(hello.FindExtension(ExtensionType.ExtendedMasterSecret)).IsNotNull().And.IsEmpty();
		}

		await Assert.That(Extension.Find(answered, ExtensionType.ExtendedMasterSecret)).IsNotNull().And.IsEmpty();
	}

	[Test]
	[Covers("7627-4-1")]
	[Covers("7627-5.2-3")]
	[Covers("7627-5.2-5")]
	[Covers("7627-5.3-6")]
	[Covers("7627-5.3-10")]
	[Covers("7627-5.4-6")]
	[Covers("7925-16-1")]
	[Covers("9325-3.5-4")]
	[MatrixDataSource]
	public async Task HelloWithoutExtendedMasterSecret_IsRefusedWithHandshakeFailure(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix(false, true)] bool fromServer,
		[Matrix(false, true)] bool resuming)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		// An abbreviated handshake aborts even where a full one may go on without the extension, which the default forbids.
		if (resuming)
		{
			clientOptions.AllowLegacyMainSecret = true;
		}

		using ProtocolEndpoints endpoints = new(protocol, clientOptions, ServerOptions());
		if (resuming)
		{
			endpoints.Connect().Dispose();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		bool resumptionOffered = false;
		if (fromServer)
		{
			peers.Server.Core.OutgoingMessageFilter = EditServerHello(hello =>
			{
				// The server echoes the client's session ID when it takes the ticket (RFC 5077, Section 3.4).
				resumptionOffered |= hello.SessionId.Length is not 0;
				return With(hello, extensions: Without(hello.Extensions, ExtensionType.ExtendedMasterSecret));
			});
		}
		else
		{
			peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions =>
			{
				resumptionOffered |= Extension.Find(extensions, ExtensionType.SessionTicket) is { Length: > 0 };
				return Without(extensions, ExtensionType.ExtendedMasterSecret);
			}, protocol.IsStream);
		}

		TlsAlertDescription? alert = Refusal(peers, fromServer ? peers.Client : peers.Server);

		// 7627-4-1: "Clients and servers SHOULD NOT accept handshakes that do not use the extended master secret": the server "SHOULD abort the handshake if it does not wish to interoperate with legacy clients" (7627-5.2-3), and the client one whose ServerHello lacks the extension (7627-5.2-5), with handshake_failure (Section 5.2).
		// An abbreviated handshake of a session that used it "MUST" abort either way (7627-5.3-6, 7627-5.3-10, 7627-5.4-6).
		await Assert.That(resumptionOffered).IsEqualTo(resuming);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(peers.Client.IsResumed || peers.Server.IsResumed).IsFalse();
	}

	[Test]
	[Covers("7627-5.2-6")]
	[Covers("7627-5.3-1")]
	[Covers("7627-5.3-2")]
	[Covers("7627-5.4-1")]
	[Covers("7627-5.4-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerWithoutExtendedMasterSecret_WhenAllowed_GetsTheMasterSecretOfRfc5246WithoutExporterOrResumption(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256];
		clientOptions.AllowLegacyMainSecret = true;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		ActWithoutExtendedMasterSecret(peers.Server);
		// The ECDHE shared secret, which is the premaster secret (RFC 8422, Section 5.10), is held until the ClientKeyExchange is sent; the Finished is read before its record is protected.
		byte[] premaster = [];
		byte[] verifyData = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ClientKeyExchange)
			{
				premaster = [.. SharedSecret12Of(HandshakeContextOf(peers.Client)) ?? []];
			}
			else if (type is HandshakeType.Finished)
			{
				verifyData = body;
			}

			return body;
		};

		peers.Handshake();
		(byte[] randoms, byte[] handshakeHash) = Rfc5705ExporterTests.WireTranscript(peers, HashAlgorithmName.SHA256);
		// RFC 5246, Sections 8.1 and 7.4.9; without client authentication the client's Finished covers the messages through the ClientKeyExchange.
		byte[] masterSecret = Tls12KeyDerivation.Prf(HashAlgorithmName.SHA256, premaster, "master secret"u8, randoms, 48);
		byte[] expected = Tls12KeyDerivation.Prf(HashAlgorithmName.SHA256, masterSecret, "client finished"u8, handshakeHash, 12);

		// 7627-5.2-6: "they MUST use the standard master secret derivation for the new session".
		await Assert.That(Convert.ToHexString(verifyData)).IsEqualTo(Convert.ToHexString(expected));
		await Assert.That(peers.Client.UsesExtendedMainSecret).IsFalse();
		// 7627-5.4-1, 7627-5.4-2: such a session "MUST NOT export any key material" and "MUST disable [RFC5705]".
		await Assert.That(() => peers.Client.ExportKeyingMaterial("EXPORTER-Test-Label"u8, new byte[32])).Throws<InvalidOperationException>();
		await Assert.That(peers.Client.Core.HoldsExporterSecret).IsFalse();
		// 7627-5.3-1, 7627-5.3-2: the client keeps no such session, so it has none to offer in place of a full handshake.
		await Assert.That(peers.Client.Core.NewSessions).IsEqualTo(0);
	}

	[Test]
	[CoversIndirectly("7627-5.4-2")]
	public async Task ServerWithoutExtendedMasterSecret_ThatSelectsSrtp_IsRefused()
	{
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.Dtls12);
		clientOptions.AllowLegacyMainSecret = true;
		clientOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.SrtpProfiles = [DtlsSrtpProfile.AeadAes128Gcm];
		using ProtocolPeers peers = new(TestProtocol.Dtls12, clientOptions, serverOptions);
		ActWithoutExtendedMasterSecret(peers.Server);

		// 7627-5.4-2 disables the exporter that SRTP takes its keys from (RFC 5764, Section 4.2), so the session could protect no media.
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("7627-6.4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Ssl30Version_IsNeverNegotiated(TestProtocol protocol)
	{
		// A ClientHello with {3, 0}, the SSL 3.0 version, in client_version and no supported_versions.
		ClientHello hello = FirstClientHello(protocol, ClientOptions(protocol));
		byte[] body = With(hello, extensions: Without(hello.Extensions, ExtensionType.SupportedVersions), version: 0x0300).Encode();
		using ProtocolPeers server = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false));
		List<byte[]> answer = [];
		TlsAlertDescription? serverAlert = Refusal(() => answer = server.DeliverTo(server.Server, [EncodePlaintextMessage(protocol, HandshakeType.ClientHello, body)]));
		answer = [.. answer, .. server.Drain(server.Server)];
		ushort? serverVersion = PlaintextMessages(protocol, answer).Find(static message => message.Type is HandshakeType.ServerHello) is { } serverHello ? ServerHello.Parse(serverHello.Body).LegacyVersion : null;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		TlsAlertDescription? clientAlert = ClientRefusal(peers, static selected => selected.IsHelloRetryRequest ? null : new ServerHello
		{
			LegacyVersion = 0x0300,
			Random = selected.Random,
			SessionId = selected.SessionId,
			CipherSuite = selected.CipherSuite,
			CompressionMethod = selected.CompressionMethod,
			Extensions = selected.Extensions
		});
		List<byte[]> clientAnswer = peers.Drain(peers.Client);

		// RFC 7627, Section 6.4: both endpoints refuse SSL 3.0.
		// A Hello with {3, 0} gets a fatal protocol_version alert (RFC 7568, Section 3), so the server sends no ServerHello, and the client refuses a ServerHello that selects it.
		// Each sends that alert alone, and its handshake ends there.
		await Assert.That(serverVersion).IsNull();
		await Assert.That(serverAlert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That(SentAlerts(answer)).IsEqualTo($"02{(byte)TlsAlertDescription.ProtocolVersion:X2}");
		await Assert.That(server.Server.Core.IsFaulted).IsTrue();
		await Assert.That(clientAlert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
		await Assert.That(SentAlerts(clientAnswer)).IsEqualTo($"02{(byte)TlsAlertDescription.ProtocolVersion:X2}");
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();

		// The level and description of each unprotected alert in what a peer sent, as "0246".
		string SentAlerts(List<byte[]> sent)
		{
			return string.Join(",", UnprotectedAlerts(protocol, sent).Select(static alert => Convert.ToHexString(alert.Payload)));
		}
	}

	/// <summary>Has a server of the library act as one without the extension: its ServerHello leaves it out, and it derives the master secret that RFC 5246, Section 8.1 has.</summary>
	private static void ActWithoutExtendedMasterSecret(TlsEngineBase server)
	{
		server.Core.OutgoingMessageFilter = EditServerHelloExtensions(static extensions => Without(extensions, ExtensionType.ExtendedMasterSecret));
		HandshakeContextOf(server).LegacyMasterSecret = true;
	}
}
