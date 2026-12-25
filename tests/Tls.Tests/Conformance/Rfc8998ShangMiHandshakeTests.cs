using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.SM2;
using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// RFC 8998 pairs TLS_SM4_GCM_SM3 and TLS_SM4_CCM_SM3 with curveSM2 key exchange and sm2sig_sm3 signatures in TLS 1.3.
/// The tests also cover what a server does with a ClientHello outside that profile, and what a client does with a server outside it.
/// </summary>
[RunsTls]
public class Rfc8998ShangMiHandshakeTests : ProtocolTestBase
{
	private const ushort CurveSM2 = (ushort)TlsKeyExchangeGroup.CurveSM2;

	private const ushort Sm2SigSm3 = (ushort)TlsSignatureScheme.Sm2SigSm3;

	/// <summary>The identifier of a CA that signs with another than the default 1234567812345678: the one of the examples of GB/T 32918.2-2016.</summary>
	private static readonly byte[] CaIdentifier = "ALICE123@YAHOO.COM"u8.ToArray();

	private readonly SM2Key _serverKey = SM2Key.GenerateKey();
	private readonly SM2Key _clientKey = SM2Key.GenerateKey();
	private readonly Certificate _serverCertificate;
	private readonly Certificate _clientCertificate;

	public Rfc8998ShangMiHandshakeTests()
	{
		_serverCertificate = TestCertificateFactory.CreateSm2SelfSigned(_serverKey);
		_clientCertificate = TestCertificateFactory.CreateSm2SelfSigned(_clientKey);
	}

	[After(Test)]
	public void DisposeKeys()
	{
		_serverKey.Dispose();
		_clientKey.Dispose();
	}

	[Test]
	[Covers("8998-3.3.1.2-2")]
	[Covers("8998-3.3.1.2-5")]
	[Covers("8998-3.3.3-1")]
	[Covers("8998-3.3.4-1")]
	[Covers("8998-3.4-2")]
	[Covers("8998-3.5-C1")]
	[Arguments(TlsCipherSuites.TLS_SM4_GCM_SM3)]
	[Arguments(TlsCipherSuites.TLS_SM4_CCM_SM3)]
	public async Task SuiteOfRfc8998_IsNegotiatedWithCurveSM2AndSm2SigSm3(TlsCipherSuite suite)
	{
		using ProtocolPeers peers = new(TestProtocol.Tls13, ShangMiClient(suite), ShangMiServer(suite));
		List<(HandshakeType Type, byte[] Body)> serverMessages = RecordMessages(peers.Server);
		peers.Handshake();

		// RFC 8998, Sections 3.3.1.2, 3.3.3 and 3.3.4: the ServerHello names the suite and carries a key share on curveSM2, the certificate holds an SM2 key, and the CertificateVerify is signed with sm2sig_sm3.
		ServerHello serverHello = ServerHello.Parse(Single(serverMessages, HandshakeType.ServerHello));
		await Assert.That(serverHello.CipherSuite).IsEqualTo((ushort)suite);
		await Assert.That(ExtensionCodec.ParseServerKeyShare(serverHello.FindExtension(ExtensionType.KeyShare) ?? []).Group).IsEqualTo(CurveSM2);
		await Assert.That(SignedData.Parse(Single(serverMessages, HandshakeType.CertificateVerify)).Scheme).IsEqualTo(Sm2SigSm3);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(TestProtocol.Tls13);
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(peers.Client.NegotiatedKeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.CurveSM2);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_serverCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TlsCipherSuites.TLS_SM4_GCM_SM3, "TLS_SM4_GCM_SM3")]
	[Arguments(TlsCipherSuites.TLS_SM4_CCM_SM3, "TLS_SM4_CCM_SM3")]
	public async Task CompletedHandshake_LogsTheSuiteByNameAndKeepsItsId(TlsCipherSuite suite, string name)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		DtlsClientOptions client = ShangMiClient(suite);
		client.LoggerFactory = factory;
		using ProtocolPeers peers = new(TestProtocol.Tls13, client, ShangMiServer(suite));
		peers.Handshake();

		LogEntry completed = await Assert.That(log.WithId(2)).HasSingleItem();
		await Assert.That(completed.Message).Contains($"{name} (0x{(ushort)suite:X4})");
		await Assert.That(completed["CipherSuite"]).IsEqualTo(suite);
		await Assert.That(completed["CipherSuiteName"]).IsEqualTo(name);
	}

	[Test]
	[Covers("8998-3.5.1-1")]
	[Covers("8998-3.5.2-1")]
	[Arguments(TlsCipherSuites.TLS_SM4_GCM_SM3)]
	[Arguments(TlsCipherSuites.TLS_SM4_CCM_SM3)]
	public async Task RecordsOfASuiteOfRfc8998_CarryApplicationDataOfEveryLength(TlsCipherSuite suite)
	{
		using ProtocolPeers peers = new(TestProtocol.Tls13, ShangMiClient(suite), ShangMiServer(suite));
		peers.Handshake();

		// RFC 8998, Section 3.5: the records are those of TLS 1.3 under AEAD_SM4_GCM or AEAD_SM4_CCM, whose tag is 16 bytes long, from an empty record to a full one, each way.
		foreach (int length in (int[])[0, 1, 15, 16, 17, 1024, TlsEngine.MaxPlaintextRecordSize])
		{
			byte[] data = new byte[length];
			Random.Shared.NextBytes(data);
			byte[] record = peers.Client.WriteRecord(data);
			await Assert.That(record.Length).IsEqualTo(5 + length + 1 + 16);
			await Assert.That(peers.Read(peers.Server, record)).IsSequenceEqualTo(data);
			await Assert.That(peers.Read(peers.Client, peers.Server.WriteRecord(data))).IsSequenceEqualTo(data);
		}
	}

	[Test]
	[Covers("8998-3.3.2-2")]
	[Covers("8998-3.3.2-3")]
	[Covers("8998-3.3.4-1")]
	[MatrixDataSource]
	public async Task ClientCertificateOfASuiteOfRfc8998_IsAskedForAndSignedWithSm2SigSm3Alone(
		[Matrix(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuites.TLS_SM4_CCM_SM3)] TlsCipherSuite suite,
		[Matrix] bool postHandshake)
	{
		DtlsClientOptions clientOptions = ShangMiClient(suite);
		clientOptions.ClientCertificateContexts = [TlsCertificateContext.Create([_clientCertificate], _clientKey)];
		DtlsServerOptions serverOptions = ShangMiServer(suite);
		serverOptions.ClientCertificateRequired = !postHandshake;
		serverOptions.CertificateValidator = TestValidators.TrustAnchor(_clientCertificate);
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> serverMessages = RecordMessages(peers.Server);
		List<ushort> clientSchemes = RecordSchemes(peers.Client);
		peers.Handshake();
		if (postHandshake)
		{
			peers.Server.RequestClientCertificate();
			peers.DeliverPending();
		}

		// RFC 8998, Section 3.3.2, in the handshake and after it: the only signature algorithm of the CertificateRequest is sm2sig_sm3, which without signature_algorithms_cert holds for the client's certificate too; Section 3.3.4: the client's CertificateVerify is signed with it.
		CertificateRequestMessage request = CertificateRequestMessage.Parse13(Single(serverMessages, HandshakeType.CertificateRequest));
		await Assert.That(request.SignatureSchemes).IsSequenceEqualTo([TlsSignatureScheme.Sm2SigSm3]);
		await Assert.That(request.CertificateSignatureSchemes).IsNull();
		await Assert.That(clientSchemes).IsSequenceEqualTo([(ushort)0x0708]);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8998-3.3.2-3")]
	public async Task ClientCertificateWithAnotherKey_IsNotSentWithASuiteOfRfc8998()
	{
		// The client holds an ECDSA certificate alone, which the request of such a suite does not take (RFC 8998, Section 3.3.2), so it sends none.
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(Cert)];
		DtlsServerOptions serverOptions = ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3);
		serverOptions.ClientCertificateRequested = true;
		serverOptions.CertificateValidator = Trusting(Cert);
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		List<ushort> clientSchemes = RecordSchemes(peers.Client);
		peers.Handshake();

		await Assert.That(clientSchemes).IsEmpty();
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuites.TLS_SM4_GCM_SM3);
	}

	[Test]
	[Covers("7250-4.1-1")]
	[Covers("7250-4.1-2")]
	public async Task ClientRawPublicKeyWithAnotherKey_IsNotOfferedWithTheSuitesOfRfc8998Alone()
	{
		// The client's raw public key is ECDSA and its certificate SM2: with such a suite, a CertificateVerify is signed with sm2sig_sm3 (RFC 8998, Section 3.3.4), so the client cannot provide the raw public key and omits its type (RFC 7250, Section 4.1).
		// The server prefers raw public keys, so with that type there the certificate would never go.
		using EcdsaP256 rawPublicKey = EcdsaP256.GenerateKey();
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.ClientRawPublicKeys = [rawPublicKey];
		clientOptions.ClientCertificateContexts = [TlsCertificateContext.Create([_clientCertificate], _clientKey)];
		DtlsServerOptions serverOptions = ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey, TlsCertificateType.X509];
		serverOptions.CertificateValidator = TestValidators.TrustAnchor(_clientCertificate);
		serverOptions.RawPublicKeyValidationCallback = static (_, _) => false;
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		peers.Handshake();

		await Assert.That(FirstClientHello(TestProtocol.Tls13, clientOptions).FindExtension(ExtensionType.ClientCertificateType)).IsNull();
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("8998-3.3.1.2-5")]
	[Covers("8998-3.4-2")]
	[Arguments(TlsCipherSuites.TLS_SM4_GCM_SM3)]
	[Arguments(TlsCipherSuites.TLS_SM4_CCM_SM3)]
	public async Task SessionOfASuiteOfRfc8998_ResumesWithItsSuiteAndCurveSM2(TlsCipherSuite suite)
	{
		using ProtocolEndpoints endpoints = new(TestProtocol.Tls13, ShangMiClient(suite), ShangMiServer(suite));
		using (ProtocolPeers first = endpoints.Connect())
		{
			await Assert.That(first.Client.IsResumed).IsFalse();
		}

		await Assert.That(endpoints.CachedTickets).IsGreaterThan(0);
		using ProtocolPeers second = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> serverMessages = RecordMessages(second.Server);
		second.Handshake();

		// The PSK of the ticket and its binder hash with SM3 (RFC 9846, Section 4.3.11), and the resumption keeps the key exchange of the profile: a key share on curveSM2 (RFC 8998, Section 3.3.1.2), and no certificate.
		ServerHello serverHello = ServerHello.Parse(Single(serverMessages, HandshakeType.ServerHello));
		await Assert.That(second.Client.IsResumed).IsTrue();
		await Assert.That(second.Server.IsResumed).IsTrue();
		await Assert.That(serverHello.FindExtension(ExtensionType.PreSharedKey)).IsNotNull();
		await Assert.That(ExtensionCodec.ParseServerKeyShare(serverHello.FindExtension(ExtensionType.KeyShare) ?? []).Group).IsEqualTo(CurveSM2);
		await Assert.That(serverMessages).DoesNotContain(static message => message.Type is HandshakeType.CertificateVerify);
		await Assert.That(second.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(second.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_serverCertificate.Thumbprint);
		await AssertRoundTripAsync(second);
	}

	[Test]
	[Covers("8998-3.3.1.2-5")]
	public async Task TicketOfASuiteOfRfc8998_DoesNotMoveAnotherHandshakeToThatSuite()
	{
		// The first handshake takes TLS_SM4_GCM_SM3; then the server comes to prefer TLS_AES_128_GCM_SHA256, whose group is not curveSM2, and a ticket of SM3 may not replace that suite with one of RFC 8998 (Section 3.3.1.2), so the second handshake is a full one.
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using TlsResumptionKeyRing keys = new([TlsResumptionKey.Generate(now - TimeSpan.FromHours(1), now + TimeSpan.FromHours(1), now + TimeSpan.FromHours(4))]);
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		// So that the second ClientHello carries the key shares of the first, and the server that prefers another group asks for none: a HelloRetryRequest fixes the suite, and with it the ticket would not be taken for another reason.
		clientOptions.RememberKeyExchangeGroups = false;
		using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(TestProtocol.Tls13, clientOptions);
		using TlsConfigurationBase firstServer = ProtocolPeers.CreateServerConfiguration(TestProtocol.Tls13, SharedKeys(ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256), keys));
		using TlsConfigurationBase secondServer = ProtocolPeers.CreateServerConfiguration(TestProtocol.Tls13, SharedKeys(ShangMiServer(TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3), keys));
		using (ProtocolPeers first = new(TestProtocol.Tls13, client, firstServer))
		{
			first.Handshake();
			await Assert.That(first.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuites.TLS_SM4_GCM_SM3);
		}

		await Assert.That(ProtocolPeers.CachedTickets(client)).IsGreaterThan(0);
		using ProtocolPeers second = new(TestProtocol.Tls13, client, secondServer);
		List<(HandshakeType Type, byte[] Body)> clientMessages = RecordMessages(second.Client);
		second.Handshake();

		await Assert.That(clientMessages.Count(static message => message.Type is HandshakeType.ClientHello)).IsEqualTo(1);
		await Assert.That(ClientHello.Parse(clientMessages[0].Body, stream: true).FindExtension(ExtensionType.PreSharedKey)).IsNotNull();
		await Assert.That(second.Client.IsResumed).IsFalse();
		await Assert.That(second.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);
	}

	[Test]
	[Covers("8998-3.3.1.2-1")]
	[MatrixDataSource]
	public async Task Server_TakesTheFirstSuiteOfItsOwnOrder_WhereverTheClientListsIt([Matrix] bool serverPrefersShangMi)
	{
		TlsCipherSuite[] serverOrder = serverPrefersShangMi ? [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256] : [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3];
		using ProtocolPeers peers = new(TestProtocol.Tls13, ShangMiClient(serverOrder[1], serverOrder[0]), MixedServer(serverOrder));
		List<ushort> schemes = RecordSchemes(peers.Server);
		peers.Handshake();

		// The server chooses by its own order, and with a suite of RFC 8998 the group and the certificate of its profile (RFC 8998, Section 3.3.1.2).
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(serverOrder[0]);
		if (serverPrefersShangMi)
		{
			await Assert.That(peers.Client.NegotiatedKeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.CurveSM2);
			await Assert.That(schemes).IsSequenceEqualTo([(ushort)0x0708]);
		}

		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8998-3.3.3-1")]
	public async Task ServerWithAnotherCertificateFirst_AuthenticatesASuiteOfRfc8998WithItsSM2Certificate()
	{
		// RFC 8998, Section 3.3.3: with these suites the certificate holds an SM2 key, whatever the server's order of its certificates, and although the client lists the scheme of the first one too.
		DtlsServerOptions serverOptions = ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(Cert), .. serverOptions.ServerCertificateContexts ?? []];
		using ProtocolPeers peers = new(TestProtocol.Tls13, ShangMiClient(TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3), serverOptions);
		List<ushort> schemes = RecordSchemes(peers.Server);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuites.TLS_SM4_GCM_SM3);
		await Assert.That(schemes).IsSequenceEqualTo([(ushort)0x0708]);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_serverCertificate.Thumbprint);
	}

	[Test]
	[Covers("8998-3.3.1.2-5")]
	public async Task ServerThatPrefersAnotherGroup_AnswersASuiteOfRfc8998OnCurveSM2()
	{
		// RFC 8998, Section 3.3.1.2: the server answers these suites with a key share on curveSM2, though it prefers x25519, whose key share the client sent too, for its other suites.
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.CurveSM2];
		clientOptions.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.CurveSM2];
		DtlsServerOptions serverOptions = MixedServer(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.CurveSM2];
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuites.TLS_SM4_GCM_SM3);
		await Assert.That(peers.Server.NegotiatedKeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.CurveSM2);
	}

	[Test]
	[Covers("8998-3.3.1.2-3")]
	public async Task ServerWithoutTheSuitesOfRfc8998_ChoosesAnotherSuiteThatTheClientOffers()
	{
		// RFC 8998, Section 3.3.1.2: a server that is not configured to use these suites SHOULD choose another one of the client's list.
		// The server has the library's defaults, which enable none of them, and an ECDSA certificate.
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuites.TLS_SM4_CCM_SM3, TlsCipherSuite.TLS_AES_256_GCM_SHA384);
		clientOptions.CertificateValidator = Trusting(Cert);
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, ServerOptions());
		List<ushort> schemes = RecordSchemes(peers.Server);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_256_GCM_SHA384);
		await Assert.That(peers.Client.NegotiatedKeyExchangeGroup).IsNotEqualTo(TlsKeyExchangeGroup.CurveSM2);
		await Assert.That(schemes).IsSequenceEqualTo([(ushort)0x0403]);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8998-3.3.1.2-6")]
	public async Task ServerWithoutTheSuitesOfRfc8998_RefusesAClientThatOffersThemAloneWithHandshakeFailure()
	{
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuites.TLS_SM4_CCM_SM3);
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, ServerOptions());

		// No suite in common: handshake_failure, as RFC 9846, Section 4.2.1 requires, and not the illegal_parameter of RFC 8998, Section 3.3.1.2.
		await Assert.That(Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	public async Task ServerWithTheSuitesOfRfc8998Alone_RefusesAClientWithoutThemWithHandshakeFailure()
	{
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = TestValidators.TrustAnchor(_serverCertificate), EnabledProtocols = DtlsProtocols.Dtls13 };
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuites.TLS_SM4_CCM_SM3));

		await Assert.That(Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	public async Task ClientWithoutTheSuitesOfRfc8998_GetsAnotherCertificateOfAServerThatPrefersThem()
	{
		// The client lists neither the suites nor sm2sig_sm3, so the server takes its second suite and signs with its ECDSA certificate.
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = Trusting(Cert), EnabledProtocols = DtlsProtocols.Dtls13 };
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, MixedServer(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256));
		List<ushort> schemes = RecordSchemes(peers.Server);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		await Assert.That(schemes).IsSequenceEqualTo([(ushort)0x0403]);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
	}

	[Test]
	[Covers("8998-3.3.1.2-1")]
	[CoversIndirectly("8998-3.3.1.1-1")]
	[CoversIndirectly("8998-3.3.1.1-2")]
	[CoversIndirectly("8998-3.3.1.1-3")]
	[Arguments("supported_groups")]
	[Arguments("signature_algorithms")]
	[Arguments("signature_algorithms_cert")]
	public async Task ClientHelloOutsideTheProfile_GetsAnotherSuiteOrHandshakeFailure(string extension)
	{
		// RFC 8998, Section 3.3.1.1: a ClientHello that offers these suites lists curveSM2 in supported_groups, and sm2sig_sm3 in signature_algorithms and in signature_algorithms_cert, when it sends one, as these clients do.
		// From one that does not, the server takes no such suite: another one that the client offers, or none.
		using ProtocolPeers mixed = new(TestProtocol.Tls13, ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256), MixedServer(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256));
		mixed.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? WithoutShangMi(body, extension) : body;
		mixed.Handshake();

		await Assert.That(mixed.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);

		using ProtocolPeers alone = new(TestProtocol.Tls13, ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3), ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3));
		alone.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? WithoutShangMi(body, extension) : body;

		await Assert.That(Refusal(alone, alone.Server)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("8998-3.3.1.1-3")]
	[Covers("9846-4.3.3-5")]
	[MatrixDataSource]
	public async Task ClientHelloWithOrWithoutSignatureAlgorithmsCert_IsWithinTheProfile([Matrix] bool withCertificateSchemes)
	{
		// RFC 8998, Section 3.3.1.1: sm2sig_sm3 is in signature_algorithms_cert "if present".
		// The default sends the extension with sm2sig_sm3 first, as the client prefers these suites, and an empty AcceptedCertificateSignatureAlgorithms sends none; the server takes the suite from either.
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.AcceptedCertificateSignatureAlgorithms = withCertificateSchemes ? null : [];
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3));
		List<(HandshakeType Type, byte[] Body)> clientMessages = RecordMessages(peers.Client);
		peers.Handshake();

		byte[]? certificateSchemes = ClientHello.Parse(clientMessages[0].Body, stream: true).FindExtension(ExtensionType.SignatureAlgorithmsCert);
		await Assert.That(certificateSchemes is null ? null : (ushort?)ExtensionCodec.ParseUInt16List(certificateSchemes)[0]).IsEqualTo(withCertificateSchemes ? Sm2SigSm3 : null);
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuites.TLS_SM4_GCM_SM3);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.3.3-6")]
	public async Task ServerWithAChainSignedWithRsaPkcs1_SendsItToAClientOfASuiteOfRfc8998AndTls13Alone()
	{
		// A server without these suites holds a chain that its CA signed with rsa_pkcs1_sha256, and a self-signed certificate after it.
		// The client offers TLS 1.3 alone, so rsa_pkcs1_sha256 is only in its signature_algorithms_cert (RFC 9846, Section 4.3.3): without it, the server would take the self-signed certificate, whose signature counts for nobody, as the one that the client lists how it is signed.
		using X509Certificate2 root = TestCertificateFactory.CreateRsaRoot();
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(root) ?? throw new InvalidOperationException("No RSA key.");
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(leafKey), root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1));
		using X509Certificate2 leaf = TestCertificateFactory.WithPrivateKey(issued, leafKey);
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		clientOptions.CertificateValidator = TestValidators.TrustAnchor(TestCredentials.Decode(root), TestCredentials.Decode(Cert));
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(leaf), TestCredentials.Context(Cert)], EnabledProtocols = DtlsProtocols.Dtls13 };
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> clientMessages = RecordMessages(peers.Client);
		peers.Handshake();

		ClientHello hello = ClientHello.Parse(clientMessages[0].Body, stream: true);
		await Assert.That(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) ?? [])).Contains((ushort)TlsSignatureScheme.RsaPkcs1Sha256);
		await Assert.That(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithms) ?? [])).DoesNotContain((ushort)TlsSignatureScheme.RsaPkcs1Sha256);
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8998-3.3.1.2-5")]
	[CoversIndirectly("8998-3.3.1.1-4")]
	public async Task ClientHelloWithoutAKeyShareForCurveSM2_IsAskedForOneWithAHelloRetryRequest()
	{
		// RFC 8998, Section 3.3.1.1 has the client send a key share for curveSM2.
		// A ClientHello that lists the group without one gets a HelloRetryRequest that names the suite and asks for the share (RFC 9846, Section 4.2.4), as for any group.
		using ProtocolPeers peers = new(TestProtocol.Tls13, ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256), ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3));
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? WithoutKeyShare(body, CurveSM2) : body;
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Start());

		ServerHello retry = ReadTlsServerHello(answer);
		await Assert.That(retry.IsHelloRetryRequest).IsTrue();
		await Assert.That(retry.CipherSuite).IsEqualTo((ushort)TlsCipherSuites.TLS_SM4_GCM_SM3);
		await Assert.That(ExtensionCodec.ParseUInt16(retry.FindExtension(ExtensionType.KeyShare) ?? [])).IsEqualTo(CurveSM2);
	}

	[Test]
	public async Task HelloRetryRequestForCurveSM2_IsAnsweredWithItsKeyShare()
	{
		// curveSM2 is a group as any other outside the suites of RFC 8998: a server that prefers it asks a client that sent another key share for one, and the handshake goes on with the ECDHE of that curve.
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.Tls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.CurveSM2];
		clientOptions.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.CurveSM2, TlsKeyExchangeGroup.X25519];
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> clientMessages = RecordMessages(peers.Client);
		peers.Handshake();

		await Assert.That(clientMessages.Count(static message => message.Type is HandshakeType.ClientHello)).IsEqualTo(2);
		await Assert.That(peers.Client.NegotiatedKeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.CurveSM2);
		await Assert.That(peers.Client.NegotiatedCipherSuite.ToString()).StartsWith("TLS_AES_");
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8998-3.3.1.2-5")]
	public async Task ServerHelloWithASuiteOfRfc8998AndAnotherGroup_IsRefusedWithIllegalParameter()
	{
		// The server negotiates TLS_AES_128_GCM_SHA256 with a group of its own, and its ServerHello is rewritten to name TLS_SM4_GCM_SM3, which the client offered: RFC 8998, Section 3.3.1.2 has a server that takes such a suite answer with a key share on curveSM2.
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.CertificateValidator = Trusting(Cert);
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ServerHello ? With(ServerHello.Parse(body), cipherSuite: (ushort)TlsCipherSuites.TLS_SM4_GCM_SM3).Encode() : body;

		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8998-3.3.1.2-5")]
	public async Task HelloRetryRequestWithASuiteOfRfc8998AndAnotherGroup_IsRefusedWithIllegalParameter()
	{
		// The server asks for a key share on secp384r1 with TLS_AES_128_GCM_SHA256, and its HelloRetryRequest is rewritten to name TLS_SM4_GCM_SM3.
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.CertificateValidator = Trusting(Cert);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Start());
		List<TlsRecord> records = TlsRecords(answer);
		ServerHello retry = ServerHello.Parse(records[0].Payload.AsSpan(4));
		byte[] edited = With(retry, cipherSuite: (ushort)TlsCipherSuites.TLS_SM4_GCM_SM3).Encode();
		records[0] = records[0] with { Payload = [(byte)HandshakeType.ServerHello, (byte)(edited.Length >> 16), (byte)(edited.Length >> 8), (byte)edited.Length, .. edited] };

		await Assert.That(retry.IsHelloRetryRequest).IsTrue();
		await Assert.That(Refusal(() => peers.DeliverTo(peers.Client, [StreamFlights.Encode(records)]))).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8998-3.3.4-1")]
	public async Task ServerCertificateVerifyWithAnotherScheme_IsRefusedWithASuiteOfRfc8998()
	{
		// RFC 8998, Section 3.3.4: the signature algorithm of a CertificateVerify is sm2sig_sm3.
		// The client lists ecdsa_secp256r1_sha256 too, for the other suite it offers, and the server's CertificateVerify is rewritten to name it.
		using ProtocolPeers peers = new(TestProtocol.Tls13, ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256), ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3));
		List<(HandshakeType Type, byte[] Body)> clientMessages = RecordMessages(peers.Client);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateVerify ? (SignedData.Parse(body) with { Scheme = (ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256 }).Encode() : body;

		TlsException? failure = await Assert.That(() => peers.Handshake()).Throws<TlsException>();

		List<ushort> offered = ExtensionCodec.ParseUInt16List(ClientHello.Parse(clientMessages[0].Body, stream: true).FindExtension(ExtensionType.SignatureAlgorithms) ?? []);
		await Assert.That(offered).Contains((ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(failure?.Message).Contains("not offered");
	}

	[Test]
	[Covers("8998-3.3.4-1")]
	public async Task ClientCertificateVerifyWithAnotherScheme_IsRefusedWithASuiteOfRfc8998()
	{
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.ClientCertificateContexts = [TlsCertificateContext.Create([_clientCertificate], _clientKey)];
		DtlsServerOptions serverOptions = ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = TestValidators.TrustAnchor(_clientCertificate);
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.CertificateVerify ? (SignedData.Parse(body) with { Scheme = (ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256 }).Encode() : body;

		await Assert.That(Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8998-3.3.3-2")]
	public async Task ServerWhoseSM2CertificateIsSignedByAnotherAlgorithm_IsNotOneOfTheProfile()
	{
		// RFC 8998, Section 3.3.3: the CA signs the certificate with sm2sig_sm3.
		// An SM2 certificate that an ECDSA root issued does not serve these suites, so a server with it alone and such a suite contradicts itself.
		using EcdsaP256 rootKey = EcdsaP256.GenerateKey();
		Certificate root = TestCertificateFactory.CreateRoot(rootKey, SignatureAlgorithm.EcdsaSha256);
		Certificate leaf = TestCertificateFactory.CreateLeaf(root, rootKey, SignatureAlgorithm.EcdsaSha256, _serverKey);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TlsCertificateContext.Create([leaf], _serverKey)], CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3], EnabledProtocols = DtlsProtocols.Dtls13 };

		ArgumentException? refusal = await Assert.That(() => ProtocolPeers.CreateServerConfiguration(TestProtocol.Tls13, serverOptions)).Throws<ArgumentException>();

		await Assert.That(refusal?.ParamName).IsEqualTo(nameof(TlsServerOptions.ServerCertificateContexts));
	}

	[Test]
	[Covers("8998-3.2.1-4")]
	[Covers("8998-3.3.3-2")]
	public async Task SM2CertificateOfAnSM2Root_AuthenticatesASuiteOfRfc8998()
	{
		// RFC 8998, Section 3.3.3: an SM2 key in a certificate that its CA signed with SM2 and SM3; the validator verifies that signature with the identifier of the CA, 1234567812345678 here (Section 3.2.1), while the handshake signature takes TLSv1.3+GM+Cipher+Suite.
		using SM2Key rootKey = SM2Key.GenerateKey();
		Certificate root = TestCertificateFactory.CreateRoot(rootKey, SignatureAlgorithm.SM2SM3);
		Certificate leaf = TestCertificateFactory.CreateLeaf(root, rootKey, SignatureAlgorithm.SM2SM3, _serverKey);
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.CertificateValidator = TestValidators.TrustAnchor(root);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TlsCertificateContext.Create([leaf], _serverKey)], CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3], EnabledProtocols = DtlsProtocols.Dtls13 };
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuites.TLS_SM4_GCM_SM3);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
	}

	[Test]
	[Covers("8998-3.2.1-3")]
	public async Task SM2Certificate_SignsWithSm2SigSm3OutsideTheSuitesOfRfc8998()
	{
		// sm2sig_sm3 is a signature scheme of TLS 1.3 as any other: a client that lists it takes an SM2 certificate with a suite of RFC 9846.
		DtlsClientOptions clientOptions = new()
		{
			TargetHost = "localhost",
			CertificateValidator = TestValidators.TrustAnchor(_serverCertificate),
			EnabledProtocols = DtlsProtocols.Dtls13,
			AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.Sm2SigSm3]
		};
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TlsCertificateContext.Create([_serverCertificate], _serverKey)], EnabledProtocols = DtlsProtocols.Dtls13 };
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		List<ushort> schemes = RecordSchemes(peers.Server);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite.ToString()).StartsWith("TLS_AES_");
		await Assert.That(schemes).IsSequenceEqualTo([(ushort)0x0708]);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[MatrixDataSource]
	public async Task ServerWithTheSuitesOfRfc8998_ListsSm2SigSm3InTheCertificateRequestOfAnotherSuite([Matrix] bool prefersShangMi)
	{
		// A server that enables the suites of RFC 8998 takes SM2 client certificates in its other handshakes too: its CertificateRequest lists sm2sig_sm3 beside the library's schemes, first when it prefers those suites, in signature_algorithms and in signature_algorithms_cert.
		DtlsClientOptions clientOptions = new()
		{
			TargetHost = "localhost",
			CertificateValidator = Trusting(Cert),
			EnabledProtocols = DtlsProtocols.Dtls13,
			ClientCertificateContexts = [TlsCertificateContext.Create([_clientCertificate], _clientKey)]
		};
		DtlsServerOptions serverOptions = prefersShangMi ? MixedServer(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256) : MixedServer(TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = TestValidators.TrustAnchor(_clientCertificate);
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> serverMessages = RecordMessages(peers.Server);
		List<ushort> clientSchemes = RecordSchemes(peers.Client);
		peers.Handshake();

		CertificateRequestMessage request = CertificateRequestMessage.Parse13(Single(serverMessages, HandshakeType.CertificateRequest));
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		await Assert.That(request.SignatureSchemes.ToList().IndexOf(TlsSignatureScheme.Sm2SigSm3)).IsEqualTo(prefersShangMi ? 0 : SignatureSchemes.Codes13.Length);
		await Assert.That((request.CertificateSignatureSchemes ?? []).ToList().IndexOf(TlsSignatureScheme.Sm2SigSm3)).IsEqualTo(prefersShangMi ? 0 : SignatureSchemes.Codes.Length);
		await Assert.That(clientSchemes).IsSequenceEqualTo([(ushort)0x0708]);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	public async Task ExternalPsk_GoesWithASha256SuiteRatherThanASuiteOfRfc8998()
	{
		// An external PSK hashes with SHA-256 (RFC 9846, Section 4.3.11), so it fits no suite of SM3: a server that prefers TLS_SM4_GCM_SM3 takes the SHA-256 suite that the client offers for it.
		DtlsClientOptions clientOptions = PskClientOptions(TestProtocol.Tls13);
		clientOptions.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls13;
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		await Assert.That(peers.Server.PskIdentity ?? default).IsSequenceEqualTo("device-1"u8.ToArray());
		await AssertRoundTripAsync(peers);
	}

	[Test]
	public async Task EncryptedClientHello_IsConfirmedWithSm3()
	{
		// RFC 9849, Section 7.2: the confirmation of Encrypted Client Hello is derived with the hash of the cipher suite, SM3 here; the HPKE of the ClientHelloInner has suites of its own.
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate("public.example", 7);
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.EncryptedClientHelloConfigList = TlsEncryptedClientHelloKey.CreateConfigList([key]);
		DtlsServerOptions serverOptions = ShangMiServer(TlsCipherSuites.TLS_SM4_GCM_SM3);
		serverOptions.EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([key]);
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		peers.Handshake();

		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuites.TLS_SM4_GCM_SM3);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8998-3.4-2")]
	public async Task KeyUpdate_DerivesTheNextKeysOfASuiteOfRfc8998()
	{
		using ProtocolPeers peers = new(TestProtocol.Tls13, ShangMiClient(TlsCipherSuites.TLS_SM4_CCM_SM3), ShangMiServer(TlsCipherSuites.TLS_SM4_CCM_SM3));
		peers.Handshake();
		peers.Client.Core.UpdateKeys(requestPeerUpdate: true);
		peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Drain(peers.Client)));

		// RFC 8998, Section 3.4: the key derivation is that of TLS 1.3, with SM3 as its hash, for the next traffic secrets as for the first.
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8998-3.5.1-2")]
	[Covers("8998-3.5.2-1")]
	[Covers("8998-3.5.1-1")]
	[Arguments(TlsCipherSuites.TLS_SM4_GCM_SM3)]
	[Arguments(TlsCipherSuites.TLS_SM4_CCM_SM3)]
	public async Task RecordOfASuiteOfRfc8998WithAnotherHeaderOrTag_IsRefusedWithBadRecordMac(TlsCipherSuite suite)
	{
		// RFC 8998, Sections 3.5.1 and 3.5.2: the tag is that of TLS 1.3 (RFC 9846, Section 5.2), over the record header as the additional data.
		// A record whose header says another legacy_record_version, or whose tag has another bit, does not open.
		using ProtocolPeers header = new(TestProtocol.Tls13, ShangMiClient(suite), ShangMiServer(suite));
		header.Handshake();
		byte[] record = header.Client.WriteRecord("a record of SM4"u8);
		byte[] otherVersion = [record[0], record[1], (byte)(record[2] ^ 2), .. record.AsSpan(3)];
		using ProtocolPeers tag = new(TestProtocol.Tls13, ShangMiClient(suite), ShangMiServer(suite));
		tag.Handshake();
		byte[] forged = tag.Client.WriteRecord("a record of SM4"u8);
		forged[^1] ^= 1;

		await Assert.That(Refusal(() => header.Receive(header.Server, otherVersion))).IsEqualTo(TlsAlertDescription.BadRecordMac);
		await Assert.That(Refusal(() => tag.Receive(tag.Server, forged))).IsEqualTo(TlsAlertDescription.BadRecordMac);
	}

	[Test]
	[Covers("8998-3.5.1-3")]
	[Covers("8998-3.5.1-4")]
	[Covers("8998-3.5.1-5")]
	[Covers("8998-3.5.2-2")]
	[Arguments(TlsCipherSuites.TLS_SM4_GCM_SM3)]
	[Arguments(TlsCipherSuites.TLS_SM4_CCM_SM3)]
	public async Task RecordsOfASuiteOfRfc8998_TakeANonceEach(TlsCipherSuite suite)
	{
		// RFC 8998, Sections 3.5.1 and 3.5.2: the nonce is that of TLS 1.3 (RFC 9846, Section 5.3), the IV with the sequence number of the record, so no two records of a key share one: the same plaintext gives another ciphertext each time, and a record opens only in its turn.
		using ProtocolPeers peers = new(TestProtocol.Tls13, ShangMiClient(suite), ShangMiServer(suite));
		peers.Handshake();
		byte[] data = new byte[32];
		byte[] first = peers.Client.WriteRecord(data);
		byte[] second = peers.Client.WriteRecord(data);
		byte[] third = peers.Client.WriteRecord(data);

		await Assert.That(first.AsSpan(5, 32).SequenceEqual(second.AsSpan(5, 32))).IsFalse();
		await Assert.That(second.AsSpan(5, 32).SequenceEqual(third.AsSpan(5, 32))).IsFalse();
		await Assert.That(peers.Read(peers.Server, first)).IsSequenceEqualTo(data);
		// After reading the first record, the server tries to open the third with the nonce expected for the second.
		await Assert.That(Refusal(() => peers.Receive(peers.Server, third))).IsEqualTo(TlsAlertDescription.BadRecordMac);
	}

	[Test]
	[CoversIndirectly("8998-3.2.1-5")]
	public async Task SM2CertificateOfACaWithAnotherIdentifier_AuthenticatesTheServer_ToAValidatorThatVerifiesWithThatIdentifier()
	{
		// RFC 8998, Section 3.2.1: the identifier in the signature of a certificate is the one that its CA used, which implementations SHOULD confirm by themselves.
		// The library verifies no signature of the peer's chain, so the application's validator, which knows the CA's identifier, verifies the leaf with the CA's key and that identifier.
		using IdentifiedSm2Key caKey = new(SM2Key.GenerateKey(), CaIdentifier);
		Certificate root = TestCertificateFactory.CreateRoot(caKey, SignatureAlgorithm.SM2SM3);
		Certificate leaf = TestCertificateFactory.CreateLeaf(root, caKey, SignatureAlgorithm.SM2SM3, _serverKey);
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.CertificateValidator = new TrustAnchorCertificateValidator([root], static subjectPublicKeyInfo => IdentifiedSm2Key.Import(subjectPublicKeyInfo, CaIdentifier));
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TlsCertificateContext.Create([leaf], _serverKey)], CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3], EnabledProtocols = DtlsProtocols.Dtls13 };
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuites.TLS_SM4_GCM_SM3);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
	}

	[Test]
	[CoversIndirectly("8998-3.2.1-5")]
	public async Task SM2CertificateOfACaWithAnotherIdentifier_IsRefusedByAValidatorThatVerifiesWithTheDefaultIdentifier()
	{
		// SM2 binds the signer ID to the signature. The default ID cannot verify this CA's signature.
		using IdentifiedSm2Key caKey = new(SM2Key.GenerateKey(), CaIdentifier);
		Certificate root = TestCertificateFactory.CreateRoot(caKey, SignatureAlgorithm.SM2SM3);
		Certificate leaf = TestCertificateFactory.CreateLeaf(root, caKey, SignatureAlgorithm.SM2SM3, _serverKey);
		DtlsClientOptions clientOptions = ShangMiClient(TlsCipherSuites.TLS_SM4_GCM_SM3);
		clientOptions.CertificateValidator = TestValidators.TrustAnchor(root);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TlsCertificateContext.Create([leaf], _serverKey)], CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3], EnabledProtocols = DtlsProtocols.Dtls13 };
		using ProtocolPeers peers = new(TestProtocol.Tls13, clientOptions, serverOptions);

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.BadCertificate);
		await Assert.That(peers.Client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Covers("8998-3.5.1-1")]
	[Covers("8998-3.5.2-1")]
	[MatrixDataSource]
	public async Task StreamAndPipe_CarryDataUnderASuiteOfRfc8998(
		[Matrix(TestProtocol.Tls13, TestProtocol.TlsPipe13)] TestProtocol protocol,
		[Matrix(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuites.TLS_SM4_CCM_SM3)] TlsCipherSuite suite,
		CancellationToken cancellationToken)
	{
		// The records of TlsStream and of TlsPipe, each of which seals and opens them in its own buffers, under AEAD_SM4_GCM and AEAD_SM4_CCM.
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ShangMiClient(suite), ShangMiServer(suite), cancellationToken);
		byte[] data = new byte[40000];
		Random.Shared.NextBytes(data);

		byte[] atServer = await TransferAsync(transports.Client, transports.Server, data, cancellationToken);
		byte[] atClient = await TransferAsync(transports.Server, transports.Client, data, cancellationToken);

		await Assert.That(transports.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(transports.Client.RemoteCertificate?.Thumbprint).IsEqualTo(_serverCertificate.Thumbprint);
		await Assert.That(atServer).IsSequenceEqualTo(data);
		await Assert.That(atClient).IsSequenceEqualTo(data);
	}

	/// <summary>Sends <paramref name="data" />, which takes several records, and returns as many bytes as arrive for it.</summary>
	private static async Task<byte[]> TransferAsync(ProtocolTransport sender, ProtocolTransport receiver, byte[] data, CancellationToken cancellationToken)
	{
		await sender.SendAsync(data, cancellationToken);
		byte[] received = new byte[data.Length];
		for (int total = 0; total < received.Length;)
		{
			int read = await receiver.ReceiveAsync(received.AsMemory(total), cancellationToken);
			if (read <= 0)
			{
				throw new EndOfStreamException("The data ended early.");
			}

			total += read;
		}

		return received;
	}

	private DtlsClientOptions ShangMiClient(params TlsCipherSuite[] suites)
	{
		return new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.TrustAnchor(_serverCertificate, TestCredentials.Decode(Cert)), EnabledProtocols = DtlsProtocols.Dtls13, CipherSuites = [.. suites] };
	}

	private DtlsServerOptions ShangMiServer(params TlsCipherSuite[] suites)
	{
		return new DtlsServerOptions { ServerCertificateContexts = [TlsCertificateContext.Create([_serverCertificate], _serverKey)], CipherSuites = [.. suites], EnabledProtocols = DtlsProtocols.Dtls13 };
	}

	/// <summary>Server options for TLS 1.3 with <paramref name="suites" />, an SM2 certificate and, after it, the ECDSA certificate of the base class.</summary>
	private DtlsServerOptions MixedServer(params TlsCipherSuite[] suites)
	{
		DtlsServerOptions options = ShangMiServer(suites);
		options.ServerCertificateContexts = [.. options.ServerCertificateContexts ?? [], TestCredentials.Context(Cert)];
		return options;
	}

	private static DtlsServerOptions SharedKeys(DtlsServerOptions options, TlsResumptionKeyRing keys)
	{
		options.ResumptionKeys = keys;
		options.ResumptionScope = "rfc8998"u8.ToArray();
		return options;
	}

	/// <summary>A TLS ClientHello without what RFC 8998, Section 3.3.1.1 has it carry in <paramref name="extension" />: curveSM2, or sm2sig_sm3.</summary>
	private static byte[] WithoutShangMi(byte[] body, string extension)
	{
		ClientHello hello = ClientHello.Parse(body, stream: true);
		(ExtensionType type, ushort value) = extension switch
		{
			"supported_groups" => (ExtensionType.SupportedGroups, CurveSM2),
			"signature_algorithms" => (ExtensionType.SignatureAlgorithms, Sm2SigSm3),
			_ => (ExtensionType.SignatureAlgorithmsCert, Sm2SigSm3)
		};
		int index = hello.Extensions.FindIndex(candidate => candidate.Type == (ushort)type);
		List<ushort> values = ExtensionCodec.ParseUInt16List(hello.Extensions[index].Data);
		values.Remove(value);
		hello.Extensions[index] = new Extension(type, ExtensionCodec.WriteUInt16List(values));
		if (type is ExtensionType.SupportedGroups)
		{
			// A key share goes only with a group that supported_groups lists (RFC 9846, Section 4.3.8).
			return WithoutKeyShare(hello.Encode(), value);
		}

		return hello.Encode();
	}

	private static byte[] WithoutKeyShare(byte[] body, ushort group)
	{
		ClientHello hello = ClientHello.Parse(body, stream: true);
		int index = hello.Extensions.FindIndex(static candidate => candidate.Type is (ushort)ExtensionType.KeyShare);
		List<KeyShareEntry> shares = ExtensionCodec.ParseClientKeyShares(hello.Extensions[index].Data);
		shares.RemoveAll(share => share.Group == group);
		hello.Extensions[index] = new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteClientKeyShares(shares));
		return hello.Encode();
	}

	private static ServerHello ReadTlsServerHello(List<byte[]> sent)
	{
		return ServerHello.Parse(TlsRecords(sent)[0].Payload.AsSpan(4));
	}

	/// <summary>An SM2 key that signs and verifies with <paramref name="identifier" /> in place of the default 1234567812345678, as a CA whose identifier is another.</summary>
	private sealed class IdentifiedSm2Key(SM2Key key, byte[] identifier) : ISignatureKey
	{
		public bool HasPrivateKey => key.HasPrivateKey;

		public int SubjectPublicKeyInfoLength => key.SubjectPublicKeyInfoLength;

		public int Pkcs8PrivateKeyLength => key.Pkcs8PrivateKeyLength;

		/// <summary>The key of <paramref name="subjectPublicKeyInfo" />, which verifies with <paramref name="identifier" /> when it is an SM2 key.</summary>
		public static ISignatureKey Import(ReadOnlySpan<byte> subjectPublicKeyInfo, byte[] identifier)
		{
			ISignatureKey imported = SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
			return imported is SM2Key sm2 ? new IdentifiedSm2Key(sm2, identifier) : imported;
		}

		public bool Supports(SignatureAlgorithm algorithm)
		{
			return key.Supports(algorithm);
		}

		public int GetMaxSignatureLength(SignatureAlgorithm algorithm)
		{
			return key.GetMaxSignatureLength(algorithm);
		}

		public int Sign(SignatureAlgorithm algorithm, ReadOnlySpan<byte> data, Span<byte> destination)
		{
			return algorithm is SignatureAlgorithm.SM2SM3 ? key.Sign(data, destination, identifier) : key.Sign(algorithm, data, destination);
		}

		public bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
		{
			return algorithm is SignatureAlgorithm.SM2SM3 ? key.Verify(data, signature, identifier) : key.Verify(algorithm, data, signature);
		}

		public int ExportSubjectPublicKeyInfo(Span<byte> destination)
		{
			return key.ExportSubjectPublicKeyInfo(destination);
		}

		public int ExportPkcs8PrivateKey(Span<byte> destination)
		{
			return key.ExportPkcs8PrivateKey(destination);
		}

		public void Dispose()
		{
			key.Dispose();
		}
	}
}
