using CryptoBase.SM2;
using CryptoBase.X509;
using System.Net.Security;
using Tls.Crypto;
using Tls.Protocol;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// The RFC 8998 profile requires curveSM2 and sm2sig_sm3 when its suites are offered in TLS 1.3.
/// The defaults exclude the profile, and explicit configurations reject incompatible groups, schemes and versions.
/// </summary>
[RunsTls]
public class Rfc8998ShangMiConfigurationTests : ProtocolTestBase
{
	private const ushort CurveSM2 = (ushort)TlsKeyExchangeGroup.CurveSM2;

	private const ushort Sm2SigSm3 = (ushort)SignatureScheme.Sm2SigSm3;

	private readonly SM2Key _key = SM2Key.GenerateKey();

	[After(Test)]
	public void DisposeKey()
	{
		_key.Dispose();
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Tls13)]
	public async Task DefaultClientHello_OffersNothingOfRfc8998(TestProtocol protocol)
	{
		// The IETF does not recommend these algorithms (RFC 8998, Section 1), so no default enables them.
		ClientHello hello = FirstClientHello(protocol, ClientOptions(protocol));

		await Assert.That(hello.CipherSuites).DoesNotContain((ushort)TlsCipherSuites.TLS_SM4_GCM_SM3);
		await Assert.That(hello.CipherSuites).DoesNotContain((ushort)TlsCipherSuites.TLS_SM4_CCM_SM3);
		await Assert.That(Values(hello, ExtensionType.SupportedGroups)).DoesNotContain(CurveSM2);
		await Assert.That(Values(hello, ExtensionType.SignatureAlgorithms)).DoesNotContain(Sm2SigSm3);
		await Assert.That(Values(hello, ExtensionType.SignatureAlgorithmsCert)).DoesNotContain(Sm2SigSm3);
		await Assert.That(KeyShareGroups(hello)).DoesNotContain(CurveSM2);
	}

	[Test]
	[Covers("8998-2-C1")]
	[Covers("8998-3.3.1.1-1")]
	[Covers("8998-3.3.1.1-2")]
	[Covers("8998-3.3.1.1-3")]
	[Covers("8998-3.3.1.1-4")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task ClientHelloWithASuiteOfRfc8998_CarriesWhatItsProfileRequires(bool prefersShangMi)
	{
		// RFC 8998, Section 3.3.1.1: curveSM2 in supported_groups, sm2sig_sm3 in signature_algorithms, a key share for curveSM2, and sm2sig_sm3 in signature_algorithms_cert "if present".
		// The defaults add them, ahead of the library's own when a suite of RFC 8998 leads the suites and after them otherwise.
		DtlsClientOptions options = ClientOptions(TestProtocol.Tls13);
		options.CipherSuites = prefersShangMi ? [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuites.TLS_SM4_CCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256] : [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_CCM_SM3];
		ClientHello hello = FirstClientHello(TestProtocol.Tls13, options);
		List<ushort> groups = Values(hello, ExtensionType.SupportedGroups);
		List<ushort> schemes = Values(hello, ExtensionType.SignatureAlgorithms);
		List<ushort> shares = KeyShareGroups(hello);
		ushort[] expectedSchemes = prefersShangMi ? [Sm2SigSm3, .. SignatureSchemes.Codes13] : [.. SignatureSchemes.Codes13, Sm2SigSm3];
		ushort[] expectedCertificateSchemes = prefersShangMi ? [Sm2SigSm3, .. SignatureSchemes.CertificateCodes] : [.. SignatureSchemes.CertificateCodes, Sm2SigSm3];

		await Assert.That(string.Join(",", hello.CipherSuites.Select(static suite => $"{suite:X4}"))).IsEqualTo(prefersShangMi ? "00C6,00C7,1301" : "1301,00C7");
		await Assert.That(groups.IndexOf(CurveSM2)).IsEqualTo(prefersShangMi ? 0 : groups.Count - 1);
		await Assert.That(schemes).IsEquivalentTo(expectedSchemes, EqualityComparer<ushort>.Default, CollectionOrdering.Matching);
		await Assert.That(Values(hello, ExtensionType.SignatureAlgorithmsCert)).IsEquivalentTo(expectedCertificateSchemes, EqualityComparer<ushort>.Default, CollectionOrdering.Matching);
		// The key shares keep the order of supported_groups (RFC 9846, Section 4.3.8): that of curveSM2, and those that a TLS client sends anyway.
		await Assert.That(string.Join(",", shares)).IsEqualTo(prefersShangMi ? $"{CurveSM2},{(ushort)TlsKeyExchangeGroup.X25519MLKEM768}" : $"{(ushort)TlsKeyExchangeGroup.X25519MLKEM768},{(ushort)TlsKeyExchangeGroup.X25519},{CurveSM2}");
	}

	[Test]
	[Covers("8998-3.3.1.1-2")]
	[Covers("8998-3.3.1.1-3")]
	public async Task ClientHelloOfBothVersionsWithASuiteOfRfc8998_ListsSm2SigSm3AfterTheSchemesOfBoth()
	{
		DtlsClientOptions options = ClientOptions(TestProtocol.Tls);
		options.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256];
		ClientHello hello = FirstClientHello(TestProtocol.Tls, options);

		await Assert.That(Values(hello, ExtensionType.SignatureAlgorithms)).IsEquivalentTo([.. SignatureSchemes.Codes12, Sm2SigSm3], EqualityComparer<ushort>.Default, CollectionOrdering.Matching);
		await Assert.That(Values(hello, ExtensionType.SignatureAlgorithmsCert)).IsEquivalentTo([.. SignatureSchemes.CertificateCodes, Sm2SigSm3], EqualityComparer<ushort>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("8998-3.3.1.1-3")]
	[Covers("9846-4.3.3-5")]
	[Arguments(nameof(TlsClientOptions.SignatureAlgorithms))]
	[Arguments(nameof(TlsClientOptions.CertificateSignatureAlgorithms))]
	[Arguments("empty " + nameof(TlsClientOptions.CertificateSignatureAlgorithms))]
	public async Task ClientListOfItsOwn_GoesAsListedWithASuiteOfRfc8998(string option)
	{
		// A list of the application goes as it is: SignatureAlgorithms in signature_algorithms, and a CertificateSignatureAlgorithms in signature_algorithms_cert, which an empty one leaves out.
		DtlsClientOptions options = ClientOptions(TestProtocol.Tls13);
		options.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3];
		switch (option)
		{
			case nameof(TlsClientOptions.SignatureAlgorithms):
				options.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.Sm2SigSm3];
				break;
			case nameof(TlsClientOptions.CertificateSignatureAlgorithms):
				options.CertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.Sm2SigSm3];
				break;
			default:
				options.CertificateSignatureAlgorithms = [];
				break;
		}

		ClientHello hello = FirstClientHello(TestProtocol.Tls13, options);
		ushort[] expectedSchemes = option is nameof(TlsClientOptions.SignatureAlgorithms) ? [(ushort)SignatureScheme.EcdsaSecp256r1Sha256, Sm2SigSm3] : [.. SignatureSchemes.Codes13, Sm2SigSm3];
		ushort[]? expectedCertificateSchemes = option switch
		{
			nameof(TlsClientOptions.SignatureAlgorithms) => [.. SignatureSchemes.CertificateCodes, Sm2SigSm3],
			nameof(TlsClientOptions.CertificateSignatureAlgorithms) => [(ushort)SignatureScheme.EcdsaSecp256r1Sha256, (ushort)SignatureScheme.RsaPkcs1Sha256, Sm2SigSm3],
			_ => null
		};

		await Assert.That(Values(hello, ExtensionType.SignatureAlgorithms)).IsEquivalentTo(expectedSchemes, EqualityComparer<ushort>.Default, CollectionOrdering.Matching);
		if (expectedCertificateSchemes is null)
		{
			await Assert.That(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert)).IsNull();
		}
		else
		{
			await Assert.That(Values(hello, ExtensionType.SignatureAlgorithmsCert)).IsEquivalentTo(expectedCertificateSchemes, EqualityComparer<ushort>.Default, CollectionOrdering.Matching);
		}
	}

	[Test]
	[Covers("8998-3.3.1.1-4")]
	public async Task ClientHelloToARememberedServer_KeepsTheKeyShareForCurveSM2()
	{
		// A client that remembers the group of a server sends that key share alone the next time (RFC 9846, Section 4.3.7); with a suite of RFC 8998 the one for curveSM2 goes with it, as every ClientHello with these suites carries it (RFC 8998, Section 3.3.1.1).
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.Tls13);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_GCM_SM3];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		using ProtocolEndpoints endpoints = new(TestProtocol.Tls13, clientOptions, serverOptions);
		using (ProtocolPeers first = endpoints.Connect())
		{
			await Assert.That(first.Client.NegotiatedKeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.Secp384r1);
		}

		using ProtocolPeers second = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> clientMessages = RecordMessages(second.Client);
		second.Handshake();

		await Assert.That(clientMessages.Count(static message => message.Type is HandshakeType.ClientHello)).IsEqualTo(1);
		await Assert.That(string.Join(",", KeyShareGroups(ClientHello.Parse(clientMessages[0].Body, stream: true)))).IsEqualTo($"{(ushort)TlsKeyExchangeGroup.Secp384r1},{CurveSM2}");
	}

	[Test]
	[Covers("8998-3.3.1.1-1")]
	[Covers("8998-3.3.1.1-2")]
	[Covers("8998-3.3.1.1-3")]
	[Covers("8998-3.3.1.1-4")]
	[Arguments(nameof(TlsClientOptions.KeyExchangeGroups))]
	[Arguments(nameof(TlsClientOptions.InitialKeyShareGroups))]
	[Arguments(nameof(TlsClientOptions.SignatureAlgorithms))]
	[Arguments(nameof(TlsClientOptions.CertificateSignatureAlgorithms))]
	[Arguments(nameof(TlsClientOptions.UsePskWithoutForwardSecrecy))]
	public async Task ClientListWithoutWhatTheProfileRequires_IsRefusedWithASuiteOfRfc8998(string option)
	{
		// RFC 8998, Section 3.3.1.1 states each as a MUST of a ClientHello with these suites, so a list of the application that leaves one out contradicts CipherSuites, and psk_ke, which sends no key share, does too.
		DtlsClientOptions options = ClientOptions(TestProtocol.Tls13);
		options.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		string parameter = option;
		switch (option)
		{
			case nameof(TlsClientOptions.KeyExchangeGroups):
				options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
				break;
			case nameof(TlsClientOptions.InitialKeyShareGroups):
				options.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519];
				break;
			case nameof(TlsClientOptions.SignatureAlgorithms):
				options.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
				break;
			case nameof(TlsClientOptions.CertificateSignatureAlgorithms):
				options.CertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
				break;
			default:
				options.PskIdentity = "device-1"u8.ToArray();
				options.PskKey = PskKey;
				options.UsePskWithoutForwardSecrecy = true;
				parameter = nameof(TlsClientOptions.CipherSuites);
				break;
		}

		ArgumentException? refusal = await Assert.That(() => ProtocolPeers.CreateClientConfiguration(TestProtocol.Tls13, options)).Throws<ArgumentException>();

		await Assert.That(refusal?.ParamName).IsEqualTo(parameter);
		await Assert.That(refusal?.Message).Contains("RFC 8998, Section 3.3.1");
	}

	[Test]
	[Covers("8998-3.3.1.1-1")]
	[Covers("8998-3.3.1.1-2")]
	[Covers("8998-3.3.1.1-3")]
	[Covers("8998-3.3.1.1-4")]
	public async Task ClientListsWithWhatTheProfileRequires_GoInTheClientHelloAsListed()
	{
		DtlsClientOptions options = ClientOptions(TestProtocol.Tls13);
		options.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3];
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.CurveSM2];
		options.InitialKeyShareGroups = [TlsKeyExchangeGroup.CurveSM2];
		options.SignatureAlgorithms = [TlsSignatureScheme.Sm2SigSm3];
		options.CertificateSignatureAlgorithms = [TlsSignatureScheme.Sm2SigSm3];
		ClientHello hello = FirstClientHello(TestProtocol.Tls13, options);

		await Assert.That(string.Join(",", Values(hello, ExtensionType.SupportedGroups))).IsEqualTo($"{(ushort)TlsKeyExchangeGroup.X25519},{CurveSM2}");
		await Assert.That(string.Join(",", KeyShareGroups(hello))).IsEqualTo($"{CurveSM2}");
		await Assert.That(Ed25519SignatureTests.Codes(Values(hello, ExtensionType.SignatureAlgorithms))).IsEqualTo("0708");
		await Assert.That(Ed25519SignatureTests.Codes(Values(hello, ExtensionType.SignatureAlgorithmsCert))).IsEqualTo("0708");
	}

	[Test]
	[Covers("8998-3.3.1.2-5")]
	public async Task ServerGroupsWithoutCurveSM2_AreRefusedWithASuiteOfRfc8998()
	{
		// RFC 8998, Section 3.3.1.2: a server that takes these suites answers with a key share on curveSM2, so it lists the group.
		DtlsServerOptions options = ShangMiServer();
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];

		ArgumentException? refusal = await Assert.That(() => ProtocolPeers.CreateServerConfiguration(TestProtocol.Tls13, options)).Throws<ArgumentException>();

		await Assert.That(refusal?.ParamName).IsEqualTo(nameof(TlsServerOptions.KeyExchangeGroups));
	}

	[Test]
	[Covers("8998-3.3.3-1")]
	public async Task ServerWithoutAnSM2Certificate_IsRefusedWithASuiteOfRfc8998()
	{
		// RFC 8998, Section 3.3.3: the server's certificate holds an SM2 key.
		// A server with an ECDSA certificate alone could complete no handshake with these suites; one without credentials leaves them to the configurations that it selects by server name.
		DtlsServerOptions options = ServerOptions();
		options.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256];

		ArgumentException? refusal = await Assert.That(() => ProtocolPeers.CreateServerConfiguration(TestProtocol.Tls13, options)).Throws<ArgumentException>();
		using TlsConfiguration withoutCredentials = TlsConfiguration.CreateServer(new TlsServerOptions { CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3] });

		await Assert.That(refusal?.ParamName).IsEqualTo(nameof(TlsServerOptions.ServerCertificateContexts));
		await Assert.That(refusal?.Message).Contains("RFC 8998, Section 3.3.3");
	}

	[Test]
	[RunsDtls]
	[Covers("9147-5.3-C3")]
	[Arguments(nameof(DtlsClientOptions.CipherSuites))]
	[Arguments(nameof(DtlsClientOptions.KeyExchangeGroups))]
	[Arguments(nameof(DtlsClientOptions.SignatureAlgorithms))]
	[Arguments(nameof(DtlsClientOptions.CertificateSignatureAlgorithms))]
	[Arguments(nameof(DtlsClientOptions.ClientCertificateContexts))]
	[Arguments(nameof(DtlsClientOptions.ClientRawPublicKeys))]
	public async Task DtlsClient_RefusesWhatRfc8998DefinesForTls13(string option)
	{
		// The IANA registry marks the suites and curveSM2 not DTLS-OK (RFC 8998, Section 4), and DTLS may use only suites that are (RFC 9147, Section 5.3): RFC 8998 defines no record number encryption for them (RFC 9147, Section 4.2.3), and sm2sig_sm3 for the handshakes of TLS 1.3 (RFC 8998, Section 3.2.1).
		DtlsClientOptions options = new() { TargetHost = "localhost", CertificateValidator = TestValidators.AcceptAny };
		Certificate certificate = TestCertificateFactory.CreateSm2SelfSigned(_key);
		switch (option)
		{
			case nameof(DtlsClientOptions.CipherSuites):
				options.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuites.TLS_SM4_CCM_SM3];
				break;
			case nameof(DtlsClientOptions.KeyExchangeGroups):
				options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.CurveSM2];
				break;
			case nameof(DtlsClientOptions.SignatureAlgorithms):
				options.SignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.Sm2SigSm3];
				break;
			case nameof(DtlsClientOptions.CertificateSignatureAlgorithms):
				options.CertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.Sm2SigSm3];
				break;
			case nameof(DtlsClientOptions.ClientCertificateContexts):
				options.ClientCertificateContexts = [TlsCertificateContext.Create([certificate], _key)];
				break;
			default:
				options.ClientRawPublicKeys = [_key];
				break;
		}

		Exception? refusal = await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<Exception>();

		await Assert.That(refusal is NotSupportedException || (refusal as ArgumentException)?.ParamName == option).IsTrue();
		await Assert.That(refusal?.Message).Contains("TLS 1.3");
	}

	[Test]
	[RunsDtls]
	[Covers("9147-5.3-C3")]
	[Arguments(nameof(DtlsServerOptions.CipherSuites))]
	[Arguments(nameof(DtlsServerOptions.KeyExchangeGroups))]
	[Arguments(nameof(DtlsServerOptions.ServerCertificateContexts))]
	[Arguments(nameof(DtlsServerOptions.ServerRawPublicKeys))]
	public async Task DtlsServer_RefusesWhatRfc8998DefinesForTls13(string option)
	{
		Certificate certificate = TestCertificateFactory.CreateSm2SelfSigned(_key);
		DtlsServerOptions options = ServerOptions();
		switch (option)
		{
			case nameof(DtlsServerOptions.CipherSuites):
				options.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256];
				break;
			case nameof(DtlsServerOptions.KeyExchangeGroups):
				options.KeyExchangeGroups = [TlsKeyExchangeGroup.CurveSM2, TlsKeyExchangeGroup.X25519];
				break;
			case nameof(DtlsServerOptions.ServerCertificateContexts):
				options.ServerCertificateContexts = [TestCredentials.Context(Cert), TlsCertificateContext.Create([certificate], _key)];
				break;
			default:
				options.ServerRawPublicKeys = [_key];
				break;
		}

		Exception? refusal = await Assert.That(() => DtlsConfiguration.CreateServer(options)).Throws<Exception>();

		await Assert.That(refusal is NotSupportedException || (refusal as ArgumentException)?.ParamName == option).IsTrue();
		await Assert.That(refusal?.Message).Contains("TLS 1.3");
	}

	[Test]
	[Covers("8998-3.3.3-3")]
	public async Task SM2CertificateThatMayNotSign_IsRefused()
	{
		// RFC 8998, Section 3.3.3: the certificate MUST be capable of signing, as with a key usage extension that sets digitalSignature; one that leaves it out makes no credential, of this profile or another (RFC 9846, Section 4.5.1.2).
		Certificate signing = TestCertificateFactory.CreateSm2SelfSigned(_key, System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.DigitalSignature);
		Certificate encrypting = TestCertificateFactory.CreateSm2SelfSigned(_key, System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.KeyEncipherment);
		TlsCertificateContext context = TlsCertificateContext.Create([signing], _key);

		await Assert.That(() => TlsCertificateContext.Create([encrypting], _key)).Throws<NotSupportedException>();
		await Assert.That(context.TargetCertificate.Thumbprint).IsEqualTo(signing.Thumbprint);
	}

	[Test]
	[Covers("8998-3.1-1")]
	public async Task SuitesOfRfc8998_AreNoSuitesOfTls12()
	{
		// RFC 8998, Section 3.1: implementations MUST NOT apply these cipher suites to any older versions of TLS.
		// A configuration of TLS 1.2 alone has no suite left with them, and a client that offers both versions refuses a TLS 1.2 ServerHello that names one.
		DtlsClientOptions tls12 = ClientOptions(TestProtocol.Tls12);
		tls12.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuites.TLS_SM4_CCM_SM3];
		DtlsClientOptions both = ClientOptions(TestProtocol.Tls);
		both.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256];
		DtlsServerOptions server = ServerOptions();
		server.EnabledProtocols = DtlsProtocols.Dtls12;
		using ProtocolPeers peers = new(TestProtocol.Tls, both, server);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ServerHello ? With(ServerHello.Parse(body), cipherSuite: (ushort)TlsCipherSuites.TLS_SM4_GCM_SM3).Encode() : body;

		ArgumentException? refusal = await Assert.That(() => ProtocolPeers.CreateClientConfiguration(TestProtocol.Tls12, tls12)).Throws<ArgumentException>();

		await Assert.That(refusal?.ParamName).IsEqualTo(nameof(TlsClientOptions.CipherSuites));
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8998-3.2.1-C1")]
	public async Task SM2Certificate_AuthenticatesNoHandshakeOfTls12()
	{
		// sm2sig_sm3 signs the handshakes of TLS 1.3 alone (RFC 8998, Section 3.2.1), so a TLS 1.2 server with an SM2 certificate alone has no suite that its key authenticates.
		Certificate certificate = TestCertificateFactory.CreateSm2SelfSigned(_key);
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = TestValidators.TrustAnchor(certificate), EnabledProtocols = DtlsProtocols.Dtls12 };
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TlsCertificateContext.Create([certificate], _key)], EnabledProtocols = DtlsProtocols.Dtls12 };
		using ProtocolPeers peers = new(TestProtocol.Tls12, clientOptions, serverOptions);

		await Assert.That(Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	public async Task ImportedPsk_HasNoSuiteOfRfc8998ToGoWith()
	{
		// RFC 9258, Section 10 registers a target KDF for SHA-256 and SHA-384, and none for SM3, so no PSK is imported for these suites: a client whose TLS 1.3 suites are those alone has no use for its PSK, and one with another suite imports it for that one.
		DtlsClientOptions alone = PskClientOptions(TestProtocol.Tls13);
		alone.UsePskImporter = true;
		alone.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3];
		DtlsClientOptions mixed = PskClientOptions(TestProtocol.Tls13);
		mixed.UsePskImporter = true;
		mixed.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.UsePskImporter = true;
		serverOptions.CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls13;
		using ProtocolPeers peers = new(TestProtocol.Tls13, mixed, serverOptions);
		peers.Handshake();

		ArgumentException? refusal = await Assert.That(() => ProtocolPeers.CreateClientConfiguration(TestProtocol.Tls13, alone)).Throws<ArgumentException>();

		await Assert.That(refusal?.ParamName).IsEqualTo(nameof(TlsClientOptions.CipherSuites));
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_AES_256_GCM_SHA384);
		await Assert.That(peers.Server.PskIdentity).IsEquivalentTo("device-1"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	private DtlsServerOptions ShangMiServer()
	{
		return new DtlsServerOptions { ServerCertificateContexts = [TlsCertificateContext.Create([TestCertificateFactory.CreateSm2SelfSigned(_key)], _key)], CipherSuites = [TlsCipherSuites.TLS_SM4_GCM_SM3], EnabledProtocols = DtlsProtocols.Dtls13 };
	}

	/// <summary>The values that an extension of a ClientHello lists, each of two bytes.</summary>
	private static List<ushort> Values(ClientHello hello, ExtensionType type)
	{
		return ExtensionCodec.ParseUInt16List(hello.FindExtension(type) ?? throw new InvalidOperationException($"The ClientHello has no {type}."));
	}

	private static List<ushort> KeyShareGroups(ClientHello hello)
	{
		return [.. ExtensionCodec.ParseClientKeyShares(hello.FindExtension(ExtensionType.KeyShare) ?? []).Select(static share => share.Group)];
	}
}
