using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// Handshakes with RSA certificates: the ECDHE_RSA suites of TLS 1.2 and DTLS 1.2 and the RSASSA-PSS and RSASSA-PKCS1-v1_5 signatures they take (RFC 9846, Sections 4.3.3 and 9.1; RFC 8422, Section 5.3; RFC 9325, Section 4.5), over TLS and DTLS.
/// </summary>
public class RsaCertificateTests : RsaTestBase
{
	private const string Sha1Oid = "1.3.14.3.2.26";
	private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
	private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
	private const string Sha512Oid = "2.16.840.1.101.3.4.2.3";
	private const string RsassaPssOid = "1.2.840.113549.1.1.10";

	[Test]
	[Covers("8422-6-1")]
	[Covers("8422-6-2")]
	[Covers("9325-4.2-1")]
	[MatrixDataSource]
	public async Task RsaServer_NegotiatesEachEcdheRsaSuite(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix(TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)] TlsCipherSuite suite)
	{
		DtlsClientOptions clientOptions = RsaClientOptions(protocol);
		clientOptions.CipherSuites = [suite];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptionsWith(RsaCertificate));
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		// RFC 9846, Section 9.1 requires support for rsa_pss_rsae_sha256 unless an application profile specifies otherwise.
		await Assert.That(schemes).IsSequenceEqualTo([(ushort)TlsSignatureScheme.RsaPssRsaeSha256]);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(RsaCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9325-4.2.1-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task RsaServer_TakesTheStrongestEcdheRsaSuiteOfADefaultClient(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, RsaClientOptions(protocol), ServerOptionsWith(RsaCertificate));
		peers.Handshake();

		// The client offers both families; the server takes the ones its key allows (RFC 8422, Section 5.3), AES-256-GCM first (RFC 9325, Section 4.2.1).
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
	}

	[Test]
	[Covers("8422-2.1-1")]
	[Covers("8422-5.3-3")]
	[MatrixDataSource]
	public async Task SuitesOf12_FollowTheServersKey([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool rsaServer)
	{
		// The client offers only the suites of the other key type.
		DtlsClientOptions clientOptions = rsaServer ? RsaClientOptions(protocol) : ClientOptions(protocol);
		clientOptions.CipherSuites = [rsaServer ? TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 : TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptionsWith(rsaServer ? RsaCertificate : Cert));

		// RFC 8422, Section 5.3: ECDHE_ECDSA needs an ECDSA or EdDSA certificate and ECDHE_RSA an RSA one, so there is no common suite.
		await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5246-7.4.1.4.1-7")]
	[Covers("5246-7.4.3-2")]
	[CoversIndirectly("9155-4-1")]
	[Covers("9846-4.3.3-7")]
	[Covers("9846-4.3.3-18")]
	[Covers("9846-9.2-3")]
	[MatrixDataSource]
	public async Task RsaServerOf12_SignsWithTheSchemeTheClientLists(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix((ushort)TlsSignatureScheme.RsaPssRsaeSha256, (ushort)TlsSignatureScheme.RsaPssRsaeSha384, (ushort)TlsSignatureScheme.RsaPssRsaeSha512, (ushort)TlsSignatureScheme.RsaPkcs1Sha256, (ushort)TlsSignatureScheme.RsaPkcs1Sha384, (ushort)TlsSignatureScheme.RsaPkcs1Sha512)] ushort scheme)
	{
		using ProtocolPeers peers = new(protocol, RsaClientOptions(protocol), ServerOptionsWith(RsaCertificate));
		OfferSchemes(peers.Client, scheme);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);
		peers.Handshake();

		// TLS 1.2 selects an advertised RSA signature algorithm (RFC 5246, Section 7.4.1.4.1), including the RSASSA-PSS schemes defined in RFC 9846, Section 4.3.3.
		await Assert.That(schemes).IsSequenceEqualTo([scheme]);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.3.3-23")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task RsaServerOf12_PrefersPssToPkcs1(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, RsaClientOptions(protocol), ServerOptionsWith(RsaCertificate));
		OfferSchemes(peers.Client, (ushort)TlsSignatureScheme.RsaPkcs1Sha256, (ushort)TlsSignatureScheme.RsaPssRsaeSha256);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);
		peers.Handshake();

		await Assert.That(schemes).IsSequenceEqualTo([(ushort)TlsSignatureScheme.RsaPssRsaeSha256]);
	}

	[Test]
	[Covers("9846-4.3.3-7")]
	[Covers("9846-4.5.2-4")]
	[Covers("9846-9.1-4")]
	[Covers("9846-9.1-5")]
	[Arguments(TestProtocol.Tls13, 2048, (ushort)TlsSignatureScheme.RsaPssRsaeSha256)]
	[Arguments(TestProtocol.Tls13, 3072, (ushort)TlsSignatureScheme.RsaPssRsaeSha384)]
	[Arguments(TestProtocol.Tls13, 4096, (ushort)TlsSignatureScheme.RsaPssRsaeSha512)]
	[Arguments(TestProtocol.Dtls13, 2048, (ushort)TlsSignatureScheme.RsaPssRsaeSha256)]
	[Arguments(TestProtocol.Dtls13, 3072, (ushort)TlsSignatureScheme.RsaPssRsaeSha384)]
	[Arguments(TestProtocol.Dtls13, 4096, (ushort)TlsSignatureScheme.RsaPssRsaeSha512)]
	public async Task RsaServerOf13_SignsWithRsaPssRsae(TestProtocol protocol, int keySize, ushort scheme)
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateRsaSelfSigned(keySize);
		DtlsClientOptions clientOptions = RsaClientOptions(protocol, certificate);
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptionsWith(certificate));
		OfferSchemes(peers.Client, scheme);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);
		peers.Handshake();

		await Assert.That(schemes).IsSequenceEqualTo([scheme]);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RsaServerOf13_NeverSignsWithRsaPkcs1(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, RsaClientOptions(protocol), ServerOptionsWith(RsaCertificate));
		OfferSchemes(peers.Client, (ushort)TlsSignatureScheme.RsaPkcs1Sha256, (ushort)TlsSignatureScheme.RsaPkcs1Sha384, (ushort)TlsSignatureScheme.RsaPkcs1Sha512);

		// The client offers only PKCS#1 v1.5 schemes, so the TLS 1.3 server has no eligible RSA signature scheme (RFC 9963, Section 4).
		await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5246-7.4.8-3")]
	[Covers("8422-3.1-1")]
	[Covers("8422-5.6-1")]
	[Covers("9846-4.5.2-5")]
	[MatrixDataSource]
	[MatrixExclusion(TestProtocol.Tls12, false, false)]
	[MatrixExclusion(TestProtocol.Tls13, false, false)]
	[MatrixExclusion(TestProtocol.Dtls12, false, false)]
	[MatrixExclusion(TestProtocol.Dtls13, false, false)]
	public async Task ClientCertificate_OfEitherKeyType_Authenticates(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix] bool rsaServer,
		[Matrix] bool rsaClient)
	{
		using X509Certificate2 clientCertificate = rsaClient ? TestCertificateFactory.CreateRsaSelfSigned() : TestCertificateFactory.CreateEcdsaSelfSigned();
		X509Certificate2 serverCertificate = rsaServer ? RsaCertificate : Cert;
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.CertificateValidator = Trusting(serverCertificate);
		DtlsServerOptions serverOptions = ServerOptionsWith(serverCertificate);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = Trusting(clientCertificate);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<ushort> clientSchemes = HandshakeEdits.RecordSchemes(peers.Client);
		peers.Handshake();

		// RFC 8422, Section 3: an ECDSA client certificate works with ECDHE_RSA too, and an RSA one with ECDHE_ECDSA.
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(serverCertificate.Thumbprint);
		await Assert.That(clientSchemes).IsSequenceEqualTo([rsaClient ? (ushort)TlsSignatureScheme.RsaPssRsaeSha256 : (ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256]);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.4-4")]
	[Covers("5246-7.4.8-2")]
	[Covers("5246-7.4.8-4")]
	[CoversIndirectly("8701-4.2-2")]
	[CoversIndirectly("9155-5-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task RsaClientCertificateOf12_SignsWithRsaPkcs1WhenTheServerListsOnlyIt(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateRsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.CertificateRequest ? new CertificateRequestMessage { SignatureSchemes = [(ushort)TlsSignatureScheme.RsaPkcs1Sha256] }.Encode12() : body;
		List<ushort> clientSchemes = HandshakeEdits.RecordSchemes(peers.Client);
		peers.Handshake();

		await Assert.That(clientSchemes).IsSequenceEqualTo([(ushort)TlsSignatureScheme.RsaPkcs1Sha256]);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9846-4.3.3-6")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task CertificateVerifyOf13WithRsaPkcs1_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The client offers 1.2 as well, so its signature_algorithms lists RSASSA-PKCS1-v1_5.
		using ProtocolPeers peers = new(protocol, RsaClientOptions(protocol), ServerOptionsWith(RsaCertificate));
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => Relabel(type, body, TlsSignatureScheme.RsaPkcs1Sha256);

		// RFC 9846, Section 4.3.3: the RSASSA-PKCS1-v1_5 code points are not defined for 1.3 handshake signatures.
		await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(peers.Server.NegotiatedProtocol).IsNull();
	}

	[Test]
	[Covers("5246-7.4.3-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerKeyExchangeOf12WithMLDsa_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The client offers 1.3 as well, so its signature_algorithms lists ML-DSA, and the server takes 1.2 alone: a 1.3 handshake has no ServerKeyExchange to relabel, and would complete.
		DtlsServerOptions serverOptions = ServerOptionsWith(RsaCertificate);
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls12;
		using ProtocolPeers peers = new(protocol, RsaClientOptions(protocol), serverOptions);
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.ServerKeyExchange ? Relabel(type, body, TlsSignatureScheme.MLDsa65) : body;

		TlsException? refused = await Assert.That(peers.Handshake).Throws<TlsException>();

		// Earlier checks, such as that the client lists the scheme, refuse with the same alert, so the message tells which check this is.
		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(refused?.Message).IsEqualTo("The signature scheme does not fit the certificate key in the negotiated version.");
		await Assert.That(peers.Client.RemoteSignatureScheme).IsNull();
	}

	[Test]
	[Covers("5246-7.4.3-4")]
	[Covers("9846-4.3.3-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RsaPssPssSchemeWithAnRsaEncryptionKey_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, RsaClientOptions(protocol), ServerOptionsWith(RsaCertificate));
		// rsa_pss_pss_sha256 signs exactly as rsa_pss_rsae_sha256 does, so only the key's algorithm tells them apart.
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => Relabel(type, body, TlsSignatureScheme.RsaPssPssSha256);

		// RFC 9846, Section 4.3.3: rsa_pss_pss_* needs a key whose algorithm is id-RSASSA-PSS, and this one is rsaEncryption.
		await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("5246-7.4.3-4")]
	[Covers("5246-7.4.3-5")]
	[Covers("9846-4.3.3-10")]
	[Covers("9846-4.3.3-12")]
	[Covers("9846-4.5.2-6")]
	[MatrixDataSource]
	public async Task PssCertificate_SignsWithTheRsaPssPssSchemeOfItsParameters(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("none", "SHA-256", "SHA-384", "SHA-512")] string hash)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using RSA key = RSA.Create(2048);
		(byte[]? parameters, TlsSignatureScheme scheme) = Pss(hash);
		using X509Certificate2 pss = TestCertificateFactory.CreatePssCertificate(key, parameters, root);
		DtlsClientOptions clientOptions = RsaClientOptions(protocol, root);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.PssContext(pss, key, parameters)] });
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);
		peers.Handshake();

		// RFC 9846, Section 4.3.3: rsa_pss_pss_* with the hash that the parameters name; without them the key takes each, and SHA-256 comes first.
		// The client takes rsa_pss_pss_* from an id-RSASSA-PSS key alone, in 1.2 after an ECDHE_RSA suite.
		await Assert.That(schemes).IsSequenceEqualTo([(ushort)scheme]);
		await Assert.That(peers.Client.GetRemoteCertificate()?.PublicKeyInfo.Algorithm.Oid).IsEqualTo(RsassaPssOid);
		await Assert.That(peers.Client.NegotiatedCipherSuite.ToString()).StartsWith(protocol.Versions is DtlsProtocols.Dtls12 ? "TLS_ECDHE_RSA_" : "TLS_");
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.8-2")]
	[Covers("9846-4.5.2-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PssClientCertificate_SignsWithRsaPssPss(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using RSA key = RSA.Create(2048);
		(byte[]? parameters, TlsSignatureScheme scheme) = Pss("SHA-384");
		using X509Certificate2 pss = TestCertificateFactory.CreatePssCertificate(key, parameters, root);
		DtlsClientOptions clientOptions = RsaClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [TestCredentials.PssContext(pss, key, parameters)];
		DtlsServerOptions serverOptions = ServerOptionsWith(RsaCertificate);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = Trusting(root);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Client);
		peers.Handshake();

		// The CertificateRequest lists rsa_pss_pss_*, and the server verifies the CertificateVerify with the id-RSASSA-PSS key of the client's certificate.
		await Assert.That(schemes).IsSequenceEqualTo([(ushort)scheme]);
		await Assert.That(peers.Server.GetRemoteCertificate()?.PublicKeyInfo.Algorithm.Oid).IsEqualTo(RsassaPssOid);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Covers("9846-4.5.1.2-2")]
	[Covers("9846-4.5.2-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PssCertificate_FailsWithAClientThatListsNoRsaPssPss(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using RSA key = RSA.Create(2048);
		(byte[]? parameters, _) = Pss("SHA-256");
		using X509Certificate2 pss = TestCertificateFactory.CreatePssCertificate(key, parameters, root);
		DtlsClientOptions clientOptions = RsaClientOptions(protocol, root);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.PssContext(pss, key, parameters)] });
		// A client list without rsa_pss_pss_* and SHA-1: ECDSA, rsa_pss_rsae_* and rsa_pkcs1_* with SHA-256, SHA-384 and SHA-512.
		OfferSchemes(peers.Client, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601);

		// The key signs with rsa_pss_pss_* alone, and the server signs only with a scheme that the client lists (RFC 9846, Section 4.5.2; RFC 5246, Section 7.4.3): 1.2 finds no suite for the certificate, and 1.3 no scheme.
		await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("8422-2.1-1")]
	[Covers("8422-5.3-2")]
	[Covers("8422-5.3-3")]
	[MatrixDataSource]
	public async Task ServerCertificateThatDoesNotFitTheSuiteOf12_IsRefused([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool rsaServer)
	{
		X509Certificate2 certificate = rsaServer ? RsaCertificate : Cert;
		using ProtocolPeers peers = new(protocol, RsaClientOptions(protocol, certificate), ServerOptionsWith(certificate));
		// The ServerHello names a suite of the other key type.
		TlsCipherSuite suite = rsaServer ? TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 : TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
		peers.Server.Core.OutgoingMessageFilter = ConformanceHandshake.EditServerHello(hello => HandshakeEdits.With(hello, cipherSuite: (ushort)suite));

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		// The certificate must support the authentication algorithm of the negotiated suite (RFC 8422, Section 5.3), and one that does not is inconsistent with the ServerHello (RFC 5246, Section 7.2.2).
		// The client trusts it, and its key signs the ServerKeyExchange with a scheme that the client lists, so nothing else refuses it.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.5.2-6")]
	[MatrixDataSource]
	public async Task ServerCertificateOf13ThatDoesNotFitTheSignature_IsRefused([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool rsaServer)
	{
		X509Certificate2 other = rsaServer ? Cert : RsaCertificate;
		using ProtocolPeers peers = new(protocol, RsaClientOptions(protocol, other), ServerOptionsWith(rsaServer ? RsaCertificate : Cert));
		SendInPlaceOfItsCertificate(peers, other);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		// A suite of 1.3 takes a certificate of either key type, so only the scheme of the CertificateVerify does not fit the key.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("5246-D.3-C1")]
	[Covers("9325-4.5-3")]
	[Covers("9846-C.2-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PeerRsaKeyShorterThan2048Bits_IsRefusedAsABadCertificate(TestProtocol protocol)
	{
		using X509Certificate2 small = TestCertificateFactory.CreateRsaSelfSigned(1024);
		DtlsClientOptions clientOptions = RsaClientOptions(protocol, small);
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptionsWith(RsaCertificate));
		// This library refuses to sign with such a key, so the server sends the small certificate in place of its own.
		SendInPlaceOfItsCertificate(peers, small);

		// RFC 9325, Section 4.5: servers authenticate with RSA certificates of at least a 2048-bit modulus.
		// The client refuses the certificate before any signature.
		await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("5246-7.4.2-15")]
	[Covers("9325-4.5-3")]
	[Covers("9846-4.5.1.2-4")]
	[Covers("9846-C.2-1")]
	// TlsCertificateContext, which the options of both protocols take, refuses the key when it is created, before any protocol.
	[RunsTls]
	[RunsDtls]
	public async Task LocalRsaKeyShorterThan2048Bits_IsRefused()
	{
		using X509Certificate2 small = TestCertificateFactory.CreateRsaSelfSigned(1024);

		// RFC 9325, Section 4.5 sets the minimum for the server's certificate; the library applies it to the client's as well, which takes the same context.
		await Assert.That(() => TestCredentials.Context(small)).Throws<NotSupportedException>().WithMessageContaining("1024 bits");
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	public async Task PssCertificate_NeedsAKeyThatExportsItsAlgorithm()
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using RSA key = RSA.Create(2048);
		using X509Certificate2 pss = TestCertificateFactory.CreatePssCertificate(key, TestCertificateFactory.PssParameters(Sha256Oid, Sha256Oid, 32), root);

		// .NET attaches no private key to an id-RSASSA-PSS certificate, and its RSA keys export rsaEncryption, which is not the certificate's algorithm; the key comes from PKCS #8 instead, as TestCredentials.PssKey imports it.
		await Assert.That(() => pss.CopyWithPrivateKey(key)).Throws<ArgumentException>();
		await Assert.That(() => TlsCertificateContext.Create([TestCredentials.Decode(pss)], TestCredentials.Key(key))).Throws<ArgumentException>().WithMessageContaining("id-RSASSA-PSS certificate");
	}

	[Test]
	[Covers("9846-4.3.3-9")]
	[Covers("9846-4.5.1.2-4")]
	[RunsTls]
	[RunsDtls]
	[Arguments(Sha256Oid, Sha256Oid, 20)]
	[Arguments(Sha256Oid, Sha256Oid, 64)]
	[Arguments(Sha256Oid, Sha1Oid, 32)]
	[Arguments(Sha384Oid, Sha256Oid, 48)]
	[Arguments(Sha1Oid, Sha1Oid, 20)]
	public async Task PssCertificateWithParametersThatTlsDoesNotAllow_IsRefused(string hash, string mgfHash, int saltLength)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using RSA rsa = RSA.Create(2048);
		using X509Certificate2 pss = TestCertificateFactory.CreatePssCertificate(rsa, TestCertificateFactory.PssParameters(hash, mgfHash, saltLength), root);
		Certificate leaf = TestCredentials.Decode(pss);
		using ApplicationPssKey key = new(TestCredentials.Key(rsa), leaf.PublicKeyInfo.Encoded.ToArray());

		// RFC 9846, Section 4.3.3: MGF1 with the hash and a salt as long as the hash, which a peer of this library requires of the key too.
		await Assert.That(() => TlsCertificateContext.Create([leaf], key)).Throws<NotSupportedException>().WithMessageContaining("RFC 9846, Section 4.3.3");
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("9846-4.3.3-9")]
	public async Task PssKeyWithAShorterSalt_IsRefusedThoughRsaKeySignsWithIt()
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using RSA rsa = RSA.Create(2048);
		byte[] parameters = TestCertificateFactory.PssParameters(Sha256Oid, Sha256Oid, 20);
		using X509Certificate2 pss = TestCertificateFactory.CreatePssCertificate(rsa, parameters, root);
		using ISignatureKey key = TestCredentials.PssKey(rsa, parameters);

		// RFC 4055, Section 3.3 lets a key whose parameters have a 20-byte salt sign with a longer one, and RsaKey signs with a salt as long as the hash; but RFC 9846, Section 4.3.3 wants the parameters of the key in the signature as well as that salt, which no signature has with these.
		await Assert.That(key.Supports(SignatureAlgorithm.RsaPssSha256)).IsTrue();
		await Assert.That(() => TlsCertificateContext.Create([TestCredentials.Decode(pss)], key)).Throws<NotSupportedException>();
	}

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task CertificateContext_SignsWithTheCallersKey(bool rsa)
	{
		X509Certificate2 certificate = rsa ? RsaCertificate : Cert;
		using ISignatureKey privateKey = TestCredentials.PrivateKey(certificate);
		using DtlsConfiguration context = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TlsCertificateContext.Create(TestCredentials.Chain(certificate), privateKey)] });
		ContextSettings settings = context.AcquireSettings();
		try
		{
			// The context neither copies the key nor imports it anew: the instance the caller passed signs, and stays the caller's to dispose.
			await Assert.That(ReferenceEquals(settings.Identities is [var identity] ? identity.Key.Key : null, privateKey)).IsTrue();
		}
		finally
		{
			settings.Release();
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	public async Task NonExportableKey_SignsThroughThePlatform(DtlsProtocols protocol, bool rsa)
	{
		if (!OperatingSystem.IsWindows())
		{
			Skip.Test("CNG is Windows-only.");
			return;
		}

		// A certificate refers to a CNG key by name, so the key is persisted in the user's key store until the test deletes it.
		CngKeyCreationParameters parameters = new() { ExportPolicy = CngExportPolicies.None };
		if (rsa)
		{
			parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
		}

		using CngKey key = CngKey.Create(rsa ? CngAlgorithm.Rsa : CngAlgorithm.ECDsaP256, $"Tls.Tests-{Guid.NewGuid():N}", parameters);
		try
		{
			using AsymmetricAlgorithm algorithm = rsa ? new RSACng(key) : new ECDsaCng(key);
			CertificateRequest request = algorithm is RSA rsaKey ? new CertificateRequest("CN=localhost", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) : new CertificateRequest("CN=localhost", (ECDsa)algorithm, HashAlgorithmName.SHA256);
			SubjectAlternativeNameBuilder names = new();
			names.AddDnsName("localhost");
			request.CertificateExtensions.Add(names.Build());
			DateTimeOffset now = DateTimeOffset.UtcNow;
			using X509Certificate2 certificate = request.CreateSelfSigned(now.AddMinutes(-1), now.AddDays(1));
			DtlsClientOptions clientOptions = RsaClientOptions(TestProtocol.Dtls.WithVersions(protocol), certificate);
			using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsWith(certificate));
			using DtlsEngine client = ClientEngine(clientOptions);
			using DtlsEngine server = new(serverContext);
			new SessionPump(client, server).Handshake();
			ContextSettings settings = serverContext.AcquireSettings();
			try
			{
				ISignatureKey? signatureKey = settings.Identities is [var identity] ? identity.Key.Key : null;
				await Assert.That(signatureKey?.GetType()).IsEqualTo(rsa ? typeof(PlatformRsaKey) : typeof(PlatformEcdsaKey));
				await Assert.That(() => signatureKey?.Pkcs8PrivateKeyLength).Throws<InvalidOperationException>();
			}
			finally
			{
				settings.Release();
			}

			await Assert.That(client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(certificate.Thumbprint);
			await AssertRoundTripAsync(client, server);
		}
		finally
		{
			key.Delete();
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task EcdheRsaSessionOf12_Resumes(TestProtocol protocol)
	{
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, RsaClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptionsWith(RsaCertificate));
		using (ProtocolPeers first = new(protocol, clientConfiguration, serverConfiguration))
		{
			first.Handshake();
		}

		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration);
		peers.Handshake();

		// RFC 5077: a ticket resumes a session of either certificate suite.
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
	}

	private static DtlsServerOptions ServerOptionsWith(X509Certificate2 certificate)
	{
		return new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] };
	}

	/// <summary>Options of a client of either protocol that enables the versions of <paramref name="protocol" /> and trusts <paramref name="certificate" /> or the RSA fixture by default.</summary>
	private DtlsClientOptions RsaClientOptions(TestProtocol protocol, X509Certificate2? certificate = null)
	{
		return new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(certificate ?? RsaCertificate), EnabledProtocols = protocol.Versions };
	}

	/// <summary>
	/// The RSASSA-PSS-params of an id-RSASSA-PSS key that name <paramref name="hash" />, with MGF1 of it and a salt as long as it, and the scheme that the key signs with; "none" leaves them out, which allows every hash, and the key signs with SHA-256, the first in our preference order.
	/// </summary>
	private static (byte[]? Parameters, TlsSignatureScheme Scheme) Pss(string hash)
	{
		return hash switch
		{
			"SHA-256" => (TestCertificateFactory.PssParameters(Sha256Oid, Sha256Oid, 32), TlsSignatureScheme.RsaPssPssSha256),
			"SHA-384" => (TestCertificateFactory.PssParameters(Sha384Oid, Sha384Oid, 48), TlsSignatureScheme.RsaPssPssSha384),
			"SHA-512" => (TestCertificateFactory.PssParameters(Sha512Oid, Sha512Oid, 64), TlsSignatureScheme.RsaPssPssSha512),
			_ => (null, TlsSignatureScheme.RsaPssPssSha256)
		};
	}

	/// <summary>Makes a client of either protocol list only <paramref name="schemes" /> in signature_algorithms.</summary>
	private static void OfferSchemes(TlsEngineBase client, params ushort[] schemes)
	{
		client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ClientHello)
			{
				return body;
			}

			ClientHello hello = ClientHello.Parse(body, client is TlsEngine);
			int index = hello.Extensions.FindIndex(static extension => extension.Type is (ushort)ExtensionType.SignatureAlgorithms);
			hello.Extensions[index] = new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List(schemes));
			return hello.Encode();
		};
	}

	/// <summary>Has the server of <paramref name="peers" /> send <paramref name="certificate" /> in place of its own.</summary>
	private static void SendInPlaceOfItsCertificate(ProtocolPeers peers, X509Certificate2 certificate)
	{
		byte[] encoded = certificate.RawData;
		bool version12 = peers.Protocol.Versions is DtlsProtocols.Dtls12;
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? version12 ? CertificateMessage.Encode12([encoded]) : CertificateMessage.Encode13([], [encoded]) : body;
	}

	/// <summary>Labels the signature of a 1.2 ServerKeyExchange or a CertificateVerify with another scheme, as a faulty peer would.</summary>
	private static byte[] Relabel(HandshakeType type, byte[] body, TlsSignatureScheme scheme)
	{
		switch (type)
		{
			case HandshakeType.CertificateVerify:
				return new SignedData((ushort)scheme, SignedData.Parse(body).Signature).Encode();
			case HandshakeType.ServerKeyExchange:
				(_, _, byte[] parameters, SignedData? signature, _) = KeyExchangeMessages.ParseServerKeyExchange(body, psk: false);
				return KeyExchangeMessages.EncodeEcdheServerKeyExchange(parameters, new SignedData((ushort)scheme, signature?.Signature ?? []));
			default:
				return body;
		}
	}
}
