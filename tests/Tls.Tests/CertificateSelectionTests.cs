using CryptoBase.Abstractions.Signatures;
using CryptoBase.Rsa;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.SM2;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// The first compatible credential in context order wins for TLS and DTLS (RFC 9846, Section 4.5.1.2 and RFC 5246, Sections 7.4.2 and 7.4.6).
/// </summary>
public class CertificateSelectionTests : RsaTestBase
{
	private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";

	// A client list without rsa_pss_pss_* and SHA-1: ECDSA, rsa_pss_rsae_* and rsa_pkcs1_* with SHA-256, SHA-384 and SHA-512.
	private static readonly TlsSignatureScheme[] SchemesWithoutRsaPssPss = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.RsaPkcs1Sha256, TlsSignatureScheme.EcdsaSecp384r1Sha384, TlsSignatureScheme.RsaPssRsaeSha384, TlsSignatureScheme.RsaPkcs1Sha384, TlsSignatureScheme.RsaPssRsaeSha512, TlsSignatureScheme.RsaPkcs1Sha512];

	private static readonly TlsSignatureScheme[] EcdsaP256Only = [TlsSignatureScheme.EcdsaSecp256r1Sha256];

	private static readonly TlsSignatureScheme[] RsaOnly = [TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.RsaPssRsaeSha384, TlsSignatureScheme.RsaPssRsaeSha512, TlsSignatureScheme.RsaPkcs1Sha256];

	[Test]
	[Covers("5246-7.4.2-2")]
	[Covers("5246-7.4.2-8")]
	[Covers("9846-4.5.1.2-2")]
	[MatrixDataSource]
	public async Task Server_TakesTheFirstCertificateThatTheClientsSchemesAllow([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("default", "ECDSA", "RSA")] string listed)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = TestValidators.Trusting(RsaCertificate, Cert);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(RsaCertificate), TestCredentials.Context(Cert)] });
		if (listed is not "default")
		{
			EditClientHello(peers.Client, schemes: listed is "ECDSA" ? EcdsaP256Only : RsaOnly);
		}

		peers.Handshake();

		// The RSA certificate goes first in the list, and the client takes either by default.
		// In 1.2 the certificate decides the suite, so the RSA one gets ECDHE_RSA although the context's order puts ECDHE_ECDSA first.
		X509Certificate2 expected = listed is "ECDSA" ? Cert : RsaCertificate;
		await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(expected.Thumbprint);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(expected.Thumbprint);
		if (protocol.Versions is DtlsProtocols.Dtls12)
		{
			await Assert.That(peers.Server.NegotiatedCipherSuite.ToString()).StartsWith(listed is "ECDSA" ? "TLS_ECDHE_ECDSA_" : "TLS_ECDHE_RSA_");
		}

		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.2-12")]
	[Covers("8422-5.3-4")]
	[Covers("9846-4.3.3-3")]
	[MatrixDataSource]
	public async Task Server_SkipsAnEcdsaCertificateThatTheClientCannotTake([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol)
	{
		using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
		// A subject of its own, as the validator trusts Cert too.
		using X509Certificate2 p384Certificate = TestCertificateFactory.CreateEcdsaSelfSigned(p384, "CN=P-384 localhost");
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = TestValidators.Trusting(p384Certificate, Cert);
		if (protocol.Versions is DtlsProtocols.Dtls12)
		{
			// 1.2: the client's supported_groups lack P-384 (RFC 8422, Section 5.3).
			clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(p384Certificate), TestCredentials.Context(Cert)] });
		if (protocol.Versions is DtlsProtocols.Dtls13)
		{
			// 1.3 ignores the curves of supported_groups here, and binds each ECDSA scheme to the curve of the key instead (RFC 9846, Section 4.3.3).
			EditClientHello(peers.Client, schemes: EcdsaP256Only);
		}

		peers.Handshake();

		await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
	}

	[Test]
	[Covers("6066-3-4")]
	[Covers("9325-3.7-2")]
	[MatrixDataSource]
	public async Task Server_TakesTheCertificateThatNamesTheServerName([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("b.example", "c.example")] string serverName, [Matrix] bool allowUnrecognized)
	{
		string? expected = serverName is "b.example" ? serverName : allowUnrecognized ? "a.example" : null;
		using X509Certificate2 a = TestCertificateFactory.CreateEcdsaSelfSigned("CN=a.example", static names => names.AddDnsName("a.example"));
		using X509Certificate2 b = TestCertificateFactory.CreateEcdsaSelfSigned("CN=b.example", static names => names.AddDnsName("b.example"));
		DtlsClientOptions clientOptions = new() { TargetHost = serverName, CertificateValidator = TestValidators.AcceptAny, EnabledProtocols = protocol.Versions };
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(a), TestCredentials.Context(b)], AllowUnrecognizedServerName = allowUnrecognized };
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers.Handshake);

		// One context serves both names.
		// A certificate that names the server name goes first even where the context lets others go, and without one the handshake fails with unrecognized_name (RFC 9325, Section 3.7).
		await Assert.That(refusal).IsEqualTo(expected is null ? TlsAlertDescription.UnrecognizedName : null);
		if (expected is not null)
		{
			await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(expected is "a.example" ? a.Thumbprint : b.Thumbprint);
		}
	}

	[Test]
	[Covers("6066-3-4")]
	[MatrixDataSource]
	public async Task Server_WhoseCertificateOfTheServerNameMayNotSign_RecognizesTheName_AndTellsWhichSideForbidsIt([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool byTheServer)
	{
		// One side allows no signature of the RSA certificate of the name that the client asks for, but allows that of another name.
		using X509Certificate2 named = TestCertificateFactory.CreateRsaSelfSigned();
		using X509Certificate2 other = TestCertificateFactory.CreateEcdsaSelfSigned("CN=other.example", static names => names.AddDnsName("other.example"));
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(named), TestCredentials.Context(other)] };
		if (byTheServer)
		{
			serverOptions.LocalSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		}
		else
		{
			clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers, peers.Server);

		// unrecognized_name is for a server that does not know the name (RFC 9846, Section 6.2), which would send its operator after the wrong certificate.
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(peers.Server.Core.Failure?.Message ?? "").StartsWith(byTheServer ? "No certificate of the server for this client makes" : "The client accepts no signature scheme that a certificate of the server for this client signs");
	}

	[Test]
	[Covers("9846-4.3.4-1")]
	[Covers("9846-4.5.1.2-5")]
	[MatrixDataSource]
	public async Task Server_PrefersACertificateThatACaTheClientNamesIssued([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool namesCa)
	{
		using X509Certificate2 rootA = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 rootB = TestCertificateFactory.CreateEcdsaRoot();
		(X509Certificate2 leafA, TlsCertificateContext contextA) = Issue(rootA);
		(X509Certificate2 leafB, TlsCertificateContext contextB) = Issue(rootB);
		using (leafA)
		using (leafB)
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.CertificateValidator = TestValidators.Trusting(rootA, rootB);
			using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [contextA, contextB] });
			if (namesCa)
			{
				EditClientHello(peers.Client, authorities: [rootB.SubjectName.RawData]);
			}

			peers.Handshake();

			// RFC 9846, Section 4.5.1.2: a certificate of the chain SHOULD be issued by a CA that the client lists, so the second goes when the client names its CA, and the first, in the context's order, otherwise.
			await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(namesCa ? leafB.Thumbprint : leafA.Thumbprint);
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task Server_SendsACertificateThatRequiresAnAcceptableIssuerOnlyToClientsThatNameItsCa([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("A", "B", "none")] string named)
	{
		using X509Certificate2 rootA = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 rootB = TestCertificateFactory.CreateEcdsaRoot();
		(X509Certificate2 leafA, TlsCertificateContext contextA) = Issue(rootA, requireAcceptableIssuer: true);
		(X509Certificate2 leafB, TlsCertificateContext contextB) = Issue(rootB);
		using (leafA)
		using (leafB)
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.CertificateValidator = TestValidators.Trusting(rootA, rootB);
			using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [contextA, contextB] });
			if (named is not "none")
			{
				EditClientHello(peers.Client, authorities: [(named is "A" ? rootA : rootB).SubjectName.RawData]);
			}

			peers.Handshake();

			// The first certificate goes only to a client that names its CA, although it goes first in the list; the second, which every client may get, goes otherwise.
			await Assert.That(contextA.RequiresAcceptableIssuer).IsTrue();
			await Assert.That(contextB.RequiresAcceptableIssuer).IsFalse();
			await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(named is "A" ? leafA.Thumbprint : leafB.Thumbprint);
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task Server_FailsWhenNoCertificateMayGoToTheClient([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool namesOtherCa)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 other = TestCertificateFactory.CreateEcdsaRoot();
		(X509Certificate2 leaf, TlsCertificateContext context) = Issue(root, requireAcceptableIssuer: true);
		using (leaf)
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.CertificateValidator = TestValidators.Trusting(root);
			using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [context] });
			if (namesOtherCa)
			{
				EditClientHello(peers.Client, authorities: [other.SubjectName.RawData]);
			}

			// The certificate names the server name, so the CAs decide, with handshake_failure as when the client takes no certificate's scheme.
			await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		}
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("9846-4.5.1.2-9")]
	[Covers("9846-4.5.1.2-11")]
	[MatrixDataSource]
	public async Task Server_PrefersAChainSignedWithAlgorithmsTheClientLists([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("ECDSA", "default", "none")] string listed)
	{
		using X509Certificate2 rsaRoot = TestCertificateFactory.CreateRsaRoot();
		using X509Certificate2 ecdsaRoot = TestCertificateFactory.CreateEcdsaRoot();
		// Both keys are ECDSA on P-256; one CA signs with RSASSA-PKCS1-v1_5 and SHA-256, the other with ECDSA and SHA-256.
		(X509Certificate2 rsaSigned, TlsCertificateContext rsaContext) = Issue(rsaRoot);
		(X509Certificate2 ecdsaSigned, TlsCertificateContext ecdsaContext) = Issue(ecdsaRoot);
		using (rsaSigned)
		using (ecdsaSigned)
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.CertificateValidator = TestValidators.Trusting(rsaRoot, ecdsaRoot);
			using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [rsaContext, ecdsaContext] });
			if (listed is not "default")
			{
				// Ed25519 alone signs neither chain.
				EditClientHello(peers.Client, certificateSchemes: listed is "ECDSA" ? EcdsaP256Only : [TlsSignatureScheme.Ed25519]);
			}

			TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers.Handshake);

			// TLS 1.3 permits the first chain as a fallback when no chain uses the client's algorithms (RFC 9846, Section 4.5.1.2).
			// TLS 1.2 requires an advertised pair for each certificate (RFC 5246, Section 7.4.2).
			if (listed is "none" && protocol.Versions is DtlsProtocols.Dtls12)
			{
				await Assert.That(refusal).IsEqualTo(TlsAlertDescription.HandshakeFailure);
				return;
			}

			await Assert.That(refusal).IsNull();
			await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(listed is "ECDSA" ? ecdsaSigned.Thumbprint : rsaSigned.Thumbprint);
		}
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("9846-4.5.1.2-5")]
	[Covers("9846-4.5.1.2-9")]
	[MatrixDataSource]
	public async Task Server_ThatAllowsOtherNames_PutsTheClientsSchemesAheadOfItsCas_AndThoseAheadOfItsServerName([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("schemes", "CAs")] string decisive)
	{
		// The first certificate names the server name, and the second does not.
		// Of the client's schemes and CAs, the first fits the CA alone, or the schemes alone, and the second always fits the schemes, as its self-signature needs none.
		using X509Certificate2 root = decisive is "schemes" ? TestCertificateFactory.CreateRsaRoot() : TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 other = TestCertificateFactory.CreateEcdsaSelfSigned("CN=other.example", static names => names.AddDnsName("other.example"));
		(X509Certificate2 named, TlsCertificateContext context) = Issue(root);
		using (named)
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.CertificateValidator = TestValidators.AcceptAny;
			using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [context, TestCredentials.Context(other)], AllowUnrecognizedServerName = true });
			EditClientHello(peers.Client, certificateSchemes: EcdsaP256Only, authorities: [(decisive is "schemes" ? root : other).SubjectName.RawData]);

			peers.Handshake();

			// RFC 9846, Section 4.5.1.2: the chain MUST be signed with what the client lists if one is, and SHOULD be issued by a CA that it lists, while the server name is the context's to insist on.
			await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(other.Thumbprint);
		}
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("9846-4.3.3-1")]
	[Covers("9846-4.5.1.2-9")]
	[Covers("9846-4.5.1.2-14")]
	[MatrixDataSource]
	public async Task Server_PrefersAChainWhoseEcdsaIssuersAreOnTheCurvesOfTheSchemesTheClientLists([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool rootsSent)
	{
		// Both CAs sign with SHA-256, the first with a key on P-384, which no 1.3 scheme pairs with SHA-256.
		using CurveChains chains = new(rootsSent);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedCertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		clientOptions.CertificateValidator = TestValidators.Trusting(chains.Root384, chains.Root256);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [chains.Context384, chains.Context256] });

		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers.Handshake);

		// RFC 9846, Section 4.3.3: ecdsa_secp256r1_sha256 is ECDSA on P-256 with SHA-256, so only the second chain is signed with what the client lists, which goes first (Section 4.5.1.2).
		// A chain that leaves its root out does not tell the curve of its issuer, which then counts as that of the hash, and the order of the context decides.
		// The client, whose path tells it the curve, then refuses what its list leaves out.
		// In 1.2 the advertised ECDSA/SHA-256 pair permits either signing curve (RFC 8422, Section 2.4 and RFC 5246, Section 7.4.2), so the first chain qualifies.
		bool in13 = protocol.Versions is DtlsProtocols.Dtls13;
		await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(in13 && rootsSent ? chains.Leaf256.Thumbprint : chains.Leaf384.Thumbprint);
		await Assert.That(refusal).IsEqualTo(in13 && !rootsSent ? TlsAlertDescription.UnsupportedCertificate : null);
	}

	[Test]
	[Covers("9846-4.3.3-10")]
	[Covers("9846-4.5.2-4")]
	[MatrixDataSource]
	public async Task Server_FallsBackFromAnRsaPssCertificateToAnRsaEncryptionOne([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool listsRsaPssPss)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using RSA rsa = RSA.Create(2048);
		byte[] parameters = TestCertificateFactory.PssParameters(Sha256Oid, Sha256Oid, 32);
		using X509Certificate2 pss = TestCertificateFactory.CreatePssCertificate(rsa, parameters, root);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = TestValidators.Trusting(root, RsaCertificate);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.PssContext(pss, rsa, parameters), TestCredentials.Context(RsaCertificate)] });
		if (!listsRsaPssPss)
		{
			EditClientHello(peers.Client, schemes: SchemesWithoutRsaPssPss);
		}

		peers.Handshake();

		// The id-RSASSA-PSS certificate signs with rsa_pss_pss_* alone, so a client that lists none of them gets the rsaEncryption one.
		await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(listsRsaPssPss ? pss.Thumbprint : RsaCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.3-2")]
	[Covers("9846-4.5.1.2-2")]
	[MatrixDataSource]
	public async Task Server_FailsWhenTheClientCanTakeNoCertificate([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol)
	{
		using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
		using X509Certificate2 p384Certificate = TestCertificateFactory.CreateEcdsaSelfSigned(p384);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		// 1.2 takes a P-384 key with ecdsa_secp256r1_sha256, but only when the client lists the curve.
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(RsaCertificate), TestCredentials.Context(p384Certificate)] });
		EditClientHello(peers.Client, schemes: EcdsaP256Only);

		await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("7250-4.2-5")]
	[MatrixDataSource]
	public async Task Server_TakesTheFirstRawPublicKeyThatTheClientCanTake([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool ecdsaOnly)
	{
		using RSA rsa = RSA.Create(2048);
		using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		DtlsClientOptions clientOptions = new() { EnabledProtocols = protocol.Versions, AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey], RawPublicKeyValidationCallback = static (_, _) => true };
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerRawPublicKeys = [TestCredentials.Key(rsa), TestCredentials.Key(ecdsa)] });
		if (ecdsaOnly)
		{
			EditClientHello(peers.Client, schemes: EcdsaP256Only);
		}

		peers.Handshake();

		byte[] expected = ecdsaOnly ? ecdsa.ExportSubjectPublicKeyInfo() : rsa.ExportSubjectPublicKeyInfo();
		await Assert.That(peers.Server.LocalRawPublicKey?.Encoded ?? default).IsSequenceEqualTo(expected);
		await Assert.That(peers.Client.GetRemoteRawPublicKey()?.Encoded ?? default).IsSequenceEqualTo(expected);
	}

	[Test]
	public async Task Contexts_RefuseNullCredentials()
	{
		await Assert.That(() => DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(Cert), null!] })).Throws<ArgumentException>().WithParameterName(nameof(DtlsServerOptions.ServerCertificateContexts));
		await Assert.That(() => DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerRawPublicKeys = [null!] })).Throws<ArgumentException>().WithParameterName(nameof(DtlsServerOptions.ServerRawPublicKeys));
		await Assert.That(() => DtlsConfiguration.CreateClient(new DtlsClientOptions { ClientCertificateContexts = [null!] })).Throws<ArgumentException>().WithParameterName(nameof(DtlsClientOptions.ClientCertificateContexts));
		await Assert.That(() => DtlsConfiguration.CreateClient(new DtlsClientOptions { ClientRawPublicKeys = [null!] })).Throws<ArgumentException>().WithParameterName(nameof(DtlsClientOptions.ClientRawPublicKeys));
	}

	[Test]
	[Covers("5246-7.4.4-3")]
	[Covers("5246-7.4.6-10")]
	[Covers("9846-4.5.1.2-2")]
	[MatrixDataSource]
	public async Task Client_SendsTheFirstCertificateThatTheRequestTakes([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool ecdsaOnly)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(RsaCertificate), TestCredentials.Context(Cert)];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = TestValidators.Trusting(RsaCertificate, Cert);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		if (ecdsaOnly)
		{
			// 1.2 asks for ecdsa_sign alone as well.
			EditCertificateRequest(peers.Server, protocol, EcdsaP256Only, certificateTypes: [CertificateRequestMessage.EcdsaSign]);
		}

		peers.Handshake();

		X509Certificate2 expected = ecdsaOnly ? Cert : RsaCertificate;
		await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(expected.Thumbprint);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(expected.Thumbprint);
	}

	[Test]
	[Covers("5246-7.4.6-9")]
	[Covers("9846-4.5.1.2-5")]
	[MatrixDataSource]
	public async Task Client_SendsTheCertificateThatACaTheServerNamesIssued([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol)
	{
		using X509Certificate2 rootA = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 rootB = TestCertificateFactory.CreateEcdsaRoot();
		(X509Certificate2 leafA, TlsCertificateContext contextA) = Issue(rootA);
		(X509Certificate2 leafB, TlsCertificateContext contextB) = Issue(rootB);
		using (leafA)
		using (leafB)
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.ClientCertificateContexts = [contextA, contextB];
			DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
			serverOptions.ClientCertificateRequired = true;
			serverOptions.CertificateValidator = TestValidators.Trusting(rootA, rootB);
			serverOptions.ClientCertificateIssuers = [rootB.SubjectName.RawData];
			using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

			peers.Handshake();

			await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(leafB.Thumbprint);
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task Client_SendsACertificateThatRequiresAnAcceptableIssuerOnlyToServersThatNameItsCa([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool namesCa)
	{
		using X509Certificate2 rootA = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 rootB = TestCertificateFactory.CreateEcdsaRoot();
		(X509Certificate2 leafA, TlsCertificateContext contextA) = Issue(rootA, requireAcceptableIssuer: true);
		(X509Certificate2 leafB, TlsCertificateContext contextB) = Issue(rootB);
		using (leafA)
		using (leafB)
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.ClientCertificateContexts = [contextA, contextB];
			DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
			serverOptions.ClientCertificateRequired = true;
			serverOptions.CertificateValidator = TestValidators.Trusting(rootA, rootB);
			if (namesCa)
			{
				serverOptions.ClientCertificateIssuers = [rootA.SubjectName.RawData];
			}

			using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

			peers.Handshake();

			// A server that names no CA would take either certificate, and gets the second, which every server may get.
			await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(namesCa ? leafA.Thumbprint : leafB.Thumbprint);
		}
	}

	[Test]
	[Covers("9846-4.5.1.2-9")]
	[Covers("9846-4.5.1.2-13")]
	[MatrixDataSource]
	public async Task Client_PrefersAChainSignedWithAlgorithmsTheRequestListsOf13([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool restricted)
	{
		using X509Certificate2 rsaRoot = TestCertificateFactory.CreateRsaRoot();
		using X509Certificate2 ecdsaRoot = TestCertificateFactory.CreateEcdsaRoot();
		(X509Certificate2 rsaSigned, TlsCertificateContext rsaContext) = Issue(rsaRoot);
		(X509Certificate2 ecdsaSigned, TlsCertificateContext ecdsaContext) = Issue(ecdsaRoot);
		using (rsaSigned)
		using (ecdsaSigned)
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.ClientCertificateContexts = [rsaContext, ecdsaContext];
			DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
			serverOptions.ClientCertificateRequired = true;
			serverOptions.CertificateValidator = TestValidators.Trusting(rsaRoot, ecdsaRoot);
			using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
			if (restricted)
			{
				EditCertificateRequest(peers.Server, protocol, EcdsaP256Only, certificateSchemes: EcdsaP256Only);
			}

			peers.Handshake();

			// RFC 9846, Section 4.5.1.2: a chain signed with what signature_algorithms_cert lists, when the client has one.
			await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(restricted ? ecdsaSigned.Thumbprint : rsaSigned.Thumbprint);
		}
	}

	[Test]
	[Covers("5246-7.4.6-10")]
	[Covers("9846-4.3.3-1")]
	[Covers("9846-4.5.1.2-9")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Client_PrefersAChainWhoseEcdsaIssuersAreOnTheCurvesOfTheSchemesTheRequestLists(TestProtocol protocol)
	{
		using CurveChains chains = new(rootsSent: true);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [chains.Context384, chains.Context256];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = TestValidators.Trusting(chains.Root384, chains.Root256);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		EditCertificateRequest(peers.Server, protocol, EcdsaP256Only, certificateSchemes: EcdsaP256Only);

		peers.Handshake();

		// RFC 9846, Section 4.3.3: of the two chains signed with SHA-256, only the one whose CA signs on P-256 is signed with the ecdsa_secp256r1_sha256 that the request lists, and goes first (Section 4.5.1.2).
		// In 1.2 ECDSA with SHA-256 fits a CA on any curve (RFC 8422, Section 2.4), so the first chain qualifies.
		await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(protocol.Versions is DtlsProtocols.Dtls12 ? chains.Leaf384.Thumbprint : chains.Leaf256.Thumbprint);
	}

	[Test]
	[Covers("9846-4.3.3-1")]
	[Covers("9846-4.5.1.2-9")]
	[RunsTls]
	[RunsDtls]
	[MatrixDataSource]
	public async Task EcdsaChainSignature_MatchesItsSchemeUnlessTheNextKeyIsOnAnotherCurve([Matrix("none", "P-256", "P-384", "RSA", "RSASSA-PSS", "Ed25519", "SM2")] string nextKey, [Matrix] bool tls13)
	{
		// A P-256 CA signs the leaf with ECDSA and SHA-256.
		// The next certificate of the chain carries the CA's name with a key of nextKey, or the chain ends at the leaf.
		using ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", new PublicKey(leafKey), new X500DistinguishedName("CN=Test CA"), X509SignatureGenerator.CreateForECDsa(caKey));
		SubjectPublicKeyInfo? issuerKey = NewPublicKey(nextKey);

		TlsSignatureScheme[] schemes = CertificateSignatures.GetSchemes(TestCredentials.Decode(leaf), issuerKey, tls13 ? Versions.V13 : Versions.V12);

		// RFC 9846, Section 4.3.3: ecdsa_secp256r1_sha256 names P-256, so in 1.3 a P-384 issuer's SHA-256 signature matches no scheme.
		// A key that is not an ECDSA key cannot have made the signature, so the real issuer is unknown, as at the end of a chain, and the scheme stands.
		// In 1.2 ECDSA with SHA-256 fits an issuer on any curve (RFC 8422, Section 2.4).
		bool otherCurve = tls13 && nextKey is "P-384";
		await Assert.That(schemes).IsSequenceEqualTo(otherCurve ? [] : EcdsaP256Only);
	}

	[Test]
	[Covers("9846-4.3.3-1")]
	[Covers("9846-4.5.1.2-9")]
	[RunsTls]
	[RunsDtls]
	[Arguments("none", new[] { TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.RsaPssPssSha256 })]
	[Arguments("RSA", new[] { TlsSignatureScheme.RsaPssRsaeSha256 })]
	[Arguments("RSASSA-PSS", new[] { TlsSignatureScheme.RsaPssPssSha256 })]
	[Arguments("P-256", new[] { TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.RsaPssPssSha256 })]
	public async Task RsaPssChainSignature_MatchesTheSchemeOfTheNextKeysAlgorithm(string nextKey, TlsSignatureScheme[] expected)
	{
		// A CA signs the leaf with RSASSA-PSS and SHA-256, which an rsaEncryption key makes as rsa_pss_rsae_sha256 and an id-RSASSA-PSS key as rsa_pss_pss_sha256 (RFC 9846, Section 4.3.3).
		// At the end of the chain, or before a key that is not an RSA key, the issuer is unknown, and either scheme may name the signature.
		using RSA caKey = RSA.Create(2048);
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", new PublicKey(leafKey), new X500DistinguishedName("CN=Test CA"), X509SignatureGenerator.CreateForRSA(caKey, RSASignaturePadding.Pss));
		SubjectPublicKeyInfo? issuerKey = NewPublicKey(nextKey);

		await Assert.That(CertificateSignatures.GetSchemes(TestCredentials.Decode(leaf), issuerKey, Versions.V13)).IsSequenceEqualTo(expected);
		await Assert.That(CertificateSignatures.GetSchemes(TestCredentials.Decode(leaf), issuerKey, Versions.V12)).IsSequenceEqualTo(expected);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Arguments(32, new[] { TlsSignatureScheme.RsaPssRsaeSha256 })]
	[Arguments(20, new TlsSignatureScheme[0])]
	public async Task RsaPssChainSignature_MatchesNoSchemeWithASaltOfAnotherLength(int saltLength, TlsSignatureScheme[] expected)
	{
		// RFC 9846, Section 4.3.3: the salt of the rsa_pss_* schemes is as long as the hash, 32 bytes for SHA-256, so no list allows a certificate that a CA signed with the 20 bytes of RFC 4055.
		using RSA caKey = RSA.Create(2048);
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, new X500DistinguishedName("CN=Test CA"), TestCertificateFactory.PssSha256Generator(caKey, saltLength));

		await Assert.That(CertificateSignatures.GetSchemes(TestCredentials.Decode(leaf), TestCredentials.PublicKey(caKey), Versions.V13)).IsSequenceEqualTo(expected);
	}

	[Test]
	[Covers("9846-4.5.1.2-9")]
	[Covers("9881-3-4")]
	[Covers("draft-ietf-tls-mldsa-06-3.1-C1")]
	[RunsTls]
	[RunsDtls]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha256, TlsSignatureScheme.RsaPkcs1Sha256, true)]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha384, TlsSignatureScheme.RsaPkcs1Sha384, true)]
	[Arguments(SignatureAlgorithm.RsaPkcs1Sha512, TlsSignatureScheme.RsaPkcs1Sha512, true)]
	[Arguments(SignatureAlgorithm.SM2SM3, TlsSignatureScheme.Sm2SigSm3, true)]
	[Arguments(SignatureAlgorithm.MLDsa44, TlsSignatureScheme.MLDsa44, false)]
	[Arguments(SignatureAlgorithm.MLDsa65, TlsSignatureScheme.MLDsa65, false)]
	[Arguments(SignatureAlgorithm.MLDsa87, TlsSignatureScheme.MLDsa87, false)]
	public async Task CaSignature_MatchesTheOneSchemeThatNamesItInCertificates(SignatureAlgorithm algorithm, TlsSignatureScheme scheme, bool in12)
	{
		using ISignatureKey caKey = algorithm switch
		{
			SignatureAlgorithm.SM2SM3 => SM2Key.GenerateKey(),
			SignatureAlgorithm.MLDsa44 => MLDsa44.GenerateKey(),
			SignatureAlgorithm.MLDsa65 => MLDsa65.GenerateKey(),
			SignatureAlgorithm.MLDsa87 => MLDsa87.GenerateKey(),
			_ => RsaKey.GenerateKey(2048)
		};
		Certificate root = TestCertificateFactory.CreateRoot(caKey, algorithm);
		TlsSignatureScheme[] expected12 = in12 ? [scheme] : [];

		// A client of both versions lists its schemes for certificates once.
		// The rsa_pkcs1_*_legacy code points are for a 1.3 client's CertificateVerify alone (RFC 9963, Section 3), so rsa_pkcs1_* name RSASSA-PKCS1-v1_5 in certificates.
		// In 1.2 sm2sig_sm3 still names the signature of a certificate, while the ML-DSA schemes name nothing outside 1.3 (draft-ietf-tls-mldsa-06).
		await Assert.That(CertificateSignatures.GetSchemes(root, root.PublicKeyInfo, Versions.V13)).IsSequenceEqualTo([scheme]);
		await Assert.That(CertificateSignatures.GetSchemes(root, root.PublicKeyInfo, Versions.V12)).IsSequenceEqualTo(expected12);
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("9846-4.5.1.2-14")]
	[MatrixDataSource]
	public async Task AcceptedCertificateSignatureAlgorithms_RefuseAPathOutsideThem([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool ofAServer)
	{
		// The peer has one chain, a leaf whose P-256 key signs the handshake, which the root signed with RSASSA-PKCS1-v1_5 and SHA-256.
		const TlsSignatureScheme pkcs1 = TlsSignatureScheme.RsaPkcs1Sha256, p256 = TlsSignatureScheme.EcdsaSecp256r1Sha256;
		using X509Certificate2 root = TestCertificateFactory.CreateRsaRoot();
		(X509Certificate2 leaf, TlsCertificateContext context) = Issue(root);
		using X509Certificate2 disposableLeaf = leaf;

		// RFC 9846, Section 4.5.1.2: a (D)TLS 1.3 peer without a chain of what this side lists may send another, so this side refuses the path with unsupported_certificate.
		// A (D)TLS 1.2 server must send a chain of what the client lists (RFC 5246, Section 7.4.2), and refuses the handshake itself without one.
		// A (D)TLS 1.2 client knows the list of its CertificateRequest alone, which has no list for certificates: it then sends no certificate, which this server requires.
		(string Case, List<TlsSignatureScheme>? InCertificates, List<TlsSignatureScheme>? InHandshakes, TlsAlertDescription? In13, TlsAlertDescription? OfAServerIn12, TlsAlertDescription? OfAClientIn12)[] cases =
		[
			// The library's defaults guide the peer and refuse nothing.
			("no list", null, null, null, null, null),
			("listed", [pkcs1], null, null, null, null),
			("left out", [p256], null, TlsAlertDescription.UnsupportedCertificate, TlsAlertDescription.UnsupportedCertificate, TlsAlertDescription.HandshakeFailure),
			// An empty list leaves certificates to the other one, whose defaults refuse nothing either.
			("empty", [], null, null, null, null),
			("empty, and listed for handshakes", [], [p256, pkcs1], null, null, null),
			("empty, and left out for handshakes", [], [TlsSignatureScheme.RsaPssRsaeSha256, TlsSignatureScheme.Ed25519, p256], TlsAlertDescription.UnsupportedCertificate, TlsAlertDescription.HandshakeFailure, TlsAlertDescription.HandshakeFailure),
			("left out for handshakes alone", null, [p256], null, TlsAlertDescription.HandshakeFailure, null)
		];
		foreach ((string name, List<TlsSignatureScheme>? inCertificates, List<TlsSignatureScheme>? inHandshakes, TlsAlertDescription? in13, TlsAlertDescription? ofAServerIn12, TlsAlertDescription? ofAClientIn12) in cases)
		{
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			DtlsServerOptions serverOptions = ServerOptions();
			TlsOptionsBase options = ofAServer ? serverOptions : clientOptions;
			options.CertificateValidator = TestValidators.Trusting(root);
			options.AcceptedCertificateSignatureAlgorithms = inCertificates;
			options.AcceptedSignatureAlgorithms = inHandshakes;
			if (ofAServer)
			{
				clientOptions.ClientCertificateContexts = [context];
				serverOptions.ClientCertificateRequired = true;
			}
			else
			{
				serverOptions.ServerCertificateContexts = [context];
			}

			using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
			TlsAlertDescription? expected = protocol.Versions is DtlsProtocols.Dtls13 ? in13 : ofAServer ? ofAServerIn12 : ofAClientIn12;
			TlsEngineBase refusing = ofAServer || expected is TlsAlertDescription.HandshakeFailure ? peers.Server : peers.Client;

			TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers, refusing);

			await Assert.That((name, refusal)).IsEqualTo((name, expected));
			if (expected is TlsAlertDescription.HandshakeFailure && inHandshakes is not null)
			{
				// Even when no chain fits, the side selecting its credential sees the peer's preferences in wire order.
				TlsEngineBase selecting = ofAServer ? peers.Client : peers.Server;
				await Assert.That(selecting.PeerAdvertisedSignatureAlgorithms ?? []).IsSequenceEqualTo(inHandshakes);
			}

			if (expected is TlsAlertDescription.UnsupportedCertificate)
			{
				// The error names the option that holds the path to its list, and the version, in which the schemes may name other signatures.
				string option = inCertificates is [] ? nameof(TlsOptionsBase.AcceptedSignatureAlgorithms) : nameof(TlsOptionsBase.AcceptedCertificateSignatureAlgorithms);
				await Assert.That((name, refusing.Core.Failure?.Message ?? "")).Satisfies(failure => failure.Item2.Contains($"a signature that {option} does not cover in (D)TLS {(protocol.Versions is DtlsProtocols.Dtls12 ? "1.2" : "1.3")}.", StringComparison.Ordinal));
			}
		}
	}

	[Test]
	[Covers("9846-4.5.1.2-14")]
	[Arguments(TestProtocol.Tls13, null, null)]
	[Arguments(TestProtocol.Tls13, TlsSignatureScheme.RsaPkcs1Sha256, null)]
	[Arguments(TestProtocol.Tls13, TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsAlertDescription.UnsupportedCertificate)]
	[Arguments(TestProtocol.Dtls13, null, null)]
	[Arguments(TestProtocol.Dtls13, TlsSignatureScheme.RsaPkcs1Sha256, null)]
	[Arguments(TestProtocol.Dtls13, TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsAlertDescription.UnsupportedCertificate)]
	public async Task AcceptedCertificateSignatureAlgorithms_RefuseAPathOutsideThem_AfterTheHandshakeToo(TestProtocol protocol, TlsSignatureScheme? listed, TlsAlertDescription? expected)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateRsaRoot();
		(X509Certificate2 leaf, TlsCertificateContext context) = Issue(root);
		using X509Certificate2 disposableLeaf = leaf;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [context];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CertificateValidator = TestValidators.Trusting(root);
		serverOptions.AcceptedCertificateSignatureAlgorithms = listed is { } scheme ? [scheme] : null;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();

		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(() =>
		{
			peers.Server.RequestClientCertificate();
			peers.DeliverPending();
		});

		await Assert.That(refusal).IsEqualTo(expected);
		await Assert.That(peers.Server.Core.IsFaulted).IsEqualTo(expected is not null);
		await Assert.That(peers.Client.LocalCertificate?.Thumbprint).IsEqualTo(leaf.Thumbprint);
	}

	[Test]
	[Covers("7250-4.2-5")]
	[MatrixDataSource]
	public async Task Client_SendsTheFirstRawPublicKeyThatTheRequestTakes([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol)
	{
		using RSA rsa = RSA.Create(2048);
		using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(rsa), TestCredentials.Key(ecdsa)];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.ClientCertificateRequired = true;
		serverOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
		serverOptions.RawPublicKeyValidationCallback = static (_, _) => true;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		EditCertificateRequest(peers.Server, protocol, EcdsaP256Only, certificateTypes: [CertificateRequestMessage.EcdsaSign]);

		peers.Handshake();

		byte[] expected = ecdsa.ExportSubjectPublicKeyInfo();
		await Assert.That(peers.Client.LocalRawPublicKey?.Encoded ?? default).IsSequenceEqualTo(expected);
		await Assert.That(peers.Server.GetRemoteRawPublicKey()?.Encoded ?? default).IsSequenceEqualTo(expected);
	}

	/// <summary>
	/// Two chains for one P-256 key, each with its CA, which signs with ECDSA and SHA-256: the first on P-384, the second on P-256.
	/// </summary>
	private sealed class CurveChains : IDisposable
	{
		private readonly ECDsa _p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
		private readonly ECDsa _p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		private readonly ECDsa _leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		private readonly ISignatureKey _signingKey;

		public CurveChains(bool rootsSent)
		{
			Root384 = EcdsaRoot(_p384);
			Root256 = EcdsaRoot(_p256);
			Leaf384 = TestCertificateFactory.Create("CN=localhost", new PublicKey(_leafKey), Root384.SubjectName, X509SignatureGenerator.CreateForECDsa(_p384));
			Leaf256 = TestCertificateFactory.Create("CN=localhost", new PublicKey(_leafKey), Root256.SubjectName, X509SignatureGenerator.CreateForECDsa(_p256));
			_signingKey = TestCredentials.Key(_leafKey);
			Context384 = TlsCertificateContext.Create(TestCredentials.Chain(Leaf384, rootsSent ? [Root384] : null), _signingKey);
			Context256 = TlsCertificateContext.Create(TestCredentials.Chain(Leaf256, rootsSent ? [Root256] : null), _signingKey);
		}

		public X509Certificate2 Root384 { get; }

		public X509Certificate2 Root256 { get; }

		public X509Certificate2 Leaf384 { get; }

		public X509Certificate2 Leaf256 { get; }

		public TlsCertificateContext Context384 { get; }

		public TlsCertificateContext Context256 { get; }

		public void Dispose()
		{
			_signingKey.Dispose();
			Leaf256.Dispose();
			Leaf384.Dispose();
			Root256.Dispose();
			Root384.Dispose();
			_leafKey.Dispose();
			_p256.Dispose();
			_p384.Dispose();
		}

		/// <summary>A CA certificate for <paramref name="key" /> that signs itself with ECDSA and SHA-256, whatever the curve of the key.</summary>
		private static X509Certificate2 EcdsaRoot(ECDsa key)
		{
			CertificateRequest request = new(TestCertificateFactory.UniqueCaName("CN=Test ECDSA Root"), key, HashAlgorithmName.SHA256);
			request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
			DateTimeOffset now = DateTimeOffset.UtcNow;
			return request.CreateSelfSigned(now.AddMinutes(-1), now.AddDays(1));
		}
	}

	/// <summary>A localhost certificate that <paramref name="root" /> issues for a new P-256 key, and a context with the leaf alone and that key.</summary>
	private static (X509Certificate2 Leaf, TlsCertificateContext Context) Issue(X509Certificate2 root, bool requireAcceptableIssuer = false)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa? rootEcdsa = TestCertificateFactory.PrivateEcdsaKey(root);
		using RSA? rootRsa = rootEcdsa is null ? TestCertificateFactory.PrivateRsaKey(root) : null;
		X509SignatureGenerator generator = rootEcdsa is not null
			? X509SignatureGenerator.CreateForECDsa(rootEcdsa)
			: X509SignatureGenerator.CreateForRSA(rootRsa ?? throw new ArgumentException("The root has no private key.", nameof(root)), RSASignaturePadding.Pkcs1);
		X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", new PublicKey(key), root.SubjectName, generator);
		ISignatureKey privateKey = TestCredentials.Key(key);
		return (leaf, TlsCertificateContext.Create([TestCredentials.Decode(leaf)], privateKey, requireAcceptableIssuer));
	}

	/// <summary>The SubjectPublicKeyInfo of a new key of <paramref name="type" />, or null for "none".</summary>
	private static SubjectPublicKeyInfo? NewPublicKey(string type)
	{
		switch (type)
		{
			case "P-256" or "P-384":
			{
				using ECDsa key = ECDsa.Create(type is "P-256" ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
				return TestCredentials.PublicKey(key);
			}
			case "RSA" or "RSASSA-PSS":
			{
				using RSA key = RSA.Create(2048);
				return type is "RSA" ? TestCredentials.PublicKey(key) : SubjectPublicKeyInfo.Decode(TestCertificateFactory.PssSubjectPublicKeyInfo(key, null));
			}
			case "Ed25519" or "SM2":
			{
				using ISignatureKey key = type is "SM2" ? SM2Key.GenerateKey() : Ed25519.GenerateKey();
				return TestCredentials.PublicKey(key);
			}
			default:
				return null;
		}
	}

	/// <summary>Rewrites the client's ClientHellos to list <paramref name="schemes" />, <paramref name="certificateSchemes" /> in signature_algorithms_cert and <paramref name="authorities" /> in certificate_authorities, each when given.</summary>
	private static void EditClientHello(TlsEngineBase client, TlsSignatureScheme[]? schemes = null, TlsSignatureScheme[]? certificateSchemes = null, ReadOnlyMemory<byte>[]? authorities = null)
	{
		bool stream = client is TlsEngine;
		client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ClientHello)
			{
				return body;
			}

			ClientHello hello = ClientHello.Parse(body, stream);
			if (schemes is not null)
			{
				SetExtension(hello.Extensions, ExtensionType.SignatureAlgorithms, WriteSchemes(schemes));
			}

			if (certificateSchemes is not null)
			{
				SetExtension(hello.Extensions, ExtensionType.SignatureAlgorithmsCert, WriteSchemes(certificateSchemes));
			}

			if (authorities is not null)
			{
				SetExtension(hello.Extensions, ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities(authorities));
			}

			return hello.Encode();
		};
	}

	/// <summary>
	/// Rewrites the server's CertificateRequest to list <paramref name="schemes" />, and <paramref name="certificateSchemes" /> in signature_algorithms_cert of 1.3 or <paramref name="certificateTypes" /> in the certificate_types of 1.2, when given.
	/// </summary>
	private static void EditCertificateRequest(TlsEngineBase server, TestProtocol protocol, TlsSignatureScheme[] schemes, TlsSignatureScheme[]? certificateSchemes = null, byte[]? certificateTypes = null)
	{
		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.CertificateRequest)
			{
				return body;
			}

			if (protocol.Versions is DtlsProtocols.Dtls13)
			{
				CertificateRequestMessage request = CertificateRequestMessage.Parse13(body);
				return new CertificateRequestMessage
				{
					Context = request.Context,
					SignatureSchemes = schemes,
					CertificateSignatureSchemes = certificateSchemes ?? request.CertificateSignatureSchemes,
					CertificateAuthorities = request.CertificateAuthorities,
					TrustAnchors = request.TrustAnchors,
					CompressionAlgorithms = request.CompressionAlgorithms
				}.Encode13();
			}

			CertificateRequestMessage original = CertificateRequestMessage.Parse12(body);
			byte[] types = certificateTypes ?? original.CertificateTypes ?? [];
			return [(byte)types.Length, .. types, .. WriteSchemes(schemes), .. ExtensionCodec.WriteCertificateAuthorities(original.CertificateAuthorities ?? [])];
		};
	}

	private static byte[] WriteSchemes(TlsSignatureScheme[] schemes)
	{
		return ExtensionCodec.WriteUInt16List(schemes.Select(static scheme => (ushort)scheme));
	}

	private static void SetExtension(List<Extension> extensions, ExtensionType type, byte[] data)
	{
		int index = extensions.FindIndex(extension => extension.Type == (ushort)type);
		if (index < 0)
		{
			extensions.Add(new Extension(type, data));
		}
		else
		{
			extensions[index] = new Extension(type, data);
		}
	}
}
