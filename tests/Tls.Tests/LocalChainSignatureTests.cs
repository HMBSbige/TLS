using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// The algorithms that sign the local chain: which the peer must list in 1.2 (RFC 5246, Sections 7.4.2 and 7.4.6), the fallback chain of 1.3 (RFC 9846, Section 4.5.1.2), and the ones no chain may use; over TLS and DTLS.
/// A Merkle Tree proof, which a chain may end with, is none of them, and the name of the CA does not tell whether the peer takes it (draft-ietf-plants-merkle-tree-certs-09, Section 8).
/// </summary>
public class LocalChainSignatureTests : DtlsTestBase
{
	private const ushort RsaPkcs1Sha256 = 0x0401;
	private const ushort EcdsaSecp256r1Sha256 = 0x0403;
	private const ushort RsaPssRsaeSha256 = 0x0804;

	private readonly X509Certificate2 _root = TestCertificateFactory.CreateRsaRoot();

	[After(Test)]
	public void DisposeRoot()
	{
		_root.Dispose();
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("5246-7.4.2-15")]
	[Covers("9846-4.3.3-4")]
	[MatrixDataSource]
	public async Task ServerOf12_RefusesAClientThatDoesNotListHowItsChainIsSigned([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool certificateList)
	{
		// The RSA root signs the ECDSA leaf with rsa_pkcs1_sha256, which the client omits from its certificate signature algorithms (RFC 9846, Section 4.3.3).
		// Without signature_algorithms_cert, signature_algorithms applies to certificates.
		using X509Certificate2 leaf = IssueWithPrivateKey();
		using ProtocolPeers peers = Peers(protocol, leaf, null);
		ListSchemes(peers.Client, certificateList ? null : [EcdsaSecp256r1Sha256], certificateList ? [EcdsaSecp256r1Sha256, RsaPssRsaeSha256] : []);

		// RFC 5246, Section 7.4.2: all certificates the server provides MUST be signed with a pair the client lists, and the server has no other chain.
		await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("9846-4.3.3-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerOf12_TakesSignatureAlgorithmsCertOverSignatureAlgorithms(TestProtocol protocol)
	{
		using X509Certificate2 leaf = IssueWithPrivateKey();
		using ProtocolPeers peers = Peers(protocol, leaf, null);
		// rsa_pkcs1_sha256 is missing from signature_algorithms, but signature_algorithms_cert, which RFC 9846, Section 4.3.3 has TLS 1.2 implementations process too, lists it for certificates.
		ListSchemes(peers.Client, [EcdsaSecp256r1Sha256], [RsaPkcs1Sha256]);
		peers.Handshake();

		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerOf12_SendsASelfSignedCertificateWhateverTheClientLists(TestProtocol protocol)
	{
		using X509Certificate2 selfSigned = TestCertificateFactory.CreateRsaSelfSigned();
		using ProtocolPeers peers = Peers(protocol, selfSigned, null);
		// The certificate signs itself with rsa_pkcs1_sha256, which the client does not list for certificates.
		ListSchemes(peers.Client, null, [EcdsaSecp256r1Sha256]);
		peers.Handshake();

		// RFC 9846, Section 4.3.3: a self-signed certificate begins a certification path, so its signature is not validated and may use any algorithm.
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(selfSigned.Thumbprint);
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerOf12_SendsAChainWhoseSelfSignedRootIsSignedAsSignatureAlgorithmsDoesNotList(TestProtocol protocol)
	{
		using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 root = CreateSha1Root(rootKey);
		using X509Certificate2 leaf = IssueWithPrivateKey(X509SignatureGenerator.CreateForECDsa(rootKey), root.SubjectName);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(root);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(leaf, [root])], EnabledProtocols = protocol.Versions };
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		// signature_algorithms lists the leaf's ecdsa_secp256r1_sha256 but not the root's ecdsa_sha1, and no signature_algorithms_cert applies instead.
		ListSchemes(peers.Client, [EcdsaSecp256r1Sha256], []);
		List<byte[]> sentChain = [];
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.Certificate)
			{
				sentChain = CertificateMessage.Parse12(body);
			}

			return body;
		};
		peers.Handshake();

		// RFC 5246, Section 7.4.2 has no exception for the root, but the library applies that of RFC 9846, Section 4.3.3.
		await AssertChainAsync(sentChain, leaf, root);
	}

	[Test]
	[Covers("5246-7.4.4-2")]
	[Covers("5246-7.4.6-10")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientOf12_SendsNoCertificateWhenTheServerDoesNotListHowItsChainIsSigned(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = IssueWithPrivateKey();
		using ProtocolPeers peers = Peers(protocol, Cert, clientCertificate);
		// The server takes ECDSA and RSASSA-PSS but not rsa_pkcs1_sha256, which signs the client's certificate.
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.CertificateRequest ? new CertificateRequestMessage { SignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPssRsaeSha256] }.Encode12() : body;
		List<int> sentChains = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.Certificate)
			{
				sentChains.Add(CertificateMessage.Parse12(body).Count);
			}

			return body;
		};

		// RFC 5246, Section 7.4.6 requires an empty Certificate when no chain matches the requested signature algorithms.
		// This server requires client authentication, so it refuses the empty Certificate.
		await Assert.That(ConformanceHandshake.Refusal(peers.Handshake)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(sentChains).IsSequenceEqualTo([0]);
	}

	[Test]
	[Covers("5246-7.4.4-2")]
	[Covers("5246-7.4.6-10")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientOf12_SendsAChainWhoseSelfSignedRootIsSignedAsTheCertificateRequestDoesNotList(TestProtocol protocol)
	{
		using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 root = CreateSha1Root(rootKey);
		using X509Certificate2 clientCertificate = IssueWithPrivateKey(X509SignatureGenerator.CreateForECDsa(rootKey), root.SubjectName);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(clientCertificate, [root])];
		DtlsServerOptions serverOptions = new()
		{
			ServerCertificateContexts = [TestCredentials.Context(Cert)],
			EnabledProtocols = protocol.Versions,
			ClientCertificateRequired = true,
			CertificateValidator = Trusting(root)
		};
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		// The server lists the client certificate's ecdsa_secp256r1_sha256 but not the root's ecdsa_sha1.
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.CertificateRequest ? new CertificateRequestMessage { SignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPssRsaeSha256] }.Encode12() : body;
		List<byte[]> sentChain = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.Certificate)
			{
				sentChain = CertificateMessage.Parse12(body);
			}

			return body;
		};
		peers.Handshake();

		// RFC 5246, Sections 7.4.4 and 7.4.6 have no exception for the root, but the library applies that of RFC 9846, Section 4.3.3.
		await AssertChainAsync(sentChain, clientCertificate, root);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9846-4.5.1.2-9")]
	[Covers("9846-4.5.1.2-11")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerOf13_SendsItsChainWhateverTheClientListsForCertificates(TestProtocol protocol)
	{
		using X509Certificate2 leaf = IssueWithPrivateKey();
		using ProtocolPeers peers = Peers(protocol, leaf, null);
		ListSchemes(peers.Client, null, [EcdsaSecp256r1Sha256]);
		peers.Handshake();

		// RFC 9846, Section 4.5.1.2: a server that cannot produce a chain signed only with the algorithms the client lists SHOULD continue with a chain of its choice, which this client validates as any other.
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
	}

	[Test]
	[Covers("9846-4.5.1.2-13")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientOf13_SendsItsChainWhateverTheServerListsForCertificates(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = IssueWithPrivateKey();
		using ProtocolPeers peers = Peers(protocol, Cert, clientCertificate);
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.CertificateRequest
			? new CertificateRequestMessage { SignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256], CertificateSignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256] }.Encode13()
			: body;
		peers.Handshake();

		// RFC 9846, Section 4.5.1.2: the client MAY use a fallback chain, as the server would, or continue anonymously; it sends its chain.
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9325-4.5-5")]
	[Covers("9846-4.3.3-16")]
	[Covers("9846-4.5.1.2-12")]
	// TlsCertificateContext rejects the chain when it is created, before either handshake starts.
	[RunsTls]
	[RunsDtls]
	[Arguments("1.2.840.113549.1.1.5", "SHA1")]
	[Arguments("1.2.840.113549.1.1.4", "MD5")]
	public async Task LocalCertificateWithAWeakSignature_IsRefused(string oid, string hash)
	{
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(_root) ?? throw new InvalidOperationException("No RSA key.");
		HashAlgorithmName hashAlgorithm = new(hash);
		TestCertificateFactory.SignatureGenerator weak = new(rootKey, TestCertificateFactory.AlgorithmIdentifier(oid, nullParameters: true), data => rootKey.SignData(data, hashAlgorithm, RSASignaturePadding.Pkcs1));
		using X509Certificate2 leaf = IssueWithPrivateKey(weak);

		// The context rejects SHA-1 and MD5 chain signatures under RFC 9325, Section 4.5.
		// RFC 9846, Section 4.5.1.2 restricts SHA-1 fallback chains, and RFC 9155 excludes both hashes from a 1.2 client's signature_algorithms.
		await Assert.That(() => TestCredentials.Context(leaf)).Throws<NotSupportedException>();
	}

	[Test]
	[Covers("9846-4.5.1.2-12")]
	[RunsTls]
	[RunsDtls]
	public async Task LocalIntermediateWithAWeakSignature_IsRefused()
	{
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(_root) ?? throw new InvalidOperationException("No RSA key.");
		using RSA intermediateKey = RSA.Create(2048);
		TestCertificateFactory.SignatureGenerator sha1 = new(rootKey, TestCertificateFactory.AlgorithmIdentifier("1.2.840.113549.1.1.5", nullParameters: true), data => rootKey.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1));
		using X509Certificate2 intermediate = TestCertificateFactory.Create(TestCertificateFactory.UniqueCaName("CN=Test Intermediate"), new PublicKey(intermediateKey), _root.SubjectName, sha1);
		using X509Certificate2 leaf = IssueWithPrivateKey(X509SignatureGenerator.CreateForRSA(intermediateKey, RSASignaturePadding.Pkcs1), intermediate.SubjectName);

		// Only the intermediate has a disallowed signature.
		await Assert.That(() => TestCredentials.Context(leaf, [intermediate])).Throws<NotSupportedException>().WithMessageContaining("SHA-1");
	}

	[Test]
	[Covers("9846-4.5.1.2-12")]
	[RunsTls]
	[RunsDtls]
	[Arguments(true)]
	[Arguments(false)]
	public async Task LocalCertificateOfItsIssuersName_IsValidatedWithTheNextKey(bool weak)
	{
		// The intermediate and root share a subject name, and the intermediate omits the key identifiers that RFC 5280, Sections 4.2.1.1 and 4.2.1.2 require of a CA.
		// The chain is in order, so the intermediate is validated with the root's key and begins no path, whatever its names say.
		// Its SHA-1 signature is refused; the root's own SHA-1 signature at the end is not.
		const string caName = "CN=Test Rollover CA";
		using RSA rootKey = RSA.Create(2048);
		using RSA caKey = RSA.Create(2048);
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		TestCertificateFactory.SignatureGenerator sha1 = new(rootKey, TestCertificateFactory.AlgorithmIdentifier("1.2.840.113549.1.1.5", nullParameters: true), data => rootKey.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1));
		X500DistinguishedName name = new(caName);
		using X509Certificate2 root = TestCertificateFactory.Create(caName, new PublicKey(rootKey), name, sha1);
		using X509Certificate2 ca = TestCertificateFactory.Create(caName, new PublicKey(caKey), name, weak ? sha1 : X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1));
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(leafKey), name, X509SignatureGenerator.CreateForRSA(caKey, RSASignaturePadding.Pkcs1));
		using X509Certificate2 leaf = TestCertificateFactory.WithPrivateKey(issued, leafKey);

		if (weak)
		{
			await Assert.That(() => TestCredentials.Context(leaf, [ca, root])).Throws<NotSupportedException>().WithMessageContaining("Certificate 1 of the chain");
		}
		else
		{
			await Assert.That(TestCredentials.Context(leaf, [ca, root]).TargetCertificate.Subject).IsSequenceEqualTo(leaf.SubjectName.RawData);
		}
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("9846-4.5.1.2-9")]
	[MatrixDataSource]
	public async Task LeafOfItsIssuersNameWithoutSubjectKeyIdentifier_CountsWithItsSignature([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool includeRoot)
	{
		// An ECDSA leaf that an RSA root of the same name signs, with an authority key identifier that names the root's key and no subject key identifier, which RFC 5280, Section 4.2.1.2 only recommends in an end-entity certificate.
		// Without the root it is the last certificate of its chain, and its names alone do not tell that another key signed it.
		using RSA issuerKey = RSA.Create(2048);
		CertificateRequest rootRequest = new("CN=localhost", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		X509SubjectKeyIdentifierExtension issuerId = new(rootRequest.PublicKey, false);
		rootRequest.CertificateExtensions.Add(issuerId);
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddMinutes(-1), now.AddDays(1));
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest leafRequest = new(root.SubjectName, leafKey, HashAlgorithmName.SHA256);
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName("localhost");
		leafRequest.CertificateExtensions.Add(names.Build());
		leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
		leafRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(issuerId));
		using X509Certificate2 issued = leafRequest.Create(root.SubjectName, X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1), now.AddMinutes(-1), now.AddHours(1), [1]);
		using X509Certificate2 leaf = TestCertificateFactory.WithPrivateKey(issued, leafKey);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		clientOptions.AcceptedCertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256];
		clientOptions.CertificateValidator = TestValidators.Trusting(root, Cert);
		DtlsServerOptions serverOptions = new()
		{
			EnabledProtocols = protocol.Versions,
			ServerCertificateContexts = [TestCredentials.Context(leaf, includeRoot ? [root] : null), TestCredentials.Context(Cert)]
		};
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();

		// The leaf's public key cannot verify its signature, so its rsa_pkcs1_sha256 signature counts in chain selection.
		// The server sends its other chain, which is signed as the client lists (RFC 9846, Section 4.5.1.2 and RFC 5246, Section 7.4.2).
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
	}

	[Test]
	[Covers("9846-4.5.1.2-12")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SelfSignedLocalCertificateWithSha1_IsTaken(TestProtocol protocol)
	{
		using RSA key = RSA.Create(2048);
		CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		DateTimeOffset now = DateTimeOffset.UtcNow;
		TestCertificateFactory.SignatureGenerator sha1 = new(key, TestCertificateFactory.AlgorithmIdentifier("1.2.840.113549.1.1.5", nullParameters: true), data => key.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1));
		using X509Certificate2 signed = request.Create(request.SubjectName, sha1, now.AddMinutes(-1), now.AddDays(1), [1, 2, 3, 4]);
		using X509Certificate2 certificate = TestCertificateFactory.WithPrivateKey(signed, key);

		// Path validation does not check the signature of a self-signed certificate, which begins the path (RFC 9846, Section 4.3.3).
		ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] }).Dispose();
		await Assert.That(certificate.SignatureAlgorithm.Value).IsEqualTo("1.2.840.113549.1.1.5");
	}

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-2")]
	[RunsTls]
	[RunsDtls]
	public async Task NamesOfCas_DoNotTellThatThePeerHasTheLandmarkOfAnIntermediateCa()
	{
		using TestMerkleTreeAuthority authority = new();
		using EcdsaP256 intermediateKey = EcdsaP256.GenerateKey(), leafKey = EcdsaP256.GenerateKey();
		(_, Certificate intermediate, ulong landmark) = authority.Issue(TestCertificateFactory.CreateRoot(intermediateKey, SignatureAlgorithm.EcdsaSha256));
		Certificate leaf = TestCertificateFactory.CreateLeaf(intermediate, intermediateKey, SignatureAlgorithm.EcdsaSha256, leafKey);
		LocalIdentity identity = TlsCertificateContext.Create([leaf, intermediate], leafKey, trustAnchorId: authority.Authority.GetLandmarkId(1, landmark)).Identity;

		CertificateRank rank = identity.Rank(new CertificateCriteria(Versions.V13, [TlsSignatureScheme.EcdsaSecp256r1Sha256], [intermediate.Issuer, leaf.Issuer], TrustAnchorIds: null, Time: default), asked: false);

		// Section 8.2 of the draft: a peer that trusts the Merkle Tree CA "may not have sufficiently up-to-date trusted subtrees", nor may one that names the CA below it.
		await Assert.That(rank.Signal).IsEqualTo(IssuerSignal.None);
	}

	/// <summary>Peers of <paramref name="protocol" />: a server with <paramref name="serverCertificate" />, and a client with <paramref name="clientCertificate" />, which the server requires then.</summary>
	private ProtocolPeers Peers(TestProtocol protocol, X509Certificate2 serverCertificate, X509Certificate2? clientCertificate)
	{
		DtlsClientOptions clientOptions = clientCertificate is null ? ClientOptions(protocol) : ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.CertificateValidator = Trusting(serverCertificate.IssuerName.RawData.AsSpan().SequenceEqual(_root.SubjectName.RawData) ? _root : serverCertificate);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(serverCertificate)], EnabledProtocols = protocol.Versions };
		if (clientCertificate is not null)
		{
			serverOptions.ClientCertificateRequired = true;
			serverOptions.CertificateValidator = Trusting(_root);
		}

		return new ProtocolPeers(protocol, clientOptions, serverOptions);
	}

	/// <summary>A localhost certificate with its new ECDSA P-256 key, which the root signs with rsa_pkcs1_sha256, or <paramref name="generator" /> in the name of <paramref name="issuer" />.</summary>
	private X509Certificate2 IssueWithPrivateKey(X509SignatureGenerator? generator = null, X500DistinguishedName? issuer = null)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(_root) ?? throw new InvalidOperationException("No RSA key.");
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(key), issuer ?? _root.SubjectName, generator ?? X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1));
		return TestCertificateFactory.WithPrivateKey(issued, key);
	}

	/// <summary>A CA certificate that signs itself with ecdsa_sha1, which the peers of these tests do not list.</summary>
	private static X509Certificate2 CreateSha1Root(ECDsa key)
	{
		TestCertificateFactory.SignatureGenerator sha1 = new(key, TestCertificateFactory.AlgorithmIdentifier("1.2.840.10045.4.1", nullParameters: false), data => key.SignData(data, HashAlgorithmName.SHA1, DSASignatureFormat.Rfc3279DerSequence));
		X500DistinguishedName name = new(TestCertificateFactory.UniqueCaName("CN=Test SHA-1 Root"));
		return TestCertificateFactory.Create(name.Name, new PublicKey(key), name, sha1);
	}

	private static async Task AssertChainAsync(List<byte[]> chain, X509Certificate2 leaf, X509Certificate2 root)
	{
		await Assert.That(chain).Count().IsEqualTo(2);
		await Assert.That(leaf.RawDataMemory).IsSequenceEqualTo(chain[0]);
		await Assert.That(root.RawDataMemory).IsSequenceEqualTo(chain[1]);
	}

	/// <summary>
	/// Makes a client list <paramref name="signatureAlgorithms" /> in signature_algorithms, unless null, and <paramref name="certificateSignatures" /> in signature_algorithms_cert, which an empty list leaves out.
	/// </summary>
	private static void ListSchemes(TlsEngineBase client, ushort[]? signatureAlgorithms, ushort[] certificateSignatures)
	{
		client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ClientHello)
			{
				return body;
			}

			ClientHello hello = ClientHello.Parse(body, client is TlsEngine);
			if (signatureAlgorithms is not null)
			{
				int index = hello.Extensions.FindIndex(static extension => extension.Type is (ushort)ExtensionType.SignatureAlgorithms);
				hello.Extensions[index] = new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List(signatureAlgorithms));
			}

			int certificateIndex = hello.Extensions.FindIndex(static extension => extension.Type is (ushort)ExtensionType.SignatureAlgorithmsCert);
			if (certificateSignatures.Length is 0)
			{
				hello.Extensions.RemoveAt(certificateIndex);
			}
			else
			{
				hello.Extensions[certificateIndex] = new Extension(ExtensionType.SignatureAlgorithmsCert, ExtensionCodec.WriteUInt16List(certificateSignatures));
			}

			return hello.Encode();
		};
	}
}
