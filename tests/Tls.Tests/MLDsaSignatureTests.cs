using CryptoBase.Abstractions.Signatures;
using CryptoBase.Kems.MLKem;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// ML-DSA keys, which sign 1.3 handshakes with the scheme of their own parameter set (draft-ietf-tls-mldsa-06, Section 3) and take no part in 1.2, over TLS and DTLS.
/// </summary>
public class MLDsaSignatureTests : ProtocolTestBase
{
	private const string MLDsa44Oid = "2.16.840.1.101.3.4.3.17";
	private const string MLDsa65Oid = "2.16.840.1.101.3.4.3.18";
	private const string MLDsa87Oid = "2.16.840.1.101.3.4.3.19";
	private const string HashMLDsa65WithSha512Oid = "2.16.840.1.101.3.4.3.33";
	private const string Sha512Oid = "2.16.840.1.101.3.4.2.3";

	private static readonly byte[] Content = "content"u8.ToArray();

	[Test]
	[Covers("9846-4.7.2-1")]
	[Covers("9846-4.7.2-3")]
	[Covers("draft-ietf-tls-mldsa-06-3-C1")]
	[Covers("draft-ietf-tls-mldsa-06-3.2-1")]
	[Covers("draft-ietf-tls-mldsa-06-3.2-3")]
	[MatrixDataSource]
	public async Task Client_AuthenticatesAfterTheHandshake([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(SignatureAlgorithm.MLDsa44, SignatureAlgorithm.MLDsa65, SignatureAlgorithm.MLDsa87)] SignatureAlgorithm algorithm)
	{
		using ISignatureKey clientKey = GenerateKey(algorithm);
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(clientKey, algorithm);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [TlsCertificateContext.Create([certificate], clientKey)];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CertificateValidator = TestValidators.TrustAnchor(certificate);
		using ProtocolPeers peers = Peers(protocol, clientOptions, serverOptions);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Client);
		peers.Handshake();
		peers.Server.RequestClientCertificate();

		peers.DeliverPending();

		await Assert.That(schemes).IsSequenceEqualTo([SchemeOf(algorithm)]);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(certificate.Thumbprint);
	}

	[Test]
	[Covers("9846-4.5.1.2-2")]
	[Covers("9846-4.5.2-4")]
	[Covers("draft-ietf-tls-mldsa-06-3.2-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientThatListsOtherParameterSetsAlone_IsRefused(TestProtocol protocol)
	{
		using ISignatureKey key = MLDsa65.GenerateKey();
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65);
		DtlsClientOptions clientOptions = ClientOptionsTrusting(protocol, certificate);
		clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.MLDsa44, TlsSignatureScheme.MLDsa87, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		using ProtocolPeers peers = Peers(protocol, clientOptions, ServerOptionsWith(TlsCertificateContext.Create([certificate], key)));

		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("9846-4.5.2-4")]
	[MatrixDataSource]
	public async Task ServerThatSignsWithAParameterSetTheClientLeavesOut_IsRefused([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool listed)
	{
		using ISignatureKey key = MLDsa65.GenerateKey();
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65);
		DtlsClientOptions clientOptions = ClientOptionsTrusting(protocol, certificate);
		clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.MLDsa44, listed ? TlsSignatureScheme.MLDsa65 : TlsSignatureScheme.MLDsa87];
		using ProtocolPeers peers = Peers(protocol, clientOptions, ServerOptionsWith(TlsCertificateContext.Create([certificate], key)));
		// The ClientHello on the wire lists ml_dsa_65 either way, so the server signs with it as one that ignores the client's list would.
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(static extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.SignatureAlgorithms, ExtensionCodec.WriteUInt16List([0x0905]))), protocol.IsStream);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		// The client trusts the certificate, and the signature is valid and of the key's own scheme, so nothing but the client's list refuses it.
		await Assert.That(alert).IsEqualTo(listed ? null : TlsAlertDescription.IllegalParameter);
		await Assert.That(peers.Client.RemoteSignatureScheme).IsEqualTo(listed ? TlsSignatureScheme.MLDsa65 : null);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Arguments(SignatureAlgorithm.MLDsa65)]
	[Arguments(SignatureAlgorithm.MLDsa87)]
	public async Task CertificateWithThePrivateKeyOfAnother_IsRefused(SignatureAlgorithm other)
	{
		using ISignatureKey key = MLDsa65.GenerateKey();
		using ISignatureKey otherKey = GenerateKey(other);
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65);

		await Assert.That(() => TlsCertificateContext.Create([certificate], otherKey)).Throws<ArgumentException>().WithParameterName("privateKey");
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("9846-4.5.2-8")]
	[Covers("9846-4.5.2-9")]
	[Covers("draft-ietf-tls-mldsa-06-3.2-1")]
	[Arguments(SignatureAlgorithm.MLDsa44)]
	[Arguments(SignatureAlgorithm.MLDsa65)]
	[Arguments(SignatureAlgorithm.MLDsa87)]
	public async Task InvalidSignature_IsRefusedWithDecryptError(SignatureAlgorithm algorithm)
	{
		using ISignatureKey signer = GenerateKey(algorithm);
		using CertificateKey peer = PeerKey(signer);
		byte[] signature = new byte[signer.GetMaxSignatureLength(algorithm)];
		signer.Sign(algorithm, Content, signature);
		byte[] tampered = [.. signature];
		tampered[0] ^= 1;
		(string Name, byte[] Variant)[] invalid = [("empty", []), ("tampered", tampered), ("short", signature[..^1]), ("long", [.. signature, 0])];

		await Assert.That(Refusal(peer, SchemeOf(algorithm), signature)).IsNull();
		foreach ((string name, byte[] variant) in invalid)
		{
			await Assert.That(Refusal(peer, SchemeOf(algorithm), variant)).IsEqualTo(TlsAlertDescription.DecryptError).Because(name);
		}
	}

	[Test]
	[Covers("draft-ietf-tls-mldsa-06-3-C2")]
	[Covers("draft-ietf-tls-mldsa-06-3.2-1")]
	[Covers("draft-ietf-tls-mldsa-06-3.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Server_SignsTheCertificateVerifyInputWithAnEmptyMLDsaContext(TestProtocol protocol)
	{
		using MLDsa65 key = MLDsa65.GenerateKey();
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65);
		using ProtocolPeers peers = Peers(protocol, ClientOptionsTrusting(protocol, certificate), ServerOptionsWith(TlsCertificateContext.Create([certificate], key)));
		bool verified = false;
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.CertificateVerify)
			{
				// Build the input independently of CertificateVerifyContent13 so an error shared by both peers cannot pass.
				HandshakeContext context = ConformanceHandshake.HandshakeContextOf(peers.Server);
				byte[] hash = context.Transcript.Hash(context.Schedule.Hash, Versions.V13);
				byte[] content = [.. Enumerable.Repeat((byte)0x20, 64), .. "TLS 1.3, server CertificateVerify"u8, 0, .. hash];
				verified = key.Verify(content, SignedData.Parse(body).Signature, []);
			}

			return body;
		};

		peers.Handshake();

		await Assert.That(verified).IsTrue();
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("draft-ietf-tls-mldsa-06-3-C2")]
	[Covers("draft-ietf-tls-mldsa-06-3.2-2")]
	public async Task SignatureWithAContextOrOfAHash_IsNoSignatureOfTheScheme()
	{
		using MLDsa65 signer = MLDsa65.GenerateKey();
		using CertificateKey peer = PeerKey(signer);
		byte[] signature = new byte[signer.GetMaxSignatureLength(SignatureAlgorithm.MLDsa65)];

		signer.Sign(Content, signature, []);
		await Assert.That(Refusal(peer, 0x0905, signature)).IsNull();
		signer.Sign(Content, signature, "TLS"u8);
		await Assert.That(Refusal(peer, 0x0905, signature)).IsEqualTo(TlsAlertDescription.DecryptError);
		signer.SignPreHash(SHA512.HashData(Content), signature, Sha512Oid, []);
		await Assert.That(Refusal(peer, 0x0905, signature)).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("8422-2.1-1")]
	[Covers("9846-4.3.3-1")]
	[Covers("9846-4.5.2-6")]
	[Covers("draft-ietf-tls-mldsa-06-3-C1")]
	[Covers("draft-ietf-tls-mldsa-06-3.2-3")]
	[Arguments(SignatureAlgorithm.MLDsa44)]
	[Arguments(SignatureAlgorithm.MLDsa65)]
	[Arguments(SignatureAlgorithm.MLDsa87)]
	public async Task Key_TakesTheSchemeOfItsParameterSetAloneAndOnlyIn13(SignatureAlgorithm algorithm)
	{
		using ISignatureKey signer = GenerateKey(algorithm);
		using CertificateKey peer = PeerKey(signer);
		byte[] signature = new byte[signer.GetMaxSignatureLength(algorithm)];
		signer.Sign(algorithm, Content, signature);

		foreach (TlsSignatureScheme scheme in Enum.GetValues<TlsSignatureScheme>())
		{
			// The signature is good, so only the name and the version are wrong.
			TlsAlertDescription? expected = (ushort)scheme == SchemeOf(algorithm) ? null : TlsAlertDescription.IllegalParameter;
			await Assert.That(Refusal(peer, (ushort)scheme, signature)).IsEqualTo(expected).Because(scheme.ToString());
			await Assert.That(Refusal(peer, (ushort)scheme, signature, Versions.V12)).IsEqualTo(TlsAlertDescription.IllegalParameter).Because(scheme.ToString());
		}

		// No suite of 1.2 authenticates with the key: ECDHE_ECDSA takes ECDSA and EdDSA keys (RFC 8422, Section 2.1), not every key that is not RSA.
		await Assert.That(peer.KeyExchange12).IsNull();
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("9881-2-1")]
	[Covers("9881-4-C1")]
	[Covers("9881-8.3-2")]
	[Arguments("the key of another parameter set", TlsAlertDescription.BadCertificate)]
	[Arguments("a key one byte short", TlsAlertDescription.BadCertificate)]
	[Arguments("NULL parameters", TlsAlertDescription.UnsupportedCertificate)]
	[Arguments("HashML-DSA", TlsAlertDescription.UnsupportedCertificate)]
	[Arguments("ML-KEM", TlsAlertDescription.UnsupportedCertificate)]
	public async Task CertificateKeyThatIsNoMLDsaKey_IsRefused(string change, TlsAlertDescription expected)
	{
		using MLDsa44 key44 = MLDsa44.GenerateKey();
		using MLDsa65 key65 = MLDsa65.GenerateKey();
		using MLKem768 kem = MLKem768.GenerateKey();
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		SubjectPublicKeyInfo publicKey44 = TestCredentials.PublicKey(key44);
		SubjectPublicKeyInfo publicKey65 = TestCredentials.PublicKey(key65);
		byte[] raw44 = publicKey44.PublicKey.ToArray();
		byte[] raw65 = publicKey65.PublicKey.ToArray();
		byte[] subjectPublicKeyInfo = change switch
		{
			"the key of another parameter set" => EncodePublicKey(MLDsa65Oid, nullParameters: false, raw44),
			"a key one byte short" => EncodePublicKey(MLDsa65Oid, nullParameters: false, raw65[..^1]),
			// RFC 9881, Section 2: "The contents of the parameters component for each algorithm MUST be absent".
			"NULL parameters" => EncodePublicKey(MLDsa65Oid, nullParameters: true, raw65),
			"HashML-DSA" => EncodePublicKey(HashMLDsa65WithSha512Oid, nullParameters: false, raw65),
			_ => TestCredentials.PublicKey(kem).Encoded.ToArray()
		};
		using X509Certificate2 certificate = TestCertificateFactory.CreateCertificate(subjectPublicKeyInfo, root);

		await Assert.That(Alert(() => HandshakeContext.LoadChain([certificate.RawData]).Key.Dispose())).IsEqualTo(expected);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("9881-2-1")]
	[Covers("9881-4-C1")]
	[Arguments(SignatureAlgorithm.MLDsa44, MLDsa44Oid, 1312)]
	[Arguments(SignatureAlgorithm.MLDsa65, MLDsa65Oid, 1952)]
	[Arguments(SignatureAlgorithm.MLDsa87, MLDsa87Oid, 2592)]
	public async Task PublicKey_UsesTheRawBytesOfItsParameterSet(SignatureAlgorithm algorithm, string oid, int length)
	{
		using ISignatureKey key = GenerateKey(algorithm);
		SubjectPublicKeyInfo spki = TestCredentials.PublicKey(key);
		byte[] raw = spki.PublicKey.ToArray();
		await Assert.That(raw.Length).IsEqualTo(length);
		await Assert.That(EncodePublicKey(oid, nullParameters: false, raw)).IsSequenceEqualTo(spki.Encoded.ToArray());

		using CertificateKey? peer = CertificateKey.FromSubjectPublicKeyInfo(spki);
		await Assert.That(peer is not null && peer.Supports(algorithm)).IsTrue();
		if (algorithm is SignatureAlgorithm.MLDsa87)
		{
			// Erratum 8699 corrects the 2602 of RFC 9881, Appendix A to the 2592 of Section 4.
			Array.Resize(ref raw, 2602);
			SubjectPublicKeyInfo padded = SubjectPublicKeyInfo.Decode(EncodePublicKey(oid, nullParameters: false, raw));
			await Assert.That(() => CertificateKey.FromSubjectPublicKeyInfo(padded)?.Dispose()).Throws<CryptographicException>();
		}
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("9881-2-1")]
	[Covers("9881-3-1")]
	[Covers("9881-3-2")]
	[Covers("9881-3-C1")]
	[Covers("9881-8.3-1")]
	[Arguments(MLDsa65Oid, false, false, true)]
	[Arguments(MLDsa65Oid, false, true, false)]
	[Arguments(MLDsa65Oid, true, false, null)]
	[Arguments(HashMLDsa65WithSha512Oid, false, false, null)]
	public async Task CertificateSignature_TakesOnlyTheOidAndAnEmptyContext(string oid, bool nullParameters, bool withContext, bool? verifies)
	{
		using MLDsa65 ca = MLDsa65.GenerateKey();
		using ECDsa leaf = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		SubjectPublicKeyInfo issuer = TestCredentials.PublicKey(ca);
		// Sign the actual TBSCertificate even with an unsupported identifier, so only the identifier or the context can rule out verification.
		TestCertificateFactory.SignatureGenerator generator = new(leaf, TestCertificateFactory.AlgorithmIdentifier(oid, nullParameters), data =>
		{
			byte[] signature = new byte[ca.GetMaxSignatureLength(SignatureAlgorithm.MLDsa65)];
			ca.Sign(data, signature, withContext ? "TLS"u8 : []);
			return signature;
		});
		using X509Certificate2 certificate = TestCertificateFactory.Create("CN=localhost", new PublicKey(leaf), new X500DistinguishedName("CN=Issuer"), generator);
		Certificate decoded = TestCredentials.Decode(certificate);

		TlsSignatureScheme[] schemes = verifies.HasValue ? [TlsSignatureScheme.MLDsa65] : [];
		await Assert.That(CertificateSignatures.GetSchemes(decoded, issuer, Versions.V13)).IsSequenceEqualTo(schemes);
		await Assert.That(CertificateSignatures.Verifies(decoded, issuer)).IsEqualTo(verifies);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("9881-5-1")]
	[Covers("9881-5-2")]
	[Arguments(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true)]
	[Arguments(X509KeyUsageFlags.KeyAgreement, false)]
	[Arguments(X509KeyUsageFlags.NonRepudiation, false)]
	[Arguments(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false)]
	[Arguments(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.DataEncipherment, false)]
	[Arguments(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement, false)]
	[Arguments(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.EncipherOnly, false)]
	[Arguments(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.DecipherOnly, false)]
	public async Task LeafKeyUsage_AllowsHandshakeSignaturesButNoKeyEstablishmentOrEncryption(X509KeyUsageFlags usages, bool accepted)
	{
		using MLDsa65 key = MLDsa65.GenerateKey();
		Certificate leaf = TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65, usages);

		using CertificateKey? peer = CertificateKey.FromPeerCertificate(leaf);
		await Assert.That(peer is not null).IsEqualTo(accepted);
		if (accepted)
		{
			_ = TlsCertificateContext.Create([leaf], key);
		}
		else
		{
			await Assert.That(() => TlsCertificateContext.Create([leaf], key)).Throws<NotSupportedException>();
		}
	}

	[Test]
	[Covers("5246-7.4.2-8")]
	[MatrixDataSource]
	public async Task Server_TakesItsMLDsaCertificateIn13Alone([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool withEcdsa)
	{
		// The client offers both versions, and so lists ML-DSA, and the server takes one.
		using ISignatureKey key = MLDsa65.GenerateKey();
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65);
		TestProtocol both = protocol.WithVersions(DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13);
		DtlsClientOptions clientOptions = ClientOptions(both);
		clientOptions.CertificateValidator = TestValidators.TrustAnchor(certificate, TestCredentials.Decode(Cert));
		DtlsServerOptions serverOptions = ServerOptionsWith(TlsCertificateContext.Create([certificate], key), withEcdsa ? TestCredentials.Context(Cert) : null);
		serverOptions.EnabledProtocols = protocol.Versions;
		using ProtocolPeers peers = Peers(both, clientOptions, serverOptions);
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);

		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers.Handshake);

		bool version12 = protocol.Versions is DtlsProtocols.Dtls12;
		bool refused = version12 && !withEcdsa;
		ushort[] expected = !version12 ? [0x0905] : withEcdsa ? [0x0403] : [];
		await Assert.That(refusal).IsEqualTo(refused ? TlsAlertDescription.HandshakeFailure : null);
		await Assert.That(peers.Server.Core.Failure?.Message.Contains("Every certificate of the server for this client signs (D)TLS 1.3 handshakes alone") ?? false).IsEqualTo(refused);
		await Assert.That(schemes).IsSequenceEqualTo(expected);
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Server_SendsAnEcdsaCertificateOfAnMLDsaCaIn13Alone(TestProtocol protocol)
	{
		// The client offers both versions, and so lists ML-DSA for certificates too, which names no signature of 1.2.
		// A server that takes 1.2 as well keeps the chain for 1.3.
		using ISignatureKey caKey = MLDsa65.GenerateKey();
		using ISignatureKey key = EcdsaP256.GenerateKey();
		Certificate root = TestCertificateFactory.CreateRoot(caKey, SignatureAlgorithm.MLDsa65);
		Certificate leaf = TestCertificateFactory.CreateLeaf(root, caKey, SignatureAlgorithm.MLDsa65, key);
		TestProtocol both = protocol.WithVersions(DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13);
		DtlsServerOptions serverOptions = ServerOptionsWith(TlsCertificateContext.Create([leaf], key));
		serverOptions.EnabledProtocols = protocol.Versions;
		using ProtocolPeers peers = Peers(both, ClientOptionsTrusting(both, root), serverOptions);

		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers.Handshake);

		await Assert.That(refusal).IsEqualTo(protocol.Versions is DtlsProtocols.Dtls12 ? TlsAlertDescription.HandshakeFailure : null);
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("9846-4.5.1.2-9")]
	[Covers("draft-ietf-tls-mldsa-06-3.1-C1")]
	[MatrixDataSource]
	public async Task Server_PrefersAChainOfAnMLDsaCaOnlyIn13AndWhenTheClientListsItsScheme([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool listed)
	{
		// The client offers both versions, so its list of 1.3 schemes reaches a server that takes 1.2 as well.
		using ISignatureKey mlDsaKey = MLDsa65.GenerateKey();
		using ISignatureKey ecdsaKey = EcdsaP256.GenerateKey();
		using ISignatureKey key = EcdsaP256.GenerateKey();
		Certificate mlDsaRoot = TestCertificateFactory.CreateRoot(mlDsaKey, SignatureAlgorithm.MLDsa65);
		Certificate ecdsaRoot = TestCertificateFactory.CreateRoot(ecdsaKey, SignatureAlgorithm.EcdsaSha256);
		Certificate first = TestCertificateFactory.CreateLeaf(mlDsaRoot, mlDsaKey, SignatureAlgorithm.MLDsa65, key);
		Certificate second = TestCertificateFactory.CreateLeaf(ecdsaRoot, ecdsaKey, SignatureAlgorithm.EcdsaSha256, key);
		TestProtocol both = protocol.WithVersions(DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13);
		DtlsClientOptions clientOptions = ClientOptions(both);
		clientOptions.CertificateValidator = TestValidators.TrustAnchor(mlDsaRoot, ecdsaRoot);
		clientOptions.AcceptedCertificateSignatureAlgorithms = [listed ? TlsSignatureScheme.MLDsa65 : TlsSignatureScheme.MLDsa87, TlsSignatureScheme.EcdsaSecp256r1Sha256];
		DtlsServerOptions serverOptions = ServerOptionsWith(TlsCertificateContext.Create([first], key), TlsCertificateContext.Create([second], key));
		serverOptions.EnabledProtocols = protocol.Versions;
		using ProtocolPeers peers = Peers(both, clientOptions, serverOptions);

		peers.Handshake();

		Certificate expected = listed && protocol.Versions is DtlsProtocols.Dtls13 ? first : second;
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(expected.Thumbprint);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientOf12_LeavesAChainOfAnMLDsaCaToItsValidator(TestProtocol protocol)
	{
		// A peer that sends such a chain in 1.2 is not refused for its CA's algorithm, which the validator decides on.
		using ISignatureKey caKey = MLDsa65.GenerateKey();
		using ISignatureKey key = TestCredentials.PrivateKey(Cert);
		Certificate root = TestCertificateFactory.CreateRoot(caKey, SignatureAlgorithm.MLDsa65);
		Certificate leaf = TestCertificateFactory.CreateLeaf(root, caKey, SignatureAlgorithm.MLDsa65, key);
		using ProtocolPeers peers = Peers(protocol, ClientOptionsTrusting(protocol, root), ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? CertificateMessage.Encode12([leaf.Encoded.ToArray()]) : body;

		peers.Handshake();

		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
	}

	[Test]
	[Covers("5246-7.4.6-1")]
	[MatrixDataSource]
	public async Task ClientOf12_WhoseOnlyKeyIsMLDsa_SendsNoCertificate([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool listed)
	{
		using ISignatureKey clientKey = MLDsa65.GenerateKey();
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(clientKey, SignatureAlgorithm.MLDsa65);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [TlsCertificateContext.Create([certificate], clientKey)];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		serverOptions.CertificateValidator = TestValidators.TrustAnchor(certificate);
		using ProtocolPeers peers = Peers(protocol, clientOptions, serverOptions);
		if (listed)
		{
			// Not even a server that lists the scheme gets a signature in 1.2 with it.
			peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.CertificateRequest ? new CertificateRequestMessage { SignatureSchemes = [TlsSignatureScheme.MLDsa65, TlsSignatureScheme.EcdsaSecp256r1Sha256] }.Encode12() : body;
		}

		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();

		await Assert.That(CertificateMessage.Parse12(HandshakeEdits.Single(sent, HandshakeType.Certificate))).IsEmpty();
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
	}

	[Test]
	[Covers("8422-2.1-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerOf12_ThatSendsAnMLDsaCertificate_IsRefused(TestProtocol protocol)
	{
		using ISignatureKey key = MLDsa65.GenerateKey();
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls12;
		using ProtocolPeers peers = Peers(protocol, ClientOptionsTrusting(protocol, certificate), serverOptions);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? CertificateMessage.Encode12([certificate.Encoded.ToArray()]) : body;

		// RFC 8422, Section 2.1: an ECDHE_ECDSA certificate "MUST contain an ECDSA- or EdDSA-capable public key", though the client lists the ML-DSA schemes for 1.3.
		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("5246-7.4.8-2")]
	[Covers("5246-7.4.8-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientOf12_ThatSignsWithAnMLDsaKey_IsRefused(TestProtocol protocol)
	{
		using ISignatureKey key = MLDsa65.GenerateKey();
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65);
		using X509Certificate2 ecdsaCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(ecdsaCertificate)];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = TestValidators.TrustAnchor(certificate);
		using ProtocolPeers peers = Peers(protocol, clientOptions, serverOptions);
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type switch
		{
			HandshakeType.Certificate => CertificateMessage.Encode12([certificate.Encoded.ToArray()]),
			HandshakeType.CertificateVerify => new SignedData(0x0905, SignedData.Parse(body).Signature).Encode(),
			_ => body
		};

		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

#if NET11_0_OR_GREATER
	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PlatformKey_AuthenticatesTheServer(TestProtocol protocol)
	{
		if (!MLDsa.IsSupported)
		{
			Skip.Test("The platform has no ML-DSA.");
			return;
		}

		using PlatformMLDsaKey key = new(MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65));
		Certificate certificate = TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65);
		using ProtocolPeers peers = Peers(protocol, ClientOptionsTrusting(protocol, certificate), ServerOptionsWith(TlsCertificateContext.Create([certificate], key)));
		List<ushort> schemes = HandshakeEdits.RecordSchemes(peers.Server);

		peers.Handshake();

		await Assert.That(schemes).IsSequenceEqualTo([(ushort)0x0905]);
	}
#endif

	private static ISignatureKey GenerateKey(SignatureAlgorithm algorithm)
	{
		return algorithm switch
		{
			SignatureAlgorithm.MLDsa44 => MLDsa44.GenerateKey(),
			SignatureAlgorithm.MLDsa65 => MLDsa65.GenerateKey(),
			_ => MLDsa87.GenerateKey()
		};
	}

	/// <summary>The code point that IANA assigned to mldsa44, mldsa65 or mldsa87.</summary>
	private static ushort SchemeOf(SignatureAlgorithm algorithm)
	{
		return algorithm switch
		{
			SignatureAlgorithm.MLDsa44 => 0x0904,
			SignatureAlgorithm.MLDsa65 => 0x0905,
			_ => 0x0906
		};
	}

	/// <summary>Peers on a clock of their own, which a DTLS flight of many records waits for ACKs on.</summary>
	private static ProtocolPeers Peers(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions)
	{
		return new ProtocolPeers(protocol, clientOptions, serverOptions, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
	}

	private static DtlsClientOptions ClientOptionsTrusting(TestProtocol protocol, Certificate root)
	{
		return new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = TestValidators.TrustAnchor(root), EnabledProtocols = protocol.Versions };
	}

	private static DtlsServerOptions ServerOptionsWith(TlsCertificateContext first, TlsCertificateContext? second = null)
	{
		return new DtlsServerOptions { ServerCertificateContexts = second is null ? [first] : [first, second] };
	}

	private static CertificateKey PeerKey(ISignatureKey key)
	{
		return CertificateKey.FromSubjectPublicKeyInfo(TestCredentials.PublicKey(key)) ?? throw new InvalidOperationException("The key is not supported.");
	}

	/// <summary>The alert that refuses a signature of <see cref="Content" /> which names a scheme that the verifier listed, or null when it verifies.</summary>
	private static TlsAlertDescription? Refusal(CertificateKey key, ushort scheme, byte[] signature, Versions protocol = Versions.V13)
	{
		TlsSignatureScheme[] offered = [.. SignatureSchemes.Codes, .. SignatureSchemes.ShangMiCodes, .. SignatureSchemes.LegacyCodes];
		return Alert(() => HandshakeContext.VerifySignature(key, new SignedData(scheme, signature), Content, protocol, offered));
	}

	private static TlsAlertDescription? Alert(Action check)
	{
		try
		{
			check();
			return null;
		}
		catch (AlertException exception)
		{
			return exception.Alert;
		}
	}

	private static byte[] EncodePublicKey(string oid, bool nullParameters, byte[] key)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			writer.WriteEncodedValue(TestCertificateFactory.AlgorithmIdentifier(oid, nullParameters));
			writer.WriteBitString(key);
		}

		return writer.Encode();
	}
}
