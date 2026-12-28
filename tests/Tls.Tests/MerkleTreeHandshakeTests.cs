using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.Signatures.EdDsa;
using CryptoBase.X509;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// Handshakes with certificates of a Merkle Tree CA, which trust_anchors chooses and a TrustAnchorCertificateValidator verifies (draft-ietf-plants-merkle-tree-certs-09, Section 8), over TLS and DTLS.
/// </summary>
public class MerkleTreeHandshakeTests : ProtocolTestBase
{
	private readonly TestMerkleTreeAuthority _authority = new();

	/// <summary>Trusts the Merkle Tree CA alone, without a landmark of it until <see cref="LearnLandmarks" />.</summary>
	private readonly TrustAnchorCertificateValidator _validator;

	// Three certificates for the key of Cert: relative to _landmark, standalone, and Cert itself, which the validator does not trust.
	private readonly TlsCertificateContext _landmarkRelative;
	private readonly TlsCertificateContext _standalone;
	private readonly TlsCertificateContext _ordinary;
	private readonly ulong _landmark;

	public MerkleTreeHandshakeTests()
	{
		_validator = TestValidators.TrustAnchor(_authority.Authority);
		_ordinary = TestCredentials.Context(Cert);
		Certificate template = _ordinary.TargetCertificate;
		// The log has a landmark after each entry, so one entry before that of the certificates and one after it make _landmark the second of three.
		_ = _authority.Issue(template);
		(Certificate standalone, Certificate landmarkRelative, _landmark) = _authority.Issue(template);
		_ = _authority.Issue(template);
		ISignatureKey key = TestCredentials.PrivateKey(Cert);
		_standalone = TlsCertificateContext.Create([standalone], key);
		_landmarkRelative = TlsCertificateContext.Create([landmarkRelative], key, trustAnchorId: _authority.Authority.GetLandmarkId(logNumber: 1, _landmark));
	}

	[After(Test)]
	public void DisposeAuthority()
	{
		_validator.Dispose();
		_authority.Dispose();
	}

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-6")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-1")]
	[MatrixDataSource]
	public async Task Server_SendsTheStandaloneCertificate_ToAClientOfTheMerkleTreeCaAlone_OnlyWhenItAsks([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool asks)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = _validator;
		clientOptions.RequestValidatorTrustAnchorIds = asks;
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [_standalone, _ordinary] });

		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers, peers.Client);

		// Without trust_anchors nothing tells the server that the client takes a proof, so the ordinary certificate goes, although it is the second.
		await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo((asks ? _standalone : _ordinary).TargetCertificate.Thumbprint);
		await Assert.That(refusal).IsEqualTo(asks ? null : TlsAlertDescription.UnknownCa);
	}

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-6.4-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-7.4-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-7.4-9")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-2")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-3")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2.1-4")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2.1-C1")]
	[MatrixDataSource]
	public async Task Server_SendsTheLandmarkRelativeCertificate_OnceTheClientKnowsItsLandmark([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(1UL, 2UL, 3UL)] ulong known)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = _validator;
		clientOptions.RequestValidatorTrustAnchorIds = true;
		// Otherwise the second connection resumes the session of the first, without a certificate.
		clientOptions.AllowResumption = false;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [_landmarkRelative, _standalone, _ordinary] });

		using ProtocolPeers before = endpoints.Connect();
		LearnLandmarks(known);
		using ProtocolPeers after = endpoints.Connect();

		// A client that does not know the landmark refuses its certificate, and one that knows a later one takes it too.
		await Assert.That(before.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_standalone.TargetCertificate.Thumbprint);
		await Assert.That(after.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo((known < _landmark ? _standalone : _landmarkRelative).TargetCertificate.Thumbprint);
	}

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-1")]
	[MatrixDataSource]
	public async Task Client_AnswersWithTheCertificateThatTheValidatorOfTheServerTakes([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool knowsTheLandmark, [Matrix] bool afterTheHandshake)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [_landmarkRelative, _standalone, _ordinary];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequired = !afterTheHandshake;
		serverOptions.CertificateValidator = _validator;
		serverOptions.RequestValidatorTrustAnchorIds = true;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		if (afterTheHandshake)
		{
			peers.Handshake();
		}

		if (knowsTheLandmark)
		{
			// Right ahead of the request, which asks by what the validator knows then.
			LearnLandmarks(_landmark);
		}

		if (afterTheHandshake)
		{
			peers.Server.RequestClientCertificate();
			peers.DeliverPending();
		}
		else
		{
			peers.Handshake();
		}

		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo((knowsTheLandmark ? _landmarkRelative : _standalone).TargetCertificate.Thumbprint);
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("5246-7.4.6-10")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C2")]
	[MatrixDataSource]
	public async Task PeerOf12_GetsTheOrdinaryCertificateAlone([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool ofTheClient, [Matrix] bool withOrdinary)
	{
		// The side with the certificates enables both versions, and the first two are for 1.3 alone.
		List<TlsCertificateContext> contexts = withOrdinary ? [_landmarkRelative, _standalone, _ordinary] : [_landmarkRelative, _standalone];
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		DtlsServerOptions serverOptions = ServerOptions();
		if (ofTheClient)
		{
			clientOptions.ClientCertificateContexts = contexts;
			serverOptions.EnabledProtocols = DtlsProtocols.Dtls12;
			serverOptions.ClientCertificateRequired = true;
			serverOptions.CertificateValidator = FixtureTrust;
			serverOptions.RequestedTrustAnchorIds = [_authority.Authority.Id];
		}
		else
		{
			serverOptions.ServerCertificateContexts = contexts;
			clientOptions.EnabledProtocols = DtlsProtocols.Dtls12;
			clientOptions.RequestedTrustAnchorIds = [_authority.Authority.Id];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers, peers.Server);

		// No hash and signature pair names a proof (RFC 5246, Sections 7.4.2 and 7.4.4), and 1.2 has no trust_anchors to ask for one with.
		// So a server without another certificate fails the handshake, as does one that requires a certificate of a client without another.
		await Assert.That(refusal).IsEqualTo(withOrdinary ? null : TlsAlertDescription.HandshakeFailure);
		await Assert.That((ofTheClient ? peers.Server : peers.Client).GetRemoteCertificate()?.Thumbprint).IsEqualTo(withOrdinary ? _ordinary.TargetCertificate.Thumbprint : null);
	}

	[Test]
	[Covers("9846-4.5.2-4")]
	[Covers("9846-4.5.2-5")]
	[Covers("9846-4.5.2-6")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8-C1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LeafKeySignsTheHandshake_WithItsOwnScheme_WhichIsAllThatThePeerLists(TestProtocol protocol)
	{
		// The CA signs with ECDSA on P-256 and SHA-256, so neither scheme below is that of the proof.
		using EcdsaP384 serverKey = EcdsaP384.GenerateKey();
		using Ed25519 clientKey = Ed25519.GenerateKey();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [IssueStandalone(clientKey, SignatureAlgorithm.Ed25519)];
		clientOptions.CertificateValidator = _validator;
		clientOptions.RequestValidatorTrustAnchorIds = true;
		clientOptions.AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384];
		DtlsServerOptions serverOptions = new()
		{
			ServerCertificateContexts = [IssueStandalone(serverKey, SignatureAlgorithm.EcdsaSha384)],
			ClientCertificateRequired = true,
			CertificateValidator = _validator,
			RequestValidatorTrustAnchorIds = true,
			AcceptedSignatureAlgorithms = [TlsSignatureScheme.Ed25519]
		};
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		peers.Handshake();

		await Assert.That(peers.Client.RemoteSignatureScheme).IsEqualTo(TlsSignatureScheme.EcdsaSecp384r1Sha384);
		await Assert.That(peers.Server.RemoteSignatureScheme).IsEqualTo(TlsSignatureScheme.Ed25519);
		// Neither side adds to its list for the proof, which has no code point.
		await Assert.That(peers.Server.PeerAdvertisedSignatureAlgorithms ?? []).IsSequenceEqualTo(clientOptions.AcceptedSignatureAlgorithms);
		await Assert.That(peers.Client.PeerAdvertisedSignatureAlgorithms ?? []).IsSequenceEqualTo(serverOptions.AcceptedSignatureAlgorithms);
	}

	/// <summary>A standalone certificate of the Merkle Tree CA for <paramref name="key" />, whose template signs itself with <paramref name="algorithm" />.</summary>
	private TlsCertificateContext IssueStandalone(ISignatureKey key, SignatureAlgorithm algorithm)
	{
		return TlsCertificateContext.Create([_authority.Issue(TestCertificateFactory.CreateSelfSigned(key, algorithm)).Standalone], key);
	}

	/// <summary>Has the validator learn the landmarks up to <paramref name="last" />.</summary>
	private void LearnLandmarks(ulong last)
	{
		if (!_validator.TryUpdateLandmarks(_authority.CreateUpdate(last), DateTimeOffset.UtcNow, out string? problem))
		{
			throw new InvalidOperationException(problem);
		}
	}
}
