using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

/// <summary>
/// The trust anchor of a local chain in trust_anchors: the ID that <see cref="TlsCertificateContext.Create" /> takes for the chain, the path that the chain must then be, and the requests that it matches (draft-ietf-tls-trust-anchor-ids-08, Sections 5.3 and 5.5; draft-ietf-plants-merkle-tree-certs-09, Section 8).
/// TLS and DTLS choose among chains alike.
/// </summary>
[RunsTls]
[RunsDtls]
public sealed class PathTrustAnchorTests : IDisposable
{
	/// <summary>The ID of the CA that ends the path of the ordinary chain.</summary>
	private static readonly TrustAnchorId AnchorId = TrustAnchorId.Parse("32473.7");

	private static readonly TrustAnchorIdPattern[] Groups = [TrustAnchorIdPattern.Parse("32473.8.{2-}")];

	private readonly TestMerkleTreeAuthority _authority = new("32473.100", 8);
	private readonly EcdsaP256 _key = EcdsaP256.GenerateKey();
	private readonly EcdsaP256 _anchorKey = EcdsaP256.GenerateKey();
	private readonly Certificate _anchor;

	/// <summary>A CA certificate that signs itself, and the leaf below it.</summary>
	private readonly Certificate _root;

	private readonly Certificate _leaf;

	/// <summary>What the anchor issues for the name and the key of <see cref="_root" />, so that the leaf and it are a path.</summary>
	private readonly Certificate _crossSigned;

	private readonly Certificate _selfSignedLeaf;

	/// <summary>The certificates of the second entry of log 8 of the Merkle Tree CA 32473.100, which landmark 2 is the first to hold.</summary>
	private readonly Certificate _standalone;

	private readonly Certificate _landmarkRelative;

	public PathTrustAnchorTests()
	{
		CertificateBuilder anchor = new(AnchorId.EncodeName());
		X509BasicConstraintsExtension constraints = new(true, false, 0, true);
		anchor.Extensions.Add(new CertificateExtension(CertificateExtension.BasicConstraints, constraints.Critical, constraints.RawData));
		DateTimeOffset now = DateTimeOffset.UtcNow;
		_anchor = anchor.CreateSelfSigned(_anchorKey, SignatureAlgorithm.EcdsaSha256, now.AddMinutes(-1), now.AddDays(1));

		using EcdsaP256 rootKey = EcdsaP256.GenerateKey();
		_root = TestCertificateFactory.CreateRoot(rootKey, SignatureAlgorithm.EcdsaSha256);
		_leaf = TestCertificateFactory.CreateLeaf(_root, rootKey, SignatureAlgorithm.EcdsaSha256, _key);
		_crossSigned = IssueByAnchor(_root.Subject, _root.PublicKeyInfo);
		_selfSignedLeaf = TestCertificateFactory.CreateSelfSigned(_key, SignatureAlgorithm.EcdsaSha256);
		_authority.Issue(_selfSignedLeaf);
		(_standalone, _landmarkRelative, _) = _authority.Issue(_selfSignedLeaf);
	}

	public void Dispose()
	{
		_authority.Dispose();
		_key.Dispose();
		_anchorKey.Dispose();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.2-1")]
	public async Task OrdinaryChain_HasTheIdThatItIsGiven_AndNoneByItself()
	{
		Certificate[] chain = [_leaf, _crossSigned];

		// The issuer of the last certificate has the ID for its name, but a server would tell the ID to clients that do not get the chain.
		await Assert.That(TrustAnchorId.TryDecodeName(_crossSigned.Issuer.Span, out TrustAnchorId? name)).IsTrue();
		await Assert.That(name).IsEqualTo(AnchorId);
		await Assert.That(TlsCertificateContext.Create(chain, _key).TrustAnchorId).IsNull();
		await Assert.That(TlsCertificateContext.Create(chain, _key, trustAnchorId: AnchorId).TrustAnchorId).IsEqualTo(AnchorId);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-2")]
	public async Task SelfSignedLeaf_MayBeItsOwnTrustAnchor()
	{
		await Assert.That(TlsCertificateContext.Create([_selfSignedLeaf], _key, trustAnchorId: AnchorId).TrustAnchorId).IsEqualTo(AnchorId);
	}

	/// <summary>What follows the leaf of a chain that is no path, though the names are in order.</summary>
	public enum Issuers
	{
		SelfSigned,

		/// <summary>The certificate that its CA signs itself, and the one of the same name and key that another CA issued.</summary>
		SelfSignedAndCrossSigned,

		/// <summary>A certificate without a signature (RFC 9925), whose issuer is not its subject.</summary>
		Unsigned,

		/// <summary>A certificate of the name of the CA for another key.</summary>
		OfAnotherKey
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-5")]
	[MatrixDataSource]
	public async Task ChainWithAnId_IsAPath_WithoutTheCertificateOfATrustAnchor([Matrix] Issuers issuers)
	{
		Certificate[] chain = issuers switch
		{
			Issuers.SelfSigned => [_leaf, _root],
			Issuers.SelfSignedAndCrossSigned => [_leaf, _root, _crossSigned],
			// id-alg-unsigned, whose signature value is empty (RFC 9925, Section 3.1).
			Issuers.Unsigned => [_leaf, WithSignature(_crossSigned, "1.3.6.1.5.5.7.6.36", [])],
			Issuers.OfAnotherKey => [_leaf, IssueByAnchor(_root.Subject, _anchor.PublicKeyInfo)]
		};

		await Assert.That(TlsCertificateContext.Create(chain, _key).TrustAnchorId).IsNull();
		await Assert.That(() => TlsCertificateContext.Create(chain, _key, trustAnchorId: AnchorId)).Throws<ArgumentException>().WithParameterName("chain");
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-3")]
	public async Task ChainWithAnId_MayHaveASignatureThatTheLibraryDoesNotVerify()
	{
		// The peer may verify the algorithm all the same.
		Certificate leaf = WithSignature(_leaf, "1.3.6.1.4.1.55555.1", [1]);

		await Assert.That(TlsCertificateContext.Create([leaf, _crossSigned], _key, trustAnchorId: AnchorId).TrustAnchorId).IsEqualTo(AnchorId);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-7.3-5")]
	public async Task MerkleTreeCertificate_EndsThePath()
	{
		// Its CA is the trust anchor, which another CA certifies here.
		Certificate[] chain = [_standalone, IssueByAnchor(_standalone.Issuer, _root.PublicKeyInfo)];

		await Assert.That(() => TlsCertificateContext.Create(chain, _key, trustAnchorId: AnchorId)).Throws<ArgumentException>().WithParameterName("chain");
	}

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-6.4.4-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-C1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-8-1")]
	// The signature of the CA makes a certificate standalone, whose ID is that of the CA.
	[Arguments(true, false, null, false)]
	[Arguments(true, false, "32473.100", false)]
	[Arguments(true, true, "32473.100", true)]
	// The ID of a landmark makes it landmark-relative, whoever signed it, and none goes out without a signal of the peer.
	[Arguments(true, false, "32473.100.1.8.2", true)]
	[Arguments(false, false, "32473.100.1.8.2", true)]
	[Arguments(false, false, "32473.100.1.8.36893488147419103232", true)]
	public async Task MerkleTreeCertificate_HasTheIdOfItsCa_OrOfALandmarkOfItsLog(bool cosigned, bool requireAcceptableIssuer, string? given, bool requiresAcceptableIssuer)
	{
		TlsCertificateContext context = TlsCertificateContext.Create([cosigned ? _standalone : _landmarkRelative], _key, requireAcceptableIssuer, ParseId(given));

		await Assert.That(context.TrustAnchorId?.ToString()).IsEqualTo(given ?? "32473.100");
		await Assert.That(context.RequiresAcceptableIssuer).IsEqualTo(requiresAcceptableIssuer);
	}

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-C1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.2-1")]
	// A server would name the CA to clients that do not get the certificate, which the caller has to want.
	[Arguments(true, true, null)]
	// Without the signature of the CA only a landmark vouches for it, and nothing in it tells which.
	[Arguments(false, false, null)]
	[Arguments(false, false, "32473.100")]
	// The IDs of a landmark of another log, of landmark 0, which has no entries, of a group and of another CA.
	[Arguments(false, false, "32473.100.1.9.2")]
	[Arguments(false, false, "32473.100.1.8.0")]
	[Arguments(false, false, "32473.100.2.8.2")]
	[Arguments(true, false, "32473.7")]
	public async Task MerkleTreeCertificate_RefusesAnyOtherId(bool cosigned, bool requireAcceptableIssuer, string? given)
	{
		ArgumentException? failure = await Assert.That(() => TlsCertificateContext.Create([cosigned ? _standalone : _landmarkRelative], _key, requireAcceptableIssuer, ParseId(given))).Throws<ArgumentException>();
		await Assert.That(failure?.ParamName).IsEqualTo("trustAnchorId");
		await Assert.That(failure?.Message.Contains("32473.", StringComparison.Ordinal)).IsFalse();
	}

	[Test]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-6.2-13")]
	[MatrixDataSource]
	public async Task MerkleTreeCertificate_WhoseProofDoesNotDecode_IsRefused([Matrix] bool cutShort, [Matrix(null, "32473.100.1.8.2")] string? given)
	{
		ReadOnlyMemory<byte> cosigner = _authority.Authority.Id.Encoded;
		byte[] proof = cutShort ? _standalone.Signature.ToArray()[..^1] : TestMerkleTreeAuthority.EncodeProof(1, (cosigner, [1]), (cosigner, [2]));
		Certificate certificate = TestMerkleTreeAuthority.Assemble(_standalone.TbsCertificate.Span, proof);

		await Assert.That(() => TlsCertificateContext.Create([certificate], _key, trustAnchorId: ParseId(given))).Throws<ArgumentException>().WithParameterName("chain");
	}

	[Test]
	public async Task MerkleTreeCertificate_WhoseIssuerNameIsNoId_IsRefused()
	{
		// id-rdna-trustAnchorID, 1.3.6.1.5.5.7.25.3, becomes the type of another attribute.
		byte[] tbsCertificate = _standalone.TbsCertificate.ToArray();
		ReadOnlySpan<byte> attributeType = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03];
		tbsCertificate[tbsCertificate.AsSpan().IndexOf(attributeType) + attributeType.Length - 1] = 0x7F;
		Certificate certificate = TestMerkleTreeAuthority.Assemble(tbsCertificate, _standalone.Signature.Span);

		await Assert.That(() => TlsCertificateContext.Create([certificate], _key)).Throws<ArgumentException>().WithParameterName("chain");
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3-1")]
	public async Task Groups_NeedTheIdOfTheTrustAnchorThatTheyHold()
	{
		await Assert.That(() => TlsCertificateContext.Create([_leaf], _key, trustAnchorGroups: Groups)).Throws<ArgumentException>().WithParameterName("trustAnchorGroups");
		await Assert.That(() => TlsCertificateContext.Create([_leaf], _key, trustAnchorId: AnchorId, trustAnchorGroups: [null!])).Throws<ArgumentException>().WithParameterName("trustAnchorGroups");
	}

	/// <summary>Chains whose trust anchor, but for that of the first, is in the groups 32473.8.{2-}.</summary>
	public enum LocalChain
	{
		WithoutId,

		/// <summary>A chain of the trust anchor 32473.7.</summary>
		Ordinary,

		/// <summary>A certificate of log 8 of the Merkle Tree CA 32473.100.</summary>
		Standalone,

		/// <summary>That certificate relative to landmark 2.</summary>
		LandmarkRelative
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3-C1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-2")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2.1-2")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2.1-3")]
	[Arguments(LocalChain.WithoutId, "", "32473.7 32473.8.2 32473.100")]
	[Arguments(LocalChain.Ordinary, "32473.7 32473.8.2 32473.8.3", "32473 32473.7.1 32473.8 32473.8.1 32473.8.2.0")]
	// The landmark groups of every log hold the CA.
	[Arguments(LocalChain.Standalone, "32473.8.2 32473.100 32473.100.2.8.0 32473.100.2.8.2 32473.100.2.9.50", "32473.100.1.8.2 32473.101 32473.101.2.8.2")]
	// A peer that knows landmark 3 knows landmark 2 as well, but only the group says so.
	[Arguments(LocalChain.LandmarkRelative, "32473.8.2 32473.100.1.8.2 32473.100.2.8.2 32473.100.2.8.3", "32473.100 32473.100.1.8.1 32473.100.1.8.3 32473.100.2.8.1 32473.100.2.9.3")]
	public async Task Chain_MatchesTheIdOfItsTrustAnchor_AndThoseOfTheGroupsThatHoldIt(LocalChain chain, string matching, string others)
	{
		TlsCertificateContext context = CreateContext(chain);

		IEnumerable<string> found = $"{matching} {others}".Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(id => context.MatchesTrustAnchorIds([TrustAnchorId.Parse(id)]));

		await Assert.That(found).IsSequenceEqualTo(matching.Split(' ', StringSplitOptions.RemoveEmptyEntries));
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-1")]
	public async Task Request_MatchesByAnyOfItsIds_AndWithoutOneNoChain()
	{
		TlsCertificateContext context = CreateContext(LocalChain.Ordinary);

		await Assert.That(context.MatchesTrustAnchorIds([TrustAnchorId.Parse("32473.9"), AnchorId])).IsTrue();
		await Assert.That(context.MatchesTrustAnchorIds([])).IsFalse();
		await Assert.That(context.MatchesTrustAnchorIds(null)).IsFalse();
	}

	private TlsCertificateContext CreateContext(LocalChain chain)
	{
		return chain switch
		{
			LocalChain.WithoutId => TlsCertificateContext.Create([_leaf, _crossSigned], _key),
			LocalChain.Ordinary => TlsCertificateContext.Create([_leaf, _crossSigned], _key, trustAnchorId: AnchorId, trustAnchorGroups: Groups),
			LocalChain.Standalone => TlsCertificateContext.Create([_standalone], _key, trustAnchorGroups: Groups),
			LocalChain.LandmarkRelative => TlsCertificateContext.Create([_landmarkRelative], _key, trustAnchorId: TrustAnchorId.Parse("32473.100.1.8.2"), trustAnchorGroups: Groups)
		};
	}

	private Certificate IssueByAnchor(ReadOnlyMemory<byte> subject, SubjectPublicKeyInfo publicKey)
	{
		return new CertificateBuilder(subject.Span).CreateSigned(_anchor, _anchorKey, SignatureAlgorithm.EcdsaSha256, publicKey, _anchor.NotBefore, _anchor.NotAfter);
	}

	/// <summary>The certificate with another signature algorithm and value.</summary>
	private static Certificate WithSignature(Certificate certificate, string oid, ReadOnlySpan<byte> signature)
	{
		byte[] algorithm = TestCertificateFactory.AlgorithmIdentifier(oid, nullParameters: false);
		AsnReader fields = new AsnReader(certificate.TbsCertificate, AsnEncodingRules.DER).ReadSequence();
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			using (writer.PushSequence())
			{
				// The version and the serial number stand before the signature algorithm.
				writer.WriteEncodedValue(fields.ReadEncodedValue().Span);
				writer.WriteEncodedValue(fields.ReadEncodedValue().Span);
				fields.ReadEncodedValue();
				writer.WriteEncodedValue(algorithm);
				while (fields.HasData)
				{
					writer.WriteEncodedValue(fields.ReadEncodedValue().Span);
				}
			}

			writer.WriteEncodedValue(algorithm);
			writer.WriteBitString(signature);
		}

		return Certificate.Decode(writer.Encode());
	}

	private static TrustAnchorId? ParseId(string? id)
	{
		return id is null ? null : TrustAnchorId.Parse(id);
	}
}
