using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// How AcceptedCertificateSignatureAlgorithms judges Merkle Tree certificates (draft-ietf-plants-merkle-tree-certs-09), which have a proof in place of a signature, over TLS and DTLS.
/// </summary>
/// <remarks>
/// A Merkle Tree CA signs with ECDSA on P-256 unless a case says otherwise, and every other signer with ECDSA on P-384.
/// A validator that knows the landmark of a standalone certificate accepts it without a look at its signatures, so only tests of landmark-relative ones update the landmarks.
/// </remarks>
public class MerkleTreeCertificateValidationTests : ProtocolTestBase
{
	private const TlsSignatureScheme P256 = TlsSignatureScheme.EcdsaSecp256r1Sha256, P384 = TlsSignatureScheme.EcdsaSecp384r1Sha384;

	[Test]
	[Covers("9846-4.5.1.2-10")]
	[Covers("9846-4.5.1.2-14")]
	[MatrixDataSource]
	public async Task AcceptedCertificateSignatureAlgorithms_JudgeAProofByTheSchemeOfItsCa(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix] bool landmarkRelative,
		[Matrix] bool trustedByCertificate)
	{
		using TestMerkleTreeAuthority authority = new();
		(Certificate standalone, Certificate relative, ulong landmark) = authority.Issue(TestCredentials.Decode(Cert));
		using TrustAnchorCertificateValidator validator = TestValidators.TrustAnchor(trustedByCertificate ? new MerkleTreeAuthority(CertificateOf(authority.Authority), MerkleTreeCosignerPolicy.AuthorityOnly) : authority.Authority);
		if (landmarkRelative)
		{
			await Assert.That(validator.TryUpdateLandmarks(authority.CreateUpdate(landmark), DateTimeOffset.UtcNow, out _)).IsTrue();
		}

		// The scheme of the CA covers a landmark-relative certificate too, which has no signature, as the landmark is one that the CA signed.
		// An ordinary CA on P-384 signed the certificate of the Merkle Tree CA, which as a trust anchor may have any signature.
		(TlsSignatureScheme[]? Listed, TlsAlertDescription? Expected)[] cases = [(null, null), ([P256], null), ([P384], TlsAlertDescription.UnsupportedCertificate)];
		foreach ((TlsSignatureScheme[]? listed, TlsAlertDescription? expected) in cases)
		{
			TlsAlertDescription? refusal = Refusal(protocol, [landmarkRelative ? relative : standalone], validator, listed);

			await Assert.That((listed?[0], refusal)).IsEqualTo((listed?[0], expected));
		}
	}

	[Test]
	[Covers("9846-4.5.1.2-14")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AcceptedCertificateSignatureAlgorithms_LeaveTheOtherCosignersToTheirPolicy(TestProtocol protocol)
	{
		using TestMerkleTreeAuthority authority = new();
		using EcdsaP384 witnessKey = EcdsaP384.GenerateKey();
		MerkleTreeCosigner witness = new(TrustAnchorId.Parse("32473.2"), TestCredentials.PublicKey(witnessKey), SignatureAlgorithm.EcdsaSha384, "Witness");
		(Certificate standalone, _, ulong landmark) = authority.Issue(TestCredentials.Decode(Cert));
		Certificate cosigned = Cosign(standalone, authority.Authority, authority.CreateUpdate(landmark).Subtrees[^1], witness.Id, witnessKey);
		using TrustAnchorCertificateValidator validator = TestValidators.TrustAnchor(new MerkleTreeAuthority(authority.Authority.Id, authority.Authority.PublicKeyInfo, authority.Authority.SignatureAlgorithm, new MerkleTreeCosignerPolicy([witness], 1), "CA"));

		// The validator requires the signatures of the CA and of the witness.
		// The list judges that of the CA alone, so the scheme of the witness is neither needed nor enough, and the scheme of the CA does not make up for a missing witness.
		await Assert.That(Refusal(protocol, [cosigned], validator, [P256])).IsNull();
		await Assert.That(Refusal(protocol, [cosigned], validator, [P384])).IsEqualTo(TlsAlertDescription.UnsupportedCertificate);
		await Assert.That(Refusal(protocol, [standalone], validator, [P256])).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-4.5.1.2-14")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AcceptedCertificateSignatureAlgorithms_JudgeTheOtherSignaturesOfAPathByTheirOwnSchemes(TestProtocol protocol)
	{
		// The Merkle Tree CA certifies an ordinary CA on P-384 that has a self-signed root too, so the certificate that the CA signs for the server has a path to each of them.
		using TestMerkleTreeAuthority authority = new();
		using EcdsaP384 rootKey = EcdsaP384.GenerateKey();
		using ISignatureKey leafKey = TestCredentials.PrivateKey(Cert);
		Certificate root = TestCertificateFactory.CreateRoot(rootKey, SignatureAlgorithm.EcdsaSha384);
		Certificate leaf = TestCertificateFactory.CreateLeaf(root, rootKey, SignatureAlgorithm.EcdsaSha384, leafKey);
		Certificate intermediate = authority.Issue(root).Standalone;
		using TrustAnchorCertificateValidator trustingAuthority = TestValidators.TrustAnchor(authority.Authority);
		using TrustAnchorCertificateValidator trustingRoot = TestValidators.TrustAnchor(root);
		(string Anchor, ICertificateValidator Validator, TlsSignatureScheme[] ReliedOn)[] paths = [("the Merkle Tree CA", trustingAuthority, [P256, P384]), ("the root", trustingRoot, [P384])];
		TlsSignatureScheme[][] lists = [[P256, P384], [P256], [P384]];
		foreach ((string anchor, ICertificateValidator validator, TlsSignatureScheme[] reliedOn) in paths)
		{
			foreach (TlsSignatureScheme[] listed in lists)
			{
				TlsAlertDescription? refusal = Refusal(protocol, [leaf, intermediate], validator, listed);

				await Assert.That((anchor, listed[0], listed.Length, refusal)).IsEqualTo((anchor, listed[0], listed.Length, reliedOn.Except(listed).Any() ? TlsAlertDescription.UnsupportedCertificate : null));
			}
		}
	}

	[Test]
	[Covers("9846-4.3.3-1")]
	[Covers("9846-4.5.1.2-10")]
	[Covers("9846-4.5.1.2-14")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AcceptedCertificateSignatureAlgorithms_JudgeEachCertificateByTheCaThatIssuedIt(TestProtocol protocol)
	{
		using TestMerkleTreeAuthority authority = new();
		using TestMerkleTreeAuthority superior = new("32473.3");
		using EcdsaP384 key = EcdsaP384.GenerateKey();
		using ISignatureKey leafKey = TestCredentials.PrivateKey(Cert);
		Certificate standalone = authority.Issue(TestCredentials.Decode(Cert)).Standalone;
		Certificate root = TestCertificateFactory.CreateRoot(key, SignatureAlgorithm.EcdsaSha384);
		// In 1.3 an ECDSA scheme names the curve of the key too, and in 1.2 the hash alone.
		bool coversOtherCurves = protocol.Versions is DtlsProtocols.Dtls12;
		(string Name, Certificate[] Path, TrustAnchor? Anchor, bool Covered)[] cases =
		[
			("a proof that the anchor made", [standalone], new TrustAnchor(authority.Authority), true),
			("a proof that the anchor made with a key on P-384", [standalone], new TrustAnchor(OnP384(SignatureAlgorithm.EcdsaSha256)), coversOtherCurves),
			// The anchor tells the algorithm of its own proofs alone, which is not that of the CA below it.
			("a proof that a CA below the anchor made", [standalone, superior.Issue(CertificateOf(OnP384(SignatureAlgorithm.EcdsaSha384))).Standalone], new TrustAnchor(superior.Authority), false),
			("a signature that a CA below the anchor made", [Signed(SignatureAlgorithm.EcdsaSha256), authority.Issue(root).Standalone], new TrustAnchor(authority.Authority), coversOtherCurves),
			("a signature under the anchor in place of a proof", [Signed(SignatureAlgorithm.EcdsaSha384)], new TrustAnchor(authority.Authority), false),
			// Such an anchor is no Merkle Tree CA, although it has the name, the key or the certificate of one.
			("a proof under a name and a key", [standalone], new TrustAnchor(authority.Authority.Id.EncodeName(), authority.Authority.PublicKeyInfo), false),
			("a proof under a certificate", [standalone, CertificateOf(authority.Authority)], null, false),
			// The path does not rely on the proof of a certificate that is the trust anchor itself.
			("the proof that the anchor itself holds", [standalone], null, true)
		];
		foreach ((string name, Certificate[] path, TrustAnchor? anchor, bool covered) in cases)
		{
			// Without another anchor, the last certificate of the path is the anchor.
			CertificateValidationResult result = CertificateValidationResult.Create([], path, CertificatePathEnd.TrustAnchor, trustAnchor: anchor);

			TlsAlertDescription? refusal = Refusal(protocol, path, new TestValidators.Delegating(_ => result), [P256]);

			await Assert.That((name, refusal)).IsEqualTo((name, covered ? null : TlsAlertDescription.UnsupportedCertificate));
		}

		// The Merkle Tree CA with another key.
		MerkleTreeAuthority OnP384(SignatureAlgorithm algorithm)
		{
			return new MerkleTreeAuthority(authority.Authority.Id, TestCredentials.PublicKey(key), algorithm, MerkleTreeCosignerPolicy.AuthorityOnly);
		}

		Certificate Signed(SignatureAlgorithm algorithm)
		{
			return TestCertificateFactory.CreateLeaf(root, key, algorithm, leafKey);
		}
	}

	[Test]
	[Covers("9846-4.5.1.2-14")]
	[Covers("9846-6.2-9")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-7.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task MerkleTreeCertificateThatTheValidatorRefuses_IsRefusedForItsReasonWhateverTheList(TestProtocol protocol)
	{
		using TestMerkleTreeAuthority authority = new();
		using TestMerkleTreeAuthority another = new("32473.3");
		(Certificate standalone, Certificate relative, _) = authority.Issue(TestCredentials.Decode(Cert));
		// The certificate ends with the signature of the CA.
		byte[] forged = standalone.Encoded.ToArray();
		forged[^1] ^= 1;
		using TrustAnchorCertificateValidator validator = TestValidators.TrustAnchor(authority.Authority);
		using TrustAnchorCertificateValidator stranger = TestValidators.TrustAnchor(another.Authority);
		ManualTimeProvider afterExpiry = new();
		afterExpiry.Advance(TimeSpan.FromDays(2));
		(string Case, Certificate Certificate, ICertificateValidator Validator, string TargetHost, TimeProvider Clock, TlsAlertDescription Expected)[] cases =
		[
			("a forged signature of the CA", Certificate.Decode(forged), validator, "localhost", TimeProvider.System, TlsAlertDescription.BadCertificate),
			("a landmark that the validator does not know", relative, validator, "localhost", TimeProvider.System, TlsAlertDescription.BadCertificate),
			("another CA", standalone, stranger, "localhost", TimeProvider.System, TlsAlertDescription.UnknownCa),
			("an expired certificate", standalone, validator, "localhost", afterExpiry, TlsAlertDescription.CertificateExpired),
			// An address does not go in server_name, where the server itself would refuse a name that it does not have.
			("another name", standalone, validator, "192.0.2.1", TimeProvider.System, TlsAlertDescription.CertificateUnknown)
		];
		TlsSignatureScheme[]?[] lists = [null, [P256], [P384]];
		foreach ((string name, Certificate certificate, ICertificateValidator trusting, string targetHost, TimeProvider clock, TlsAlertDescription expected) in cases)
		{
			foreach (TlsSignatureScheme[]? listed in lists)
			{
				TlsAlertDescription? refusal = Refusal(protocol, [certificate], trusting, listed, targetHost, clock);

				await Assert.That((name, listed?[0], refusal)).IsEqualTo((name, listed?[0], expected));
			}
		}
	}

	/// <summary>
	/// Handshakes with a server that holds the key of <see cref="ProtocolTestBase.Cert" /> and sends <paramref name="chain" /> in its place, and returns the alert of the client, which lists <paramref name="listed" />, or null when the handshake completes.
	/// </summary>
	private TlsAlertDescription? Refusal(TestProtocol protocol, Certificate[] chain, ICertificateValidator validator, TlsSignatureScheme[]? listed, string targetHost = "localhost", TimeProvider? clock = null)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.TargetHost = targetHost;
		clientOptions.CertificateValidator = validator;
		clientOptions.AcceptedCertificateSignatureAlgorithms = listed is null ? null : [.. listed];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(), new DtlsEngineOptions { TimeProvider = clock ?? TimeProvider.System });
		byte[][] encoded = Array.ConvertAll(chain, static certificate => certificate.Encoded.ToArray());
		byte[] message = protocol.Versions is DtlsProtocols.Dtls12 ? CertificateMessage.Encode12(encoded) : CertificateMessage.Encode13([], encoded);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? message : body;
		return ConformanceHandshake.Refusal(peers, peers.Client);
	}

	/// <summary>The certificate that represents a Merkle Tree CA (Section 5.5 of the draft), which an ordinary CA signed with ECDSA on P-384.</summary>
	private static Certificate CertificateOf(MerkleTreeAuthority authority)
	{
		CertificateBuilder builder = new(authority.Id.EncodeName())
		{
			Extensions =
			{
				new CertificateExtension(CertificateExtension.BasicConstraints, true, new X509BasicConstraintsExtension(true, false, 0, true).RawData),
				new CertificateExtension(CertificateExtension.KeyUsage, true, new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true).RawData),
				TestMerkleTreeAuthority.EncodeExtension(authority.SignatureAlgorithm)
			}
		};
		using EcdsaP384 rootKey = EcdsaP384.GenerateKey();
		Certificate root = TestCertificateFactory.CreateRoot(rootKey, SignatureAlgorithm.EcdsaSha384);
		return builder.CreateSigned(root, rootKey, SignatureAlgorithm.EcdsaSha384, authority.PublicKeyInfo, root.NotBefore, root.NotAfter);
	}

	/// <summary>
	/// The standalone certificate with the signature of another cosigner, whose ID goes after that of the CA, over its subtree of log 1 (Sections 5.3.1 and 6.2 of the draft).
	/// </summary>
	private static Certificate Cosign(Certificate standalone, MerkleTreeAuthority authority, MerkleTreeSubtree subtree, TrustAnchorId cosigner, EcdsaP384 key)
	{
		byte[] signature = TestMerkleTreeAuthority.SignSubtree(subtree, authority.GetLogId(1), cosigner, key, SignatureAlgorithm.EcdsaSha384);
		// The signature of the CA ends the proof, after all that a proof with an empty one has.
		int index = (int)subtree.Start;
		int start = TestMerkleTreeAuthority.EncodeProof(index, (authority.Id.Encoded, [])).Length;
		return TestMerkleTreeAuthority.Assemble(standalone.TbsCertificate.Span, TestMerkleTreeAuthority.EncodeProof(index, (authority.Id.Encoded, standalone.Signature.Slice(start).ToArray()), (cosigner.Encoded, signature)));
	}
}
