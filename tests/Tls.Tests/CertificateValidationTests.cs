using CryptoBase.Abstractions.Signatures;
using CryptoBase.Hashes.Sha2;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>What the session refuses in a peer's certificate, whatever the validator decides, and the alerts it refuses with, over TLS and DTLS.</summary>
public class CertificateValidationTests : DtlsTestBase
{
	private const string Sha1Oid = "1.3.14.3.2.26";

	[Test]
	[Covers("9325-4.5-5")]
	[Covers("9846-4.3.3-21")]
	[Covers("9846-4.5.1.3-5")]
	[Covers("9846-E-5")]
	[Covers("9847-D7")]
	[MatrixDataSource]
	public async Task CertificateWithAWeakSignature_IsRefusedByDefault(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("ecdsa-with-SHA1", "sha1WithRSAEncryption", "OIW sha1WithRSASignature", "RSASSA-PSS with SHA-1", "RSASSA-PSS with the default parameters", "RSASSA-PSS without parameters", "ecdsa-with-SHA224", "dsa-with-sha256")] string algorithm)
	{
		if (algorithm is "dsa-with-sha256" && OperatingSystem.IsMacOS())
		{
			Skip.Test("macOS creates no 2048-bit DSA key to sign with.");
		}

		using Issuer issuer = Issuer.Create(algorithm);
		using X509Certificate2 leaf = issuer.Issue("CN=localhost", Cert.PublicKey);

		// RFC 9846, Sections 4.3.3 and 4.5.1.3, and RFC 9325, Section 4.5: SHA-1, SHA-224 and DSA are not relied on, however the algorithm identifier names them; the RSASSA-PSS parameters default to SHA-1 (RFC 4055, Section 3.1).
		// On Windows, X509Chain.Build throws for the ecdsa-with-SHA224 and dsa-with-sha256 certificates.
		// macOS does not build a path through the OIW identifier or RSASSA-PSS, and reports only a partial chain, whose last certificate, the leaf here, is checked like any other.
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(issuer.Root))).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-4.5.1.3-5")]
	[Covers("9846-6.2-9")]
	[Arguments(TestProtocol.Tls13, "sha1WithRSAEncryption", TlsAlertDescription.BadCertificate)]
	[Arguments(TestProtocol.Tls13, "RSASSA-PSS with SHA-1", TlsAlertDescription.BadCertificate)]
	[Arguments(TestProtocol.Tls13, "sha256WithRSAEncryption", TlsAlertDescription.UnknownCa)]
	[Arguments(TestProtocol.Dtls13, "sha1WithRSAEncryption", TlsAlertDescription.BadCertificate)]
	[Arguments(TestProtocol.Dtls13, "RSASSA-PSS with SHA-1", TlsAlertDescription.BadCertificate)]
	[Arguments(TestProtocol.Dtls13, "sha256WithRSAEncryption", TlsAlertDescription.UnknownCa)]
	public async Task PartialChain_HasTheSignatureOfItsLastCertificateChecked(TestProtocol protocol, string algorithm, TlsAlertDescription expected)
	{
		using Issuer issuer = Issuer.Create(algorithm);
		using X509Certificate2 leaf = issuer.Issue("CN=localhost", Cert.PublicKey);
		using X509Certificate2 stranger = TestCertificateFactory.CreateRsaRoot();

		// The issuer is neither sent nor trusted, so the path stops at the leaf, below any trust anchor, and the leaf's signature is one the path would rely on: a weak one is refused with bad_certificate (RFC 9846, Section 4.5.1.3), a sound one with the unknown_ca of a path that reaches no anchor.
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(stranger))).IsEqualTo(expected);
	}

	[Test]
	[Covers("9846-4.5.1.3-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task WeakSignature_IsAcceptedOnlyByAValidatorThatReportsNoPath(TestProtocol protocol)
	{
		using Issuer issuer = Issuer.Create("RSASSA-PSS with SHA-1");
		using X509Certificate2 leaf = issuer.Issue("CN=localhost", Cert.PublicKey);

		// RFC 9846, Section 4.5.1.3 only RECOMMENDS refusing SHA-1.
		// The session refuses a path that relies on it whatever the validator says, so a validator that accepts the path and reports it does not get it through; one that vouches for the certificates without a path, as an application that knows its peers may write, takes the algorithms upon itself.
		Certificate[] path = [TestCredentials.Decode(leaf), TestCredentials.Decode(issuer.Root)];
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(issuer.Root), _ => CertificateValidationResult.Create([], path, CertificatePathEnd.TrustAnchor))).IsEqualTo(TlsAlertDescription.BadCertificate);
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(issuer.Root), static _ => CertificateValidationResult.Valid)).IsNull();
	}

	[Test]
	[Covers("9325-4.5-5")]
	[Covers("9846-4.5.1.3-4")]
	[Covers("9847-D7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateSignedWithMd5_IsRefusedWhateverTheValidatorOrTheCallerSays(TestProtocol protocol)
	{
		using Issuer issuer = Issuer.Create("md5WithRSAEncryption");
		using X509Certificate2 leaf = issuer.Issue("CN=localhost", Cert.PublicKey);

		// RFC 9846, Section 4.5.1.3: an endpoint that would validate a signature with MD5 MUST abort the handshake with bad_certificate, whether a validator or a caller that passes its own result to SetRemoteCertificateValidationResult accepts the chain.
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(issuer.Root), static _ => CertificateValidationResult.Valid)).IsEqualTo(TlsAlertDescription.BadCertificate);
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(issuer.Root), validationResult: CertificateValidationResult.Valid)).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-4.5.1.3-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateWhoseSignatureAlgorithmsDiffer_IsRefusedWhateverTheValidatorSays(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateRsaRoot();
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(root) ?? throw new InvalidOperationException("No RSA key.");
		// The signature initially uses MD5 with sha256WithRSAEncryption in both algorithm fields.
		TestCertificateFactory.SignatureGenerator mislabelled = new(rootKey, TestCertificateFactory.AlgorithmIdentifier("1.2.840.113549.1.1.11", nullParameters: true), data => rootKey.SignData(data, HashAlgorithmName.MD5, RSASignaturePadding.Pkcs1));
		using X509Certificate2 labelled = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, mislabelled);
		byte[] leaf = labelled.RawData;
		AsnDecoder.ReadSequence(leaf, AsnEncodingRules.DER, out int offset, out _, out _);
		AsnDecoder.ReadEncodedValue(leaf.AsSpan(offset), AsnEncodingRules.DER, out _, out _, out int tbsLength);
		ReadOnlySpan<byte> sha256WithRsa = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
		int outer = offset + tbsLength + leaf.AsSpan(offset + tbsLength).IndexOf(sha256WithRsa);
		// signatureAlgorithm becomes md5WithRSAEncryption, which the signature, over tbsCertificate alone, still matches.
		leaf[outer + sha256WithRsa.Length - 1] = 0x04;

		// RFC 5280, Section 4.1.1.2: the two MUST be the same.
		// Windows verifies with the outer one, which is MD5 here, so taking the inner label for the signature would let an MD5 signature through, which RFC 9846, Section 4.5.1.3 refuses with bad_certificate whatever the validator says; the leaf does not decode as a certificate at all.
		await Assert.That(Refusal(protocol, [leaf], Trust(root))).IsEqualTo(TlsAlertDescription.BadCertificate);
		await Assert.That(Refusal(protocol, [leaf], Trust(root), static _ => CertificateValidationResult.Valid)).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LeafThatIsNotDer_IsRefusedWithBadCertificate(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = LeafNotInDer(root);

		// RFC 9846, Section 4.5.1: the certificate is DER-encoded.
		// The platform reads this one and validates its chain; the leaf has to be DER, so that the library reads it as every other parser does.
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(root))).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-4.5.1-12")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExtraneousCertificateThatIsNotDer_IsTolerated(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 stranger = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = Leaf(root);
		using X509Certificate2 extraneous = LeafNotInDer(stranger);

		// RFC 9846, Section 4.5.1: an implementation SHOULD be prepared to handle extraneous certificates, so only the leaf has to be DER.
		await Assert.That(Refusal(protocol, [leaf.RawData, extraneous.RawData], Trust(root))).IsNull();
	}

	[Test]
	[Covers("9846-4.5.1.3-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PartialChainEndingInAnIntermediateSignedWithMd5_IsLeftToTheValidator(TestProtocol protocol)
	{
		using Issuer issuer = Issuer.Create("md5WithRSAEncryption");
		using RSA intermediateKey = RSA.Create(2048);
		using X509Certificate2 intermediate = issuer.Issue(TestCertificateFactory.UniqueCaName("CN=Test Intermediate"), new PublicKey(intermediateKey));
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, intermediate.SubjectName, X509SignatureGenerator.CreateForRSA(intermediateKey, RSASignaturePadding.Pkcs1));
		using X509Certificate2 stranger = TestCertificateFactory.CreateRsaRoot();
		X509ChainPolicy policy = Trust(stranger);
		// The client has the intermediate but not its issuer, so the path stops at the intermediate, below any trust anchor, and nothing validates the MD5 signature on it, which RFC 9846, Section 4.5.1.3 forbids only for a certificate the endpoint would need to validate.
		// The weak signature makes the refusal bad_certificate; macOS puts the leaf alone in a partial chain, so there the refusal is that of an unknown CA.
		// A validator that accepts the path relies on no signature of its last certificate.
		policy.ExtraStore.Add(intermediate);

		await Assert.That(Refusal(protocol, [leaf.RawData], policy)).IsEqualTo(OperatingSystem.IsMacOS() ? TlsAlertDescription.UnknownCa : TlsAlertDescription.BadCertificate);
		await Assert.That(Refusal(protocol, [leaf.RawData], policy, AcceptPath)).IsNull();
	}

	[Test]
	public async Task RefusedPathThatMissesTheIssuerOfAnMd5Signature_TellsOfMd5()
	{
		using Issuer issuer = Issuer.Create("md5WithRSAEncryption");
		using RSA intermediateKey = RSA.Create(2048);
		using X509Certificate2 intermediate = issuer.Issue(TestCertificateFactory.UniqueCaName("CN=Test Intermediate"), new PublicKey(intermediateKey));
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, intermediate.SubjectName, X509SignatureGenerator.CreateForRSA(intermediateKey, RSASignaturePadding.Pkcs1));
		Certificate[] path = [TestCredentials.Decode(leaf), TestCredentials.Decode(intermediate)];
		CertificateValidation.Rules rules = new(path, isServer: false, "localhost", stapled: false, TlsAlertDescription.CertificateUnknown, required: null, Versions.V13, timestamps: null);

		CertificateValidation.Verdict verdict = rules.Apply(CertificateValidationResult.Create([CertificateValidationError.UntrustedRoot], path, CertificatePathEnd.MissingIssuer));

		// A refused path that misses the issuer of its last certificate counts that certificate's MD5 signature, which the refusal names.
		await Assert.That(verdict.Alert).IsEqualTo(TlsAlertDescription.BadCertificate);
		await Assert.That(verdict.Reason).Contains("MD5");
	}

	[Test]
	[Covers("9846-4.5.1.3-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task IntermediateSignedWithMd5_IsRefusedWhateverTheValidatorSays(TestProtocol protocol)
	{
		using Issuer issuer = Issuer.Create("md5WithRSAEncryption");
		using RSA intermediateKey = RSA.Create(2048);
		using X509Certificate2 intermediate = issuer.Issue(TestCertificateFactory.UniqueCaName("CN=Test Intermediate"), new PublicKey(intermediateKey));
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, intermediate.SubjectName, X509SignatureGenerator.CreateForRSA(intermediateKey, RSASignaturePadding.Pkcs1));
		X509ChainPolicy policy = Trust(issuer.Root);
		// The peer sends only its own certificate, and the client has the intermediate, so the MD5 signature comes from the path rather than from the peer; a validator that accepts the path does not get it through.
		policy.ExtraStore.Add(intermediate);

		await Assert.That(Refusal(protocol, [leaf.RawData], policy, AcceptPath)).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-4.5.1.3-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SelfSignedCertificateWithMd5_IsTrustedAsAnAnchor(TestProtocol protocol)
	{
		using RSA key = RSA.Create(2048);
		CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName("localhost");
		request.CertificateExtensions.Add(names.Build());
		DateTimeOffset now = DateTimeOffset.UtcNow;
		TestCertificateFactory.SignatureGenerator md5 = new(key, TestCertificateFactory.AlgorithmIdentifier("1.2.840.113549.1.1.4", nullParameters: true), data => key.SignData(data, HashAlgorithmName.MD5, RSASignaturePadding.Pkcs1));
		using X509Certificate2 signed = request.Create(request.SubjectName, md5, now.AddMinutes(-1), now.AddDays(1), [1, 2, 3, 4]);
		using X509Certificate2 certificate = TestCertificateFactory.WithPrivateKey(signed, key);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(certificate);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] });
		peers.Handshake();

		// RFC 9846, Section 4.5.1.3: endpoints may accept MD5 and SHA-1 in certificates that are self-signed or trust anchors, whose signatures are not validated.
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(certificate.Thumbprint);
	}

	[Test]
	[Covers("9846-4.5.1.3-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TrustAnchorSignedWithSha1_IsAccepted(TestProtocol protocol)
	{
		using Issuer issuer = Issuer.Create("sha1WithRSAEncryption");
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(issuer.Root) ?? throw new InvalidOperationException("No RSA key.");
		CertificateRequest rootRequest = new(issuer.Root.SubjectName, rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
		DateTimeOffset now = DateTimeOffset.UtcNow;
		// The same root key in a second root certificate, which signs itself with SHA-1 and signs the leaf with SHA-256.
		using X509Certificate2 root = rootRequest.Create(issuer.Root.SubjectName, issuer.Generator, now.AddMinutes(-1), now.AddDays(1), [5, 6, 7, 8]);
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1));

		// RFC 9846, Section 4.5.1.3: the trust anchor's own signature is not validated.
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(root))).IsNull();
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Arguments("CN=Test Root", null, null, true)]
	[Arguments("CN=Test Root", "0102", "0102", true)]
	[Arguments("CN=Test Root", "0102", null, true)]
	[Arguments("CN=Test Root", "0102", "0304", false)]
	[Arguments("CN=Test Root", null, "0102", false)]
	[Arguments("CN=Another Root", null, null, false)]
	public async Task SelfSigned_MeansIssuedToItselfWithItsOwnKey(string issuer, string? subjectKeyIdentifier, string? authorityKeyIdentifier, bool selfSigned)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest request = new("CN=Test Root", key, HashAlgorithmName.SHA256);
		if (subjectKeyIdentifier is not null)
		{
			request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(Convert.FromHexString(subjectKeyIdentifier), false));
		}

		if (authorityKeyIdentifier is not null)
		{
			request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(Convert.FromHexString(authorityKeyIdentifier)));
		}

		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 certificate = request.Create(new X500DistinguishedName(issuer), X509SignatureGenerator.CreateForECDsa(key), now.AddMinutes(-1), now.AddDays(1), [1, 2, 3, 4]);

		// A CA can sign its replacement key under the same subject name.
		// A distinct authority key identifier distinguishes this self-issued certificate from one signed by its own key.
		await Assert.That(CertificateSignatures.IsSelfIssuedWithItsOwnKey(TestCredentials.Decode(certificate))).IsEqualTo(selfSigned);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Arguments("itself", null, null, true)]
	[Arguments("itself on P-384", null, null, true)]
	[Arguments("another key", null, null, false)]
	[Arguments("another key", "0102", "0102", false)]
	[Arguments("an RSA key", null, "0102", false)]
	[Arguments("itself with SHA-1", null, null, true)]
	[Arguments("itself with SHA-1", "0102", "0102", true)]
	[Arguments("itself with SHA-1", null, "0102", false)]
	[Arguments("another key with SHA-1", null, null, true)]
	[Arguments("another key with SHA-1", "0102", "0304", false)]
	public async Task SelfSigned_IsVerifiedWithItsOwnKey_OrToldByItsKeyIdentifiers(string signer, string? subjectKeyIdentifier, string? authorityKeyIdentifier, bool selfSigned)
	{
		using ECDsa key = ECDsa.Create(signer is "itself on P-384" ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);
		using ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using RSA rsaKey = RSA.Create(2048);
		CertificateRequest request = new("CN=Test Root", key, HashAlgorithmName.SHA256);
		if (subjectKeyIdentifier is not null)
		{
			request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(Convert.FromHexString(subjectKeyIdentifier), false));
		}

		if (authorityKeyIdentifier is not null)
		{
			request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(Convert.FromHexString(authorityKeyIdentifier)));
		}

		ECDsa signingKey = signer.StartsWith("another key", StringComparison.Ordinal) ? otherKey : key;
		X509SignatureGenerator generator = signer switch
		{
			"an RSA key" => X509SignatureGenerator.CreateForRSA(rsaKey, RSASignaturePadding.Pkcs1),
			_ when signer.EndsWith("with SHA-1", StringComparison.Ordinal) => new TestCertificateFactory.SignatureGenerator(signingKey, TestCertificateFactory.AlgorithmIdentifier("1.2.840.10045.4.1", nullParameters: false), data => signingKey.SignData(data, HashAlgorithmName.SHA1, DSASignatureFormat.Rfc3279DerSequence)),
			_ => X509SignatureGenerator.CreateForECDsa(signingKey)
		};
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 certificate = request.Create(request.SubjectName, generator, now.AddMinutes(-1), now.AddDays(1), [1, 2, 3, 4]);

		// A signature that the library verifies decides by its own key, whatever the key identifiers say; ECDSA with SHA-1, which it does not verify, leaves it to the identifiers, which then must not name another key (RFC 5280, Sections 4.2.1.1 and 4.2.1.2).
		await Assert.That(CertificateSignatures.IsSelfSigned(TestCredentials.Decode(certificate))).IsEqualTo(selfSigned);
	}

	[Test]
	[Covers("9846-C.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task IntermediateWithAShortRsaKey_IsRefused(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		using RSA intermediateKey = RSA.Create(1024);
		using X509Certificate2 intermediate = TestCertificateFactory.Create(TestCertificateFactory.UniqueCaName("CN=Test Intermediate"), new PublicKey(intermediateKey), root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, intermediate.SubjectName, X509SignatureGenerator.CreateForRSA(intermediateKey, RSASignaturePadding.Pkcs1));

		// RFC 9846, Appendix C.2: a path with a key weaker than 2048-bit RSA is not appropriate for secure applications, whichever certificate holds it.
		await Assert.That(Refusal(protocol, [leaf.RawData, intermediate.RawData], Trust(root))).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-C.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task IntermediateOnAnotherCurve_IsRefused(TestProtocol protocol)
	{
		if (OperatingSystem.IsMacOS())
		{
			Skip.Test("macOS creates no brainpool key, so it can make no intermediate to sign on that curve.");
		}

		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		using ECDsa intermediateKey = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
		using X509Certificate2 intermediate = TestCertificateFactory.Create(TestCertificateFactory.UniqueCaName("CN=Test Intermediate"), new PublicKey(intermediateKey), root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(intermediateKey));

		// The ECDSA signature algorithms here name P-256, P-384 and P-521 only (RFC 9846, Section 4.3.3).
		await Assert.That(Refusal(protocol, [leaf.RawData, intermediate.RawData], Trust(root))).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-C.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TrustAnchorWithAShortRsaKey_IsRefused(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateRsaRoot(1024);
		using RSA rootKey = TestCertificateFactory.PrivateRsaKey(root) ?? throw new InvalidOperationException("No RSA key.");
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, X509SignatureGenerator.CreateForRSA(rootKey, RSASignaturePadding.Pkcs1));

		// The trust anchor's signature is not validated, but its key verifies the leaf's, so a weak one leaves the path weak too.
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(root))).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-4.5.1.3-5")]
	[Covers("9846-C.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TrustAnchorOfANameAndAKey_IsHeldToTheRulesOfThePath(TestProtocol protocol)
	{
		using X509Certificate2 shortRoot = TestCertificateFactory.CreateRsaRoot(1024);
		using RSA shortKey = TestCertificateFactory.PrivateRsaKey(shortRoot) ?? throw new InvalidOperationException("No RSA key.");
		using X509Certificate2 shortLeaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, shortRoot.SubjectName, X509SignatureGenerator.CreateForRSA(shortKey, RSASignaturePadding.Pkcs1));
		using Issuer sha1 = Issuer.Create("sha1WithRSAEncryption");
		using X509Certificate2 sha1Leaf = sha1.Issue("CN=localhost", Cert.PublicKey);

		// The path holds the leaf alone, as the anchor is no certificate, but the anchor's key verifies the leaf's signature, so a weak key or a weak signature leaves the path weak, as with an anchor that is a certificate.
		await Assert.That(Refusal(protocol, [shortLeaf.RawData], Trust(shortRoot), _ => IssuedByAnchorOf(shortLeaf, shortRoot))).IsEqualTo(TlsAlertDescription.BadCertificate);
		await Assert.That(Refusal(protocol, [sha1Leaf.RawData], Trust(sha1.Root), _ => IssuedByAnchorOf(sha1Leaf, sha1.Root))).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-C.2-1")]
	[Arguments(TestProtocol.Tls13, 16392, 65537)]
	[Arguments(TestProtocol.Tls13, 2048, 65538)]
	[Arguments(TestProtocol.Tls13, 2048, 1)]
	[Arguments(TestProtocol.Tls13, 2048, (1L << 40) + 1)]
	[Arguments(TestProtocol.Dtls13, 16392, 65537)]
	[Arguments(TestProtocol.Dtls13, 2048, 65538)]
	[Arguments(TestProtocol.Dtls13, 2048, 1)]
	[Arguments(TestProtocol.Dtls13, 2048, (1L << 40) + 1)]
	public async Task PeerCertificateWithAnRsaKeyCostlyToVerify_IsRefusedOnArrival(TestProtocol protocol, int modulusSize, long exponent)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = TestCertificateFactory.Create("CN=localhost", Cert.PublicKey, root.SubjectName, X509SignatureGenerator.CreateForECDsa(TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.")));
		using X509Certificate2 costly = TestCertificateFactory.CreateCertificate(RsaSubjectPublicKeyInfo(modulusSize, exponent), root);

		// The leaf is valid, and its path needs nothing else.
		// Still any certificate the peer sends goes to the validator, so none may hold an RSA key whose modulus or public exponent would make verification arbitrarily slow.
		await Assert.That(Refusal(protocol, [leaf.RawData, costly.RawData], Trust(root))).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("5246-7.4.2-7")]
	[Covers("5246-7.4.6-5")]
	[Covers("9846-4.5.1.2-1")]
	[Arguments(1, TestProtocol.Tls12)]
	[Arguments(1, TestProtocol.Tls13)]
	[Arguments(2, TestProtocol.Tls13)]
	[Arguments(1, TestProtocol.Dtls12)]
	[Arguments(1, TestProtocol.Dtls13)]
	[Arguments(2, TestProtocol.Dtls13)]
	public async Task PeerCertificateThatIsNotVersion3_IsUnsupported(int version, TestProtocol protocol)
	{
		using ECDsa key = TestCertificateFactory.PrivateEcdsaKey(Cert) ?? throw new InvalidOperationException("No ECDSA key.");
		using X509Certificate2 old = TestCertificateFactory.CreateOldVersion(key, version);

		// RFC 9846, Section 4.5.1.2 and RFC 5246, Section 7.4.2: the certificate type is X.509v3 unless another is negotiated, and none can be here.
		// The certificate is refused as it arrives, so not even a validator that accepts anything takes it.
		await Assert.That(Refusal(protocol, [old.RawData], Trust(old), static _ => CertificateValidationResult.Valid)).IsEqualTo(TlsAlertDescription.UnsupportedCertificate);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SubjectAltNameThatDoesNotDecode_IsRefusedWithBadCertificate(TestProtocol protocol)
	{
		using ECDsa key = TestCertificateFactory.PrivateEcdsaKey(Cert) ?? throw new InvalidOperationException("No ECDSA key.");
		using X509Certificate2 leaf = TestCertificateFactory.CreateWithMalformedSubjectAltName(key);

		// RFC 9846, Section 6.2: the certificate is corrupt, which is bad_certificate, and a fatal error that sends its alert rather than escaping the session; the names are checked whether or not the path is trusted, so any server could send it.
		// Not even a validator that accepts anything takes it.
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(leaf), static _ => CertificateValidationResult.Valid)).IsEqualTo(TlsAlertDescription.BadCertificate);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CryptographicExceptionFromTheValidator_FailsTheSessionWithAnAlert(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = new TestValidators.Delegating(static _ => throw new CryptographicException("The certificate does not decode."));
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(protocol.Versions));

		// AcceptWithDefaultValidation treats a CryptographicException as Handshake does: the session fails with internal_error and queues the alert, rather than leave the server to time out.
		TlsException? error = await Assert.That(peers.Handshake).Throws<TlsException>();
		TlsException? serverError = await Assert.That(() => peers.DeliverTo(peers.Server, peers.Drain(peers.Client))).Throws<TlsException>();

		await Assert.That(error?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(serverError?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CryptographicExceptionWhoseMessageThrowsFromTheValidator_FailsTheSessionWithAnAlert_AndIsKeptInTheFailure(TestProtocol protocol)
	{
		UnreadableCryptographicException thrown = new();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = new TestValidators.Delegating(_ => throw thrown);
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(protocol.Versions));

		TlsException? error = await Assert.That(peers.Handshake).Throws<TlsException>();

		// The session fails with internal_error and a TlsException that holds what the validator threw, reading nothing of it.
		await Assert.That(error?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(error?.InnerException).IsSameReferenceAs(thrown);
		await Assert.That(peers.Client.Core.Failure).IsSameReferenceAs(error);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("5246-7.4.2-7")]
	[Covers("5246-7.4.2-15")]
	[Covers("5246-7.4.6-5")]
	[Covers("9846-4.5.1.2-1")]
	[Arguments(1)]
	[Arguments(2)]
	public async Task LocalCertificateThatIsNotVersion3_IsRefused(int version)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 old = TestCertificateFactory.CreateOldVersion(key, version);

		// RFC 9846, Section 4.5.1.2 and RFC 5246, Sections 7.4.2 and 7.4.6, for the server's certificate and the client's alike, which take the same context.
		await Assert.That(() => TestCredentials.Context(old)).Throws<NotSupportedException>().WithMessageContaining($"version {version}");
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("7925-4.4.4-1")]
	[Covers("8422-2.2-1")]
	[Covers("9846-4.5.1.2-3")]
	[Covers("9846-4.5.1.3-7")]
	[Covers("10015-2-6")]
	[Arguments(X509KeyUsageFlags.KeyAgreement, false, false)]
	[Arguments(X509KeyUsageFlags.DigitalSignature, true, false)]
	[Arguments(X509KeyUsageFlags.KeyEncipherment, false, true)]
	[Arguments(X509KeyUsageFlags.DigitalSignature, true, true)]
	public async Task CertificateKey_SignsOnlyWhereItsKeyUsageAllows(X509KeyUsageFlags usage, bool accepted, bool rsa)
	{
		using AsymmetricAlgorithm key = rsa ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest request = key is RSA rsaKey ? new CertificateRequest("CN=localhost", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) : new CertificateRequest("CN=localhost", (ECDsa)key, HashAlgorithmName.SHA256);
		request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));
		DateTimeOffset now = DateTimeOffset.UtcNow;
		// Signed by another key, so that the certificate holds the public key alone, as a peer's does.
		using X509Certificate2 certificate = request.Create(new X500DistinguishedName("CN=Issuer"), X509SignatureGenerator.CreateForECDsa(issuerKey), now.AddDays(-1), now.AddDays(1), [1, 2, 3, 4]);

		// RFC 9846, Section 4.5.1.2, and RFC 5280, Section 4.2.1.3: without digitalSignature the key may not make a CertificateVerify, so the handshake refuses the certificate as unsupported.
		using CertificateKey? peerKey = CertificateKey.FromPeerCertificate(TestCredentials.Decode(certificate));

		await Assert.That(peerKey is not null).IsEqualTo(accepted);
	}

	[Test]
	[Covers("5246-7.4.2-2")]
	[Covers("5246-7.4.2-8")]
	[Covers("5246-7.4.2-9")]
	[Covers("5246-7.4.2-10")]
	[Covers("5246-7.4.2-11")]
	[Covers("5246-7.4.2-15")]
	[Covers("5246-7.4.6-4")]
	[Covers("5246-7.4.6-6")]
	[Covers("5246-7.4.6-7")]
	[Covers("7925-4.4.4-5")]
	[Covers("8422-2.2-1")]
	[Covers("9846-4.5.1.2-3")]
	[Covers("10015-2-5")]
	[MatrixDataSource]
	public async Task LocalCertificate_SignsOnlyWhereItsKeyUsageAllows(
		[Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix(X509KeyUsageFlags.NonRepudiation, X509KeyUsageFlags.KeyEncipherment)] X509KeyUsageFlags usage,
		[Matrix] bool digitalSignature)
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateSelfSignedWithKeyUsage(digitalSignature ? usage | X509KeyUsageFlags.DigitalSignature : usage);

		// RFC 9846, Section 4.5.1.2, and RFC 5246, Sections 7.4.2 and 7.4.6: a certificate the library sends, as server or client, must let its key make the handshake signatures, so the certificate context, which both take, refuses one whose key usage leaves out digitalSignature.
		if (digitalSignature)
		{
			TlsCertificateContext context = TestCredentials.Context(certificate);
			ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] }).Dispose();
			ProtocolPeers.CreateClientConfiguration(protocol, new DtlsClientOptions { ClientCertificateContexts = [context] }).Dispose();
		}
		else
		{
			await Assert.That(() => TestCredentials.Context(certificate)).Throws<NotSupportedException>().WithMessageContaining("digitalSignature");
		}
	}

	[Test]
	[Covers("9846-4.5.1.2-14")]
	[Covers("9846-6.2-2")]
	[Covers("9846-6.2-9")]
	[MatrixDataSource]
	public async Task RefusedCertificate_GetsTheAlertForWhatIsWrongWithIt(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("expired", "not yet valid", "issued by an unknown CA", "with a signature that does not verify", "for another name", "for client authentication only", "refused by the validator", "refused by the caller")] string problem)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 otherRoot = TestCertificateFactory.CreateEcdsaRoot();
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 leaf = problem switch
		{
			"expired" => Leaf(root, notBefore: now.AddDays(-2), notAfter: now.AddDays(-1)),
			"not yet valid" => Leaf(root, notBefore: now.AddDays(1), notAfter: now.AddDays(2)),
			"for another name" => Leaf(root, dnsName: "other.example"),
			"for client authentication only" => Leaf(root, extendedKeyUsage: "1.3.6.1.5.5.7.3.2"),
			_ => Leaf(root)
		};
		byte[] sent = leaf.RawData;
		if (problem is "with a signature that does not verify")
		{
			// The last byte of an ECDSA signature belongs to its s value, so the certificate still decodes.
			sent[^1] ^= 1;
		}

		TlsAlertDescription? alert = Refusal(protocol, [sent], Trust(problem is "issued by an unknown CA" ? otherRoot : root),
			problem is "refused by the validator" ? static _ => CertificateValidationResult.Invalid(CertificateValidationError.Unspecified) : null,
			problem is "refused by the caller" ? CertificateValidationResult.Invalid(CertificateValidationError.Unspecified) : null);

		// RFC 9846, Section 6.2 and RFC 5246, Section 7.2.2 map time validity, missing trust anchors and invalid signatures to certificate_expired, unknown_ca and bad_certificate respectively.
		// Disallowed key usage receives unsupported_certificate (RFC 9846, Section 4.5.1.2), while a name mismatch or unspecified rejection receives certificate_unknown.
		// macOS reports a signature that does not verify only as a partial chain, so there the certificate is refused as from an unknown CA.
		TlsAlertDescription expected = problem switch
		{
			"expired" or "not yet valid" => TlsAlertDescription.CertificateExpired,
			"issued by an unknown CA" => TlsAlertDescription.UnknownCa,
			"with a signature that does not verify" => OperatingSystem.IsMacOS() ? TlsAlertDescription.UnknownCa : TlsAlertDescription.BadCertificate,
			"for client authentication only" => TlsAlertDescription.UnsupportedCertificate,
			_ => TlsAlertDescription.CertificateUnknown
		};
		await Assert.That(alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("9846-4.5.1.2-14")]
	[Covers("9846-6.2-9")]
	[MatrixDataSource]
	public async Task CertificateForAnotherUsage_GetsItsAlertWhateverItsRevocationStatus(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix] bool softFail)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = Leaf(root, extendedKeyUsage: "1.3.6.1.5.5.7.3.2");
		X509ChainPolicy policy = Trust(root);
		// The leaf names no CRL and no OCSP responder, and nothing is cached, so its revocation status cannot be told either.
		policy.RevocationMode = X509RevocationMode.Offline;
		if (softFail)
		{
			policy.VerificationFlags = X509VerificationFlags.IgnoreEndRevocationUnknown | X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown;
		}

		// PlatformCertificateValidator reports every status of a chain that the platform refuses, the unknown revocation status included even when the flags ignore it, and nothing in the result tells which of them refused the chain.
		// certificate_unknown is for "Some other (unspecified) issue" (RFC 9846, Section 6.2), so the usage that the certificate does not allow, which no flag here ignores, decides the alert.
		await Assert.That(Refusal(protocol, [leaf.RawData], policy)).IsEqualTo(TlsAlertDescription.UnsupportedCertificate);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithoutAHostName_TakesOnlyACertificateThatTheResultTrustsItself(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = Leaf(root);
		Certificate decoded = TestCredentials.Decode(leaf);

		// Without a name to check, a path to a trust anchor says nothing of whom the certificate identifies, so the client refuses it with the certificate_unknown of a name that does not match, as it does a result that vouches without a path; a result that trusts the certificate itself, as a pin of it does, binds it to the server.
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(root), targetHost: null)).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(root), static _ => CertificateValidationResult.Valid, targetHost: null)).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(root), validationResult: CertificateValidationResult.Valid, targetHost: null)).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(root), _ => TestValidators.TrustItself(decoded), targetHost: null)).IsNull();
		await Assert.That(Refusal(protocol, [leaf.RawData], Trust(root), validationResult: TestValidators.TrustItself(decoded), targetHost: null)).IsNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TimestampsThatTheCallbackRefuses_LeaveThePathAsTheValidatorTookIt(TestProtocol protocol)
	{
		using Issuer sha1 = Issuer.Create("sha1WithRSAEncryption");
		using X509Certificate2 intermediate = sha1.Issue("CN=Test Intermediate", Cert.PublicKey);
		Certificate[] path = [TestCredentials.Decode(Cert), TestCredentials.Decode(intermediate)];
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		// A validator that takes a path that misses its root, so that the last signature, with SHA-1, is neither verified nor relied on.
		clientOptions.CertificateValidator = new TestValidators.Delegating(_ => CertificateValidationResult.Create([], path, CertificatePathEnd.MissingIssuer));
		clientOptions.SignedCertificateTimestampValidationCallback = static _ => false;
		CertificateValidationResult? result = null;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(protocol.Versions))
		{
			Validate = peer =>
			{
				result = peer.AcceptWithDefaultValidation();
				return null;
			}
		};

		// The library's rules take the path, and the callback refuses the timestamps of what they take: certificate_unknown, not the bad_certificate of a signature that the path does not rely on.
		// The result that refuses the certificate keeps the path as the validator took it.
		await Assert.That(Conformance.ConformanceHandshake.Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		await Assert.That(result?.Errors ?? []).IsSequenceEqualTo([CertificateValidationError.Unspecified]);
		await Assert.That(result?.Path.Count).IsEqualTo(2);
		await Assert.That(result?.Path[0]).IsSameReferenceAs(path[0]);
		await Assert.That(result?.Path[1]).IsSameReferenceAs(path[1]);
		await Assert.That(result?.PathEnd).IsEqualTo(CertificatePathEnd.MissingIssuer);
	}

	[Test]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task CertificateThatTheRulesRefuse_GoesToNoTimestampCallback(TestProtocol protocol, bool resultOfTheApplication)
	{
		using Issuer sha1 = Issuer.Create("sha1WithRSAEncryption");
		using X509Certificate2 sha1Leaf = sha1.Issue("CN=localhost", Cert.PublicKey);
		CertificateValidationResult path = IssuedByAnchorOf(sha1Leaf, sha1.Root);
		int calls = 0;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = new TestValidators.Delegating(_ => path);
		clientOptions.SignedCertificateTimestampValidationCallback = _ => ++calls > 0;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(protocol.Versions)) { ValidationResult = resultOfTheApplication ? path : null };
		peers.Server.Core.OutgoingMessageFilter = SendInstead(protocol, [sha1Leaf.RawData]);

		// The validator, or the application, takes a path that relies on a SHA-1 signature, which the library's rules refuse with bad_certificate before the callback would see the certificate.
		await Assert.That(Conformance.ConformanceHandshake.Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.BadCertificate);
		await Assert.That(calls).IsEqualTo(0);
	}

	[Test]
	[Covers("9846-4.5.1.2-10")]
	[Covers("9846-4.5.1.2-14")]
	[MatrixDataSource]
	public async Task AcceptedCertificateSignatureAlgorithms_LeaveOutTheSignatureOfTheTrustAnchorAlone([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool resultOfTheApplication)
	{
		// A P-384 root signs itself with SHA-512, which no list here has, and with SHA-384 an intermediate on P-256, which signs the leaf with SHA-256.
		const TlsSignatureScheme p256 = TlsSignatureScheme.EcdsaSecp256r1Sha256, p384 = TlsSignatureScheme.EcdsaSecp384r1Sha384;
		using EcdsaP384 rootKey = EcdsaP384.GenerateKey();
		using EcdsaP256 intermediateKey = EcdsaP256.GenerateKey();
		using EcdsaP256 leafKey = EcdsaP256.GenerateKey();
		Certificate root = TestCertificateFactory.CreateRoot(rootKey, SignatureAlgorithm.EcdsaSha512);
		Certificate intermediate = TestCertificateFactory.CreateIntermediate(root, rootKey, SignatureAlgorithm.EcdsaSha384, intermediateKey);
		Certificate leaf = TestCertificateFactory.CreateLeaf(intermediate, intermediateKey, SignatureAlgorithm.EcdsaSha256, leafKey);
		(string Anchor, CertificateValidationResult Result, TlsSignatureScheme[] ReliedOn)[] paths =
		[
			("the root", CertificateValidationResult.Create([], [leaf, intermediate, root], CertificatePathEnd.TrustAnchor), [p256, p384]),
			// Such an anchor is no certificate of the path, whose last signature is then the anchor's.
			("the root's name and key", CertificateValidationResult.Create([], [leaf, intermediate], CertificatePathEnd.TrustAnchor, trustAnchor: new TrustAnchor(root.Subject.Span, root.PublicKeyInfo)), [p256, p384]),
			("the intermediate", CertificateValidationResult.Create([], [leaf, intermediate], CertificatePathEnd.TrustAnchor), [p256]),
			("the leaf", TestValidators.TrustItself(leaf), []),
			// A validator that reports no path answers for its result itself.
			("not reported", CertificateValidationResult.Valid, [])
		];
		TlsSignatureScheme[][] lists = [[p256, p384], [p256], [p384], [TlsSignatureScheme.Ed25519]];
		foreach ((string anchor, CertificateValidationResult result, TlsSignatureScheme[] reliedOn) in paths)
		{
			foreach (TlsSignatureScheme[] listed in lists)
			{
				int timestampChecks = 0;
				DtlsClientOptions clientOptions = ClientOptions(protocol);
				clientOptions.CertificateValidator = new TestValidators.Delegating(_ => result);
				clientOptions.AcceptedCertificateSignatureAlgorithms = [.. listed];
				clientOptions.SignedCertificateTimestampValidationCallback = _ => ++timestampChecks > 0;
				// The server's certificate signs itself, so the server sends it whatever the client lists, and the path that the validator or the application reports decides.
				using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(protocol.Versions)) { ValidationResult = resultOfTheApplication ? result : null };

				TlsAlertDescription? refusal = Conformance.ConformanceHandshake.Refusal(peers, peers.Client);

				// What the rules refuse goes to no timestamp callback.
				bool refused = reliedOn.Except(listed).Any();
				await Assert.That((anchor, listed[0], listed.Length, refusal, timestampChecks)).IsEqualTo((anchor, listed[0], listed.Length, refused ? TlsAlertDescription.UnsupportedCertificate : null, refused ? 0 : 1));
			}
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PathOutsideTheAcceptedCertificateSignatureAlgorithms_GivesTheResultTheReason(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = Leaf(root);
		CertificateValidationResult accepted = CertificateValidationResult.Create([], [TestCredentials.Decode(leaf), TestCredentials.Decode(root)], CertificatePathEnd.TrustAnchor, "Accepted.");
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedCertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384];
		clientOptions.CertificateValidator = new TestValidators.Delegating(_ => accepted);
		CertificateValidationResult? returned = null;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions())
		{
			Validate = peer =>
			{
				returned = peer.AcceptWithDefaultValidation();
				return null;
			}
		};

		AuthenticationException? failure = await Assert.That(peers.Handshake).Throws<AuthenticationException>();

		// The result is the one that decided, with the validator's path and message, and the exception names the option to change.
		await Assert.That(returned?.Errors ?? []).IsSequenceEqualTo([CertificateValidationError.UnsupportedAlgorithm]);
		await Assert.That(returned?.Path ?? []).IsSequenceEqualTo(accepted.Path);
		await Assert.That(returned?.Message).StartsWith("Accepted.");
		await Assert.That(failure?.InnerException?.Message).Contains(nameof(DtlsClientOptions.AcceptedCertificateSignatureAlgorithms));
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithoutAHostName_RefusesALeafThatATrustAnchorOfANameAndAKeyIssued(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = Leaf(root);
		Certificate issuer = TestCredentials.Decode(root);
		TrustAnchor anchor = new(issuer.Subject.Span, issuer.PublicKeyInfo);

		(CertificateValidationResult? result, TlsException? failure) = ValidateWithoutAHostName(protocol, [leaf.RawData], new TrustAnchorCertificateValidator([anchor], static key => SignatureKey.ImportSubjectPublicKeyInfo(key)));

		// The path holds the leaf alone, as the anchor is no certificate, but the anchor trusts the leaf's issuer, not the leaf, so no name binds the leaf to the server.
		// The result that the session returns keeps the anchor that the validator found.
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		await Assert.That(result?.Errors ?? []).IsSequenceEqualTo([CertificateValidationError.NameMismatch]);
		await Assert.That(result?.Path.Count).IsEqualTo(1);
		await Assert.That(result?.TrustAnchor).IsSameReferenceAs(anchor);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithoutAHostName_ReportsTheMissingName_OnlyForACertificateThatTheValidatorAccepts(TestProtocol protocol)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using X509Certificate2 leaf = Leaf(root);
		using X509Certificate2 pinned = TestCertificateFactory.CreateEcdsaSelfSigned();
		ICertificateValidator pin = new FingerprintCertificateValidator([new CertificateFingerprint(HashAlgorithmName.SHA256, SHA256.HashData(pinned.RawDataMemory.Span))]);

		(CertificateValidationResult? accepted, TlsException? unbound) = ValidateWithoutAHostName(protocol, [leaf.RawData], Trusting(root));
		(CertificateValidationResult? refused, TlsException? unpinned) = ValidateWithoutAHostName(protocol, [Cert.RawData], pin);

		// The validator finds a path to a trust anchor, which no name binds to the server, so the client refuses the certificate for the missing name and says how to give one.
		await Assert.That(unbound?.Alert).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		await Assert.That(accepted?.Errors ?? []).IsSequenceEqualTo([CertificateValidationError.NameMismatch]);
		await Assert.That(unbound?.Message).IsEqualTo("Remote certificate rejected: NameMismatch. No host name binds the certificate to the server: set TargetHost, or validate with a validator that trusts the server's certificate itself.");
		// A pin, which a WebRTC peer validates with and which checks no name, refuses a certificate that it does not match as UntrustedRoot: a name would not make the certificate acceptable, so the refusal is the validator's alone.
		await Assert.That(unpinned?.Alert).IsEqualTo(TlsAlertDescription.UnknownCa);
		await Assert.That(refused?.Errors ?? []).IsSequenceEqualTo([CertificateValidationError.UntrustedRoot]);
		await Assert.That(unpinned?.Message).IsEqualTo("Remote certificate rejected: UntrustedRoot.");
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AcceptWithDefaultValidation_ReturnsTheResultWithWhatTheSessionAdds(TestProtocol protocol)
	{
		using Issuer issuer = Issuer.Create("sha1WithRSAEncryption");
		using X509Certificate2 leaf = issuer.Issue("CN=localhost", Cert.PublicKey);
		Certificate[] path = [TestCredentials.Decode(leaf), TestCredentials.Decode(issuer.Root)];
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = new TestValidators.Delegating(_ => CertificateValidationResult.Create([], path, CertificatePathEnd.TrustAnchor, "Accepted."));
		CertificateValidationResult? returned = null;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions())
		{
			// The server asks for no certificate, so the validation is the client's.
			Validate = peer =>
			{
				returned = peer.AcceptWithDefaultValidation();
				return null;
			}
		};
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? CertificateMessage.Encode13([], [leaf.RawData]) : body;

		await Assert.That(peers.Handshake).Throws<AuthenticationException>();

		// The validator accepts a path that relies on SHA-1, which the session refuses: the result returned is the one that decided, with the error that the session adds, the validator's path and its message, so that the caller sees why.
		await Assert.That(returned?.IsValid).IsFalse();
		await Assert.That(returned?.Errors ?? []).IsSequenceEqualTo([CertificateValidationError.WeakAlgorithm]);
		await Assert.That(returned?.Path.Count).IsEqualTo(2);
		await Assert.That(returned?.Message).StartsWith("Accepted.");
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task CreateCertificateValidationContext_GivesWhatTheValidatorGets(bool onServer)
	{
		CertificateValidationContext? given = null;
		ManualTimeProvider time = new();
		ICertificateValidator validator = new TestValidators.Wrapping(Trusting(Cert), (context, result) =>
		{
			given = context;
			return result;
		});
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(Cert, DtlsProtocols.Dtls13);
		DtlsServerOptions serverOptions = ServerOptionsTrusting(Cert, required: true);
		if (onServer)
		{
			serverOptions.CertificateValidator = validator;
		}
		else
		{
			clientOptions.CertificateValidator = validator;
		}

		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time, HandshakeTimeout = TimeSpan.FromSeconds(20) });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time, HandshakeTimeout = TimeSpan.FromSeconds(20) });
		DtlsEngine validating = onServer ? server : client;
		CertificateValidationContext? created = null;

		new SessionPump(client, server)
		{
			Validate = session =>
			{
				created = session == validating ? session.CreateCertificateValidationContext() : created;
				_ = session.AcceptWithDefaultValidation();
				return null;
			}
		}.Handshake();

		// The context that a caller validates in itself is the one that the context's validator gets: the peer's certificates, the usage of its role, the name of the server that a client expects and none on a server, and the deadline of the handshake on the session's clock.
		await Assert.That(created?.PresentedCertificates.Select(static certificate => certificate.Thumbprint) ?? []).IsSequenceEqualTo([Cert.Thumbprint]);
		await Assert.That(given?.PresentedCertificates.Select(static certificate => certificate.Thumbprint) ?? []).IsSequenceEqualTo([Cert.Thumbprint]);
		await Assert.That(created?.Usage).IsEqualTo(onServer ? CertificateUsage.ClientAuthentication : CertificateUsage.ServerAuthentication);
		await Assert.That(given?.Usage).IsEqualTo(created?.Usage);
		await Assert.That(created?.HostName).IsEqualTo(onServer ? null : "localhost");
		await Assert.That(given?.HostName).IsEqualTo(created?.HostName);
		await Assert.That(created?.Deadline).IsEqualTo(time.GetUtcNow() + TimeSpan.FromSeconds(20));
		await Assert.That(given?.Deadline).IsEqualTo(created?.Deadline);
		await Assert.That(given?.TimeProvider).IsSameReferenceAs(time);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task CreateCertificateValidationContext_Throws_WhenTheClientAnswersWithoutACertificate(bool raw)
	{
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(Cert, DtlsProtocols.Dtls13);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequested = true;
		if (raw)
		{
			clientOptions.ClientRawPublicKeys = [TestCredentials.PrivateKey(Cert)];
			serverOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
			serverOptions.RawPublicKeyValidationCallback = static (_, _) => true;
		}
		else
		{
			// Another CA than that of the client's certificate, which it then does not send.
			serverOptions.ClientCertificateIssuers = [new X500DistinguishedName("CN=Another CA").RawData];
		}

		Exception? refusal = null;
		using ProtocolPeers peers = new(TestProtocol.Dtls13, clientOptions, serverOptions)
		{
			Validate = engine =>
			{
				if (!engine.IsServer)
				{
					engine.AcceptWithDefaultValidation();
					return null;
				}

				refusal = ProtocolTransports.Capture(() => engine.CreateCertificateValidationContext());
				return CertificateValidationResult.Valid;
			}
		};
		peers.Handshake();
		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// The validation stays pending, so an application may still take the raw public key, or a client without a credential.
		await Assert.That(refusal).IsTypeOf<InvalidOperationException>();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("9846-4.5.1.2-14")]
	[Covers("9846-6.2-9")]
	[Arguments("InvalidSignature, UntrustedRoot", TlsAlertDescription.BadCertificate)]
	[Arguments("WeakAlgorithm, UntrustedRoot", TlsAlertDescription.BadCertificate)]
	[Arguments("UnsupportedAlgorithm, Expired", TlsAlertDescription.BadCertificate)]
	[Arguments("Malformed, NameMismatch", TlsAlertDescription.BadCertificate)]
	[Arguments("Expired, UntrustedRoot", TlsAlertDescription.UnknownCa)]
	[Arguments("Expired, Revoked", TlsAlertDescription.CertificateRevoked)]
	[Arguments("Expired, RevocationUnknown", TlsAlertDescription.CertificateExpired)]
	[Arguments("Revoked, RevocationUnknown", TlsAlertDescription.CertificateRevoked)]
	[Arguments("RevocationUnknown, NotValidForUsage", TlsAlertDescription.UnsupportedCertificate)]
	[Arguments("RevocationUnknown, UntrustedRoot", TlsAlertDescription.UnknownCa)]
	[Arguments("RevocationUnknown, NameMismatch", TlsAlertDescription.CertificateUnknown)]
	[Arguments("RevocationUnknown", TlsAlertDescription.CertificateUnknown)]
	[Arguments("NotValidForUsage, NameMismatch", TlsAlertDescription.UnsupportedCertificate)]
	[Arguments("Unspecified", TlsAlertDescription.CertificateUnknown)]
	[Arguments("NameMismatch", TlsAlertDescription.CertificateUnknown)]
	public async Task ValidationErrors_MapToTheCertificateAlertOfTheirReason(string errors, TlsAlertDescription expected)
	{
		// Integrity and key strength errors take precedence over a missing trust anchor, which makes the rest unreliable, followed by revocation, expiry and disallowed usage.
		// Unsupported usage maps to unsupported_certificate (RFC 9846, Section 4.5.1.2), while a name mismatch or unknown revocation status maps to certificate_unknown only when no higher-priority error applies (Section 6.2).
		await Assert.That(CertificateValidation.Alert([.. errors.Split(", ").Select(Enum.Parse<CertificateValidationError>)], stapled: false)).IsEqualTo(expected);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Covers("6066-8-9")]
	[Covers("9846-6.2-9")]
	[Arguments("InvalidOcspResponse", true, TlsAlertDescription.BadCertificateStatusResponse)]
	[Arguments("InvalidOcspResponse, RevocationUnknown", true, TlsAlertDescription.BadCertificateStatusResponse)]
	[Arguments("InvalidOcspResponse, NameMismatch", true, TlsAlertDescription.BadCertificateStatusResponse)]
	[Arguments("InvalidOcspResponse, Unspecified", true, TlsAlertDescription.BadCertificateStatusResponse)]
	[Arguments("InvalidOcspResponse, NotValidForUsage", true, TlsAlertDescription.UnsupportedCertificate)]
	[Arguments("InvalidOcspResponse, Expired", true, TlsAlertDescription.CertificateExpired)]
	[Arguments("InvalidOcspResponse, Revoked", true, TlsAlertDescription.CertificateRevoked)]
	[Arguments("InvalidOcspResponse, UntrustedRoot", true, TlsAlertDescription.UnknownCa)]
	[Arguments("InvalidOcspResponse, InvalidSignature", true, TlsAlertDescription.BadCertificate)]
	[Arguments("InvalidOcspResponse", false, TlsAlertDescription.CertificateUnknown)]
	[Arguments("RevocationUnknown", true, TlsAlertDescription.CertificateUnknown)]
	public async Task RefusedStapledResponse_MapsToBadCertificateStatusResponse_AfterTheAlertsOfTheCertificates(string errors, bool stapled, TlsAlertDescription expected)
	{
		// RFC 6066, Section 8: bad_certificate_status_response for a response that the server stapled and the validator refuses, the more specific alert than certificate_unknown, which a name mismatch or an unknown status gets (9846-6.2-9).
		// It follows the alerts that the certificates get themselves, as the validator checks a response only for a path that passes its other checks.
		// A client whose server stapled nothing, or a server, gets certificate_unknown for InvalidOcspResponse, as RFC 9846, Section 6.2 has clients send the alert for the server's response.
		await Assert.That(CertificateValidation.Alert([.. errors.Split(", ").Select(Enum.Parse<CertificateValidationError>)], stapled)).IsEqualTo(expected);
	}

	/// <summary>
	/// A localhost certificate for the key of <see cref="ProtocolTestBase.Cert" />, which <paramref name="root" /> issues for <paramref name="dnsName" /> with <paramref name="extendedKeyUsage" /> if given, valid from a minute ago for a day unless the dates are given.
	/// </summary>
	private X509Certificate2 Leaf(X509Certificate2 root, string dnsName = "localhost", DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, string? extendedKeyUsage = null)
	{
		CertificateRequest request = new(new X500DistinguishedName("CN=localhost"), Cert.PublicKey, HashAlgorithmName.SHA256);
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName(dnsName);
		request.CertificateExtensions.Add(names.Build());
		if (extendedKeyUsage is not null)
		{
			request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(extendedKeyUsage)], false));
		}

		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		DateTimeOffset now = DateTimeOffset.UtcNow;
		return request.Create(root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey), notBefore ?? now.AddMinutes(-1), notAfter ?? now.AddDays(1), RandomNumberGenerator.GetBytes(8));
	}

	/// <summary>
	/// A localhost certificate for the key of <see cref="ProtocolTestBase.Cert" />, which <paramref name="root" /> issues, whose subjectAltName extension spells out critical FALSE, its default, which DER leaves out (X.690, Section 11.5) and the platforms read anyway.
	/// </summary>
	private X509Certificate2 LeafNotInDer(X509Certificate2 root)
	{
		CertificateRequest request = new(new X500DistinguishedName("CN=localhost"), Cert.PublicKey, HashAlgorithmName.SHA256);
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName("localhost");
		request.CertificateExtensions.Add(names.Build());
		request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		DateTimeOffset now = DateTimeOffset.UtcNow;
		using X509Certificate2 der = request.Create(root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey), now.AddMinutes(-1), now.AddDays(1), RandomNumberGenerator.GetBytes(8));

		// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }; the tbsCertificate is copied up to its extensions ([3]), and each extension written again with its critical field, then signed anew.
		AsnReader certificate = new AsnReader(der.RawDataMemory, AsnEncodingRules.DER).ReadSequence();
		AsnReader tbs = certificate.ReadSequence();
		ReadOnlySpan<byte> signatureAlgorithm = certificate.ReadEncodedValue().Span;
		Asn1Tag extensionsTag = new(TagClass.ContextSpecific, 3, true);
		AsnWriter rewritten = new(AsnEncodingRules.DER);
		using (rewritten.PushSequence())
		{
			while (!tbs.PeekTag().HasSameClassAndValue(extensionsTag))
			{
				rewritten.WriteEncodedValue(tbs.ReadEncodedValue().Span);
			}

			AsnReader extensions = tbs.ReadSequence(extensionsTag).ReadSequence();
			using (rewritten.PushSequence(extensionsTag))
			using (rewritten.PushSequence())
			{
				while (extensions.HasData)
				{
					AsnReader extension = extensions.ReadSequence();
					using (rewritten.PushSequence())
					{
						rewritten.WriteObjectIdentifier(extension.ReadObjectIdentifier());
						rewritten.WriteBoolean(extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && extension.ReadBoolean());
						rewritten.WriteOctetString(extension.ReadOctetString());
					}
				}
			}
		}

		byte[] toBeSigned = rewritten.Encode();
		AsnWriter signed = new(AsnEncodingRules.DER);
		using (signed.PushSequence())
		{
			signed.WriteEncodedValue(toBeSigned);
			signed.WriteEncodedValue(signatureAlgorithm);
			signed.WriteBitString(rootKey.SignData(toBeSigned, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
		}

		return X509CertificateLoader.LoadCertificate(signed.Encode());
	}

	/// <summary>Accepts what the validator found, path and all, as an application that overrides the validator's errors does.</summary>
	private static CertificateValidationResult AcceptPath(CertificateValidationResult result)
	{
		return CertificateValidationResult.Create([], result.Path, result.PathEnd, trustAnchor: result.TrustAnchor);
	}

	/// <summary>
	/// Handshakes over <paramref name="protocol" /> with a server that holds the key of <see cref="ProtocolTestBase.Cert" /> and sends <paramref name="chain" /> in its place, to a client that validates with a PlatformCertificateValidator with <paramref name="policy" />, and returns the alert of the side that refuses, or null when the handshake completes.
	/// </summary>
	/// <remarks>
	/// <paramref name="decide" />, if not null, replaces the validator's result, as an application that wraps the validator does.
	/// <paramref name="validationResult" />, if not null, is what the client reports to SetRemoteCertificateValidationResult instead of running its validator.
	/// <paramref name="targetHost" /> is the name that the client expects the server's certificate to identify, or null for none.
	/// </remarks>
	private TlsAlertDescription? Refusal(TestProtocol protocol, IReadOnlyList<byte[]> chain, X509ChainPolicy policy, Func<CertificateValidationResult, CertificateValidationResult>? decide = null, CertificateValidationResult? validationResult = null, string? targetHost = "localhost")
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.TargetHost = targetHost;
		ICertificateValidator validator = new PlatformCertificateValidator(policy);
		clientOptions.CertificateValidator = decide is null ? validator : new TestValidators.Wrapping(validator, (_, result) => decide(result));
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(protocol.Versions)) { ValidationResult = validationResult };
		peers.Server.Core.OutgoingMessageFilter = SendInstead(protocol, chain);
		try
		{
			peers.Handshake();
			return null;
		}
		catch (Exception exception) when (exception is TlsException or AuthenticationException)
		{
			return (exception as TlsException ?? exception.InnerException as TlsException)?.Alert;
		}
	}

	/// <summary>The result of a validator that trusts <paramref name="root" /> as a name and a key alone, which ends a path of <paramref name="leaf" /> alone.</summary>
	private static CertificateValidationResult IssuedByAnchorOf(X509Certificate2 leaf, X509Certificate2 root)
	{
		Certificate issuer = TestCredentials.Decode(root);
		return CertificateValidationResult.Create([], [TestCredentials.Decode(leaf)], CertificatePathEnd.TrustAnchor, trustAnchor: new TrustAnchor(issuer.Subject.Span, issuer.PublicKeyInfo));
	}

	/// <summary>
	/// Handshakes over <paramref name="protocol" /> with a server that holds the key of <see cref="ProtocolTestBase.Cert" /> and sends <paramref name="chain" /> in its place, to a client without a host name that validates with <paramref name="validator" />, and returns what AcceptWithDefaultValidation gave the client and the client's failure, or null when the handshake completes.
	/// </summary>
	private (CertificateValidationResult? Result, TlsException? Failure) ValidateWithoutAHostName(TestProtocol protocol, IReadOnlyList<byte[]> chain, ICertificateValidator validator)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.TargetHost = null;
		clientOptions.CertificateValidator = validator;
		CertificateValidationResult? result = null;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(protocol.Versions))
		{
			// The server asks for no certificate, so the validation is the client's.
			Validate = peer =>
			{
				result = peer.AcceptWithDefaultValidation();
				return null;
			}
		};
		peers.Server.Core.OutgoingMessageFilter = SendInstead(protocol, chain);
		try
		{
			peers.Handshake();
			return (result, null);
		}
		catch (AuthenticationException exception)
		{
			return (result, exception.InnerException as TlsException);
		}
	}

	/// <summary>Has the server send <paramref name="chain" /> in place of its own certificates.</summary>
	private static Func<HandshakeType, byte[], byte[]> SendInstead(TestProtocol protocol, IReadOnlyList<byte[]> chain)
	{
		return (type, body) => type is HandshakeType.Certificate ? protocol.Versions is DtlsProtocols.Dtls12 ? CertificateMessage.Encode12(chain) : CertificateMessage.Encode13([], chain) : body;
	}

	/// <summary>An rsaEncryption SubjectPublicKeyInfo with a random odd modulus of <paramref name="modulusSize" /> bits, a multiple of 8, and <paramref name="exponent" />.</summary>
	private static byte[] RsaSubjectPublicKeyInfo(int modulusSize, long exponent)
	{
		byte[] modulus = RandomNumberGenerator.GetBytes(modulusSize / 8);
		modulus[0] |= 0x80;
		modulus[^1] |= 1;
		AsnWriter key = new(AsnEncodingRules.DER);
		using (key.PushSequence())
		{
			key.WriteIntegerUnsigned(modulus);
			key.WriteInteger(new BigInteger(exponent));
		}

		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			writer.WriteEncodedValue(TestCertificateFactory.AlgorithmIdentifier("1.2.840.113549.1.1.1", nullParameters: true));
			writer.WriteBitString(key.Encode());
		}

		return writer.Encode();
	}

	/// <summary>What a validator of the application's throws, of a type that overrides its message to throw as it is read.</summary>
	private sealed class UnreadableCryptographicException : CryptographicException
	{
		public override string Message => throw new InvalidOperationException("The message of the validator's exception cannot be read.");
	}

	/// <summary>A root CA and the algorithm, named in its test cases, that it signs certificates with.</summary>
	private sealed class Issuer(X509Certificate2 root, AsymmetricAlgorithm key, X509SignatureGenerator generator) : IDisposable
	{
		public X509Certificate2 Root { get; } = root;

		public X509SignatureGenerator Generator { get; } = generator;

		public static Issuer Create(string algorithm)
		{
			if (algorithm is "dsa-with-sha256")
			{
				DSA dsa = DSA.Create(2048);
				TestCertificateFactory.SignatureGenerator dsaGenerator = new(dsa, TestCertificateFactory.AlgorithmIdentifier("2.16.840.1.101.3.4.3.2", nullParameters: false), data => dsa.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
				return new Issuer(TestCertificateFactory.Create("CN=Test DSA Root", new PublicKey(dsa), new X500DistinguishedName("CN=Test DSA Root"), dsaGenerator), dsa, dsaGenerator);
			}

			if (algorithm.StartsWith("ecdsa", StringComparison.Ordinal))
			{
				X509Certificate2 ecdsaRoot = TestCertificateFactory.CreateEcdsaRoot();
				ECDsa ecdsa = TestCertificateFactory.PrivateEcdsaKey(ecdsaRoot) ?? throw new InvalidOperationException("No ECDSA key.");
				return new Issuer(ecdsaRoot, ecdsa, algorithm is "ecdsa-with-SHA1"
					? new TestCertificateFactory.SignatureGenerator(ecdsa, TestCertificateFactory.AlgorithmIdentifier("1.2.840.10045.4.1", nullParameters: false), data => ecdsa.SignData(data, HashAlgorithmName.SHA1, DSASignatureFormat.Rfc3279DerSequence))
					: new TestCertificateFactory.SignatureGenerator(ecdsa, TestCertificateFactory.AlgorithmIdentifier("1.2.840.10045.4.3.1", nullParameters: false), data => ecdsa.SignHash(Sha224(data), DSASignatureFormat.Rfc3279DerSequence)));
			}

			X509Certificate2 rsaRoot = TestCertificateFactory.CreateRsaRoot();
			RSA rsa = TestCertificateFactory.PrivateRsaKey(rsaRoot) ?? throw new InvalidOperationException("No RSA key.");
			(byte[] algorithmIdentifier, HashAlgorithmName hash, RSASignaturePadding padding) = algorithm switch
			{
				"md5WithRSAEncryption" => (TestCertificateFactory.AlgorithmIdentifier("1.2.840.113549.1.1.4", nullParameters: true), HashAlgorithmName.MD5, RSASignaturePadding.Pkcs1),
				"sha1WithRSAEncryption" => (TestCertificateFactory.AlgorithmIdentifier("1.2.840.113549.1.1.5", nullParameters: true), HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1),
				"sha256WithRSAEncryption" => (TestCertificateFactory.AlgorithmIdentifier("1.2.840.113549.1.1.11", nullParameters: true), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
				"OIW sha1WithRSASignature" => (TestCertificateFactory.AlgorithmIdentifier("1.3.14.3.2.29", nullParameters: true), HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1),
				"RSASSA-PSS with SHA-1" => (TestCertificateFactory.PssAlgorithmIdentifier(TestCertificateFactory.PssParameters(Sha1Oid, Sha1Oid, 20)), HashAlgorithmName.SHA1, RSASignaturePadding.Pss),
				// RSASSA-PSS-params with every field at its default (RFC 4055, Section 3.1).
				"RSASSA-PSS with the default parameters" => (TestCertificateFactory.PssAlgorithmIdentifier([0x30, 0x00]), HashAlgorithmName.SHA1, RSASignaturePadding.Pss),
				"RSASSA-PSS without parameters" => (TestCertificateFactory.PssAlgorithmIdentifier(null), HashAlgorithmName.SHA1, RSASignaturePadding.Pss),
				_ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, null)
			};
			return new Issuer(rsaRoot, rsa, new TestCertificateFactory.SignatureGenerator(rsa, algorithmIdentifier, data => rsa.SignData(data, hash, padding)));
		}

		/// <summary>Issues a certificate for <paramref name="key" />, a CA certificate unless <paramref name="subject" /> is CN=localhost.</summary>
		public X509Certificate2 Issue(string subject, PublicKey key)
		{
			return TestCertificateFactory.Create(subject, key, Root.SubjectName, Generator);
		}

		public void Dispose()
		{
			Root.Dispose();
			key.Dispose();
		}

		private static byte[] Sha224(byte[] data)
		{
			byte[] hash = new byte[28];
			Sha224Core.HashData(data, hash);
			return hash;
		}
	}
}
