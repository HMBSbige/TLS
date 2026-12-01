using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;

namespace Tls.Tests;

/// <summary>
/// A local ECDSA key of a certificate or a raw public key signs with the caller's key itself.
/// CryptoBase's ECDSA types, as which SignatureKey imports a PKCS #8 key, use hedged nonces derived from the private key, the hash and fresh randomness, unlike deterministic ECDSA (RFC 6979).
/// </summary>
[RunsTls]
[RunsDtls]
public class LocalEcdsaKeyTests
{
	private static readonly byte[] Content = "content"u8.ToArray();

	[Test]
	[Covers("8422-5.10-3")]
	[Covers("9325-4.2-4")]
	[Covers("9846-C.3-1")]
	[MatrixDataSource]
	public async Task CryptoBaseKey_SignsWithANewNonceEachTime([Matrix(256, 384, 521)] int curve, [Matrix(false, true)] bool rawPublicKey)
	{
		(ECCurve named, Type expected, SignatureScheme scheme, HashAlgorithmName hash) = curve switch
		{
			256 => (ECCurve.NamedCurves.nistP256, typeof(EcdsaP256), SignatureScheme.EcdsaSecp256r1Sha256, HashAlgorithmName.SHA256),
			384 => (ECCurve.NamedCurves.nistP384, typeof(EcdsaP384), SignatureScheme.EcdsaSecp384r1Sha384, HashAlgorithmName.SHA384),
			_ => (ECCurve.NamedCurves.nistP521, typeof(EcdsaP521), SignatureScheme.EcdsaSecp521r1Sha512, HashAlgorithmName.SHA512)
		};
		using ECDsa ecdsa = ECDsa.Create(named);
		byte[] subjectPublicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();
		using ISignatureKey privateKey = SignatureKey.ImportPkcs8PrivateKey(ecdsa.ExportPkcs8PrivateKey());
		CertificateKey key;
		if (rawPublicKey)
		{
			key = CertificateKey.FromLocalKey(privateKey, "key", "The raw public key's");
		}
		else
		{
			using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned(ecdsa);
			key = TlsCertificateContext.Create([TestCredentials.Decode(certificate)], privateKey).Identity.Key;
		}

		byte[] first = key.Sign(scheme, Content);
		byte[] second = key.Sign(scheme, Content);
		using ECDsa verifier = ECDsa.Create();
		verifier.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
		using CertificateKey peer = CertificateKey.FromSubjectPublicKeyInfo(SubjectPublicKeyInfo.Decode(subjectPublicKeyInfo)) ?? throw new InvalidOperationException("No peer key.");

		await Assert.That(key.Key).IsSameReferenceAs(privateKey);
		await Assert.That(key.Key.GetType()).IsEqualTo(expected);
		// Fresh nonce randomness makes two signatures of the same content differ; deterministic ECDSA would repeat them.
		await Assert.That(Convert.ToHexString(second)).IsNotEqualTo(Convert.ToHexString(first));
		// The platform and peer verifiers both accept the ANSI X9.62 DER encoding (RFC 8422, Section 5.10).
		foreach (byte[] signature in (byte[][])[first, second])
		{
			await Assert.That(verifier.VerifyData(Content, signature, hash, DSASignatureFormat.Rfc3279DerSequence)).IsTrue();
			await Assert.That(peer.Verify(scheme, Content, signature)).IsTrue();
		}
	}
}
