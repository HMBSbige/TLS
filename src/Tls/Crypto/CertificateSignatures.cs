using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography;

namespace Tls.Crypto;

/// <summary>The code points that name a certificate's signature algorithm (RFC 5280, Section 4.1.1.2), and whether a certificate signs itself.</summary>
internal static class CertificateSignatures
{
	/// <summary>
	/// The signature_algorithms code points that name the algorithm that signed <paramref name="certificate" /> in <paramref name="protocol" /> (RFC 5246, Section 7.4.1.4.1; RFC 9846, Section 4.3.3).
	/// </summary>
	/// <remarks>
	/// <para>
	/// For rsa_pss_* schemes, <see cref="AlgorithmIdentifier.TryGetSignatureAlgorithm" /> requires SHA-2, MGF1 with the same hash, a hash-length salt and trailer field 1 (RFC 9846, Section 4.3.3).
	/// </para>
	/// <para>
	/// <paramref name="issuerKey" /> is the issuer's key, or null when unknown.
	/// It picks between rsa_pss_rsae_* and rsa_pss_pss_*, and in 1.3 an ECDSA key must be on the ECDSA scheme's curve.
	/// </para>
	/// </remarks>
	/// <returns>The code points; empty when none fits.</returns>
	public static ushort[] GetSchemes(Certificate certificate, SubjectPublicKeyInfo? issuerKey, Versions protocol)
	{
		if (!certificate.SignatureAlgorithm.TryGetSignatureAlgorithm(out SignatureAlgorithm algorithm))
		{
			return [];
		}

		return algorithm switch
		{
			SignatureAlgorithm.RsaPkcs1Sha256 => [(ushort)SignatureScheme.RsaPkcs1Sha256],
			SignatureAlgorithm.RsaPkcs1Sha384 => [(ushort)SignatureScheme.RsaPkcs1Sha384],
			SignatureAlgorithm.RsaPkcs1Sha512 => [(ushort)SignatureScheme.RsaPkcs1Sha512],
			SignatureAlgorithm.EcdsaSha256 => EcdsaSchemes(SignatureScheme.EcdsaSecp256r1Sha256, PublicKeyAlgorithm.EcP256, issuerKey, protocol),
			SignatureAlgorithm.EcdsaSha384 => EcdsaSchemes(SignatureScheme.EcdsaSecp384r1Sha384, PublicKeyAlgorithm.EcP384, issuerKey, protocol),
			SignatureAlgorithm.EcdsaSha512 => EcdsaSchemes(SignatureScheme.EcdsaSecp521r1Sha512, PublicKeyAlgorithm.EcP521, issuerKey, protocol),
			SignatureAlgorithm.RsaPssSha256 => PssSchemes(SignatureScheme.RsaPssRsaeSha256, SignatureScheme.RsaPssPssSha256, issuerKey),
			SignatureAlgorithm.RsaPssSha384 => PssSchemes(SignatureScheme.RsaPssRsaeSha384, SignatureScheme.RsaPssPssSha384, issuerKey),
			SignatureAlgorithm.RsaPssSha512 => PssSchemes(SignatureScheme.RsaPssRsaeSha512, SignatureScheme.RsaPssPssSha512, issuerKey),
			SignatureAlgorithm.Ed25519 => [(ushort)SignatureScheme.Ed25519],
			SignatureAlgorithm.Ed448 => [(ushort)SignatureScheme.Ed448],
			SignatureAlgorithm.SM2SM3 => [(ushort)SignatureScheme.Sm2SigSm3],
			_ => []
		};
	}

	/// <summary>
	/// Whether <paramref name="certificate" /> is self-signed (RFC 5280, Section 3.2): its issuer is its subject and its own key verifies its signature.
	/// Such a certificate may begin a path whose first signature is not validated (RFC 9846, Sections 4.3.3 and 4.5.1.2).
	/// </summary>
	/// <remarks>
	/// When the library cannot verify the signature, such as the MD5 or SHA-1 signature of an old root, the names and key identifiers decide (<see cref="IsSelfIssuedWithItsOwnKey" />).
	/// The signature check is costly, so call this only for decisions made once, such as when an identity is created.
	/// </remarks>
	public static bool IsSelfSigned(Certificate certificate)
	{
		return certificate.Subject.Span.SequenceEqual(certificate.Issuer.Span) && (Verifies(certificate, certificate.PublicKeyInfo) ?? IsSelfIssuedWithItsOwnKey(certificate));
	}

	/// <summary>
	/// Whether <paramref name="certificate" /> is self-issued with its own key, judged without verifying the signature: its issuer is its subject (RFC 5280, Section 3.2), and its authority key identifier, when present, equals its subject key identifier.
	/// </summary>
	/// <remarks>
	/// RFC 5280 requires a subject key identifier in CA certificates (Section 4.2.1.2) and lets a self-signed one omit the authority key identifier (Section 4.2.1.1).
	/// A key rollover certificate, whose authority key identifier names the CA's other key, does not count.
	/// When the authority key identifier is present, a missing or undecodable subject key identifier prevents a match.
	/// An undecodable authority key identifier extension also prevents a match, so the certificate's signature is validated as usual.
	/// </remarks>
	//= 9846-4.5.1.3-4
	public static bool IsSelfIssuedWithItsOwnKey(Certificate certificate)
	{
		if (!certificate.Subject.Span.SequenceEqual(certificate.Issuer.Span))
		{
			return false;
		}

		try
		{
			return certificate.GetAuthorityKeyIdentifier()?.KeyIdentifier is not { } authority || certificate.GetSubjectKeyIdentifier() is { } subjectKey && authority.Span.SequenceEqual(subjectKey.Span);
		}
		catch (CryptographicException)
		{
			return false;
		}
	}

	/// <summary>Whether <paramref name="key" /> verifies the signature of <paramref name="certificate" />; null when the library does not support the signature algorithm or cannot import the key.</summary>
	/// <remarks>The key is a CA's, of any algorithm that CryptoBase verifies certificates with, such as ML-DSA, not only one that signs handshakes.</remarks>
	public static bool? Verifies(Certificate certificate, SubjectPublicKeyInfo key)
	{
		if (!certificate.SignatureAlgorithm.TryGetSignatureAlgorithm(out _))
		{
			return null;
		}

		ISignatureKey imported;
		try
		{
			imported = SignatureKey.ImportSubjectPublicKeyInfo(key.Encoded.Span);
		}
		catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
		{
			return null;
		}

		using (imported)
		{
			return certificate.VerifySignature(imported);
		}
	}

	/// <summary>
	/// The code point of an ECDSA signature with the hash of <paramref name="scheme" />; none in 1.3 when the issuer's key is on an ECDSA curve other than <paramref name="curve" />.
	/// An issuer key that is not an ECDSA key cannot have made an ECDSA signature, so the real issuer counts as unknown.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A 1.3 ECDSA scheme names the curve as well as the hash (RFC 9846, Section 4.3.3), so a P-384 issuer's SHA-256 signature matches no scheme.
	/// In 1.2 the pair identifies ECDSA and its hash, regardless of the issuer's curve (RFC 9846, Section 4.3.3).
	/// </para>
	/// <para>
	/// An unknown issuer, such as a trust anchor the peer holds, counts as on the scheme's curve; otherwise such chains would only go as the fallback of RFC 9846, Section 4.5.1.2.
	/// An SM2 key is not an ECDSA key here, as it signs with sm2sig_sm3.
	/// </para>
	/// </remarks>
	//= 9846-4.3.3-1 9846-4.5.1.2-9
	private static ushort[] EcdsaSchemes(SignatureScheme scheme, PublicKeyAlgorithm curve, SubjectPublicKeyInfo? issuerKey, Versions protocol)
	{
		return protocol is Versions.V12 || issuerKey?.KeyAlgorithm is not (PublicKeyAlgorithm.EcP256 or PublicKeyAlgorithm.EcP384 or PublicKeyAlgorithm.EcP521) || issuerKey.KeyAlgorithm == curve ? [(ushort)scheme] : [];
	}

	/// <summary>
	/// The rsa_pss_rsae_* or rsa_pss_pss_* code point for an issuer key of that type (RFC 9846, Section 4.3.3), or both when the issuer is unknown.
	/// An issuer key of another type cannot have made an RSASSA-PSS signature, so the real issuer counts as unknown.
	/// </summary>
	private static ushort[] PssSchemes(SignatureScheme rsae, SignatureScheme pss, SubjectPublicKeyInfo? issuerKey)
	{
		return issuerKey?.KeyAlgorithm switch
		{
			PublicKeyAlgorithm.Rsa => [(ushort)rsae],
			PublicKeyAlgorithm.RsaPss => [(ushort)pss],
			_ => [(ushort)rsae, (ushort)pss]
		};
	}
}
