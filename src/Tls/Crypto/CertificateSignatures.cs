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
	/// <para><paramref name="issuerKey" /> is the issuer's key, or null when unknown (<see cref="SignatureSchemes.OfCertificateSignature" />).</para>
	/// </remarks>
	/// <returns>The code points; empty when none fits.</returns>
	//= 9881-2-1 9881-3-1 9881-3-2 9881-3-4 9881-8.3-1
	public static TlsSignatureScheme[] GetSchemes(Certificate certificate, SubjectPublicKeyInfo? issuerKey, Versions protocol)
	{
		return certificate.SignatureAlgorithm.TryGetSignatureAlgorithm(out SignatureAlgorithm algorithm) ? SignatureSchemes.OfCertificateSignature(algorithm, issuerKey?.KeyAlgorithm, protocol) : [];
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
	/// <remarks>The key is a CA's, of any algorithm that CryptoBase verifies certificates with, not only one that signs handshakes.</remarks>
	//= 9881-3-C1 9881-8.3-1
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
}
