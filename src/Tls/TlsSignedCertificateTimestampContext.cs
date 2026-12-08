using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;

namespace Tls;

/// <summary>The signed certificate timestamps (RFC 6962) that a client received for the server's certificate, for <see cref="TlsSignedCertificateTimestampValidationCallback" /> to check.</summary>
/// <remarks>
/// <para>
/// A server delivers timestamps in three ways, all of which the client takes (RFC 6962, Section 3.3): embedded in the certificate, in the signed_certificate_timestamp extension, and in the stapled OCSP response.
/// Each list holds the timestamps of version 1 in the order that they came, without those whose time is ahead of the engine's clock, which a client rejects (RFC 6962, Section 5.2), and without those of a version that CryptoBase.X509 does not know, which it cannot read.
/// </para>
/// <para>
/// The library verifies no timestamp, as only the application knows the keys of the logs that it trusts: <see cref="VerifyTimestamp" /> verifies one with the key of its log.
/// </para>
/// <para>
/// The context and its lists never change, and stay valid after the callback returns.
/// </para>
/// </remarks>
public sealed class TlsSignedCertificateTimestampContext
{
	internal TlsSignedCertificateTimestampContext(Certificate certificate, CertificateValidationResult validationResult, string? hostName, SubjectPublicKeyInfo? issuerKey, List<SubjectPublicKeyInfo> issuerKeys, IReadOnlyList<SignedCertificateTimestamp> embeddedTimestamps, IReadOnlyList<SignedCertificateTimestamp> extensionTimestamps, IReadOnlyList<SignedCertificateTimestamp> ocspResponseTimestamps)
	{
		Certificate = certificate;
		ValidationResult = validationResult;
		HostName = hostName;
		IssuerKey = issuerKey;
		IssuerKeys = issuerKeys.AsReadOnly();
		EmbeddedTimestamps = embeddedTimestamps;
		ExtensionTimestamps = extensionTimestamps;
		OcspResponseTimestamps = ocspResponseTimestamps;
	}

	/// <summary>The server's certificate, the leaf, which the timestamps are for.</summary>
	public Certificate Certificate { get; }

	/// <summary>The certificate validator's result, which accepts <see cref="Certificate" />, with the path and trust anchor that it found, such as for a policy that applies to publicly trusted CAs alone.</summary>
	public CertificateValidationResult ValidationResult { get; }

	/// <summary>The name that <see cref="Certificate" /> was validated for, such as for a policy of its own per server: the engine's TargetHostName, which is TargetHost unless the engine's options name another, or the public name of a rejected ECH configuration; null without one.</summary>
	public string? HostName { get; }

	/// <summary>
	/// The key of the issuer of <see cref="Certificate" /> that the validation established: that of the next certificate of the validated path, or of the trust anchor of a name and a key that a path of the certificate alone ends at; null when the validation tells no issuer, such as for a pin of the certificate alone or a validator that reports no path.
	/// </summary>
	public SubjectPublicKeyInfo? IssuerKey { get; }

	/// <summary>
	/// The keys that the issuer of <see cref="Certificate" /> may have, each encoding once, for the timestamps of its precertificate: <see cref="IssuerKey" /> first, then that of each certificate of the validated path, of its trust anchor and of the certificates that the server sent, with the issuer's name and, for an RSA IssuerKey, its subjectPublicKey under rsaEncryption or id-RSASSA-PSS; without IssuerKey, of any key.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A timestamp of the precertificate signs the hash of the issuer's key as the CA's certificate that the log took encodes it (RFC 6962, Section 3.2), which may differ from the validated one, such as id-RSASSA-PSS for rsaEncryption, so a timestamp counts when one of them verifies it.
	/// </para>
	/// <para>
	/// Without IssuerKey, the keys are of certificates of the issuer's name that nothing validated, such as those that the server sent beside a pinned certificate: a log's signature that one of them verifies binds the timestamp to the certificate and that key, but not to a CA that the validation trusts.
	/// </para>
	/// </remarks>
	public IReadOnlyList<SubjectPublicKeyInfo> IssuerKeys { get; }

	/// <summary>The timestamps that <see cref="Certificate" /> embeds in its extension 1.3.6.1.4.1.11129.2.4.2 (RFC 6962, Section 3.3).</summary>
	public IReadOnlyList<SignedCertificateTimestamp> EmbeddedTimestamps { get; }

	/// <summary>The timestamps of the server's signed_certificate_timestamp: that of the (D)TLS 1.2 ServerHello (RFC 6962, Section 3.3.1), or of the leaf's CertificateEntry in (D)TLS 1.3 (RFC 9846, Section 4.5.1.1).</summary>
	public IReadOnlyList<SignedCertificateTimestamp> ExtensionTimestamps { get; }

	/// <summary>
	/// The timestamps of the extension 1.3.6.1.4.1.11129.2.4.5 of the stapled OCSP response (RFC 6962, Section 3.3), in each SingleResponse for <see cref="Certificate" />: one whose CertID has its serial number and the hashes of its issuer's name and of <see cref="IssuerKey" />, or of the name alone without it (RFC 6960, Section 4.1.1).
	/// The client computes those hashes with SHA-1, SHA-256, SHA-384 or SHA-512, as the CertID names, so one of another algorithm names no certificate.
	/// A client asks for a response only when its certificate validator checks one (<see cref="ICertificateValidator.UsesStapledOcspResponse" />).
	/// </summary>
	public IReadOnlyList<SignedCertificateTimestamp> OcspResponseTimestamps { get; }

	/// <summary>Whether <paramref name="logKey" /> verifies <paramref name="timestamp" /> for <see cref="Certificate" /> (RFC 6962, Section 3.2): over the certificate, or over its precertificate with one of <see cref="IssuerKeys" />.</summary>
	/// <remarks>
	/// An embedded timestamp signs the precertificate; one from the extension or the OCSP response signs the certificate, or its precertificate when the CA gave the log that, which the timestamp does not tell.
	/// The method verifies the signature alone: that <paramref name="logKey" /> is the key of a log that the application trusts, the one that the timestamp's LogId names, is the application's to check.
	/// </remarks>
	/// <exception cref="ArgumentNullException"><paramref name="timestamp" /> or <paramref name="logKey" /> is null.</exception>
	public bool VerifyTimestamp(SignedCertificateTimestamp timestamp, ISignatureKey logKey)
	{
		ArgumentNullException.ThrowIfNull(timestamp);
		ArgumentNullException.ThrowIfNull(logKey);
		return timestamp.VerifySignature(logKey, Certificate) || IssuerKeys.Any(key => timestamp.VerifyPrecertificateSignature(logKey, Certificate, key));
	}
}
