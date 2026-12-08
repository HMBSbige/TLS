using CryptoBase.X509;
using System.Security.Cryptography;
using Tls.Crypto.Primitives;

namespace Tls.Engine;

/// <summary>
/// The application's check of the signed certificate timestamps of the server's certificate (RFC 6962), prepared under the session's lock with what the handshake received, and run after the validator and the library's rules.
/// </summary>
/// <param name="callback">The application's callback.</param>
/// <param name="certificates">The certificates that the server presented, its leaf first.</param>
/// <param name="hostName">The name that the server's certificate must identify, for the callback; null for none.</param>
/// <param name="extensionTimestamps">The timestamps of the server's signed_certificate_timestamp; empty for none.</param>
/// <param name="stapledOcspResponse">The DER OCSPResponse that the server stapled; empty for none.</param>
/// <param name="now">The time by the engine's clock when the handshake came to validate the server's certificate, after which a timestamp is in the future.</param>
internal sealed class SignedCertificateTimestampCheck(TlsSignedCertificateTimestampValidationCallback callback, IReadOnlyList<Certificate> certificates, string? hostName, IReadOnlyList<SignedCertificateTimestamp> extensionTimestamps, byte[] stapledOcspResponse, DateTimeOffset now)
{
	/// <summary>The extension of a SingleResponse that holds a SignedCertificateTimestampList in an OCTET STRING (RFC 6962, Section 3.3).</summary>
	public const string OcspExtensionOid = "1.3.6.1.4.1.11129.2.4.5";

	/// <summary>
	/// Hands the timestamps from the three sources to the callback for a <paramref name="verdict" /> that accepts the certificate (RFC 6962, Section 3.3), and refuses the certificate with certificate_unknown when the callback does not accept them.
	/// </summary>
	/// <remarks>
	/// <para>
	/// An embedded list that does not decode makes the certificate malformed, and one of the OCSP response a response that the client must refuse (RFC 6066, Section 8).
	/// A response that does not decode carries no timestamps: the validator, which asked for it, judges it.
	/// A refused result keeps the validator's path and trust anchor.
	/// </para>
	/// <para>
	/// Timestamps ahead of the engine's clock are left out, which a client rejects (RFC 6962, Section 5.2).
	/// </para>
	/// <para>
	/// Only a transport that gave the validation up cancels <paramref name="cancellationToken" />, which then stops the callback from starting.
	/// </para>
	/// </remarks>
	/// <returns><paramref name="verdict" />, or one that refuses the certificate.</returns>
	//= 6962-3-4 6962-3.3-4 6962-5.2-1 6962-5.2-C1
	public CertificateValidation.Verdict Run(CertificateValidation.Verdict verdict, CancellationToken cancellationToken = default)
	{
		CertificateValidationResult result = verdict.Result;
		Certificate leaf = certificates[0];
		// A validator reports the path of the certificate that it was given, the leaf first; any other path tells nothing of its issuer.
		IReadOnlyList<Certificate> path = result.Path is [var first, ..] && first.Encoded.Span.SequenceEqual(leaf.Encoded.Span) ? result.Path : [];
		IReadOnlyList<SignedCertificateTimestamp>? embedded;
		try
		{
			embedded = leaf.GetSignedCertificateTimestamps();
		}
		catch (CryptographicException)
		{
			return Refuse(result, CertificateValidationError.Malformed, "The certificate's extension of signed certificate timestamps does not decode (RFC 6962, Section 3.3).");
		}

		// The issuer's key that the validation established; none for a path that tells no issuer, such as that of a pin of the leaf alone.
		SubjectPublicKeyInfo? issuerKey = path switch
		{
			[_, var next, ..] => next.PublicKeyInfo,
			[_] when result.TrustAnchor is { Certificate: null } anchor => anchor.PublicKeyInfo,
			_ => null
		};
		IReadOnlyList<SignedCertificateTimestamp> stapled;
		try
		{
			stapled = OcspResponseTimestamps(leaf, issuerKey);
		}
		catch (ArgumentException)
		{
			return Refuse(result, CertificateValidationError.InvalidOcspResponse, "The stapled OCSP response's extension of signed certificate timestamps does not decode (RFC 6962, Section 3.3).");
		}

		TlsSignedCertificateTimestampContext context = new(leaf, result, hostName, issuerKey, IssuerKeys(leaf, path, result.TrustAnchor, issuerKey), Past(embedded ?? []), Past(extensionTimestamps), Past(stapled));
		cancellationToken.ThrowIfCancellationRequested();
		return callback(context)
			? verdict
			: Refuse(result, CertificateValidationError.Unspecified, "SignedCertificateTimestampValidationCallback did not accept the signed certificate timestamps.");
	}

	/// <summary>
	/// The keys that the issuer of <paramref name="leaf" /> may have, each encoding once (<see cref="TlsSignedCertificateTimestampContext.IssuerKeys" />): <paramref name="issuerKey" /> first, then that of each certificate of <paramref name="path" />, of <paramref name="anchor" /> and of the server's certificates with the leaf's issuer name, of any key without <paramref name="issuerKey" />, and with it, of its subjectPublicKey under rsaEncryption or id-RSASSA-PSS for an RSA key.
	/// </summary>
	/// <remarks>Only an RSA key has encodings under two algorithms, rsaEncryption and id-RSASSA-PSS (RFC 4055, Section 1.2); the same bits under another algorithm, such as X25519's of an Ed25519 key, are another key.</remarks>
	private List<SubjectPublicKeyInfo> IssuerKeys(Certificate leaf, IReadOnlyList<Certificate> path, TrustAnchor? anchor, SubjectPublicKeyInfo? issuerKey)
	{
		List<SubjectPublicKeyInfo> keys = issuerKey is null ? [] : [issuerKey];
		List<(ReadOnlyMemory<byte> Subject, SubjectPublicKeyInfo Key)> candidates = [.. path.Select(static certificate => (certificate.Subject, certificate.PublicKeyInfo))];
		if (anchor is not null)
		{
			candidates.Add((anchor.Subject, anchor.PublicKeyInfo));
		}

		candidates.AddRange(certificates.Select(static certificate => (certificate.Subject, certificate.PublicKeyInfo)));
		foreach ((ReadOnlyMemory<byte> subject, SubjectPublicKeyInfo key) in candidates)
		{
			if (subject.Span.SequenceEqual(leaf.Issuer.Span)
				&& (issuerKey is null || IsRsa(issuerKey) && IsRsa(key) && key.PublicKey.Span.SequenceEqual(issuerKey.PublicKey.Span))
				&& !keys.Exists(held => held.Encoded.Span.SequenceEqual(key.Encoded.Span)))
			{
				keys.Add(key);
			}
		}

		return keys;
	}

	private static bool IsRsa(SubjectPublicKeyInfo key)
	{
		return key.Algorithm.Oid is RsaPeerKeys.RsaEncryptionOid or RsaPeerKeys.RsassaPssOid;
	}

	/// <summary>
	/// The timestamps of each SingleResponse of the stapled response that names <paramref name="leaf" /> (<see cref="Names" />).
	/// </summary>
	/// <remarks>
	/// Without <paramref name="issuerKey" />, a SingleResponse that the serial number and the issuer's name name may be that of a certificate of another key of the CA, which a response may also carry (RFC 6960, Section 4.2.2.3), so a list in it that does not decode refuses nothing.
	/// </remarks>
	/// <exception cref="ArgumentException">A list of timestamps in a SingleResponse of the certificate does not decode.</exception>
	private IReadOnlyList<SignedCertificateTimestamp> OcspResponseTimestamps(Certificate leaf, SubjectPublicKeyInfo? issuerKey)
	{
		if (stapledOcspResponse.Length is 0)
		{
			return [];
		}

		OcspResponse.Basic? response;
		try
		{
			response = OcspResponse.Decode(stapledOcspResponse) as OcspResponse.Basic;
		}
		catch (ArgumentException)
		{
			// A validator that takes a response which does not decode, such as one that checks no responses, leaves no timestamps to take from it.
			return [];
		}

		if (response is null)
		{
			return [];
		}

		List<SignedCertificateTimestamp> timestamps = [];
		foreach (OcspSingleResponse single in response.Responses)
		{
			if (!single.Extensions.Any(static extension => extension.Oid is OcspExtensionOid) || !Names(single.CertificateId, leaf, issuerKey))
			{
				continue;
			}

			foreach (CertificateExtension extension in single.Extensions)
			{
				if (extension.Oid is not OcspExtensionOid)
				{
					continue;
				}

				try
				{
					timestamps.AddRange(SignedCertificateTimestamp.DecodeExtension(extension.Value.Span));
				}
				catch (ArgumentException) when (issuerKey is null)
				{
				}
			}
		}

		return timestamps.AsReadOnly();
	}

	/// <summary>
	/// Whether <paramref name="id" /> names <paramref name="leaf" /> (RFC 6960, Section 4.1.1): its serial number, and with the hash algorithm of the CertID, the hash of the leaf's issuer name and that of <paramref name="issuerKey" />, unless null.
	/// </summary>
	/// <remarks>
	/// OcspCertificateId.Matches does the same with the issuer's certificate, which a trust anchor of a name and a key does not give; it takes SHA-1, SHA-256, SHA-384 and SHA-512 with NULL or absent parameters.
	/// </remarks>
	private static bool Names(OcspCertificateId id, Certificate leaf, SubjectPublicKeyInfo? issuerKey)
	{
		HashAlgorithmName? hash = id.HashAlgorithm.Parameters.Span is not ([] or [0x05, 0x00]) ? null : id.HashAlgorithm.Oid switch
		{
			"1.3.14.3.2.26" => HashAlgorithmName.SHA1,
			"2.16.840.1.101.3.4.2.1" => HashAlgorithmName.SHA256,
			"2.16.840.1.101.3.4.2.2" => HashAlgorithmName.SHA384,
			"2.16.840.1.101.3.4.2.3" => HashAlgorithmName.SHA512,
			_ => null
		};

		return hash is { } name
			&& id.SerialNumber.Span.SequenceEqual(leaf.SerialNumber.Span)
			&& id.IssuerNameHash.Span.SequenceEqual(CryptographicOperations.HashData(name, leaf.Issuer.Span))
			&& (issuerKey is null || id.IssuerKeyHash.Span.SequenceEqual(CryptographicOperations.HashData(name, issuerKey.PublicKey.Span)));
	}

	private IReadOnlyList<SignedCertificateTimestamp> Past(IReadOnlyList<SignedCertificateTimestamp> timestamps)
	{
		return timestamps.Any(timestamp => timestamp.Timestamp > now) ? [.. timestamps.Where(timestamp => timestamp.Timestamp <= now)] : timestamps;
	}

	/// <summary>Refuses the certificate that the library's rules accepted, for <paramref name="reason" />, with the alert of <paramref name="error" />: bad_certificate, bad_certificate_status_response or certificate_unknown.</summary>
	private static CertificateValidation.Verdict Refuse(CertificateValidationResult result, CertificateValidationError error, string reason)
	{
		CertificateValidationResult refused = CertificateValidationResult.Create([error], result.Path, result.PathEnd, CertificateValidation.WithReason(result.Message, reason), result.TrustAnchor);
		return new CertificateValidation.Verdict(refused, CertificateValidation.Alert(refused.Errors, stapled: true), reason);
	}
}
