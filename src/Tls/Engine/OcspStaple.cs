using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using CryptoBase.X509;

namespace Tls.Engine;

/// <summary>The OCSP response that a server staples to a certificate, and the times between which it staples it.</summary>
/// <remarks>Immutable, so the handshakes of every context that holds the certificate share it.</remarks>
/// <param name="encoded">The DER OCSPResponse, never empty.</param>
/// <param name="start">The first time to staple the response; null for an unchecked response.</param>
/// <param name="expiration">The last time to staple the response; null for an unchecked response.</param>
internal sealed class OcspStaple(byte[] encoded, DateTimeOffset? start, DateTimeOffset? expiration)
{
	/// <summary>
	/// The allowed difference between client and server clocks.
	/// <see cref="Check" /> accepts a thisUpdate, or a delegated responder's notBefore, up to this far ahead.
	/// A server stops stapling this long before nextUpdate, or that certificate's notAfter, so a client whose clock runs ahead still accepts the response.
	/// </summary>
	public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

	public byte[] Encoded { get; } = encoded;

	public DateTimeOffset? Start { get; } = start;

	public DateTimeOffset? Expiration { get; } = expiration;

	/// <summary>Whether a handshake at <paramref name="now" /> staples the response; an unchecked response is always current.</summary>
	public bool IsCurrent(DateTimeOffset now)
	{
		return (Start is not { } start || start <= now) && (Expiration is not { } expiration || now <= expiration);
	}

	/// <summary>
	/// Checks the status, signer and validity window for stapling <paramref name="source" /> for <paramref name="certificate" /> at <paramref name="now" />, allowing <see cref="ClockSkew" /> (RFC 6960, Sections 3.2 and 4.2.2, and RFC 6066, Section 8).
	/// </summary>
	/// <remarks>
	/// <para>
	/// The response must be a successful basic response.
	/// Every SingleResponse whose CertID names <paramref name="certificate" /> and <paramref name="issuer" /> must say good, with a thisUpdate at most <see cref="ClockSkew" /> ahead and a nextUpdate at least <see cref="ClockSkew" /> away, and signed certificate timestamps, if any, that decode.
	/// A missing nextUpdate is refused although RFC 6960, Section 4.2.2.1 allows it: clients of RFC 5019 and RFC 9919 reject it, and it sets when stapling ends.
	/// Critical extensions in the response are refused, because the check processes none (<see cref="CriticalExtensionOfTheResponse" />).
	/// </para>
	/// <para>
	/// The signer must be an authorized responder (RFC 6960, Section 4.2.2.2), as <see cref="OcspResponse.Basic.FindResponder" /> finds it: <paramref name="issuer" /> itself, or a certificate in the response that the ResponderID names, that <paramref name="issuer" /> issued with id-kp-OCSPSigning, and whose extensions, algorithm and key pass the policy of CryptoBase's validator, an RSA key of at least 2048 bits among them.
	/// Its key, as that of <paramref name="issuer" />, may be of any algorithm that CryptoBase verifies with, as for a CA, not only one that signs handshakes.
	/// A delegated responder, the first certificate found, must also be valid at <paramref name="now" /> within the same allowance.
	/// The subject of <paramref name="issuer" /> must be the certificate's issuer name, and its key must verify the certificate's signature, as a client finds the issuer, even when the certificate is its own issuer.
	/// A responder that clients trust by local configuration cannot be checked here, and is refused.
	/// </para>
	/// <para>
	/// Stapling starts at the later of the latest matching thisUpdate and the delegated responder's notBefore.
	/// It ends <see cref="ClockSkew" /> before the earlier of the earliest matching nextUpdate and the responder's notAfter.
	/// </para>
	/// </remarks>
	/// <exception cref="ArgumentException">The response fails a stapling check.</exception>
	/// <exception cref="NotSupportedException">The library cannot verify a signature algorithm or a key that the check needs.</exception>
	public static OcspStaple Check(ReadOnlySpan<byte> source, Certificate certificate, Certificate issuer, DateTimeOffset now, string paramName)
	{
		OcspResponse decoded;
		try
		{
			decoded = OcspResponse.Decode(source);
		}
		catch (ArgumentException exception)
		{
			throw new ArgumentException("The OCSP response is not a DER OCSPResponse (RFC 6960, Section 4.2.1).", paramName, exception);
		}

		OcspResponse.Basic response = decoded switch
		{
			OcspResponse.Basic basic => basic,
			OcspResponse.Error error => throw new ArgumentException($"The OCSP response has the status {error.Status}, and so holds no certificate status (RFC 6960, Section 4.2.1).", paramName),
			OcspResponse.Other other => throw new ArgumentException($"The OCSP response is of the type {other.ResponseType}, not id-pkix-ocsp-basic (RFC 6960, Section 4.2.1).", paramName)
		};

		DateTimeOffset? start = null;
		DateTimeOffset? end = null;
		foreach (OcspSingleResponse single in response.Responses)
		{
			if (!single.CertificateId.Matches(certificate, issuer))
			{
				continue;
			}

			if (RefusedStatus(single.Status) is { } status)
			{
				throw new ArgumentException($"The OCSP response gives the certificate the status {status}, with which a client that asked for it fails the handshake (RFC 6066, Section 8).", paramName);
			}

			CheckTimestamps(single, paramName);

			DateTimeOffset nextUpdate = CheckValidity(single.ThisUpdate, single.NextUpdate, now, paramName);
			start = Later(start, single.ThisUpdate);
			end = Earlier(end, nextUpdate);
		}

		if (start is not { } thisUpdate || end is not { } firstNextUpdate)
		{
			throw new ArgumentException("The OCSP response holds no status for the certificate as its issuer issued it: no CertID has the serial number of the certificate and the hashes of the issuer's name and key (RFC 6960, Section 4.1.1).", paramName);
		}

		if (CriticalExtensionOfTheResponse(response) is { } critical)
		{
			throw new ArgumentException($"The OCSP response has the critical extension {critical.Oid} in {critical.Place}, which the library does not recognize or cannot process, and for which a client that does not either rejects the response (RFC 6960, Section 4.4; RFC 5280, Section 4.2); {nameof(TlsCertificateContext.UpdateOcspResponseUnchecked)} sets the response without the check, for clients known to take it.", paramName);
		}

		if (!response.SignatureAlgorithm.TryGetSignatureAlgorithm(out _))
		{
			throw new NotSupportedException($"The OCSP response is signed with the algorithm {response.SignatureAlgorithm.Oid}, which the library does not verify.");
		}

		using ISignatureKey issuerKey = ImportKey(issuer);
		// RFC 6960, Section 4.2.2.2: a delegation counts only if the delegated certificate and the checked certificate were signed by the same key.
		// The CertID names the issuer given, which may share the name but not the key of the CA that signed the leaf, as after a CA key rollover.
		// A client takes the CA whose key verifies the leaf, and would find no status for it.
		// A self-signed leaf, its own issuer, is verified too: names and key identifiers alone do not tell it from one that another key signed.
		if (!certificate.SignatureAlgorithm.TryGetSignatureAlgorithm(out _))
		{
			throw new NotSupportedException($"The certificate is signed with the algorithm {certificate.SignatureAlgorithm.Oid}, which the library does not verify, so it cannot tell whether the issuer of the OCSP response signed it.");
		}

		if (!certificate.VerifySignature(issuerKey))
		{
			throw new ArgumentException("The OCSP response holds no status for the certificate as its issuer issued it: its CertID names the issuer given, which did not sign the certificate, while a client takes the issuer whose key verifies it (RFC 6960, Sections 4.1.1 and 4.2.2.2).", paramName);
		}

		// A client finds the issuer by the certificate's issuer name, and a responder named byName by the issuer's subject, so an issuer of another name with the same key, which the CertID and the signatures would take, is not the one that a client finds.
		if (!issuer.Subject.Span.SequenceEqual(certificate.Issuer.Span))
		{
			throw new ArgumentException("The OCSP response holds no status that a client finds for the certificate: the subject of the issuer given is not the certificate's issuer name, by which a client finds the issuer (RFC 5280, Section 6.1; RFC 6960, Section 4.2.2.2).", paramName);
		}

		Certificate responder = response.FindResponder(issuer, SignatureKey.ImportSubjectPublicKeyInfo, out string? problem)
			?? throw new ArgumentException($"The OCSP response is not signed by an authorized responder of the certificate's issuer (RFC 6960, Section 4.2.2.2): {problem} {nameof(TlsCertificateContext.UpdateOcspResponseUnchecked)} sets a response without the check, for clients known to take it.", paramName);
		if (ReferenceEquals(responder, issuer))
		{
			return Create(source, thisUpdate, firstNextUpdate, paramName);
		}

		// FindResponder checks no time: a delegated responder's certificate must be valid now, within the allowance for clocks.
		return ValidityError(responder, now) is { } untimely
			? throw new ArgumentException(untimely, paramName)
			: Create(source, Later(thisUpdate, responder.NotBefore), Earlier(firstNextUpdate, responder.NotAfter), paramName);
	}

	/// <summary>Checks a SingleResponse's thisUpdate and nextUpdate (RFC 6960, Section 4.2.2.1) and returns the nextUpdate.</summary>
	private static DateTimeOffset CheckValidity(DateTimeOffset thisUpdate, DateTimeOffset? nextUpdate, DateTimeOffset now, string paramName)
	{
		if (thisUpdate > now + ClockSkew)
		{
			throw new ArgumentException($"The OCSP response has a thisUpdate of {thisUpdate:u}, which is yet to come, by more than the {ClockSkew.TotalMinutes} minutes allowed for the clock of its responder (RFC 6960, Section 4.2.2.1).", paramName);
		}

		if (nextUpdate is not { } next)
		{
			throw new ArgumentException($"The OCSP response has no nextUpdate, so no time is known until which every client takes it: a client of RFC 5019 or RFC 9919 rejects it, and the others take it for as long as they each see fit; {nameof(TlsCertificateContext.UpdateOcspResponseUnchecked)} sets it without the check.", paramName);
		}

		if (next < thisUpdate)
		{
			throw new ArgumentException($"The OCSP response has a nextUpdate of {next:u}, before its thisUpdate of {thisUpdate:u} (RFC 6960, Section 4.2.2.1).", paramName);
		}

		if (next < now)
		{
			throw new ArgumentException($"The OCSP response has expired: its nextUpdate is {next:u} (RFC 6960, Section 4.2.2.1).", paramName);
		}

		if (next - ClockSkew < now)
		{
			throw new ArgumentException($"The OCSP response expires too soon: its nextUpdate of {next:u} is less than {ClockSkew.TotalMinutes} minutes away, and a server stops stapling a response {ClockSkew.TotalMinutes} minutes before its nextUpdate, for the clients whose clocks run ahead (RFC 6960, Section 4.2.2.1).", paramName);
		}

		return next;
	}

	/// <summary>The first critical extension in any singleExtensions or in the responseExtensions, and where it is.</summary>
	/// <remarks>
	/// OCSP extensions follow the X.509 model (RFC 6960, Section 4.4; RFC 5280, Section 4.2): a client rejects a critical extension that it cannot process.
	/// A client need support none of them (RFC 6960, Section 4.4), so the check refuses every critical one, a nonce included (Section 4.4.1).
	/// Every SingleResponse counts, not only the certificate's: the rule holds for each critical extension that a client meets, and decoding the response meets them all.
	/// </remarks>
	private static (string Oid, string Place)? CriticalExtensionOfTheResponse(OcspResponse.Basic response)
	{
		foreach (OcspSingleResponse single in response.Responses)
		{
			if (FirstCritical(single.Extensions) is { } oid)
			{
				return (oid, "the singleExtensions of a SingleResponse");
			}
		}

		return FirstCritical(response.Extensions) is { } responseOid ? (responseOid, "its responseExtensions") : null;
	}

	private static string? FirstCritical(IEnumerable<CertificateExtension> extensions)
	{
		foreach (CertificateExtension extension in extensions)
		{
			if (extension.Critical)
			{
				return extension.Oid;
			}
		}

		return null;
	}

	/// <summary>Why a delegated responder's certificate is not valid at <paramref name="now" />; null when it is.</summary>
	private static string? ValidityError(Certificate delegated, DateTimeOffset now)
	{
		const string untimely = "The OCSP response is signed by a delegated responder of the issuer whose certificate a client would not take at this time:";
		if (delegated.NotBefore > now + ClockSkew)
		{
			return $"{untimely} it is valid only from {delegated.NotBefore:u}, which is yet to come, by more than the {ClockSkew.TotalMinutes} minutes allowed for the clock of its CA (RFC 6960, Section 4.2.2.2).";
		}

		if (delegated.NotAfter < now)
		{
			return $"{untimely} it has expired, at {delegated.NotAfter:u} (RFC 6960, Section 4.2.2.2).";
		}

		return delegated.NotAfter - ClockSkew < now
			? $"{untimely} it expires too soon, at {delegated.NotAfter:u}, less than {ClockSkew.TotalMinutes} minutes away, and a server stops stapling a response {ClockSkew.TotalMinutes} minutes before its responder's certificate expires (RFC 6960, Section 4.2.2.2)."
			: null;
	}

	/// <summary>A staple from <paramref name="start" /> until <see cref="ClockSkew" /> before <paramref name="end" />.</summary>
	/// <exception cref="ArgumentException">That range is empty.</exception>
	private static OcspStaple Create(ReadOnlySpan<byte> source, DateTimeOffset start, DateTimeOffset end, string paramName)
	{
		DateTimeOffset expiration = end - ClockSkew;
		return start <= expiration
			? new OcspStaple(source.ToArray(), start, expiration)
			: throw new ArgumentException($"The OCSP response would never be stapled: a server would staple it from {start:u}, once it and the certificate of a delegated responder, if any, are valid, until {ClockSkew.TotalMinutes} minutes before {end:u}, when the first of them expires, which comes before that (RFC 6960, Sections 4.2.2.1 and 4.2.2.2).", paramName);
	}

	private static DateTimeOffset Earlier(DateTimeOffset? first, DateTimeOffset second)
	{
		return first is { } time && time < second ? time : second;
	}

	private static DateTimeOffset Later(DateTimeOffset? first, DateTimeOffset second)
	{
		return first is { } time && time > second ? time : second;
	}

	/// <summary>Describes a status other than good, which <see cref="Check" /> refuses (RFC 6066, Section 8); null for good.</summary>
	private static string? RefusedStatus(OcspCertificateStatus status)
	{
		return status switch
		{
			OcspCertificateStatus.Good => null,
			OcspCertificateStatus.Revoked { RevocationReason: { } reason } revoked => $"{nameof(OcspCertificateStatus.Revoked)} at {revoked.RevocationTime:u} for {reason}",
			OcspCertificateStatus.Revoked revoked => $"{nameof(OcspCertificateStatus.Revoked)} at {revoked.RevocationTime:u}",
			OcspCertificateStatus.Unknown => nameof(OcspCertificateStatus.Unknown)
		};
	}

	/// <summary>
	/// Checks that the signed certificate timestamps of a SingleResponse of the certificate decode, as a client that asks for them refuses a response whose list does not (RFC 6962, Section 3.3; RFC 6066, Section 8), even with timestamps from elsewhere.
	/// </summary>
	/// <exception cref="ArgumentException">A list does not decode.</exception>
	private static void CheckTimestamps(OcspSingleResponse single, string paramName)
	{
		foreach (CertificateExtension extension in single.Extensions)
		{
			if (extension.Oid is not SignedCertificateTimestampCheck.OcspExtensionOid)
			{
				continue;
			}

			try
			{
				_ = SignedCertificateTimestamp.DecodeExtension(extension.Value.Span);
			}
			catch (ArgumentException exception)
			{
				throw new ArgumentException("The OCSP response's extension of signed certificate timestamps for the certificate does not decode, with which a client that asks for timestamps fails the handshake (RFC 6962, Section 3.3; RFC 6066, Section 8).", paramName, exception);
			}
		}
	}

	/// <summary>Imports the key of the issuer as a CA's: of any algorithm that CryptoBase verifies certificates with, such as ML-DSA, not only one that signs handshakes.</summary>
	/// <exception cref="NotSupportedException">CryptoBase does not verify with the key.</exception>
	private static ISignatureKey ImportKey(Certificate certificate)
	{
		try
		{
			return SignatureKey.ImportSubjectPublicKeyInfo(certificate.PublicKeyInfo.Encoded.Span);
		}
		catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
		{
			throw new NotSupportedException($"The key of the issuer, of the algorithm {certificate.PublicKeyInfo.Algorithm.Oid}, is not one that the library verifies the signature of an OCSP response with.", exception);
		}
	}
}
