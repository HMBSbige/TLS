using CryptoBase.X509;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

/// <summary>
/// An OCSP response (RFC 6960, Section 4.2.1), which neither .NET nor CryptoBase.X509 builds: by default a good status valid from an hour ago to an hour ahead, signed with SHA-256 by a responder named by subject.
/// </summary>
internal sealed record TestOcspResponse
{
	private const string BasicResponseOid = "1.3.6.1.5.5.7.48.1.1";
	private const string EcdsaWithSha256Oid = "1.2.840.10045.4.3.2";
	private const string Sha256WithRsaEncryptionOid = "1.2.840.113549.1.1.11";
	private const string OcspSigningOid = "1.3.6.1.5.5.7.3.9";

	public OcspResponseStatus Status { get; init; } = OcspResponseStatus.Successful;

	/// <summary>The responseType; id-pkix-ocsp-basic by default.</summary>
	public string ResponseType { get; init; } = BasicResponseOid;

	public CertStatus CertificateStatus { get; init; } = CertStatus.Good;

	/// <summary>The revocationReason of a revoked status; the revocationTime is <see cref="ThisUpdate" />.</summary>
	public X509RevocationReason? RevocationReason { get; init; }

	public DateTimeOffset ThisUpdate { get; init; } = DateTimeOffset.UtcNow.AddHours(-1);

	public DateTimeOffset? NextUpdate { get; init; } = DateTimeOffset.UtcNow.AddHours(1);

	/// <summary>Whether the ResponderID is the SHA-1 of the responder's key rather than its name.</summary>
	public bool ResponderByKey { get; init; }

	/// <summary>The certs of the response, such as that of a delegated responder.</summary>
	public IReadOnlyList<X509Certificate2> Certificates { get; init; } = [];

	/// <summary>The signature algorithm the response names, whatever signed it; null for the one that did.</summary>
	public string? SignatureAlgorithmOid { get; init; }

	/// <summary>Whether the signature covers other bytes than the ResponseData.</summary>
	public bool BadSignature { get; init; }

	public IReadOnlyList<X509Extension> ResponseExtensions { get; init; } = [];

	public IReadOnlyList<X509Extension> SingleExtensions { get; init; } = [];

	/// <summary>The hashAlgorithm of each CertID, as an encoded AlgorithmIdentifier, and the hash that it names; null for SHA-256 with NULL parameters.</summary>
	public (byte[] AlgorithmIdentifier, HashAlgorithmName Hash)? CertificateIdHash { get; init; }

	/// <summary>Further certificates of the same issuer with a good status, each with its singleExtensions, as in an answer to a request for several.</summary>
	public IReadOnlyList<(X509Certificate2 Certificate, IReadOnlyList<X509Extension> Extensions)> OtherResponses { get; init; } = [];

	/// <summary>Certificates of their own issuers with a good status, each with its singleExtensions, before that of the certificate, as a response that a responder of several CAs gives.</summary>
	public IReadOnlyList<(X509Certificate2 Certificate, X509Certificate2 Issuer, IReadOnlyList<X509Extension> Extensions)> EarlierResponses { get; init; } = [];

	public byte[] Encode(X509Certificate2 certificate, X509Certificate2 issuer, X509Certificate2 responder, AsymmetricAlgorithm responderKey)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			writer.WriteEnumeratedValue(Status);
			if (Status is OcspResponseStatus.Successful)
			{
				using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
				using (writer.PushSequence())
				{
					writer.WriteObjectIdentifier(ResponseType);
					writer.WriteOctetString(EncodeBasicResponse(certificate, issuer, responder, responderKey));
				}
			}
		}

		return writer.Encode();
	}

	/// <summary>The response for a self-signed <paramref name="certificate" />, which answers for itself.</summary>
	public byte[] EncodeSelfIssued(X509Certificate2 certificate)
	{
		using ECDsa key = TestCertificateFactory.PrivateEcdsaKey(certificate) ?? throw new ArgumentException("The certificate has no ECDSA private key.", nameof(certificate));
		return Encode(certificate, certificate, certificate, key);
	}

	/// <summary>A delegated responder's certificate, issued by <paramref name="issuer" />.</summary>
	/// <param name="key">The responder's key, whose public key the certificate carries.</param>
	/// <param name="issuer">The CA certificate, whose subject the responder's certificate names as its issuer.</param>
	/// <param name="issuerKey">The private key of <paramref name="issuer" />, which signs the certificate.</param>
	/// <param name="usage">The extended key usage: id-kp-OCSPSigning by default, none with null.</param>
	/// <param name="validity">How long from now it stays valid: a day by default.</param>
	/// <param name="notBefore">A minute ago by default.</param>
	/// <param name="extensions">More extensions for the certificate, after its key usage and extended key usage.</param>
	public static X509Certificate2 CreateResponder(ECDsa key, X509Certificate2 issuer, ECDsa issuerKey, string? usage = OcspSigningOid, TimeSpan? validity = null, DateTimeOffset? notBefore = null, IEnumerable<X509Extension>? extensions = null)
	{
		return CreateResponder(new PublicKey(key), issuer, issuerKey, usage, validity, notBefore, extensions);
	}

	/// <inheritdoc cref="CreateResponder(ECDsa, X509Certificate2, ECDsa, string?, TimeSpan?, DateTimeOffset?, IEnumerable{X509Extension}?)" />
	/// <remarks>The key may be of any algorithm, whether or not the platform has it.</remarks>
	public static X509Certificate2 CreateResponder(PublicKey key, X509Certificate2 issuer, ECDsa issuerKey, string? usage = OcspSigningOid, TimeSpan? validity = null, DateTimeOffset? notBefore = null, IEnumerable<X509Extension>? extensions = null)
	{
		CertificateRequest request = new(new X500DistinguishedName($"CN=Test Responder {Guid.NewGuid():N}"), key, HashAlgorithmName.SHA256);
		request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
		if (usage is not null)
		{
			request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));
		}

		foreach (X509Extension extension in extensions ?? [])
		{
			request.CertificateExtensions.Add(extension);
		}

		DateTimeOffset now = DateTimeOffset.UtcNow;
		return request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerKey), notBefore ?? now.AddMinutes(-1), now + (validity ?? TimeSpan.FromDays(1)), RandomNumberGenerator.GetBytes(8));
	}

	private byte[] EncodeBasicResponse(X509Certificate2 certificate, X509Certificate2 issuer, X509Certificate2 responder, AsymmetricAlgorithm responderKey)
	{
		byte[] responseData = EncodeResponseData(certificate, issuer, responder);
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			writer.WriteEncodedValue(responseData);
			using (writer.PushSequence())
			{
				writer.WriteObjectIdentifier(SignatureAlgorithmOid ?? (responderKey is RSA ? Sha256WithRsaEncryptionOid : EcdsaWithSha256Oid));
				if (responderKey is RSA)
				{
					writer.WriteNull();
				}
			}

			byte[] signed = BadSignature ? [.. responseData, 0] : responseData;
			writer.WriteBitString(responderKey is RSA rsa
				? rsa.SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
				: ((ECDsa)responderKey).SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
			if (Certificates.Count is not 0)
			{
				using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
				using (writer.PushSequence())
				{
					foreach (X509Certificate2 included in Certificates)
					{
						writer.WriteEncodedValue(included.RawDataMemory.Span);
					}
				}
			}
		}

		return writer.Encode();
	}

	private byte[] EncodeResponseData(X509Certificate2 certificate, X509Certificate2 issuer, X509Certificate2 responder)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			if (ResponderByKey)
			{
				using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2)))
				{
					writer.WriteOctetString(SHA1.HashData(TestCredentials.Decode(responder).PublicKeyInfo.PublicKey.Span));
				}
			}
			else
			{
				using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
				{
					writer.WriteEncodedValue(responder.SubjectName.RawData);
				}
			}

			writer.WriteGeneralizedTime(DateTimeOffset.UtcNow, omitFractionalSeconds: true);
			using (writer.PushSequence())
			{
				foreach ((X509Certificate2 earlier, X509Certificate2 earlierIssuer, IReadOnlyList<X509Extension> extensions) in EarlierResponses)
				{
					WriteSingleResponse(writer, earlier, earlierIssuer, CertStatus.Good, extensions);
				}

				WriteSingleResponse(writer, certificate, issuer, CertificateStatus, SingleExtensions);
				foreach ((X509Certificate2 other, IReadOnlyList<X509Extension> extensions) in OtherResponses)
				{
					WriteSingleResponse(writer, other, issuer, CertStatus.Good, extensions);
				}
			}

			WriteExtensions(writer, ResponseExtensions);
		}

		return writer.Encode();
	}

	/// <summary>A SingleResponse (RFC 6960, Section 4.2.1).</summary>
	private void WriteSingleResponse(AsnWriter writer, X509Certificate2 certificate, X509Certificate2 issuer, CertStatus status, IReadOnlyList<X509Extension> extensions)
	{
		Certificate decoded = TestCredentials.Decode(certificate);
		OcspCertificateId id = OcspRequest.Create(decoded, TestCredentials.Decode(issuer)).CertificateId;
		using (writer.PushSequence())
		{
			using (writer.PushSequence())
			{
				if (CertificateIdHash is ({ } algorithm, var hash))
				{
					writer.WriteEncodedValue(algorithm);
					writer.WriteOctetString(CryptographicOperations.HashData(hash, decoded.Issuer.Span));
					writer.WriteOctetString(CryptographicOperations.HashData(hash, TestCredentials.Decode(issuer).PublicKeyInfo.PublicKey.Span));
				}
				else
				{
					writer.WriteEncodedValue(id.HashAlgorithm.Encoded.Span);
					writer.WriteOctetString(id.IssuerNameHash.Span);
					writer.WriteOctetString(id.IssuerKeyHash.Span);
				}

				writer.WriteInteger(id.SerialNumber.Span);
			}

			switch (status)
			{
				case CertStatus.Good:
					writer.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0));
					break;
				case CertStatus.Revoked:
					using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
					{
						writer.WriteGeneralizedTime(ThisUpdate, omitFractionalSeconds: true);
						if (RevocationReason is { } reason)
						{
							using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
							{
								writer.WriteEnumeratedValue(reason);
							}
						}
					}

					break;
				default:
					writer.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 2));
					break;
			}

			writer.WriteGeneralizedTime(ThisUpdate, omitFractionalSeconds: true);
			if (NextUpdate is { } nextUpdate)
			{
				using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
				{
					writer.WriteGeneralizedTime(nextUpdate, omitFractionalSeconds: true);
				}
			}

			WriteExtensions(writer, extensions);
		}
	}

	/// <summary>
	/// [1] EXPLICIT Extensions (RFC 5280, Section 4.1), whose critical FALSE DER leaves out; nothing when empty, as the field is OPTIONAL and Extensions has at least one (RFC 6960, Section 4.2.1).
	/// </summary>
	private static void WriteExtensions(AsnWriter writer, IReadOnlyList<X509Extension> extensions)
	{
		if (extensions.Count is 0)
		{
			return;
		}

		using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
		using (writer.PushSequence())
		{
			foreach (X509Extension extension in extensions)
			{
				using (writer.PushSequence())
				{
					writer.WriteObjectIdentifier(extension.Oid?.Value ?? throw new ArgumentException("An extension has no identifier.", nameof(extensions)));
					if (extension.Critical)
					{
						writer.WriteBoolean(true);
					}

					writer.WriteOctetString(extension.RawData);
				}
			}
		}
	}

	/// <summary>The certStatus of a SingleResponse; CryptoBase.X509's <see cref="OcspCertificateStatus" /> cannot be created by a test.</summary>
	public enum CertStatus
	{
		Good,
		Revoked,
		Unknown
	}
}
