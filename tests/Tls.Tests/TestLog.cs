using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures;
using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Tls.Tests;

/// <summary>A Certificate Transparency log (RFC 6962) with a P-256 key, which signs timestamps of version 1, a minute old by default.</summary>
internal sealed class TestLog : IDisposable
{
	/// <summary>The extension of a certificate that embeds a SignedCertificateTimestampList (RFC 6962, Section 3.3).</summary>
	public const string CertificateExtensionOid = "1.3.6.1.4.1.11129.2.4.2";

	/// <summary>The extension of an OCSP SingleResponse that holds a SignedCertificateTimestampList (RFC 6962, Section 3.3).</summary>
	public const string OcspExtensionOid = "1.3.6.1.4.1.11129.2.4.5";

	private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

	public TestLog()
	{
		byte[] subjectPublicKeyInfo = _key.ExportSubjectPublicKeyInfo();
		LogId = SHA256.HashData(subjectPublicKeyInfo);
		PublicKey = SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
	}

	/// <summary>The SHA-256 of the log's SubjectPublicKeyInfo (RFC 6962, Section 3.2).</summary>
	public byte[] LogId { get; }

	/// <summary>The key that verifies the log's signatures.</summary>
	public ISignatureKey PublicKey { get; }

	/// <summary>A SerializedSCT for <paramref name="certificate" /> as it is, an x509_entry (RFC 6962, Section 3.2).</summary>
	public byte[] Sign(byte[] certificate, DateTimeOffset? timestamp = null)
	{
		return Timestamp(0, [], certificate, timestamp ?? DateTimeOffset.UtcNow.AddMinutes(-1));
	}

	/// <summary>
	/// A SerializedSCT for a precertificate, a precert_entry (RFC 6962, Section 3.2): <paramref name="tbsCertificate" /> without the poison extension, and the DER SubjectPublicKeyInfo of its issuer.
	/// </summary>
	public byte[] SignPrecertificate(byte[] tbsCertificate, byte[] issuerKey, DateTimeOffset? timestamp = null)
	{
		return Timestamp(1, SHA256.HashData(issuerKey), tbsCertificate, timestamp ?? DateTimeOffset.UtcNow.AddMinutes(-1));
	}

	/// <summary>The SignedCertificateTimestampList of <paramref name="timestamps" /> (RFC 6962, Section 3.3): each SerializedSCT after its 2-byte length, all after the length of the list.</summary>
	public static byte[] List(params byte[][] timestamps)
	{
		byte[] list = new byte[2 + timestamps.Sum(static timestamp => 2 + timestamp.Length)];
		BinaryPrimitives.WriteUInt16BigEndian(list, (ushort)(list.Length - 2));
		int offset = 2;
		foreach (byte[] timestamp in timestamps)
		{
			BinaryPrimitives.WriteUInt16BigEndian(list.AsSpan(offset), (ushort)timestamp.Length);
			timestamp.CopyTo(list, offset + 2);
			offset += 2 + timestamp.Length;
		}

		return list;
	}

	/// <summary>
	/// A SerializedSCT of version 1 and <paramref name="length" /> bytes, at least 47, whose extensions fill the room after its other fields: a zero LogID and time, an unknown signature algorithm and an empty signature.
	/// It decodes, but no log signed it.
	/// </summary>
	public static byte[] Padded(int length)
	{
		byte[] timestamp = new byte[length];
		// After sct_version, the LogID and the timestamp; the signature algorithm and the length of the signature end it.
		BinaryPrimitives.WriteUInt16BigEndian(timestamp.AsSpan(1 + 32 + 8), (ushort)(length - 47));
		return timestamp;
	}

	/// <summary>The value of an extension of a certificate or of an OCSP response: <paramref name="list" /> in an OCTET STRING.</summary>
	public static byte[] ExtensionValue(byte[] list)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		writer.WriteOctetString(list);
		return writer.Encode();
	}

	public void Dispose()
	{
		PublicKey.Dispose();
		_key.Dispose();
	}

	/// <summary>
	/// sct_version v1, the LogID, the timestamp, no extensions, and the ECDSA signature with SHA-256 over v1, certificate_timestamp, the timestamp, the entry type, the signed entry and the empty extensions.
	/// </summary>
	private byte[] Timestamp(ushort entryType, byte[] issuerKeyHash, byte[] entry, DateTimeOffset timestamp)
	{
		ulong milliseconds = (ulong)timestamp.ToUnixTimeMilliseconds();
		byte[] signed = new byte[2 + 8 + 2 + issuerKeyHash.Length + 3 + entry.Length + 2];
		BinaryPrimitives.WriteUInt64BigEndian(signed.AsSpan(2), milliseconds);
		BinaryPrimitives.WriteUInt16BigEndian(signed.AsSpan(10), entryType);
		issuerKeyHash.CopyTo(signed, 12);
		int offset = 12 + issuerKeyHash.Length;
		signed[offset] = (byte)(entry.Length >> 16);
		BinaryPrimitives.WriteUInt16BigEndian(signed.AsSpan(offset + 1), (ushort)entry.Length);
		entry.CopyTo(signed, offset + 3);
		byte[] signature = _key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
		// The version, the LogID, the timestamp, the length of no extensions, and the SignatureAndHashAlgorithm sha256(4), ecdsa(3) before the signature.
		byte[] serialized = new byte[1 + 32 + 8 + 2 + 2 + 2 + signature.Length];
		LogId.CopyTo(serialized, 1);
		BinaryPrimitives.WriteUInt64BigEndian(serialized.AsSpan(33), milliseconds);
		serialized[43] = 4;
		serialized[44] = 3;
		BinaryPrimitives.WriteUInt16BigEndian(serialized.AsSpan(45), (ushort)signature.Length);
		signature.CopyTo(serialized, 47);
		return serialized;
	}
}
