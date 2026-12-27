using Tls.Protocol;

namespace Tls.Engine;

/// <summary>
/// What a server sends beside its certificate: the OCSP response that it staples (RFC 6066, Section 8) and the SignedCertificateTimestampList of signed_certificate_timestamp (RFC 6962, Section 3.3.1), which a 1.3 CertificateEntry carries together (RFC 9846, Section 4.5.1.1).
/// </summary>
/// <remarks>Immutable, so the handshakes of every context that holds the certificate share it.</remarks>
/// <param name="OcspResponse">The OCSP response, or null.</param>
/// <param name="TimestampList">The SignedCertificateTimestampList, never empty, or null.</param>
internal sealed record IdentityAttachments(OcspStaple? OcspResponse, byte[]? TimestampList)
{
	public static IdentityAttachments None { get; } = new(null, null);

	/// <summary>
	/// Whether both fit the extensions of the leaf's 1.3 CertificateEntry, 2^16-1 bytes (RFC 9846, Section 4.5.1): each extension with its header, and the OCSP response after the status type and length of its CertificateStatus.
	/// An empty trust_anchors counts too, though a certificate without a trust anchor ID never carries one, so that one limit holds for all.
	/// </summary>
	public bool FitOneEntry => (OcspResponse is { } staple ? Extension.HeaderSize + 4 + staple.Encoded.Length : 0) + (TimestampList is { } list ? Extension.HeaderSize + list.Length : 0) + Extension.HeaderSize <= ushort.MaxValue;
}
