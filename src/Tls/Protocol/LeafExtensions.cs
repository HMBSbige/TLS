namespace Tls.Protocol;

/// <summary>The extensions of the first CertificateEntry of a 1.3 Certificate (RFC 9846, Section 4.5.1); the library sends none in the other entries.</summary>
/// <param name="OcspResponse">The DER OCSPResponse in status_request, at most <see cref="CertificateStatus.MaxResponseLength13" /> bytes; null for none.</param>
/// <param name="TimestampList">The SignedCertificateTimestampList in signed_certificate_timestamp (RFC 6962, Section 3.3.1); null for none.</param>
/// <param name="MatchesTrustAnchors">Whether an empty trust_anchors says that the path matches the peer's (draft-ietf-tls-trust-anchor-ids-08, Section 5.5).</param>
internal readonly record struct LeafExtensions(byte[]? OcspResponse = null, byte[]? TimestampList = null, bool MatchesTrustAnchors = false);
