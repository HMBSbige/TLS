//= 9325-4.6-1
namespace Tls.Protocol;

//= 7925-4.4.5-2 7925-4.4.6-1 7925-13-2 9846-4.5.1.1-2 9846-B-1 9846-E.5-12 9847-D1 9847-D2
internal enum ExtensionType : ushort
{
	ServerName = 0,
	MaxFragmentLength = 1,
	/// <summary>OCSP stapling (RFC 6066, Section 8; RFC 9846, Section 4.5.1.1).</summary>
	StatusRequest = 5,
	SupportedGroups = 10,
	EcPointFormats = 11,
	SignatureAlgorithms = 13,
	UseSrtp = 14,
	ApplicationLayerProtocolNegotiation = 16,
	/// <summary>Signed certificate timestamps (RFC 6962, Section 3.3.1; RFC 9846, Section 4.5.1.1).</summary>
	SignedCertificateTimestamp = 18,
	//= 7250-C2
	ClientCertificateType = 19,
	//= 7250-C2
	ServerCertificateType = 20,
	Padding = 21,
	ExtendedMasterSecret = 23,
	CompressCertificate = 27,
	RecordSizeLimit = 28,
	SessionTicket = 35,
	PreSharedKey = 41,
	SupportedVersions = 43,
	Cookie = 44,
	PskKeyExchangeModes = 45,
	CertificateAuthorities = 47,
	PostHandshakeAuth = 49,
	SignatureAlgorithmsCert = 50,
	KeyShare = 51,
	//= 9847-D3
	ConnectionId = 54,
	ReturnRoutabilityCheck = 61,
	/// <summary>Trust anchor IDs (draft-ietf-tls-trust-anchor-ids-08, Section 5.1).</summary>
	//= draft-ietf-tls-trust-anchor-ids-08-12.1-C1
	TrustAnchors = 0xca34,
	/// <summary>Valid only in an EncodedClientHelloInner (RFC 9849, Section 5.1).</summary>
	EchOuterExtensions = 0xfd00,
	EncryptedClientHello = 0xfe0d,
	RenegotiationInfo = 0xff01
}
