namespace Tls;

/// <summary>The ClientHello extensions that the library sends, whose places <see cref="TlsClientHelloLayout.ExtensionOrder" /> sets (IANA TLS ExtensionType).</summary>
/// <remarks>
/// Listing an extension sets its position when the client sends it.
/// DTLS-only extensions never go in a TLS ClientHello.
/// pre_shared_key is absent because it always goes last (RFC 9846, Section 4.3), and GREASE extensions (RFC 8701) because they have no fixed type.
/// </remarks>
public enum TlsClientHelloExtension : ushort
{
	/// <summary>server_name (RFC 6066, Section 3).</summary>
	ServerName = 0,

	/// <summary>
	/// status_request (RFC 6066, Section 8), which asks for a stapled OCSP response, when the CertificateValidator checks one (<see cref="CryptoBase.X509.ICertificateValidator.UsesStapledOcspResponse" />) and a server may authenticate with an X.509 certificate: not when the client takes raw public keys alone, or offers 1.2 alone with a PSK.
	/// </summary>
	StatusRequest = 5,

	/// <summary>supported_groups (RFC 9846, Section 4.3.7).</summary>
	SupportedGroups = 10,

	/// <summary>ec_point_formats (RFC 8422, Section 5.1.2), beside (D)TLS 1.2 ECDHE suites.</summary>
	EcPointFormats = 11,

	/// <summary>signature_algorithms (RFC 9846, Section 4.3.3).</summary>
	SignatureAlgorithms = 13,

	/// <summary>use_srtp (RFC 5764), DTLS alone.</summary>
	UseSrtp = 14,

	/// <summary>application_layer_protocol_negotiation (RFC 7301).</summary>
	ApplicationLayerProtocolNegotiation = 16,

	/// <summary>
	/// signed_certificate_timestamp (RFC 6962, Section 3.3.1), which asks for signed certificate timestamps, when <see cref="TlsClientOptionsBase.SignedCertificateTimestampValidationCallback" /> is set and a server may authenticate with an X.509 certificate, as for <see cref="StatusRequest" />.
	/// </summary>
	SignedCertificateTimestamp = 18,

	/// <summary>client_certificate_type (RFC 7250).</summary>
	ClientCertificateType = 19,

	/// <summary>server_certificate_type (RFC 7250).</summary>
	ServerCertificateType = 20,

	/// <summary>padding (RFC 7685), when <see cref="TlsClientHelloLayout.PaddedLength" /> asks for it; by default after the second GREASE extension.</summary>
	Padding = 21,

	/// <summary>extended_master_secret (RFC 7627), beside (D)TLS 1.2.</summary>
	ExtendedMasterSecret = 23,

	/// <summary>compress_certificate (RFC 8879).</summary>
	CompressCertificate = 27,

	/// <summary>record_size_limit (RFC 8449).</summary>
	RecordSizeLimit = 28,

	/// <summary>session_ticket (RFC 5077), beside (D)TLS 1.2.</summary>
	SessionTicket = 35,

	/// <summary>supported_versions (RFC 9846, Section 4.3.1), beside (D)TLS 1.3.</summary>
	SupportedVersions = 43,

	/// <summary>cookie (RFC 9846, Section 4.3.2), in the second ClientHello of a HelloRetryRequest that asks for it.</summary>
	Cookie = 44,

	/// <summary>psk_key_exchange_modes (RFC 9846, Section 4.3.9).</summary>
	PskKeyExchangeModes = 45,

	/// <summary>post_handshake_auth (RFC 9846, Section 4.3.6), with a client certificate or raw public key.</summary>
	PostHandshakeAuth = 49,

	/// <summary>signature_algorithms_cert (RFC 9846, Section 4.3.3).</summary>
	SignatureAlgorithmsCert = 50,

	/// <summary>key_share (RFC 9846, Section 4.3.8), beside (D)TLS 1.3.</summary>
	KeyShare = 51,

	/// <summary>connection_id (RFC 9146), DTLS alone.</summary>
	ConnectionId = 54,

	/// <summary>rrc (RFC 9853, Section 3), DTLS alone.</summary>
	ReturnRoutabilityCheck = 61,

	/// <summary>trust_anchors (draft-ietf-tls-trust-anchor-ids-08), with <see cref="TlsOptionsBase.RequestedTrustAnchorIds" /> or <see cref="TlsOptionsBase.RequestValidatorTrustAnchorIds" />, or on a connection with RetryTrustAnchorId.</summary>
	TrustAnchors = 0xCA34,

	/// <summary>encrypted_client_hello (RFC 9849), real or GREASE ECH.</summary>
	EncryptedClientHello = 0xFE0D,

	/// <summary>renegotiation_info (RFC 5746), beside (D)TLS 1.2.</summary>
	RenegotiationInfo = 0xFF01
}
