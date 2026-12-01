namespace Tls;

/// <summary>IANA TLS alert descriptions.</summary>
//= 5246-7.2.2-8 5246-7.2.2-9 5246-7.2.2-10 7925-6-1 7925-6-4
public enum TlsAlertDescription : byte
{
	/// <summary>close_notify: the sender sends no more data on the connection (RFC 9846, Section 6.1).</summary>
	CloseNotify = 0,
	/// <summary>unexpected_message: a message arrived in the wrong protocol state, such as an out-of-order handshake message.</summary>
	UnexpectedMessage = 10,
	/// <summary>bad_record_mac: a record could not be deprotected.</summary>
	BadRecordMac = 20,
	/// <summary>record_overflow: a record was longer than the protocol or the negotiated record size limit allows.</summary>
	RecordOverflow = 22,
	/// <summary>handshake_failure: the sender could not negotiate acceptable security parameters from the options offered.</summary>
	HandshakeFailure = 40,
	/// <summary>bad_certificate: a certificate was corrupt, or carried a signature that did not verify.</summary>
	BadCertificate = 42,
	/// <summary>unsupported_certificate: a certificate was of a type that the sender does not support.</summary>
	UnsupportedCertificate = 43,
	/// <summary>certificate_revoked: its signer revoked a certificate.</summary>
	CertificateRevoked = 44,
	/// <summary>certificate_expired: a certificate expired or is not yet valid.</summary>
	CertificateExpired = 45,
	/// <summary>certificate_unknown: the certificate was unacceptable for another reason.</summary>
	CertificateUnknown = 46,
	/// <summary>illegal_parameter: a field of the handshake was incorrect or inconsistent with other fields.</summary>
	IllegalParameter = 47,
	/// <summary>unknown_ca: a certificate chain led to no trust anchor that the sender knows.</summary>
	UnknownCa = 48,
	/// <summary>access_denied: the peer authenticated, but access control decided not to go on.</summary>
	AccessDenied = 49,
	/// <summary>decode_error: a message could not be decoded because of an invalid field or length.</summary>
	DecodeError = 50,
	/// <summary>decrypt_error: a cryptographic operation of the handshake failed, such as a signature or a Finished that did not verify.</summary>
	DecryptError = 51,
	/// <summary>too_many_cids_requested: the DTLS 1.3 peer sent too many RequestConnectionId messages (RFC 9147, Section 9).</summary>
	TooManyCidsRequested = 52,
	/// <summary>protocol_version: the peer offered no version that the sender supports.</summary>
	ProtocolVersion = 70,
	/// <summary>insufficient_security: the server requires parameters more secure than those the client offered.</summary>
	InsufficientSecurity = 71,
	/// <summary>internal_error: an error of the sender's own, unrelated to the peer or to the protocol.</summary>
	InternalError = 80,
	/// <summary>inappropriate_fallback: the server supports a higher version than the client that signaled a fallback to a lower one (RFC 7507).</summary>
	InappropriateFallback = 86,
	/// <summary>user_canceled: the sender canceled the handshake for a reason unrelated to a protocol failure; close_notify follows.</summary>
	UserCanceled = 90,
	/// <summary>no_renegotiation: (D)TLS 1.2, the sender declines to renegotiate.</summary>
	NoRenegotiation = 100,
	/// <summary>missing_extension: a handshake message lacked an extension that the negotiated version or the parameters offered require.</summary>
	MissingExtension = 109,
	/// <summary>unsupported_extension: a handshake message carried an extension that is not allowed in it, or that was not offered.</summary>
	UnsupportedExtension = 110,
	/// <summary>unrecognized_name: the server has no configuration for the name of the server_name extension (RFC 6066, Section 3).</summary>
	UnrecognizedName = 112,
	/// <summary>bad_certificate_status_response: the server's OCSP response was not valid or not acceptable (RFC 6066, Section 8).</summary>
	BadCertificateStatusResponse = 113,
	/// <summary>unknown_psk_identity: the server wants a PSK, but the client offered no identity that it accepts.</summary>
	UnknownPskIdentity = 115,
	/// <summary>certificate_required: (D)TLS 1.3, the server requires a client certificate, and the client sent none.</summary>
	CertificateRequired = 116,
	/// <summary>general_error: an error for which hiding the specific one may be useful, or that no more specific alert describes.</summary>
	//= 9846-6.2-9
	GeneralError = 117,
	/// <summary>no_application_protocol: the server supports none of the protocols that the client offered with ALPN (RFC 7301, Section 3.2).</summary>
	NoApplicationProtocol = 120,
	/// <summary>ech_required: the client aborts once the server rejected Encrypted Client Hello (RFC 9849, Section 6.1.6).</summary>
	EchRequired = 121
}
