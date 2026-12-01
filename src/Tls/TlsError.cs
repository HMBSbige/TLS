namespace Tls;

/// <summary>The reason for a connection failure reported by <see cref="TlsException" />.</summary>
public enum TlsError
{
	/// <summary>
	/// This side failed for its own reason, such as a failed cryptographic operation, a field too long to encode, or an unusable PskKeyResolver key.
	/// A ClientHello too large to send fails before anything goes out, so the alert is null.
	/// </summary>
	InternalError,
	/// <summary>The peer violated the protocol.
	/// The alert is null when this side had already sent close_notify.</summary>
	ProtocolError,
	/// <summary>The peer sent a fatal alert.</summary>
	AlertReceived,
	/// <summary>DTLS: the handshake did not complete within DtlsEngineOptions.HandshakeTimeout; no alert went out.</summary>
	HandshakeTimeout,

	/// <summary>
	/// DTLS: the peer acknowledged no new part of a post-handshake message, such as a KeyUpdate, within DtlsEngineOptions.HandshakeTimeout of sending it or of the last ACK that made progress.
	/// </summary>
	AcknowledgementTimeout,

	/// <summary>
	/// Too many records failed authentication under the peer's keys (RFC 9147, Section 4.5.3); the connection closed without an alert.
	/// </summary>
	ForgeryLimitReached,

	/// <summary>
	/// This side's write keys reached their AEAD confidentiality limit (RFC 9325, Section 4.4) and could not be updated: (D)TLS 1.2 cannot, a DTLS 1.3 KeyUpdate went unacknowledged, or DTLS 1.3 kept writing after the peer's close_notify.
	/// The connection closed with close_notify, not a fatal alert, so a client keeps its tickets and can resume with new keys.
	/// </summary>
	KeyUsageLimitReached,

	/// <summary>
	/// Server: the client started a new association from the same address and proved it is reachable there (RFC 9147, Section 5.11).
	/// A DtlsListener accepts the new association as a separate connection.
	/// A standalone server needs a new DtlsTransport.
	/// </summary>
	AssociationReplaced,

	/// <summary>
	/// Client: the server rejected Encrypted Client Hello (RFC 9849, Section 6.1.6) and the client aborted with ech_required.
	/// TlsException.EncryptedClientHelloRetryConfigList holds the configs to retry with, or is empty when the server disabled ECH.
	/// </summary>
	//= 9849-5-6 9849-6.1.6-10
	EncryptedClientHelloRejected
}
