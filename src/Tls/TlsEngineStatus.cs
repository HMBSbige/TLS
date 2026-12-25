namespace Tls;

/// <summary>What an operation of <see cref="TlsEngine" /> or <see cref="DtlsEngine" /> returns.</summary>
public enum TlsEngineStatus
{
	/// <summary>The requested operation completed, such as a handshake, read or write.</summary>
	Complete,
	/// <summary>The destination is too small for what comes next, which stays for a call with a larger one.</summary>
	DestinationTooSmall,
	/// <summary>
	/// Handshake and Read: the input is used up before the handshake completed or a message arrived.
	/// DTLS: pass the next datagram received.
	/// TLS: the source holds no further whole record; pass the unconsumed bytes again, followed by those received next.
	/// DTLS 1.3 Write: nothing was written. Drain and send pending output, keep reading and running the timers, and retry the same message.
	/// </summary>
	NeedMoreData,
	/// <summary>Read: the peer's close_notify arrived.
	/// Write and Shutdown: this side has already closed for writing.</summary>
	Closed,
	/// <summary>
	/// The peer's certificate or raw public key arrived in a handshake that authenticates with it, or, on a (D)TLS 1.3 server, the client's whole answer to RequestClientCertificate arrived.
	/// Call AcceptWithDefaultValidation or SetRemoteCertificateValidationResult.
	/// </summary>
	NeedsCertificateValidation,
	/// <summary>
	/// Client: the server asked for an X.509 certificate during the handshake, and the configuration has neither ClientCertificateContexts nor LocalCertificateTypes.
	/// Call SetClientCertificateContext, with null to send none.
	/// </summary>
	/// <remarks>
	/// With either, and for requests after the handshake, the client sends the first suitable certificate, or none, without suspending.
	/// After the server rejected Encrypted Client Hello, the client sends none.
	/// </remarks>
	CertificateRequested,
	/// <summary>
	/// Server: the configuration has neither certificates nor raw public keys, and the ClientHello needs a configuration for its server name.
	/// Call SetConfiguration, RejectConfiguration when none serves the name, or RejectCertificateHandshake when the server has no configuration with a certificate or raw public key.
	/// </summary>
	NeedsConfiguration,
	/// <summary>
	/// Server: the client offered the external PSK identity in OfferedPskIdentity.
	/// Call SetPreSharedKey or RejectPreSharedKey.
	/// In (D)TLS 1.3 a rejection may bring the status again for the next identity, up to eight times per handshake.
	/// </summary>
	NeedsPreSharedKey,
	/// <summary>
	/// Server: a (D)TLS 1.2 ClientHello without a ticket offers a session ID of the server's length, and the configuration has a SessionStore.
	/// Look up StoredSessionKey, then call SetStoredSession or RejectStoredSession.
	/// </summary>
	NeedsStoredSession
}
