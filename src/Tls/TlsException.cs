namespace Tls;

/// <summary>A TLS or DTLS protocol failure.
/// Authentication failures throw AuthenticationException instead.</summary>
public sealed class TlsException(TlsError error, TlsAlertDescription? alert = null, string? message = null, Exception? innerException = null) : IOException(message ?? $"TLS or DTLS error: {error}.", innerException)
{
	/// <summary>Why the connection ended, which tells how to read <see cref="Alert" />.</summary>
	public TlsError Error { get; } = error;

	/// <summary>
	/// The fatal alert this side sent, or with TlsError.AlertReceived the one the peer sent; null when no alert went out, such as after this side's close_notify (RFC 9846, Section 6.1) or on a timeout.
	/// </summary>
	/// <remarks>
	/// A sent alert was queued, not necessarily delivered.
	/// DtlsTransport, TlsStream and TlsPipe send it without another call of the application, best effort and unless a send to the transport failed before; the failure may reach the caller before the alert reaches the transport.
	/// A caller driving the engine sends it with DrainPendingOutput.
	/// </remarks>
	public TlsAlertDescription? Alert { get; } = alert;

	/// <summary>
	/// With TlsError.EncryptedClientHelloRejected: the server's retry_configs ECHConfigList (RFC 9849, Section 6.1.6), to use as <see cref="TlsClientOptionsBase.EncryptedClientHelloConfigList" /> on a new connection to the same server.
	/// Empty when no retry config has a supported version, when the server negotiated TLS 1.2 or DTLS 1.2, and for other errors.
	/// In the first two cases the client may reconnect without ECH.
	/// </summary>
	/// <remarks>
	/// <para>
	/// RFC 9849, Section 6.1.6: retry once with these configs, use them for that retry only, as they could track the client, and take no further retry configs from that retry.
	/// </para>
	/// <para>
	/// A non-empty list may still hold no config this client can use (unsupported KEM, cipher suites or mandatory extensions).
	/// Without a usable config, the client sends the server name in the clear and includes GREASE ECH if enabled.
	/// Creating the configuration throws ArgumentException if <see cref="TlsClientOptionsBase.EncryptedClientHelloRequired" /> is set.
	/// </para>
	/// </remarks>
	//= 9849-6.1.6-7 9849-6.1.6-8 9849-6.1.6-9
	public ReadOnlyMemory<byte> EncryptedClientHelloRetryConfigList { get; init; }

	/// <summary>The same failure without <see cref="Alert" />, for a session whose alert did not go out.</summary>
	internal TlsException WithoutAlert()
	{
		return new TlsException(Error, message: Message, innerException: InnerException) { EncryptedClientHelloRetryConfigList = EncryptedClientHelloRetryConfigList };
	}
}
