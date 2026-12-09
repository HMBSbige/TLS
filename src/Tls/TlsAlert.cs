namespace Tls;

/// <summary>
/// The level an alert carries on the wire.
/// TLS 1.3 and DTLS 1.3 ignore it and treat every alert but close_notify and user_canceled as fatal (RFC 9846, Section 6).
/// </summary>
public enum TlsAlertLevel : byte
{
	/// <summary>warning: an alert that need not end the connection, such as close_notify, user_canceled or, in (D)TLS 1.2, no_renegotiation.</summary>
	Warning = 1,

	/// <summary>fatal: the connection ends at once (RFC 9846, Section 6.2).</summary>
	Fatal = 2
}

/// <summary>An alert an engine queued for the peer or received, for logging (RFC 9846, Section 6.2).</summary>
/// <param name="Level">The level as sent on the wire.</param>
/// <param name="Description">What the alert says.</param>
/// <param name="IsReceived">True for an alert received from the peer.</param>
public readonly record struct TlsAlert(TlsAlertLevel Level, TlsAlertDescription Description, bool IsReceived);
