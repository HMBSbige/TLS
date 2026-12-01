namespace Tls.Protocol;

/// <summary>Aborts the handshake or connection with a fatal alert to the peer.</summary>
//= 9846-6.2-4
internal sealed class AlertException(TlsAlertDescription alert, string message) : Exception(message)
{
	public TlsAlertDescription Alert { get; } = alert;

	/// <summary>Whether this is an authentication failure whose alert does not say so, such as the 1.2 handshake_failure for a missing certificate.</summary>
	public bool IsAuthentication { get; init; }

	/// <summary>The server's retry configs when the client aborts with ech_required (RFC 9849, Section 6.1.6); otherwise null.</summary>
	public byte[]? EncryptedClientHelloRetryConfigs { get; init; }

	public static AlertException Decode(string message = "Malformed message.")
	{
		return new AlertException(TlsAlertDescription.DecodeError, message);
	}

	//= 9846-6-10
	public static AlertException IllegalParameter(string message)
	{
		return new AlertException(TlsAlertDescription.IllegalParameter, message);
	}

	public static AlertException Unexpected(string message)
	{
		return new AlertException(TlsAlertDescription.UnexpectedMessage, message);
	}

	public static AlertException HandshakeFailure(string message)
	{
		return new AlertException(TlsAlertDescription.HandshakeFailure, message);
	}

	public static AlertException RecordOverflow(string message)
	{
		return new AlertException(TlsAlertDescription.RecordOverflow, message);
	}

	public static AlertException ProtocolVersion(string message)
	{
		return new AlertException(TlsAlertDescription.ProtocolVersion, message);
	}

	public static AlertException MissingExtension(string message)
	{
		return new AlertException(TlsAlertDescription.MissingExtension, message);
	}

	public static AlertException BadCertificate(string message)
	{
		return new AlertException(TlsAlertDescription.BadCertificate, message);
	}

	public static AlertException UnsupportedCertificate(string message)
	{
		return new AlertException(TlsAlertDescription.UnsupportedCertificate, message);
	}

	public static AlertException DecryptError(string message)
	{
		return new AlertException(TlsAlertDescription.DecryptError, message);
	}

	public static AlertException InternalError(string message)
	{
		return new AlertException(TlsAlertDescription.InternalError, message);
	}
}
