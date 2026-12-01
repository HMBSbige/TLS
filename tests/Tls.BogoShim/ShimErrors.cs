using System.Globalization;
using System.Security.Authentication;
using System.Text.Json;

namespace Tls.BogoShim;

/// <summary>Formats failures for the ErrorMap entries in the TLS and DTLS shim configurations.</summary>
/// <remarks>
/// The library reports errors as the alert that it sent or received rather than as BoringSSL's error codes, so a failure reads "local alert decode_error" or "remote alert handshake_failure", followed by the library's message.
/// </remarks>
internal static class ShimErrors
{
	public static string Describe(Exception exception)
	{
		return exception switch
		{
			AuthenticationException { InnerException: TlsException inner } => Describe(inner),
			TlsException { Error: TlsError.ProtocolError, Alert: { } alert } => $"Error: local alert {AlertName(alert)}: {exception.Message}",
			TlsException { Error: TlsError.AlertReceived, Alert: { } alert } => $"Error: remote alert {AlertName(alert)}: {exception.Message}",
			TlsException { Error: TlsError.HandshakeTimeout } => $"Error: handshake timeout: {exception.Message}",
			TlsException { Error: TlsError.AcknowledgementTimeout } => $"Error: acknowledgement timeout: {exception.Message}",
			TlsException dtls => $"Error: {dtls.Error}: {exception.Message}",
			ShimException => $"Shim check failed: {exception.Message}",
			_ => $"{exception.GetType().Name}: {exception.Message}"
		};
	}

	/// <summary>The alert's name as the RFCs spell it, such as handshake_failure, or its number when the library does not know it.</summary>
	private static string AlertName(TlsAlertDescription alert)
	{
		return Enum.IsDefined(alert) ? JsonNamingPolicy.SnakeCaseLower.ConvertName(alert.ToString()) : ((byte)alert).ToString(CultureInfo.InvariantCulture);
	}
}
