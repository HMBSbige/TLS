namespace Tls;

/// <summary>The TLS versions an endpoint enables.</summary>
/// <remarks>The values match those of <see cref="DtlsProtocols" />, the DTLS versions that build on them.</remarks>
//= 8996-4-1 8996-5-1 8996-6-1 8996-6-2 9325-3.1.1-1 9325-3.1.1-3 9325-3.1.1-4
[Flags]
public enum TlsProtocols
{
	/// <summary>The NegotiatedProtocol value before the handshake completes.
	/// EnabledProtocols must include at least one version.</summary>
	None = 0,

	/// <summary>TLS 1.2 (RFC 5246).</summary>
	Tls12 = 1,

	/// <summary>TLS 1.3 (RFC 9846).</summary>
	Tls13 = 2
}
