namespace Tls;

/// <summary>The DTLS versions an endpoint enables.</summary>
/// <remarks>The values match those of <see cref="TlsProtocols" />, the TLS versions that DTLS builds on.</remarks>
//= 8996-5-1 9325-3.1.2-2
[Flags]
public enum DtlsProtocols
{
	/// <summary>The NegotiatedProtocol value before the handshake completes.
	/// EnabledProtocols must include at least one version.</summary>
	None = 0,

	/// <summary>DTLS 1.2 (RFC 6347).</summary>
	Dtls12 = 1,

	/// <summary>DTLS 1.3 (RFC 9147).</summary>
	Dtls13 = 2
}
