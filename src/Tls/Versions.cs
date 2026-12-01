namespace Tls;

/// <summary>Version flags shared by TLS and DTLS, which the core tells apart only by their wire values (<see cref="Protocol.ProtocolVersion" />).</summary>
/// <remarks>The values match those of <see cref="TlsProtocols" /> and <see cref="DtlsProtocols" />, which the public API converts to and from.</remarks>
[Flags]
internal enum Versions
{
	None = 0,

	/// <summary>TLS 1.2 (RFC 5246) or DTLS 1.2 (RFC 6347).</summary>
	V12 = 1,

	/// <summary>TLS 1.3 (RFC 9846) or DTLS 1.3 (RFC 9147).</summary>
	V13 = 2
}
