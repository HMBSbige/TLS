namespace Tls;

/// <summary>
/// What <see cref="DtlsConfiguration.VerifyClientHello(ReadOnlySpan{byte}, System.Net.SocketAddress, Span{byte}, out int)" /> found in a datagram, and what to do with it.
/// </summary>
public enum DtlsClientHelloStatus
{
	/// <summary>The ClientHello carries a valid cookie.
	/// Create an engine and pass this datagram to Handshake.</summary>
	Accepted,
	/// <summary>A HelloVerifyRequest (DTLS 1.2) or HelloRetryRequest (DTLS 1.3) was written.
	/// Send it and keep no state.</summary>
	CookieRequested,
	/// <summary>
	/// The first record holds no whole initial ClientHello, such as a fragment or a record over 2^14 bytes (RFC 6347, Section 4.1).
	/// Pass any fragment to a <see cref="DtlsClientHelloAssembler" /> before dropping the datagram.
	/// </summary>
	Invalid,
	/// <summary>
	/// A fatal alert was written.
	/// Send it and keep no state.
	/// Causes: an invalid DTLS 1.3 cookie (illegal_parameter; the client starts over, RFC 9147, Section 5.1), a ClientHello that does not decode or cannot be negotiated (the alert an engine would send), or a first fragment announcing more than the 16,372 bytes one record holds (illegal_parameter).
	/// </summary>
	Rejected
}
