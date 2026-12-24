namespace Tls;

/// <summary>
/// Controls extension order, padding and GREASE placement in TLS and DTLS ClientHellos without changing the negotiated parameters.
/// </summary>
/// <remarks>
/// <para>
/// The two GREASE extensions bracket the ordinary extensions (RFC 8701, Section 3.1), with the padding after the second unless ExtensionOrder places it, and pre_shared_key always last (RFC 9846, Section 4.3).
/// The order is stable after a HelloRetryRequest (RFC 9846, Section 4.2.2) or HelloVerifyRequest (RFC 6347, Section 4.2.1) and across the ECH ClientHelloInner and ClientHelloOuter (RFC 9849, Section 5.1).
/// GREASE ECH is sized as a real ClientHelloInner of that order (RFC 9849, Section 10.10.4).
/// </para>
/// <para>
/// A fixed order gives a stable JA3 fingerprint; JA4 sorts the extensions, so no order changes it.
/// Creating the configuration copies and validates the layout.
/// </para>
/// </remarks>
public sealed class TlsClientHelloLayout
{
	/// <summary>Creates a layout that permutes the extensions for each handshake (<see cref="PermuteExtensions" />).</summary>
	/// <remarks>Each call returns a new layout, which the caller may change before use.</remarks>
	public static TlsClientHelloLayout CreatePermuted()
	{
		return new TlsClientHelloLayout { PermuteExtensions = true };
	}

	/// <summary>
	/// The extensions in the order the ClientHello carries them; carried extensions that the list leaves out follow in the library's order.
	/// Null or empty keeps the library's order.
	/// </summary>
	/// <remarks>
	/// Each extension may appear once.
	/// Setting any list, including an empty one, conflicts with <see cref="PermuteExtensions" />.
	/// Listing an extension does not make the ClientHello carry it, so one layout may name extensions of either transport, such as connection_id.
	/// By default a HelloRetryRequest cookie immediately precedes psk_key_exchange_modes, and padding follows the second GREASE extension.
	/// </remarks>
	public List<TlsClientHelloExtension>? ExtensionOrder { get; set; }

	/// <summary>Draws a random extension order for each handshake, so that servers and middleboxes do not come to rely on one order; off by default.</summary>
	/// <remarks>
	/// The order comes from a cryptographically secure generator before the first ClientHello and holds for the whole handshake.
	/// The GREASE extensions, pre_shared_key and the padding keep their places.
	/// A server that fails on some orders then fails intermittently (RFC 8701, Section 5), and the client does not retry with another order.
	/// </remarks>
	public bool PermuteExtensions { get; set; }

	/// <summary>
	/// Pads the ClientHello handshake message, its header included, to at least this many bytes, with the padding extension of RFC 7685; null pads nothing.
	/// From 1 to 65535 in TLS; in DTLS from 1 to 16,381, or to 16,126 for a client that enables DTLS 1.2.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The header counts 4 bytes in TLS (RFC 7685, Section 4) and 12 in DTLS.
	/// A ClientHello already long enough gets no padding; one that falls one to three bytes short ends up longer, as an extension takes at least four bytes.
	/// The zero padding (RFC 7685, Section 3) goes before pre_shared_key, so that the binders cover it.
	/// </para>
	/// <para>
	/// With ECH the ClientHelloOuter is padded before it is sealed, as it is part of ClientHelloOuterAAD (RFC 9849, Section 5.2); ECH pads the ClientHelloInner itself (Section 6.1.3).
	/// The second ClientHello after a HelloRetryRequest is padded anew (RFC 9846, Section 4.2.2); the ClientHello repeated after a HelloVerifyRequest keeps its bytes (RFC 6347, Section 4.2.1) and grows by the cookie.
	/// A DTLS ClientHello longer than DatagramMtu goes in fragments.
	/// </para>
	/// <para>
	/// The DTLS bound keeps the ClientHello whole in one record of 2^14 bytes (RFC 6347, Section 4.1), which a server that creates no engine before the cookie returns requires.
	/// It leaves room for the three bytes that the padding may overshoot by, and with DTLS 1.2 for a HelloVerifyRequest cookie of up to 255 bytes.
	/// </para>
	/// <para>
	/// A length of 512 avoids servers that fail on ClientHellos of 256 to 511 bytes (RFC 7685, Section 4).
	/// Padding also hides the length differences of options and server names, up to the padded length.
	/// </para>
	/// </remarks>
	public int? PaddedLength { get; set; }

	/// <summary>The fields of the ClientHello that UseGrease gives GREASE values; null gives them all, as UseGrease does without a layout.</summary>
	/// <remarks>
	/// Needs UseGrease.
	/// A GREASE key share needs the GREASE group in supported_groups (RFC 8701, Section 3.1; RFC 9846, Section 4.3.8).
	/// The values are drawn for each handshake.
	/// </remarks>
	public TlsGreaseFields? GreaseFields { get; set; }
}
