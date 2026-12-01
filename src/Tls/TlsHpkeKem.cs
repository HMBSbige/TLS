namespace Tls;

/// <summary>The KEMs of HPKE (RFC 9180, Section 7.1) that an ECHConfig may use (RFC 9849, Section 4), by their IANA identifiers.</summary>
/// <remarks>
/// DHKEM(X25519, HKDF-SHA256) is mandatory to implement (RFC 9849, Section 9) and the default.
/// The library implements all five, as a client skips configs whose KEM it lacks and, left with none, sends the server name in the clear.
/// The other four supported KEMs have longer encapsulated keys than this client's X25519 GREASE ECH, which can distinguish real ECH (RFC 9849, Section 10.10.4).
/// </remarks>
public enum TlsHpkeKem : ushort
{
	/// <summary>DHKEM(P-256, HKDF-SHA256), with an enc of 65 bytes.</summary>
	DhKemP256 = 0x0010,

	/// <summary>DHKEM(P-384, HKDF-SHA384), with an enc of 97 bytes.</summary>
	DhKemP384 = 0x0011,

	/// <summary>DHKEM(P-521, HKDF-SHA512), with an enc of 133 bytes.</summary>
	DhKemP521 = 0x0012,

	/// <summary>DHKEM(X25519, HKDF-SHA256), with an enc of 32 bytes.</summary>
	DhKemX25519 = 0x0020,

	/// <summary>DHKEM(X448, HKDF-SHA512), with an enc of 56 bytes.</summary>
	DhKemX448 = 0x0021
}
