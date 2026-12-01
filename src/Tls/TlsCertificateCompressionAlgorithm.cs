namespace Tls;

/// <summary>IANA TLS certificate compression algorithms (RFC 8879, Section 7.3) with which TLS 1.3 and DTLS 1.3 compress Certificate messages.</summary>
/// <remarks>
/// Zstandard (3) requires .NET 11 or later.
/// Each direction accepts a separate list, with null selecting the defaults and an empty list disabling compression.
/// No custom algorithm can be added: IANA registers three, and a custom decompressor would leave the bounds checks to its caller.
/// </remarks>
public enum TlsCertificateCompressionAlgorithm : ushort
{
	/// <summary>ZLIB (RFC 1950).</summary>
	Zlib = 1,

	/// <summary>Brotli (RFC 7932).</summary>
	Brotli = 2,

#if NET11_0_OR_GREATER
	/// <summary>Zstandard (RFC 8878).</summary>
	Zstd = 3
#endif
}
