namespace Tls.Crypto;

internal enum HashKind
{
	Sha256,
	Sha384,

	/// <summary>The hash of the RFC 8998 suites; TLS 1.3 only.</summary>
	Sm3
}
