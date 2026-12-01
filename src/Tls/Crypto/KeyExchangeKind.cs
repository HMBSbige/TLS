namespace Tls.Crypto;

internal enum KeyExchangeKind
{
	/// <summary>(D)TLS 1.3, where extensions negotiate the key exchange.</summary>
	Tls13,
	EcdheEcdsa,
	EcdheRsa,
	EcdhePsk,

	/// <summary>The PSK alone, without forward secrecy (RFC 4279, Section 2).</summary>
	Psk
}
