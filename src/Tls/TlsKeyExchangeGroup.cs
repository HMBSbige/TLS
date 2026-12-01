//= 9846-B.3.1.4-1
namespace Tls;

/// <summary>IANA TLS supported groups for the ephemeral key exchange.</summary>
//= 9325-4.5-2 9847-D6 10015-3-3 10015-3-4
public enum TlsKeyExchangeGroup : ushort
{
	/// <summary>secp256r1 (NIST P-256) ECDHE, in TLS 1.2 and DTLS 1.2 as RFC 8422 defines it.</summary>
	Secp256r1 = 23,

	/// <summary>secp384r1 (NIST P-384) ECDHE, in TLS 1.2 and DTLS 1.2 as RFC 8422 defines it.</summary>
	Secp384r1 = 24,

	/// <summary>secp521r1 (NIST P-521) ECDHE, in TLS 1.2 and DTLS 1.2 as RFC 8422 defines it.</summary>
	Secp521r1 = 25,

	/// <summary>
	/// RFC 8998: ECDHE on curveSM2, the curve of SM2.
	/// TLS 1.3 only: the IANA registry marks it not DTLS-OK, and a DTLS configuration refuses it.
	/// Not recommended by the IETF, so outside the defaults unless a configuration lists a cipher suite of <see cref="TlsCipherSuites" />, which take no other group.
	/// </summary>
	//= 8998-2-C1
	CurveSM2 = 41,

	/// <summary>X25519 ECDHE (RFC 7748), in TLS 1.2 and DTLS 1.2 as RFC 8422 defines it.</summary>
	X25519 = 0x001D,

	/// <summary>X448 ECDHE (RFC 7748), in TLS 1.2 and DTLS 1.2 as RFC 8422 defines it.</summary>
	X448 = 0x001E,

	/// <summary>RFC 10024: secp256r1 ECDHE combined with ML-KEM-768.
	/// TLS 1.3 and DTLS 1.3 only.</summary>
	SecP256r1MLKEM768 = 0x11EB,

	/// <summary>RFC 10024: ML-KEM-768 combined with X25519 ECDHE.
	/// TLS 1.3 and DTLS 1.3 only.</summary>
	X25519MLKEM768 = 0x11EC,

	/// <summary>RFC 10024: secp384r1 ECDHE combined with ML-KEM-1024.
	/// TLS 1.3 and DTLS 1.3 only.</summary>
	SecP384r1MLKEM1024 = 0x11ED
}
