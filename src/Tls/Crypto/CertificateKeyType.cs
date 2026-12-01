namespace Tls.Crypto;

/// <summary>A certificate key's algorithm, which decides its signature schemes (RFC 9846, Section 4.3.3).</summary>
internal enum CertificateKeyType
{
	EcdsaP256,
	EcdsaP384,
	EcdsaP521,

	/// <summary>id-ecPublicKey on sm2p256v1: sm2sig_sm3 only, TLS 1.3 only (RFC 8998, Sections 3.2.1 and 3.3.3).</summary>
	Sm2,

	/// <summary>rsaEncryption: rsa_pss_rsae_*, plus rsa_pkcs1_* in 1.2 and the RFC 9963 legacy code points in a 1.3 client CertificateVerify.</summary>
	Rsa,

	/// <summary>id-RSASSA-PSS: rsa_pss_pss_* only, with the hash its parameters name, if any.</summary>
	RsaPss,

	/// <summary>ed25519 only, in both versions (RFC 8410; RFC 8422, Section 5.9).</summary>
	Ed25519,

	/// <summary>ed448 only, in both versions (RFC 8410; RFC 8422, Section 5.9).</summary>
	Ed448
}
