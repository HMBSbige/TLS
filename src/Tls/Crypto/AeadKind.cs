namespace Tls.Crypto;

internal enum AeadKind
{
	Aes128Gcm,
	Aes256Gcm,
	ChaCha20Poly1305,
	Aes128Ccm,
	Aes256Ccm,
	Aes128Ccm8,
	Aes256Ccm8,

	/// <summary>AEAD_SM4_GCM (RFC 8998, Section 3.5.1).</summary>
	Sm4Gcm,

	/// <summary>AEAD_SM4_CCM (RFC 8998, Section 3.5.2).</summary>
	Sm4Ccm
}
