namespace Tls.Crypto;

/// <summary>The TLS signature schemes the library implements (RFC 9846, Section 4.3.3).</summary>
/// <remarks>In 1.2 the values are (hash, signature) pairs, so the ECDSA ones do not bind the curve (RFC 5246, Section 7.4.1.4.1).</remarks>
internal enum SignatureScheme : ushort
{
	EcdsaSecp256r1Sha256 = 0x0403,
	EcdsaSecp384r1Sha384 = 0x0503,
	EcdsaSecp521r1Sha512 = 0x0603,

	/// <summary>SM2 with SM3 and the signer identifier of RFC 8998, Section 3.2.1; TLS 1.3 only.</summary>
	//= 8998-2-C1
	Sm2SigSm3 = 0x0708,

	/// <summary>PureEdDSA with Ed25519 (RFC 8032); in 1.2 the pair (Intrinsic 8, signature 7) (RFC 8422, Section 5.1.3).</summary>
	//= 8422-5.10-7
	Ed25519 = 0x0807,

	/// <summary>PureEdDSA with Ed448 (RFC 8032) and an empty context; in 1.2 the pair (Intrinsic 8, signature 8) (RFC 8422, Section 5.1.3).</summary>
	//= 8422-5.10-7
	Ed448 = 0x0808,

	/// <summary>RSASSA-PSS with a key whose algorithm is rsaEncryption.</summary>
	RsaPssRsaeSha256 = 0x0804,
	RsaPssRsaeSha384 = 0x0805,
	RsaPssRsaeSha512 = 0x0806,

	/// <summary>RSASSA-PSS with a key whose algorithm is id-RSASSA-PSS.</summary>
	RsaPssPssSha256 = 0x0809,
	RsaPssPssSha384 = 0x080A,
	RsaPssPssSha512 = 0x080B,

	/// <summary>The original rsa_pkcs1_* code points apply only to certificate signatures in TLS 1.3.</summary>
	RsaPkcs1Sha256 = 0x0401,
	RsaPkcs1Sha384 = 0x0501,
	RsaPkcs1Sha512 = 0x0601,

	/// <summary>RSASSA-PKCS1-v1_5 for a 1.3 client CertificateVerify only (RFC 9963, Section 3).</summary>
	RsaPkcs1Sha256Legacy = 0x0420,
	RsaPkcs1Sha384Legacy = 0x0520,
	RsaPkcs1Sha512Legacy = 0x0620
}
