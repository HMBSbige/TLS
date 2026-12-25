namespace Tls;

/// <summary>IANA TLS signature schemes (RFC 9846, Section 4.3.3) that the library implements: those that a client can offer, and those that a peer's handshake can be signed with.</summary>
/// <remarks>
/// <para>
/// TLS 1.3 forbids MD5 and permits SHA-1 only for legacy certificate signatures (RFC 9846, Section 4.3.3).
/// Both are omitted here, as RFC 9155, Section 2 forbids clients to offer them in TLS 1.2 signature_algorithms.
/// </para>
/// <para>In TLS 1.2 the values are (hash, signature) pairs, so the ECDSA ones do not bind the curve (RFC 5246, Section 7.4.1.4.1).</para>
/// <para>
/// Each side signs with those of <see cref="TlsOptionsBase.LocalSignatureAlgorithms" /> and accepts those of <see cref="TlsOptionsBase.AcceptedSignatureAlgorithms" /> and <see cref="TlsOptionsBase.AcceptedCertificateSignatureAlgorithms" />.
/// RFC 9963's legacy RSASSA-PKCS1-v1_5 ones sign a (D)TLS 1.3 client's CertificateVerify alone, and never go in a ClientHello (RFC 9963, Section 3).
/// </para>
/// </remarks>
public enum TlsSignatureScheme : ushort
{
	/// <summary>RSASSA-PKCS1-v1_5 with SHA-256, which signs TLS 1.2 handshakes and certificates, but no TLS 1.3 handshake message (RFC 9846, Section 4.3.3).</summary>
	RsaPkcs1Sha256 = 0x0401,

	/// <summary>RSASSA-PKCS1-v1_5 with SHA-384, which signs TLS 1.2 handshakes and certificates, but no TLS 1.3 handshake message.</summary>
	RsaPkcs1Sha384 = 0x0501,

	/// <summary>RSASSA-PKCS1-v1_5 with SHA-512, which signs TLS 1.2 handshakes and certificates, but no TLS 1.3 handshake message.</summary>
	RsaPkcs1Sha512 = 0x0601,

	/// <summary>ECDSA with SHA-256, on P-256 alone in TLS 1.3.</summary>
	EcdsaSecp256r1Sha256 = 0x0403,

	/// <summary>ECDSA with SHA-384, on P-384 alone in TLS 1.3.</summary>
	EcdsaSecp384r1Sha384 = 0x0503,

	/// <summary>ECDSA with SHA-512, on P-521 alone in TLS 1.3.</summary>
	EcdsaSecp521r1Sha512 = 0x0603,

	/// <summary>RSASSA-PSS with SHA-256 and a key whose algorithm is rsaEncryption.</summary>
	RsaPssRsaeSha256 = 0x0804,

	/// <summary>RSASSA-PSS with SHA-384 and a key whose algorithm is rsaEncryption.</summary>
	RsaPssRsaeSha384 = 0x0805,

	/// <summary>RSASSA-PSS with SHA-512 and a key whose algorithm is rsaEncryption.</summary>
	RsaPssRsaeSha512 = 0x0806,

	/// <summary>
	/// SM2 with SM3 and the identifier TLSv1.3+GM+Cipher+Suite (RFC 8998, Section 3.2.1).
	/// TLS 1.3 only; a DTLS configuration refuses it.
	/// Not recommended by the IETF and outside the defaults unless a configuration lists a cipher suite of <see cref="TlsCipherSuites" />.
	/// </summary>
	//= 8998-2-C1
	Sm2SigSm3 = 0x0708,

	/// <summary>PureEdDSA with Ed25519 (RFC 8032).</summary>
	//= 8422-5.10-7
	Ed25519 = 0x0807,

	/// <summary>PureEdDSA with Ed448 (RFC 8032) and an empty context.</summary>
	//= 8422-5.10-7
	Ed448 = 0x0808,

	/// <summary>RSASSA-PSS with SHA-256 and a key whose algorithm is id-RSASSA-PSS.</summary>
	RsaPssPssSha256 = 0x0809,

	/// <summary>RSASSA-PSS with SHA-384 and a key whose algorithm is id-RSASSA-PSS.</summary>
	RsaPssPssSha384 = 0x080A,

	/// <summary>RSASSA-PSS with SHA-512 and a key whose algorithm is id-RSASSA-PSS.</summary>
	RsaPssPssSha512 = 0x080B,

	/// <summary>draft-ietf-tls-mldsa: pure ML-DSA-44 (FIPS 204) with an empty context.
	/// TLS 1.3 and DTLS 1.3 only.</summary>
	//= draft-ietf-tls-mldsa-06-3-C1
	MLDsa44 = 0x0904,

	/// <summary>draft-ietf-tls-mldsa: pure ML-DSA-65 (FIPS 204) with an empty context.
	/// TLS 1.3 and DTLS 1.3 only.</summary>
	//= draft-ietf-tls-mldsa-06-3-C1
	MLDsa65 = 0x0905,

	/// <summary>draft-ietf-tls-mldsa: pure ML-DSA-87 (FIPS 204) with an empty context.
	/// TLS 1.3 and DTLS 1.3 only.</summary>
	//= draft-ietf-tls-mldsa-06-3-C1
	MLDsa87 = 0x0906,

	/// <summary>RSASSA-PKCS1-v1_5 with SHA-256 in a TLS 1.3 client's CertificateVerify, which needs <see cref="TlsOptionsBase.AllowLegacyRsaPkcs1ClientSignatures" /> or a list that names it (RFC 9963).</summary>
	RsaPkcs1Sha256Legacy = 0x0420,

	/// <summary>RSASSA-PKCS1-v1_5 with SHA-384 in a TLS 1.3 client's CertificateVerify, as <see cref="RsaPkcs1Sha256Legacy" />.</summary>
	RsaPkcs1Sha384Legacy = 0x0520,

	/// <summary>RSASSA-PKCS1-v1_5 with SHA-512 in a TLS 1.3 client's CertificateVerify, as <see cref="RsaPkcs1Sha256Legacy" />.</summary>
	RsaPkcs1Sha512Legacy = 0x0620
}
