using CryptoBase.Abstractions.Signatures;

namespace Tls.Crypto;

internal static class SignatureSchemes
{
	/// <summary>The 1.3 handshake signature schemes in preference order.
	/// The original rsa_pkcs1_* code points are limited to certificate signatures in TLS 1.3 (RFC 9846, Section 4.3.3).</summary>
	//= 9155-1-1 9155-2-2 9325-4.2-3 9325-4.5-4 9846-4.3.3-14 9846-4.3.3-20 9846-4.5.1.3-6 9846-4.5.2-7 9846-9.1-5 9846-9.1-6 9846-11-C1
	//= 9846-B-1 9847-D7 9963-3-1
	public static readonly SignatureScheme[] Handshake13 =
	[
		SignatureScheme.EcdsaSecp256r1Sha256,
		SignatureScheme.EcdsaSecp384r1Sha384,
		SignatureScheme.EcdsaSecp521r1Sha512,
		SignatureScheme.Ed25519,
		SignatureScheme.Ed448,
		SignatureScheme.RsaPssRsaeSha256,
		SignatureScheme.RsaPssRsaeSha384,
		SignatureScheme.RsaPssRsaeSha512,
		SignatureScheme.RsaPssPssSha256,
		SignatureScheme.RsaPssPssSha384,
		SignatureScheme.RsaPssPssSha512
	];

	/// <summary>
	/// The 1.2 handshake signature schemes in preference order: those of 1.3, EdDSA included (RFC 8422, Section 5.1.3), then RSASSA-PKCS1-v1_5 (RFC 5246, Section 7.4.1.4.1).
	/// SHA-1 is left out (RFC 9155).
	/// </summary>
	//= 5246-7.4.1.4.1-1 8422-5.10-4 9155-1-1 9155-2-2 9325-4.5-4 9325-4.5-5 9846-4.3.3-6 9846-4.3.3-13 9846-4.3.3-14 9846-4.3.3-18
	//= 9846-4.3.3-20 9846-4.3.3-23 9846-4.5.1.3-6 9846-4.5.2-7 9846-B-1 9847-D7 9963-3-1
	public static readonly SignatureScheme[] Handshake12 = [.. Handshake13, SignatureScheme.RsaPkcs1Sha256, SignatureScheme.RsaPkcs1Sha384, SignatureScheme.RsaPkcs1Sha512];

	//= 9155-2-2 9846-4.5.1.3-6 9846-B-1 9847-D7 9963-3-1
	public static readonly ushort[] Codes13 = Array.ConvertAll(Handshake13, static scheme => (ushort)scheme);

	//= 9155-2-2 9846-4.5.1.3-6 9846-B-1 9847-D7 9963-3-1
	public static readonly ushort[] Codes12 = Array.ConvertAll(Handshake12, static scheme => (ushort)scheme);

	/// <summary>The RSASSA-PKCS1-v1_5 schemes of a 1.3 client CertificateVerify, for keys without RSASSA-PSS (RFC 9963, Section 3).</summary>
	public static readonly SignatureScheme[] Legacy = [SignatureScheme.RsaPkcs1Sha256Legacy, SignatureScheme.RsaPkcs1Sha384Legacy, SignatureScheme.RsaPkcs1Sha512Legacy];

	private static readonly SignatureScheme[] RsaPkcs1 = [SignatureScheme.RsaPkcs1Sha256, SignatureScheme.RsaPkcs1Sha384, SignatureScheme.RsaPkcs1Sha512];

	private static readonly ushort[] RsaPkcs1Codes = Array.ConvertAll(RsaPkcs1, static scheme => (ushort)scheme);

	/// <summary>A CertificateRequest lists <see cref="Legacy" /> last, as a client uses them only when it must.</summary>
	//= 9963-3-3
	private static readonly ushort[] WithLegacyCodes13 = [.. Codes13, .. Array.ConvertAll(Legacy, static scheme => (ushort)scheme)];

	/// <summary>
	/// The certificate signature schemes for signature_algorithms_cert, which differ from the 1.3 handshake schemes (RFC 9846, Section 4.3.3).
	/// SHA-1 is left out (RFC 9155).
	/// </summary>
	/// <remarks>
	/// Ed25519 and Ed448 are listed for validators that verify EdDSA certificate signatures, such as TrustAnchorCertificateValidator, though the default PlatformCertificateValidator cannot on Windows.
	/// </remarks>
	//= 5246-7.4.1.4.1-1 9155-2-2 9325-4.5-5 9846-4.3.3-6 9846-4.3.3-13 9846-4.3.3-20 9846-4.5.1.3-6 9846-9.1-4 9846-9.1-5 9846-9.2-4
	//= 9846-11-C1 9846-B-1 9847-D7 9963-3-1 9963-3-3
	public static readonly ushort[] CertificateCodes = [.. Codes13, .. RsaPkcs1Codes];

	/// <summary>
	/// The only scheme of a handshake with an RFC 8998 cipher suite, for its CertificateRequest (Section 3.3.2) and either CertificateVerify (Section 3.3.4).
	/// </summary>
	//= 8998-3.3.2-2 8998-3.3.4-1
	public static readonly ushort[] ShangMiCodes = [(ushort)SignatureScheme.Sm2SigSm3];

	/// <summary>
	/// <paramref name="codes" /> with sm2sig_sm3, which a client offering RFC 8998 suites lists in signature_algorithms and signature_algorithms_cert (Section 3.3.1.1): first when it prefers those suites, last otherwise.
	/// </summary>
	//= 8998-3.3.1.1-2 8998-3.3.1.1-3
	public static ushort[] WithShangMi(ushort[] codes, bool first)
	{
		return first ? [.. ShangMiCodes, .. codes] : [.. codes, .. ShangMiCodes];
	}

	/// <summary>The schemes that a 1.3 CertificateRequest lists in signature_algorithms, with <see cref="Legacy" /> when the server allows them.</summary>
	/// <remarks>RFC 9963, Section 3: servers MAY send them in signature_algorithms; signature_algorithms_cert leaves them out, as they sign no certificate.</remarks>
	//= 9963-3-3 9963-3-7
	public static ushort[] CertificateRequestCodes13(bool legacy)
	{
		return legacy ? WithLegacyCodes13 : Codes13;
	}

	/// <summary>Whether <paramref name="scheme" /> is one of the original rsa_pkcs1_* code points, limited to certificate signatures in TLS 1.3 (RFC 9846, Section 4.3.3).</summary>
	public static bool IsRsaPkcs1(SignatureScheme scheme)
	{
		return scheme is SignatureScheme.RsaPkcs1Sha256 or SignatureScheme.RsaPkcs1Sha384 or SignatureScheme.RsaPkcs1Sha512;
	}

	/// <summary>Whether <paramref name="scheme" /> is one of <see cref="Legacy" />, which sign a 1.3 client CertificateVerify alone (RFC 9963, Section 3).</summary>
	public static bool IsLegacy(SignatureScheme scheme)
	{
		return scheme is SignatureScheme.RsaPkcs1Sha256Legacy or SignatureScheme.RsaPkcs1Sha384Legacy or SignatureScheme.RsaPkcs1Sha512Legacy;
	}

	/// <summary>Whether <paramref name="scheme" /> is RSASSA-PSS with an rsaEncryption key, which a legacy key may fail to make.</summary>
	public static bool IsRsaPssRsae(SignatureScheme scheme)
	{
		return scheme is SignatureScheme.RsaPssRsaeSha256 or SignatureScheme.RsaPssRsaeSha384 or SignatureScheme.RsaPssRsaeSha512;
	}

	/// <summary>
	/// Whether <paramref name="key" /> signs with <paramref name="scheme" /> in <paramref name="protocol" />: its type allows the scheme and the key supports its algorithm.
	/// </summary>
	/// <remarks>
	/// The key's support covers what its type cannot: the hashes that id-RSASSA-PSS parameters allow (RFC 9846, Section 4.3.3), and whether an RSA modulus is long enough for the hash's padding (RFC 8017, Sections 9.1.1 and 9.2).
	/// </remarks>
	//= 9846-4.3.3-12
	public static bool Fits(SignatureScheme scheme, CertificateKey key, Versions protocol)
	{
		return FitsKeyType(scheme, key.Type, protocol is Versions.V12) && key.Supports(GetAlgorithm(scheme));
	}

	/// <summary>
	/// The distinct algorithms of the schemes a key of <paramref name="type" /> makes in 1.2 or 1.3, in preference order: the curve-bound 1.3 scheme, then <see cref="Handshake12" />, then <see cref="Legacy" />.
	/// </summary>
	/// <remarks>A local key must support one of them to load, so the test signature and the handshake's scheme choice read the same list.</remarks>
	public static SignatureAlgorithm[] AlgorithmsOf(CertificateKeyType type)
	{
		List<SignatureAlgorithm> algorithms = [];
		SignatureScheme[] schemes = ForCurve(type) is { } bound ? [bound, .. Handshake12, .. Legacy] : [.. Handshake12, .. Legacy];
		foreach (SignatureScheme scheme in schemes)
		{
			SignatureAlgorithm algorithm = GetAlgorithm(scheme);
			if ((FitsKeyType(scheme, type, dtls12: true) || FitsKeyType(scheme, type, dtls12: false)) && !algorithms.Contains(algorithm))
			{
				algorithms.Add(algorithm);
			}
		}

		return [.. algorithms];
	}

	/// <summary>Whether a key of <paramref name="type" /> makes <paramref name="scheme" /> in 1.2 or 1.3, regardless of what the key supports.</summary>
	/// <remarks>
	/// 1.3 binds each ECDSA scheme to the key's curve; 1.2 does not (RFC 9846, Section 4.3.3).
	/// rsa_pss_rsae_* need an rsaEncryption key and rsa_pss_pss_* an id-RSASSA-PSS key (RFC 9846, Section 4.3.3).
	/// With an rsaEncryption key, rsa_pkcs1_* signs only 1.2 handshakes and rsa_pkcs1_*_legacy only 1.3 ones (RFC 9963, Section 3).
	/// An EdDSA key makes only its own scheme (RFC 8422, Section 5.9).
	/// sm2sig_sm3 needs an SM2 key and 1.3 (RFC 8998, Sections 3.2.1 and 3.3.3).
	/// </remarks>
	//= 5246-7.4.3-4 5246-7.4.3-5 5246-7.4.8-3 5246-7.4.8-4 8422-5.9-4 8422-5.9-5 8422-5.9-6 9846-4.3.3-1 9846-4.3.3-8 9846-4.3.3-10 9846-4.3.3-18
	//= 9846-4.3.3-22 9846-4.3.3-23 9846-4.5.1.2-4 9846-4.5.2-6 9846-9.1-5 9963-3-3
	private static bool FitsKeyType(SignatureScheme scheme, CertificateKeyType type, bool dtls12)
	{
		return type switch
		{
			CertificateKeyType.Rsa => IsRsaPssRsae(scheme) || (dtls12 ? IsRsaPkcs1(scheme) : IsLegacy(scheme)),
			CertificateKeyType.RsaPss => scheme is SignatureScheme.RsaPssPssSha256 or SignatureScheme.RsaPssPssSha384 or SignatureScheme.RsaPssPssSha512,
			CertificateKeyType.EcdsaP256 or CertificateKeyType.EcdsaP384 or CertificateKeyType.EcdsaP521 => scheme == ForCurve(type)
				|| dtls12 && scheme is SignatureScheme.EcdsaSecp256r1Sha256 or SignatureScheme.EcdsaSecp384r1Sha384 or SignatureScheme.EcdsaSecp521r1Sha512,
			//= 8998-3.2.1-1 8998-3.2.1-C1 8998-3.3.4-1
			CertificateKeyType.Sm2 => scheme is SignatureScheme.Sm2SigSm3 && !dtls12,
			CertificateKeyType.Ed25519 => scheme is SignatureScheme.Ed25519,
			CertificateKeyType.Ed448 => scheme is SignatureScheme.Ed448,
			_ => false
		};
	}

	/// <summary>The first scheme in the library's preference order that <paramref name="key" /> makes and the peer lists; null if none.</summary>
	/// <remarks>
	/// The key's curve-bound scheme goes first, so a 1.2 ECDSA key prefers its curve's hash and an SM2 key gets sm2sig_sm3, which neither list holds.
	/// </remarks>
	//= 5246-7.4.3-2 8701-4.2-2 9155-4-1 9155-5-1 9325-4.5-4 9846-4.5.1.2-2 9846-4.5.2-4 9846-4.5.2-6 9846-9.3-5
	public static SignatureScheme? Select(IReadOnlyList<ushort> peerSchemes, CertificateKey key, Versions protocol)
	{
		if (ForCurve(key.Type) is { } bound && peerSchemes.Contains((ushort)bound) && Fits(bound, key, protocol))
		{
			return bound;
		}

		return First(protocol is Versions.V13 ? Handshake13 : Handshake12, peerSchemes, key, protocol);
	}

	/// <summary>Whether <paramref name="key" /> reports that it makes RSASSA-PSS signatures with some hash; a platform key may still fail to.</summary>
	//= 9963-3-5 9963-3-6
	public static bool MakesRsaPss(CertificateKey key)
	{
		return key.Supports(SignatureAlgorithm.RsaPssSha256) || key.Supports(SignatureAlgorithm.RsaPssSha384) || key.Supports(SignatureAlgorithm.RsaPssSha512);
	}

	/// <summary>
	/// The RSASSA-PKCS1-v1_5 fallback for a key that makes no RSASSA-PSS: the first rsa_pkcs1_* scheme in 1.2, or of <see cref="Legacy" /> in a 1.3 client CertificateVerify, that the key makes and the peer lists; null if none.
	/// </summary>
	/// <remarks>1.3 takes them only from a client that allows them, and with a key that makes no RSASSA-PSS signatures (RFC 9963, Section 3).</remarks>
	//= 5246-7.4.3-2 5246-7.4.8-2 9846-4.3.3-18 9963-3-5
	public static SignatureScheme? SelectRsaPkcs1(IReadOnlyList<ushort> peerSchemes, CertificateKey key, Versions protocol)
	{
		return First(protocol is Versions.V13 ? Legacy : RsaPkcs1, peerSchemes, key, protocol);
	}

	private static SignatureScheme? First(SignatureScheme[] schemes, IReadOnlyList<ushort> peerSchemes, CertificateKey key, Versions protocol)
	{
		foreach (SignatureScheme scheme in schemes)
		{
			if (peerSchemes.Contains((ushort)scheme) && Fits(scheme, key, protocol))
			{
				return scheme;
			}
		}

		return null;
	}

	/// <summary>
	/// The algorithm of a scheme.
	/// RSASSA-PSS uses MGF1 with the scheme's hash and a salt of the hash length (RFC 9846, Section 4.3.3).
	/// ed25519 and ed448 are PureEdDSA, Ed448 with the empty context (RFC 8422, Section 5.10).
	/// </summary>
	//= 8422-5.10-5 8422-5.10-6 8422-5.10-7 9846-4.3.3-7
	public static SignatureAlgorithm GetAlgorithm(SignatureScheme scheme)
	{
		return scheme switch
		{
			SignatureScheme.EcdsaSecp256r1Sha256 => SignatureAlgorithm.EcdsaSha256,
			SignatureScheme.EcdsaSecp384r1Sha384 => SignatureAlgorithm.EcdsaSha384,
			SignatureScheme.EcdsaSecp521r1Sha512 => SignatureAlgorithm.EcdsaSha512,
			SignatureScheme.Sm2SigSm3 => SignatureAlgorithm.SM2SM3,
			SignatureScheme.Ed25519 => SignatureAlgorithm.Ed25519,
			SignatureScheme.Ed448 => SignatureAlgorithm.Ed448,
			SignatureScheme.RsaPssRsaeSha256 or SignatureScheme.RsaPssPssSha256 => SignatureAlgorithm.RsaPssSha256,
			SignatureScheme.RsaPssRsaeSha384 or SignatureScheme.RsaPssPssSha384 => SignatureAlgorithm.RsaPssSha384,
			SignatureScheme.RsaPssRsaeSha512 or SignatureScheme.RsaPssPssSha512 => SignatureAlgorithm.RsaPssSha512,
			SignatureScheme.RsaPkcs1Sha256 or SignatureScheme.RsaPkcs1Sha256Legacy => SignatureAlgorithm.RsaPkcs1Sha256,
			SignatureScheme.RsaPkcs1Sha384 or SignatureScheme.RsaPkcs1Sha384Legacy => SignatureAlgorithm.RsaPkcs1Sha384,
			SignatureScheme.RsaPkcs1Sha512 or SignatureScheme.RsaPkcs1Sha512Legacy => SignatureAlgorithm.RsaPkcs1Sha512,
			_ => throw new ArgumentOutOfRangeException(nameof(scheme))
		};
	}

	/// <summary>The 1.3 scheme bound to an ECDSA key's curve, or sm2sig_sm3 for SM2 (RFC 8998, Section 3.2.1); null otherwise.</summary>
	private static SignatureScheme? ForCurve(CertificateKeyType type)
	{
		return type switch
		{
			CertificateKeyType.EcdsaP256 => SignatureScheme.EcdsaSecp256r1Sha256,
			CertificateKeyType.EcdsaP384 => SignatureScheme.EcdsaSecp384r1Sha384,
			CertificateKeyType.EcdsaP521 => SignatureScheme.EcdsaSecp521r1Sha512,
			CertificateKeyType.Sm2 => SignatureScheme.Sm2SigSm3,
			_ => null
		};
	}
}
