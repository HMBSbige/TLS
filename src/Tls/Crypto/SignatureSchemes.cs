using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;

namespace Tls.Crypto;

/// <summary>What each signature scheme signs, with which key and in which versions, and the lists and choices that follow from it.</summary>
internal static class SignatureSchemes
{
	private const Versions Both = Versions.V12 | Versions.V13;

	/// <summary>Every scheme of the library, in preference order.</summary>
	/// <remarks>
	/// <para>
	/// The original rsa_pkcs1_* code points sign 1.2 handshakes, and certificates in both versions, but no 1.3 handshake message (RFC 9846, Section 4.3.3).
	/// The legacy ones sign a 1.3 client CertificateVerify alone (RFC 9963, Section 3).
	/// SHA-1 is left out (RFC 9155).
	/// </para>
	/// <para>
	/// rsa_pss_rsae_* need an rsaEncryption key and rsa_pss_pss_* an id-RSASSA-PSS key, and both use MGF1 with the scheme's hash and a salt of the hash length (RFC 9846, Section 4.3.3).
	/// ed25519 and ed448 are PureEdDSA, Ed448 with the empty context (RFC 8422, Section 5.10).
	/// </para>
	/// <para>
	/// draft-ietf-tls-mldsa defines the ML-DSA schemes for 1.3: pure ML-DSA with the empty context, each with a key of its own parameter set.
	/// They name no certificate signature in 1.2 either.
	/// </para>
	/// </remarks>
	//= 5246-7.4.3-4 5246-7.4.3-5 5246-7.4.8-3 5246-7.4.8-4 8422-5.9-4 8422-5.9-5 8422-5.9-6 8422-5.10-5 8422-5.10-6 8422-5.10-7 8998-3.2.1-1
	//= 8998-3.2.1-C1 8998-3.3.4-1 9846-4.3.3-7 9846-4.3.3-8 9846-4.3.3-10 9846-4.3.3-18 9846-4.3.3-22 9846-4.5.1.2-4 9846-4.5.2-6 9846-9.1-5
	//= 9963-3-3
	//= draft-ietf-tls-mldsa-06-3-C1 draft-ietf-tls-mldsa-06-3-C2 draft-ietf-tls-mldsa-06-3.1-C1 draft-ietf-tls-mldsa-06-3.2-3
	private static readonly Rule[] Rules =
	[
		new(TlsSignatureScheme.EcdsaSecp256r1Sha256, SignatureAlgorithm.EcdsaSha256, PublicKeyAlgorithm.EcP256, Both, Both),
		new(TlsSignatureScheme.EcdsaSecp384r1Sha384, SignatureAlgorithm.EcdsaSha384, PublicKeyAlgorithm.EcP384, Both, Both),
		new(TlsSignatureScheme.EcdsaSecp521r1Sha512, SignatureAlgorithm.EcdsaSha512, PublicKeyAlgorithm.EcP521, Both, Both),
		new(TlsSignatureScheme.Ed25519, SignatureAlgorithm.Ed25519, PublicKeyAlgorithm.Ed25519, Both, Both),
		new(TlsSignatureScheme.Ed448, SignatureAlgorithm.Ed448, PublicKeyAlgorithm.Ed448, Both, Both),
		new(TlsSignatureScheme.RsaPssRsaeSha256, SignatureAlgorithm.RsaPssSha256, PublicKeyAlgorithm.Rsa, Both, Both),
		new(TlsSignatureScheme.RsaPssRsaeSha384, SignatureAlgorithm.RsaPssSha384, PublicKeyAlgorithm.Rsa, Both, Both),
		new(TlsSignatureScheme.RsaPssRsaeSha512, SignatureAlgorithm.RsaPssSha512, PublicKeyAlgorithm.Rsa, Both, Both),
		new(TlsSignatureScheme.RsaPssPssSha256, SignatureAlgorithm.RsaPssSha256, PublicKeyAlgorithm.RsaPss, Both, Both),
		new(TlsSignatureScheme.RsaPssPssSha384, SignatureAlgorithm.RsaPssSha384, PublicKeyAlgorithm.RsaPss, Both, Both),
		new(TlsSignatureScheme.RsaPssPssSha512, SignatureAlgorithm.RsaPssSha512, PublicKeyAlgorithm.RsaPss, Both, Both),
		new(TlsSignatureScheme.RsaPkcs1Sha256, SignatureAlgorithm.RsaPkcs1Sha256, PublicKeyAlgorithm.Rsa, Versions.V12, Both),
		new(TlsSignatureScheme.RsaPkcs1Sha384, SignatureAlgorithm.RsaPkcs1Sha384, PublicKeyAlgorithm.Rsa, Versions.V12, Both),
		new(TlsSignatureScheme.RsaPkcs1Sha512, SignatureAlgorithm.RsaPkcs1Sha512, PublicKeyAlgorithm.Rsa, Versions.V12, Both),
		new(TlsSignatureScheme.MLDsa44, SignatureAlgorithm.MLDsa44, PublicKeyAlgorithm.MLDsa44, Versions.V13, Versions.V13),
		new(TlsSignatureScheme.MLDsa65, SignatureAlgorithm.MLDsa65, PublicKeyAlgorithm.MLDsa65, Versions.V13, Versions.V13),
		new(TlsSignatureScheme.MLDsa87, SignatureAlgorithm.MLDsa87, PublicKeyAlgorithm.MLDsa87, Versions.V13, Versions.V13),
		new(TlsSignatureScheme.Sm2SigSm3, SignatureAlgorithm.SM2SM3, PublicKeyAlgorithm.SM2, Versions.V13, Both, IsDefault: false),
		new(TlsSignatureScheme.RsaPkcs1Sha256Legacy, SignatureAlgorithm.RsaPkcs1Sha256, PublicKeyAlgorithm.Rsa, Versions.V13, Versions.None, IsDefault: false),
		new(TlsSignatureScheme.RsaPkcs1Sha384Legacy, SignatureAlgorithm.RsaPkcs1Sha384, PublicKeyAlgorithm.Rsa, Versions.V13, Versions.None, IsDefault: false),
		new(TlsSignatureScheme.RsaPkcs1Sha512Legacy, SignatureAlgorithm.RsaPkcs1Sha512, PublicKeyAlgorithm.Rsa, Versions.V13, Versions.None, IsDefault: false)
	];

	/// <summary>The defaults of 1.2 alone, for handshakes and certificates: EdDSA (RFC 8422, Section 5.1.3) and RSASSA-PKCS1-v1_5 (RFC 5246, Section 7.4.1.4.1) included.</summary>
	//= 5246-7.4.1.4.1-1 8422-5.10-4 9155-1-1 9155-2-2 9325-4.5-4 9325-4.5-5 9846-4.3.3-20 9846-4.5.1.3-6 9846-B-1 9847-D7 9963-3-1
	public static readonly TlsSignatureScheme[] Codes12 = DefaultsOf(Versions.V12);

	/// <summary>The defaults of 1.3 handshakes.</summary>
	//= 9155-1-1 9155-2-2 9325-4.2-3 9325-4.5-4 9846-4.3.3-14 9846-4.3.3-20 9846-4.5.1.3-6 9846-4.5.2-7 9846-9.1-5 9846-9.1-6 9846-11-C1
	//= 9846-B-1 9847-D7 9963-3-1
	public static readonly TlsSignatureScheme[] Codes13 = DefaultsOf(Versions.V13);

	/// <summary>
	/// The defaults of a ClientHello that offers both versions, and those of signature_algorithms_cert whenever 1.3 is offered: certificates may be signed with RSASSA-PKCS1-v1_5 there, as 1.3 handshakes are not (RFC 9846, Section 4.3.3).
	/// </summary>
	/// <remarks>
	/// Ed25519, Ed448 and ML-DSA are listed for validators that verify them, such as TrustAnchorCertificateValidator, though the default PlatformCertificateValidator depends on the operating system.
	/// </remarks>
	//= 5246-7.4.1.4.1-1 8422-5.10-4 9155-1-1 9155-2-2 9325-4.5-4 9325-4.5-5 9846-4.3.3-6 9846-4.3.3-13 9846-4.3.3-14 9846-4.3.3-20 9846-4.3.3-23
	//= 9846-4.5.1.3-6 9846-4.5.2-7 9846-9.1-4 9846-9.1-5 9846-9.2-4 9846-11-C1 9846-B-1 9847-D7 9963-3-1
	public static readonly TlsSignatureScheme[] Codes = DefaultsOf(Both);

	/// <summary>The schemes that a 1.3 CertificateRequest adds for keys without RSASSA-PSS when the server allows them, last, as a client uses them only when it must (RFC 9963, Section 3).</summary>
	//= 9963-3-3 9963-3-7
	public static readonly TlsSignatureScheme[] LegacyCodes = [TlsSignatureScheme.RsaPkcs1Sha256Legacy, TlsSignatureScheme.RsaPkcs1Sha384Legacy, TlsSignatureScheme.RsaPkcs1Sha512Legacy];

	/// <summary>
	/// The only scheme of a handshake with an RFC 8998 cipher suite, for its CertificateRequest (Section 3.3.2) and either CertificateVerify (Section 3.3.4).
	/// </summary>
	//= 8998-3.3.2-2 8998-3.3.4-1
	public static readonly TlsSignatureScheme[] ShangMiCodes = [TlsSignatureScheme.Sm2SigSm3];

	extension(TlsSignatureScheme scheme)
	{
		/// <summary>Whether this is one of <see cref="LegacyCodes" />, which sign a 1.3 client CertificateVerify alone (RFC 9963, Section 3).</summary>
		public bool IsLegacy => LegacyCodes.Contains(scheme);

		/// <summary>Whether this is RSASSA-PSS with an rsaEncryption key, which a legacy key may fail to make.</summary>
		public bool IsRsaPssRsae => scheme is TlsSignatureScheme.RsaPssRsaeSha256 or TlsSignatureScheme.RsaPssRsaeSha384 or TlsSignatureScheme.RsaPssRsaeSha512;

		/// <summary>Whether this is RSASSA-PKCS1-v1_5, by an original code point or a legacy one, which a key that makes no RSASSA-PSS turns to.</summary>
		public bool IsRsaPkcs1 => scheme.IsLegacy || scheme is TlsSignatureScheme.RsaPkcs1Sha256 or TlsSignatureScheme.RsaPkcs1Sha384 or TlsSignatureScheme.RsaPkcs1Sha512;
	}

	/// <summary>Whether <paramref name="scheme" /> signs handshake messages of any of <paramref name="protocols" />.</summary>
	public static bool SignsHandshakes(TlsSignatureScheme scheme, Versions protocols)
	{
		return Find(scheme) is { } rule && (rule.Handshakes & protocols) is not Versions.None;
	}

	/// <summary>Whether listing this scheme requests SHA-256 for (D)TLS 1.2, as RFC 9325, Section 4.5 requires of clients.</summary>
	public static bool RequestsSha256In12(TlsSignatureScheme scheme)
	{
		return Find(scheme) is { Algorithm: SignatureAlgorithm.EcdsaSha256 or SignatureAlgorithm.RsaPssSha256 or SignatureAlgorithm.RsaPkcs1Sha256 } rule && rule.Handshakes.HasFlag(Versions.V12);
	}

	/// <summary>Whether a key of <paramref name="key" /> signs handshakes, in either version.</summary>
	public static bool IsHandshakeKey(PublicKeyAlgorithm key)
	{
		return Array.Exists(Rules, rule => rule.Key == key);
	}

	/// <summary>
	/// Whether <paramref name="key" /> signs handshake messages of any of <paramref name="protocols" /> with <paramref name="scheme" />: its type allows the scheme and the key supports its algorithm.
	/// </summary>
	/// <remarks>
	/// The key's support covers what its type cannot: the hashes that id-RSASSA-PSS parameters allow (RFC 9846, Section 4.3.3), and whether an RSA modulus is long enough for the hash's padding (RFC 8017, Sections 9.1.1 and 9.2).
	/// </remarks>
	//= 9846-4.3.3-12
	public static bool Fits(TlsSignatureScheme scheme, CertificateKey key, Versions protocols)
	{
		return Find(scheme) is { } rule && rule.Signs(key.KeyAlgorithm, protocols) && key.Supports(rule.Algorithm);
	}

	/// <summary>The distinct algorithms that a key of <paramref name="key" /> signs handshakes with, in either version, in preference order.</summary>
	/// <remarks>A local key must support one of them to load, so the test signature and the handshake's scheme choice read the same rules.</remarks>
	public static SignatureAlgorithm[] AlgorithmsOf(PublicKeyAlgorithm key)
	{
		return [.. RulesOf(key).Select(static rule => rule.Algorithm).Distinct()];
	}

	/// <summary>The schemes that a key of <paramref name="key" /> signs handshakes with, in either version, in the library's preference order, but that of its own curve first.</summary>
	public static IEnumerable<TlsSignatureScheme> PreferencesOf(PublicKeyAlgorithm key)
	{
		return RulesOf(key).Select(static rule => rule.Scheme);
	}

	/// <summary>
	/// The first of <paramref name="preferences" /> that <paramref name="key" /> makes in <paramref name="protocol" /> and the peer accepts; null if none.
	/// With an rsa_pss_rsae_* scheme comes the RSASSA-PKCS1-v1_5 one to sign with if the key then fails to make it.
	/// </summary>
	/// <remarks>
	/// Both come from the same preferences, so no fallback leaves a configured list.
	/// A legacy code point of RFC 9963 is chosen only for a key that makes no RSASSA-PSS scheme of the preferences, whether or not the peer lists one (Section 3).
	/// </remarks>
	//= 5246-7.4.3-2 5246-7.4.8-2 8701-4.2-2 9155-4-1 9155-5-1 9325-4.5-4 9846-4.3.3-18 9846-4.5.1.2-2 9846-4.5.2-4 9846-4.5.2-5 9846-4.5.2-6
	//= 9846-9.3-5 9963-3-5 9963-3-6
	public static (TlsSignatureScheme Scheme, TlsSignatureScheme? Fallback)? Select(IEnumerable<TlsSignatureScheme> preferences, IReadOnlyList<TlsSignatureScheme> accepted, CertificateKey key, Versions protocol)
	{
		TlsSignatureScheme? scheme = null;
		TlsSignatureScheme? pkcs1 = null;
		bool makesPss = false;
		foreach (TlsSignatureScheme candidate in preferences)
		{
			if (!Fits(candidate, key, protocol))
			{
				continue;
			}

			makesPss |= candidate.IsRsaPssRsae;
			if (!accepted.Contains(candidate))
			{
				continue;
			}

			if (candidate.IsRsaPkcs1)
			{
				pkcs1 ??= candidate;
			}

			if (!candidate.IsLegacy)
			{
				scheme ??= candidate;
			}
		}

		scheme ??= makesPss ? null : pkcs1;
		return scheme is { } chosen ? (chosen, chosen.IsRsaPssRsae ? pkcs1 : null) : null;
	}

	public static SignatureAlgorithm GetAlgorithm(TlsSignatureScheme scheme)
	{
		return Find(scheme)?.Algorithm ?? throw new ArgumentOutOfRangeException(nameof(scheme));
	}

	/// <summary>The code points that name a certificate signature made with <paramref name="algorithm" /> in <paramref name="protocol" />; empty when none does.</summary>
	/// <remarks>
	/// <para>
	/// <paramref name="issuer" />, the algorithm of the issuer's key, tells rsa_pss_rsae_* from rsa_pss_pss_*, and in 1.3 an ECDSA scheme names the curve as well as the hash (RFC 9846, Section 4.3.3), so a P-384 issuer's SHA-256 signature matches no scheme.
	/// In 1.2 the pair identifies ECDSA and its hash, regardless of the issuer's curve (RFC 9846, Section 4.3.3).
	/// </para>
	/// <para>
	/// An issuer that is null, such as a trust anchor the peer holds, or whose key cannot have made the signature counts as unknown, and every scheme of the algorithm names it; otherwise such chains would only go as the fallback of RFC 9846, Section 4.5.1.2.
	/// </para>
	/// </remarks>
	//= 9846-4.3.3-1 9846-4.5.1.2-9 draft-ietf-tls-mldsa-06-3.1-C1
	public static TlsSignatureScheme[] OfCertificateSignature(SignatureAlgorithm algorithm, PublicKeyAlgorithm? issuer, Versions protocol)
	{
		Rule[] rules = Array.FindAll(Rules, rule => rule.Algorithm == algorithm && rule.Certificates.HasFlag(protocol));
		if (issuer is { } key && Array.Exists(rules, rule => rule.Takes(key, Both)))
		{
			rules = Array.FindAll(rules, rule => rule.Takes(key, protocol));
		}

		return Array.ConvertAll(rules, static rule => rule.Scheme);
	}

	private static Rule? Find(TlsSignatureScheme scheme)
	{
		foreach (Rule rule in Rules)
		{
			if (rule.Scheme == scheme)
			{
				return rule;
			}
		}

		return null;
	}

	/// <summary>The rules by which a key of <paramref name="key" /> signs handshakes, in either version, in preference order, but the scheme of its own curve first.</summary>
	private static IEnumerable<Rule> RulesOf(PublicKeyAlgorithm key)
	{
		foreach (Rule rule in Rules)
		{
			if (rule.Key == key && rule.Signs(key, Both))
			{
				yield return rule;
			}
		}

		foreach (Rule rule in Rules)
		{
			if (rule.Key != key && rule.Signs(key, Both))
			{
				yield return rule;
			}
		}
	}

	private static TlsSignatureScheme[] DefaultsOf(Versions protocols)
	{
		return [.. Rules.Where(rule => rule.IsDefault && (rule.Handshakes & protocols) is not Versions.None).Select(static rule => rule.Scheme)];
	}

	/// <summary>
	/// A scheme, its algorithm and the keys that make it, with the versions whose handshake messages it signs and those in which it names the signature of a certificate, and whether the default lists hold it.
	/// </summary>
	private sealed record Rule(TlsSignatureScheme Scheme, SignatureAlgorithm Algorithm, PublicKeyAlgorithm Key, Versions Handshakes, Versions Certificates, bool IsDefault = true)
	{
		/// <summary>Whether a key of <paramref name="key" /> signs handshake messages of any of <paramref name="protocols" /> with the scheme.</summary>
		public bool Signs(PublicKeyAlgorithm key, Versions protocols)
		{
			Versions signed = Handshakes & protocols;
			return signed is not Versions.None && Takes(key, signed);
		}

		/// <summary>Whether a key of <paramref name="key" /> makes the scheme in any of <paramref name="protocols" />: 1.3 binds an ECDSA scheme to a curve, and 1.2 does not (RFC 9846, Section 4.3.3).</summary>
		//= 9846-4.3.3-1 9846-4.3.3-23 draft-ietf-tls-mldsa-06-3.2-3
		public bool Takes(PublicKeyAlgorithm key, Versions protocols)
		{
			return key == Key || protocols.HasFlag(Versions.V12) && IsEcdsa(key) && IsEcdsa(Key);
		}

		private static bool IsEcdsa(PublicKeyAlgorithm key)
		{
			return key is PublicKeyAlgorithm.EcP256 or PublicKeyAlgorithm.EcP384 or PublicKeyAlgorithm.EcP521;
		}
	}
}
