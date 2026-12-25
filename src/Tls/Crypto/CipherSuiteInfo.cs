using System.Net.Security;

namespace Tls.Crypto;

internal sealed class CipherSuiteInfo(TlsCipherSuite id, Versions protocol, KeyExchangeKind keyExchange, AeadKind aead, HashKind hash, bool isDefault = true, bool isDtlsOk = true)
{
	/// <summary>Supported suites in default preference order.</summary>
	/// <remarks>
	/// <para>
	/// CCM_8 suites (RFC 9147, Section 4.5.3), suites without forward secrecy (RFC 9325, Section 4.1), and the RFC 8998 SM4 suites, which are not recommended and TLS-only, are enabled only when listed explicitly.
	/// </para>
	/// <para>
	/// Servers prefer AES-256-GCM for certificate-authenticated 1.2 suites (RFC 9325, Section 4.2.1).
	/// For PSK suites, AES-128 comes first because the server selects the suite before ClientKeyExchange identifies the PSK, and AES-256 requires at least 192 bits of PSK strength (RFC 8442, Section 5).
	/// A client with the default suites moves TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 to the head of its 1.2 suites (RFC 9325, Section 4.2.1).
	/// In the CCM suites AES-128 comes first, for constrained devices.
	/// </para>
	/// </remarks>
	//= 5246-9-1 5246-A.5-1 5246-A.5-2 5487-2-1 6347-4.1.2.2-1 7627-6.2-1 7925-3.1-C1 7925-4.2-7 7925-4.3-1 7925-4.4-2 7925-9-2 7925-13-1 8422-6-1
	//= 8422-6-2 8442-3-1 8442-5-1 8998-2-C1 8998-3.1-1 8998-3.5-C1 9147-4.5.3-6 9147-5.3-C3 9257-6-3 9325-4.1-1 9325-4.1-2 9325-4.1-3 9325-4.1-4
	//= 9325-4.1-5 9325-4.1-6 9325-4.1-7 9325-4.1-9 9325-4.2-1 9325-4.2-2 9325-4.2.1-3 9325-4.2.1-4 9846-9.1-1 9846-9.1-2 9846-9.1-3 9846-B-1
	//= 9846-E.5-1 9846-E.5-2 9846-E.5-3 9847-D4 9847-D5 9847-5-1 10015-2-1 10015-2-2 10015-2-3 10015-2-4 10015-3-1 10015-3-2 10015-4-1 10015-4-2
	//= 10015-5.2-1 10015-5.2-2
	public static readonly CipherSuiteInfo[] All =
	[
		new(TlsCipherSuite.TLS_AES_128_GCM_SHA256, Versions.V13, KeyExchangeKind.Tls13, AeadKind.Aes128Gcm, HashKind.Sha256),
		new(TlsCipherSuite.TLS_AES_256_GCM_SHA384, Versions.V13, KeyExchangeKind.Tls13, AeadKind.Aes256Gcm, HashKind.Sha384),
		new(TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256, Versions.V13, KeyExchangeKind.Tls13, AeadKind.ChaCha20Poly1305, HashKind.Sha256),
		new(TlsCipherSuite.TLS_AES_128_CCM_SHA256, Versions.V13, KeyExchangeKind.Tls13, AeadKind.Aes128Ccm, HashKind.Sha256),
		new(TlsCipherSuite.TLS_AES_128_CCM_8_SHA256, Versions.V13, KeyExchangeKind.Tls13, AeadKind.Aes128Ccm8, HashKind.Sha256, isDefault: false),
		new(TlsCipherSuites.TLS_SM4_GCM_SM3, Versions.V13, KeyExchangeKind.Tls13, AeadKind.Sm4Gcm, HashKind.Sm3, isDefault: false, isDtlsOk: false),
		new(TlsCipherSuites.TLS_SM4_CCM_SM3, Versions.V13, KeyExchangeKind.Tls13, AeadKind.Sm4Ccm, HashKind.Sm3, isDefault: false, isDtlsOk: false),
		new(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, Versions.V12, KeyExchangeKind.EcdheEcdsa, AeadKind.Aes256Gcm, HashKind.Sha384),
		new(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, Versions.V12, KeyExchangeKind.EcdheEcdsa, AeadKind.Aes128Gcm, HashKind.Sha256),
		new(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, Versions.V12, KeyExchangeKind.EcdheEcdsa, AeadKind.ChaCha20Poly1305, HashKind.Sha256),
		new(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM, Versions.V12, KeyExchangeKind.EcdheEcdsa, AeadKind.Aes128Ccm, HashKind.Sha256),
		new(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM, Versions.V12, KeyExchangeKind.EcdheEcdsa, AeadKind.Aes256Ccm, HashKind.Sha256),
		new(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, Versions.V12, KeyExchangeKind.EcdheEcdsa, AeadKind.Aes128Ccm8, HashKind.Sha256, isDefault: false),
		new(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8, Versions.V12, KeyExchangeKind.EcdheEcdsa, AeadKind.Aes256Ccm8, HashKind.Sha256, isDefault: false),
		new(TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, Versions.V12, KeyExchangeKind.EcdheRsa, AeadKind.Aes256Gcm, HashKind.Sha384),
		new(TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, Versions.V12, KeyExchangeKind.EcdheRsa, AeadKind.Aes128Gcm, HashKind.Sha256),
		new(TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, Versions.V12, KeyExchangeKind.EcdheRsa, AeadKind.ChaCha20Poly1305, HashKind.Sha256),
		new(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, Versions.V12, KeyExchangeKind.EcdhePsk, AeadKind.Aes128Gcm, HashKind.Sha256),
		new(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384, Versions.V12, KeyExchangeKind.EcdhePsk, AeadKind.Aes256Gcm, HashKind.Sha384),
		new(TlsCipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, Versions.V12, KeyExchangeKind.EcdhePsk, AeadKind.ChaCha20Poly1305, HashKind.Sha256),
		new(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256, Versions.V12, KeyExchangeKind.EcdhePsk, AeadKind.Aes128Ccm, HashKind.Sha256),
		new(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256, Versions.V12, KeyExchangeKind.EcdhePsk, AeadKind.Aes128Ccm8, HashKind.Sha256, isDefault: false),
		new(TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, Versions.V12, KeyExchangeKind.Psk, AeadKind.Aes128Gcm, HashKind.Sha256, isDefault: false),
		new(TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384, Versions.V12, KeyExchangeKind.Psk, AeadKind.Aes256Gcm, HashKind.Sha384, isDefault: false),
		new(TlsCipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256, Versions.V12, KeyExchangeKind.Psk, AeadKind.ChaCha20Poly1305, HashKind.Sha256, isDefault: false),
		new(TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM, Versions.V12, KeyExchangeKind.Psk, AeadKind.Aes128Ccm, HashKind.Sha256, isDefault: false),
		new(TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM, Versions.V12, KeyExchangeKind.Psk, AeadKind.Aes256Ccm, HashKind.Sha256, isDefault: false),
		new(TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8, Versions.V12, KeyExchangeKind.Psk, AeadKind.Aes128Ccm8, HashKind.Sha256, isDefault: false),
		new(TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM_8, Versions.V12, KeyExchangeKind.Psk, AeadKind.Aes256Ccm8, HashKind.Sha256, isDefault: false)
	];

	public TlsCipherSuite Id { get; } = id;

	public Versions Protocol { get; } = protocol;

	public KeyExchangeKind KeyExchange { get; } = keyExchange;

	public AeadKind Aead { get; } = aead;

	public HashKind Hash { get; } = hash;

	/// <summary>Whether the suite is enabled when CipherSuites is null.</summary>
	public bool IsDefault { get; } = isDefault;

	/// <summary>
	/// The IANA registry's DTLS-OK column.
	/// RFC 8998 suites are not DTLS-OK: they define no record number encryption (RFC 9147, Section 4.2.3).
	/// </summary>
	//= 8998-4-C1
	public bool IsDtlsOk { get; } = isDtlsOk;

	/// <summary>Whether the suite is an RFC 8998 suite, which requires curveSM2 and sm2sig_sm3 (RFC 8998, Sections 3.3.1 to 3.3.4).</summary>
	public bool IsShangMi => Hash is HashKind.Sm3;

	/// <summary>Whether an RFC 8998 suite leads the 1.3 suites of <paramref name="suites" />, which puts curveSM2 and sm2sig_sm3 first in the defaults.</summary>
	public static bool PrefersShangMi(CipherSuiteInfo[] suites)
	{
		return Array.Find(suites, static suite => suite.Protocol is Versions.V13) is { IsShangMi: true };
	}

	/// <summary>The IANA name, which <see cref="TlsCipherSuite" /> lacks for the suites of <see cref="TlsCipherSuites" />.</summary>
	public string Name => Id switch
	{
		TlsCipherSuites.TLS_SM4_GCM_SM3 => nameof(TlsCipherSuites.TLS_SM4_GCM_SM3),
		TlsCipherSuites.TLS_SM4_CCM_SM3 => nameof(TlsCipherSuites.TLS_SM4_CCM_SM3),
		_ => Id.ToString()
	};

	public bool UsesPsk => KeyExchange is KeyExchangeKind.EcdhePsk or KeyExchangeKind.Psk;

	public bool UsesCertificate => KeyExchange is KeyExchangeKind.EcdheEcdsa or KeyExchangeKind.EcdheRsa;

	/// <summary>Whether the suite uses AES-256, for the library's 24-byte minimum PSK length in TLS 1.2 (RFC 8442, Section 5).</summary>
	//= 8442-5-1
	public bool UsesAes256 => Aead is AeadKind.Aes256Gcm or AeadKind.Aes256Ccm or AeadKind.Aes256Ccm8;

	public int KeyLength => RecordCipher.GetKeySize(Aead);

	/// <summary>The implicit IV: the 4-byte salt of 1.2 GCM and CCM, otherwise the full 12-byte nonce mask.</summary>
	public int FixedIvLength => Protocol is Versions.V12 && Aead is not AeadKind.ChaCha20Poly1305 ? 4 : RecordCipher.NonceSize;

	/// <summary>Nonce bytes carried in each record: 8 for 1.2 GCM and CCM, otherwise none.</summary>
	//= 5246-6.2.3.3-3
	public int ExplicitNonceLength => Protocol is Versions.V12 && Aead is not AeadKind.ChaCha20Poly1305 ? 8 : 0;

	public static CipherSuiteInfo? Find(ushort id)
	{
		foreach (CipherSuiteInfo suite in All)
		{
			if ((ushort)suite.Id == id)
			{
				return suite;
			}
		}

		return null;
	}
}
