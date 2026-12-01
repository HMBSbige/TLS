using System.Security.Cryptography;
using System.Text;
using Tls.Protocol;
using Hpke = Tls.Crypto.Hpke;
using HpkeKem = Tls.Crypto.HpkeKem;

namespace Tls;

/// <summary>An ECHConfig (RFC 9849, Section 4) of a client-facing server, with the HPKE private key that decrypts ClientHelloInners encrypted to it.</summary>
/// <remarks>
/// <para>
/// A <see cref="TlsEncryptedClientHelloKeyRing" /> takes only a config of version 0xfe0d with a DHKEM of RFC 9180 (<see cref="TlsHpkeKem" />), a public_name that is a valid host name, cipher suites of HKDF-SHA256, HKDF-SHA384 or HKDF-SHA512 with AES-128-GCM, AES-256-GCM or ChaCha20Poly1305, and no mandatory extension.
/// </para>
/// <para>
/// Publish the configs in the ech parameter of HTTPS or SVCB records (RFC 9848), as <see cref="CreateConfigList" /> encodes them.
/// The public_name must match a certificate that the server selects, so that a client with a stale config can authenticate the server and retry (RFC 9849, Section 6.1.6).
/// Keep a key while clients may hold its config (Section 8.1), and rotate keys regularly, as the ClientHelloInner has no forward secrecy within a key's lifetime (Section 10.10.5).
/// </para>
/// </remarks>
/// <param name="config">The ECHConfig, from its version through its extensions.</param>
/// <param name="privateKey">The private key whose public key the config holds, serialized as <see cref="PrivateKey" /> describes.</param>
/// <param name="isRetryConfig">Whether a server that rejects ECH sends the config in retry_configs (RFC 9849, Section 7.1).</param>
public sealed class TlsEncryptedClientHelloKey(ReadOnlyMemory<byte> config, ReadOnlyMemory<byte> privateKey, bool isRetryConfig = true)
{
	/// <summary>The GREASE extension types of RFC 9849, Section 11.3 whose high-order bit is clear, so they are not mandatory.</summary>
	//= 9849-6.2.2-1
	private static readonly ushort[] GreaseExtensionTypes = [0x0000, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A];

	/// <summary>The ECHConfig, from its version through its extensions; a ring copies it.</summary>
	public ReadOnlyMemory<byte> Config { get; } = config;

	/// <summary>
	/// The private key whose public key the config holds, as the KEM's SerializePrivateKey writes it (RFC 9180, Section 7.1.2): a big-endian P-256, P-384 or P-521 scalar of 32, 48 or 66 bytes within [1, n - 1], or a 32-byte X25519 or 56-byte X448 key.
	/// </summary>
	/// <remarks>
	/// This type does not own or erase the key, which lives in the caller's memory, or for <see cref="Generate" /> in an ordinary managed array.
	/// A <see cref="TlsEncryptedClientHelloKeyRing" /> copies it into pinned memory that it erases when it destroys the key.
	/// To erase the key yourself, pass memory you own and clear it once the ring has taken it.
	/// </remarks>
	public ReadOnlyMemory<byte> PrivateKey { get; } = privateKey;

	/// <summary>
	/// Whether a server that cannot decrypt a client's ECH sends this config in retry_configs (RFC 9849, Sections 6.1.6 and 7.1).
	/// A config that the server still accepts but no longer publishes is not a retry config.
	/// </summary>
	//= 9849-4.1-1 9849-8.1-2
	public bool IsRetryConfig { get; } = isRetryConfig;

	/// <summary>Generates a key pair of <paramref name="kem" /> and an ECHConfig for it.</summary>
	/// <remarks>
	/// The config carries an empty extension of a GREASE type (RFC 9849, Sections 6.2.2 and 11.3) and lists the KDF of the KEM (RFC 9180, Section 9.3) with AES-128-GCM, AES-256-GCM and ChaCha20Poly1305 for X25519 and P-256, and without AES-128-GCM for the stronger KEMs.
	/// </remarks>
	/// <param name="publicName">The valid host name of the client-facing server, which clients authenticate when it rejects ECH.</param>
	/// <param name="configId">The config_id that picks this config; configs held at the same time should have distinct ones (RFC 9849, Section 4.1).</param>
	/// <param name="maximumNameLength">
	/// The longest name, 0 to 255, served behind the public name, which clients pad the inner server name to (RFC 9849, Section 6.1.3); 0 when unknown.
	/// </param>
	/// <param name="isRetryConfig">Whether a server that rejects ECH sends the config in retry_configs.</param>
	/// <param name="kem">
	/// The default is DHKEM(X25519, HKDF-SHA256), mandatory for ECH clients (RFC 9849, Section 9).
	/// Another KEM's enc is longer than that of this client's GREASE ECH, which shows an observer that a ClientHello uses real ECH.
	/// </param>
	/// <exception cref="ArgumentException"><paramref name="publicName" /> is not a valid host name, or reads as an IPv4 address (RFC 9849, Section 6.1.7).</exception>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="maximumNameLength" /> is outside 0 to 255, or <paramref name="kem" /> is not one of <see cref="TlsHpkeKem" />.</exception>
	//= 9180-7.1.2-1 9180-7.1.2-2 9180-9.3-1 9180-9.3-2 9849-4.1-2 9849-4.1-3 9849-6.2.2-1
	public static TlsEncryptedClientHelloKey Generate(string publicName, byte configId, int maximumNameLength = 0, bool isRetryConfig = true, TlsHpkeKem kem = TlsHpkeKem.DhKemX25519)
	{
		ArgumentNullException.ThrowIfNull(publicName);
		ArgumentOutOfRangeException.ThrowIfNegative(maximumNameLength);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(maximumNameLength, byte.MaxValue);
		HpkeKem hpkeKem = HpkeKem.Find((ushort)kem) ?? throw new ArgumentOutOfRangeException(nameof(kem), kem, "Not a DHKEM of RFC 9180.");
		if (!Ascii.IsValid(publicName) || !EchConfig.IsValidPublicName(Encoding.ASCII.GetBytes(publicName)))
		{
			throw new ArgumentException("The public name must be a host name of LDH labels that does not read as an IPv4 address (RFC 9849, Section 6.1.7).", nameof(publicName));
		}

		byte[] publicKey = new byte[hpkeKem.PublicKeyLength];
		byte[] privateKey = new byte[hpkeKem.PrivateKeyLength];
		hpkeKem.GenerateKeyPair(publicKey, privateKey);
		// RFC 9180, Section 7.1.2: SerializePrivateKey clamps an X25519 or X448 key as decodeScalar of RFC 7748, Section 5 does, which leaves the key the same.
		// A NIST curve scalar already lies within [1, n - 1].
		if (kem is TlsHpkeKem.DhKemX25519)
		{
			privateKey[0] &= 248;
			privateKey[^1] &= 127;
			privateKey[^1] |= 64;
		}
		else if (kem is TlsHpkeKem.DhKemX448)
		{
			privateKey[0] &= 252;
			privateKey[^1] |= 128;
		}

		ushort[] aeads = hpkeKem.KdfId is Hpke.HkdfSha256 ? [Hpke.Aes128Gcm, Hpke.Aes256Gcm, Hpke.ChaCha20Poly1305] : [Hpke.Aes256Gcm, Hpke.ChaCha20Poly1305];
		EchCipherSuite[] suites = Array.ConvertAll(aeads, aead => new EchCipherSuite(hpkeKem.KdfId, aead));
		// RFC 9849, Section 6.2.2: a reserved extension that clients must ignore, so that they keep ignoring unknown ones.
		ushort grease = GreaseExtensionTypes[RandomNumberGenerator.GetInt32(GreaseExtensionTypes.Length)];
		return new TlsEncryptedClientHelloKey(EchConfig.Encode(configId, hpkeKem.Id, publicKey, suites, (byte)maximumNameLength, publicName, [grease]), privateKey, isRetryConfig);
	}

	/// <summary>Encodes the configs of <paramref name="keys" />, in order, as an ECHConfigList for the ech parameter of HTTPS and SVCB records (RFC 9848).</summary>
	/// <remarks>
	/// Each config must be one whole ECHConfig, and one of version 0xfe0d must decode.
	/// A config that clients skip, such as one of another version or of a KEM they do not support, may go in the list, though a <see cref="TlsEncryptedClientHelloKeyRing" /> refuses it.
	/// </remarks>
	/// <exception cref="ArgumentException">
	/// There is no key, a key is null, its config is not one whole ECHConfig, or the configs take more than the 65535 bytes of the list.
	/// </exception>
	public static byte[] CreateConfigList(IEnumerable<TlsEncryptedClientHelloKey> keys)
	{
		ArgumentNullException.ThrowIfNull(keys);
		TlsEncryptedClientHelloKey[] given = [.. keys];
		if (Array.Exists(given, static key => key is null))
		{
			throw new ArgumentException("The keys must not be null.", nameof(keys));
		}

		byte[][] configs = new byte[given.Length][];
		for (int index = 0; index < given.Length; ++index)
		{
			configs[index] = given[index].Config.ToArray();
			try
			{
				EchConfig.CheckWhole(configs[index]);
			}
			catch (AlertException exception)
			{
				throw new ArgumentException($"The config of key {index} is not one whole ECHConfig (RFC 9849, Section 4): {exception.Message}", nameof(keys), exception);
			}
		}

		if (configs.Length is 0 || configs.Sum(static config => (long)config.Length) > ushort.MaxValue)
		{
			throw new ArgumentException("An ECHConfigList holds 1 to 65535 bytes of configs.", nameof(keys));
		}

		return EchConfig.EncodeList(configs);
	}
}
