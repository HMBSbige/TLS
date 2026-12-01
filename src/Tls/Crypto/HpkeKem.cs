using CryptoBase.Hpke;

namespace Tls.Crypto;

/// <summary>An HPKE DHKEM (RFC 9180, Section 4.1) that Encrypted Client Hello selects by an ECHConfig's kem_id (RFC 9849, Section 4).</summary>
/// <remarks>
/// <para>
/// A public key, like an enc, is an uncompressed NIST curve point or a u-coordinate (Npk = Nenc).
/// A private key is SerializePrivateKey's output (RFC 9180, Section 7.1.2): a big-endian NIST scalar within [1, n - 1], or X25519/X448 bytes that CryptoBase clamps on use.
/// </para>
/// <para>
/// Each private key lives in a KEM key for one operation, which erases it before returning, so it persists only where the caller keeps it, such as pinned memory.
/// The KEM key is an ordinary managed object, though, so a garbage collection during the operation may leave an unerased copy.
/// </para>
/// </remarks>
/// <param name="kdfId">The KDF for the KEM's ExtractAndExpand (RFC 9180, Section 7.1).</param>
internal abstract class HpkeKem(ushort kdfId)
{
	/// <summary>The mandatory-to-implement KEM (RFC 9849, Section 9), also used for GREASE ECH.</summary>
	public static readonly HpkeKem X25519 = new HpkeKem<DhKemX25519>(Hpke.HkdfSha256);

	public static readonly HpkeKem P256 = new HpkeKem<DhKemP256>(Hpke.HkdfSha256);

	public static readonly HpkeKem P384 = new HpkeKem<DhKemP384>(Hpke.HkdfSha384);

	public static readonly HpkeKem P521 = new HpkeKem<DhKemP521>(Hpke.HkdfSha512);

	public static readonly HpkeKem X448 = new HpkeKem<DhKemX448>(Hpke.HkdfSha512);

	/// <summary>The longest Npk and enc: P-521's uncompressed point of 1 + 2 × 66 bytes.</summary>
	public const int MaxPublicKeyLength = 133;

	/// <summary>The longest Nsk: P-521's 66-byte scalar.</summary>
	public const int MaxPrivateKeyLength = 66;

	/// <summary>The kem_id (RFC 9180, Section 7.1).</summary>
	public abstract ushort Id { get; }

	/// <summary>Npk, which equals Nenc (RFC 9180, Section 7.1).</summary>
	public abstract int PublicKeyLength { get; }

	/// <summary>Nsk (RFC 9180, Section 7.1).</summary>
	public abstract int PrivateKeyLength { get; }

	/// <summary>The KDF used by the KEM's ExtractAndExpand (RFC 9180, Sections 4.1 and 7.1).</summary>
	public ushort KdfId { get; } = kdfId;

	/// <summary>The KEM of a kem_id; null for an unsupported one.</summary>
	public static HpkeKem? Find(ushort kemId)
	{
		return kemId switch
		{
			(ushort)TlsHpkeKem.DhKemP256 => P256,
			(ushort)TlsHpkeKem.DhKemP384 => P384,
			(ushort)TlsHpkeKem.DhKemP521 => P521,
			(ushort)TlsHpkeKem.DhKemX25519 => X25519,
			(ushort)TlsHpkeKem.DhKemX448 => X448,
			_ => null
		};
	}

	/// <summary>Whether a KDF's hash is at least as long as the KEM's own KDF's, so it keeps the KEM's security level (RFC 9180, Section 9.3).</summary>
	//= 9180-9.3-1 9180-9.3-2
	public bool Fits(ushort kdfId)
	{
		return Hpke.IsSupportedKdf(kdfId) && Strength(kdfId) >= Strength(KdfId);
	}

	/// <summary>Whether a public key passes the validation of RFC 9180, Section 7.1.4, so that encapsulating to it never fails.</summary>
	/// <remarks>
	/// A NIST curve point must pass partial public key validation (NIST SP 800-56A, Section 5.6.2.3.4).
	/// An X25519 or X448 key must not be of small order, which gives an all-zero shared secret (RFC 7748, Sections 6.1 and 6.2).
	/// </remarks>
	public abstract bool IsValidPublicKey(ReadOnlySpan<byte> publicKey);

	/// <summary>Generates a fresh DHKEM key pair for an ECHConfig (RFC 9180, Section 4.1).</summary>
	/// <remarks>
	/// A NIST private key comes out within [1, n - 1].
	/// An X25519 or X448 private key comes out unclamped, so the caller clamps it as SerializePrivateKey requires (RFC 9180, Section 7.1.2).
	/// </remarks>
	public abstract void GenerateKeyPair(Span<byte> publicKey, Span<byte> privateKey);

	/// <summary>The public key of a fresh key pair whose private key is erased at once, shaped like an enc (RFC 9180, Section 4.1).</summary>
	public abstract byte[] GeneratePublicKey();

	/// <summary>Writes the public key of a private key; false when the private key is invalid for the KEM or a buffer is too short.</summary>
	/// <remarks>
	/// A NIST scalar must be within [1, n - 1]; it is not reduced.
	/// X25519 and X448 clamp any bytes, so a key and its clamped form give the same public key (RFC 9180, Section 7.1.2; RFC 7748, Section 5).
	/// X448 refuses the eight values that clamp to 4L, whose public key would be all zeros.
	/// </remarks>
	public abstract bool TryGetPublicKey(ReadOnlySpan<byte> privateKey, Span<byte> publicKey);

	/// <summary>
	/// SetupBaseS (RFC 9180, Section 5.1.1): encapsulates a fresh shared secret to <paramref name="recipientPublicKey" />.
	/// <paramref name="enc" /> receives the encapsulated key for the recipient; empty when the method returns null.
	/// </summary>
	/// <returns>Null when the public key fails the validation of the KEM (RFC 9180, Section 7.1.4).</returns>
	public abstract HpkeSenderContext? SetupBaseSender(ReadOnlySpan<byte> recipientPublicKey, ushort kdfId, ushort aeadId, ReadOnlySpan<byte> info, out byte[] enc);

	/// <summary>SetupBaseR (RFC 9180, Section 5.1.1): decapsulates the shared secret of <paramref name="enc" /> with the recipient's private key.</summary>
	/// <returns>
	/// Null when <paramref name="enc" /> fails validation, the shared secret is all zeros or the point at infinity (RFC 9180, Section 7.1.4), or the private key is invalid.
	/// </returns>
	public abstract HpkeRecipientContext? SetupBaseRecipient(ReadOnlySpan<byte> enc, ReadOnlySpan<byte> privateKey, ushort kdfId, ushort aeadId, ReadOnlySpan<byte> info);

	/// <summary>The hash length of a KDF.</summary>
	private static int Strength(ushort kdfId)
	{
		return kdfId switch
		{
			Hpke.HkdfSha256 => 32,
			Hpke.HkdfSha384 => 48,
			Hpke.HkdfSha512 => 64,
			_ => 0
		};
	}
}

internal sealed class HpkeKem<TKem>(ushort kdfId) : HpkeKem(kdfId) where TKem : class, IHpkeKem<TKem>
{
	public override ushort Id => TKem.KemId;

	public override int PublicKeyLength => TKem.EncapsulationKeyLength;

	public override int PrivateKeyLength => TKem.DecapsulationKeyLength;

	//= 9180-4.1-2 9180-5.1-1 9180-7.1.1-1 9180-7.1.4-1 9180-7.1.4-2 9180-7.1.4-4 9849-4-2
	public override bool IsValidPublicKey(ReadOnlySpan<byte> publicKey)
	{
		using TKem? key = TryImportPublicKey(publicKey);
		return key is not null;
	}

	//= 9180-4-1 9180-7.1.2-1 9180-7.1.3-1 9180-9.2.3-1
	public override void GenerateKeyPair(Span<byte> publicKey, Span<byte> privateKey)
	{
		using TKem key = TKem.GenerateKey();
		key.ExportEncapsulationKey(publicKey);
		key.ExportDecapsulationKey(privateKey);
	}

	public override byte[] GeneratePublicKey()
	{
		byte[] publicKey = new byte[TKem.EncapsulationKeyLength];
		using TKem key = TKem.GenerateKey();
		key.ExportEncapsulationKey(publicKey);
		return publicKey;
	}

	//= 7748-5-5 7748-5-6 9180-7.1.2-2 9180-7.1.2-3
	public override bool TryGetPublicKey(ReadOnlySpan<byte> privateKey, Span<byte> publicKey)
	{
		if (privateKey.Length != TKem.DecapsulationKeyLength || publicKey.Length < TKem.EncapsulationKeyLength || TryImportPrivateKey(privateKey) is not { } key)
		{
			return false;
		}

		using (key)
		{
			key.ExportEncapsulationKey(publicKey);
			return true;
		}
	}

	//= 9180-4-3 9180-4.1-1 9180-4.1-2 9180-5.1-1 9180-7.1.1-1 9180-7.1.4-1 9180-7.1.4-2 9180-7.1.4-3 9180-7.1.4-4 9180-9.2.3-2 9849-9-1
	public override HpkeSenderContext? SetupBaseSender(ReadOnlySpan<byte> recipientPublicKey, ushort kdfId, ushort aeadId, ReadOnlySpan<byte> info, out byte[] enc)
	{
		if (TryImportPublicKey(recipientPublicKey) is not { } recipient)
		{
			enc = [];
			return null;
		}

		using (recipient)
		{
			enc = new byte[TKem.CiphertextLength];
			return HpkeSenderContext.Create(recipient, (HpkeKdfId)kdfId, (HpkeAeadId)aeadId, enc, info);
		}
	}

	//= 9180-4-3 9180-4.1-1 9180-4.1-2 9180-5.1-1 9180-7.1.1-1 9180-7.1.2-2 9180-7.1.4-1 9180-7.1.4-2 9180-7.1.4-3 9180-7.1.4-4 9180-7.1.4-5
	//= 9849-9-1
	public override HpkeRecipientContext? SetupBaseRecipient(ReadOnlySpan<byte> enc, ReadOnlySpan<byte> privateKey, ushort kdfId, ushort aeadId, ReadOnlySpan<byte> info)
	{
		if (TryImportPrivateKey(privateKey) is not { } recipient)
		{
			return null;
		}

		using (recipient)
		{
			return HpkeRecipientContext.TryCreate(recipient, (HpkeKdfId)kdfId, (HpkeAeadId)aeadId, enc, info, out HpkeRecipientContext? context) ? context : null;
		}
	}

	/// <summary>Null when the KEM refuses the public key (RFC 9180, Section 7.1.4).</summary>
	private static TKem? TryImportPublicKey(ReadOnlySpan<byte> publicKey)
	{
		try
		{
			return TKem.ImportEncapsulationKey(publicKey);
		}
		catch (ArgumentException)
		{
			return null;
		}
	}

	/// <summary>Null when the KEM refuses the private key (RFC 9180, Section 7.1.2).</summary>
	private static TKem? TryImportPrivateKey(ReadOnlySpan<byte> privateKey)
	{
		try
		{
			return TKem.ImportDecapsulationKey(privateKey);
		}
		catch (ArgumentException)
		{
			return null;
		}
	}
}
