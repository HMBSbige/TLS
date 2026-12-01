using CryptoBase.Hpke;
using System.Diagnostics.CodeAnalysis;

namespace Tls.Crypto;

/// <summary>HPKE base mode (RFC 9180) over CryptoBase, as Encrypted Client Hello uses it (RFC 9849, Sections 6.1 and 7.1).</summary>
/// <remarks>
/// This class and <see cref="HpkeKem" /> take ECH's wire identifiers, and <see cref="HpkeKem" /> returns null for a key that fails the KEM's checks, so ECH can respond as its rules require.
/// </remarks>
internal static class Hpke
{
	public const ushort HkdfSha256 = (ushort)HpkeKdfId.HkdfSha256;

	public const ushort HkdfSha384 = (ushort)HpkeKdfId.HkdfSha384;

	public const ushort HkdfSha512 = (ushort)HpkeKdfId.HkdfSha512;

	public const ushort Aes128Gcm = (ushort)HpkeAeadId.Aes128Gcm;

	public const ushort Aes256Gcm = (ushort)HpkeAeadId.Aes256Gcm;

	public const ushort ChaCha20Poly1305 = (ushort)HpkeAeadId.ChaCha20Poly1305;

	/// <summary>Nt of every supported AEAD (RFC 9180, Section 7.3).</summary>
	public const int TagLength = 16;

	public static bool IsSupportedKdf(ushort kdfId)
	{
		return kdfId is HkdfSha256 or HkdfSha384 or HkdfSha512;
	}

	//= 9180-9.4-1
	public static bool IsSupportedAead(ushort aeadId)
	{
		return aeadId is Aes128Gcm or Aes256Gcm or ChaCha20Poly1305;
	}

	/// <summary>ContextS.Seal (RFC 9180, Section 5.2) with the next sequence number.</summary>
	/// <exception cref="System.Security.Cryptography.CryptographicException">The sequence number is exhausted (MessageLimitReachedError).</exception>
	//= 9180-5.2-1 9180-5.2-2 9180-5.2-5
	public static byte[] Seal(HpkeSenderContext context, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> plaintext)
	{
		byte[] ciphertext = new byte[plaintext.Length + TagLength];
		context.Seal(plaintext, ciphertext, associatedData);
		return ciphertext;
	}

	/// <summary>
	/// ContextR.Open (RFC 9180, Section 5.2) with the next sequence number; false when the ciphertext does not authenticate, which leaves the sequence number unchanged.
	/// </summary>
	/// <exception cref="System.Security.Cryptography.CryptographicException">The sequence number is exhausted (MessageLimitReachedError).</exception>
	//= 9180-5.2-1 9180-5.2-2 9180-5.2-5
	public static bool TryOpen(HpkeRecipientContext context, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> ciphertext, [NotNullWhen(true)] out byte[]? plaintext)
	{
		plaintext = null;
		if (ciphertext.Length < TagLength)
		{
			return false;
		}

		byte[] output = new byte[ciphertext.Length - TagLength];
		if (!context.TryOpen(ciphertext, output, associatedData))
		{
			return false;
		}

		plaintext = output;
		return true;
	}
}
