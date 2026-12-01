using CryptoBase.Abstractions.Ciphers;
using CryptoBase.Ciphers.Aead;
using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Blocks.SM4;
using CryptoBase.Ciphers.Modes;

namespace Tls.Crypto;

/// <summary>An AEAD keyed for one direction of one epoch.
/// Every supported AEAD uses a 12-byte nonce; CCM_8 has an 8-byte tag, the others 16 bytes.</summary>
//= 9846-5.3-3
internal abstract class RecordCipher : IDisposable
{
	public const int NonceSize = 12;

	public static int GetKeySize(AeadKind kind)
	{
		return kind switch
		{
			AeadKind.Aes128Gcm or AeadKind.Aes128Ccm or AeadKind.Aes128Ccm8 or AeadKind.Sm4Gcm or AeadKind.Sm4Ccm => 16,
			AeadKind.Aes256Gcm or AeadKind.ChaCha20Poly1305 or AeadKind.Aes256Ccm or AeadKind.Aes256Ccm8 => 32,
			_ => throw new ArgumentOutOfRangeException(nameof(kind))
		};
	}

	//= 9846-5.2-4
	public static int GetTagSize(AeadKind kind)
	{
		return kind is AeadKind.Aes128Ccm8 or AeadKind.Aes256Ccm8 ? 8 : 16;
	}

	public static RecordCipher Create(AeadKind kind, ReadOnlySpan<byte> key)
	{
		return kind switch
		{
			AeadKind.Aes128Gcm or AeadKind.Aes256Gcm => new Implementation<GcmMode<AesCipher>>(key),
			AeadKind.ChaCha20Poly1305 => new Implementation<ChaCha20Poly1305Cipher>(key),
			AeadKind.Aes128Ccm or AeadKind.Aes256Ccm => new Implementation<CcmMode<AesCipher>>(key),
			AeadKind.Aes128Ccm8 or AeadKind.Aes256Ccm8 => new Implementation<Ccm8Mode<AesCipher>>(key),
			//= 8998-3.5.1-C1
			AeadKind.Sm4Gcm => new Implementation<GcmMode<SM4Cipher>>(key),
			//= 8998-3.5.2-C1
			AeadKind.Sm4Ccm => new Implementation<CcmMode<SM4Cipher>>(key),
			_ => throw new ArgumentOutOfRangeException(nameof(kind))
		};
	}

	public abstract void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData);

	public abstract bool TryDecrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData);

	public abstract void Dispose();

	private sealed class Implementation<T>(ReadOnlySpan<byte> key) : RecordCipher where T : IAeadCipher<T>
	{
		private readonly T _cipher = T.Create(key);

		public override void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
		{
			_cipher.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
		}

		public override bool TryDecrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
		{
			return _cipher.TryDecrypt(nonce, ciphertext, tag, plaintext, associatedData);
		}

		public override void Dispose()
		{
			_cipher.Dispose();
		}
	}
}
