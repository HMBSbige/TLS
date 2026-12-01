using CryptoBase.Ciphers.Blocks.Aes;
using CryptoBase.Ciphers.Streams;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Tls.Crypto;

/// <summary>DTLS 1.3 record number encryption (RFC 9147, Section 4.2.3).</summary>
internal abstract class RecordNumberMask : IDisposable
{
	/// <summary>Ciphertext bytes sampled to compute the mask.</summary>
	public const int SampleSize = 16;

	/// <exception cref="NotSupportedException">The AEAD is SM4-GCM or SM4-CCM, for which RFC 8998 defines no record number encryption (RFC 9147, Section 4.2.3).</exception>
	//= 9147-4.2.3-3
	public static RecordNumberMask Create(AeadKind kind, ReadOnlySpan<byte> key)
	{
		return kind switch
		{
			AeadKind.ChaCha20Poly1305 => new ChaCha20Mask(key),
			//= 8998-4-C1
			AeadKind.Sm4Gcm or AeadKind.Sm4Ccm => throw new NotSupportedException("RFC 8998 defines no record number encryption for its cipher suites (RFC 9147, Section 4.2.3)."),
			_ => new AesMask(key)
		};
	}

	/// <summary>Writes the first <c>mask.Length</c> bytes of the mask for <paramref name="sample" />.</summary>
	public abstract void Compute(ReadOnlySpan<byte> sample, Span<byte> mask);

	public abstract void Dispose();

	//= 9147-4.2.3-C1
	private sealed class AesMask(ReadOnlySpan<byte> key) : RecordNumberMask
	{
		private readonly AesCipher _aes = AesCipher.Create(key);

		public override void Compute(ReadOnlySpan<byte> sample, Span<byte> mask)
		{
			Span<byte> block = stackalloc byte[SampleSize];
			_aes.EncryptBlock(sample.Slice(0, SampleSize), block);
			block.Slice(0, mask.Length).CopyTo(mask);
		}

		public override void Dispose()
		{
			_aes.Dispose();
		}
	}

	//= 9147-4.2.3-C2
	private sealed class ChaCha20Mask(ReadOnlySpan<byte> key) : RecordNumberMask
	{
		private readonly byte[] _key = key.ToArray();

		public override void Compute(ReadOnlySpan<byte> sample, Span<byte> mask)
		{
			Span<byte> block = stackalloc byte[ChaCha20Cipher.BlockSize];
			// RFC 9147, Section 4.2.3: sample bytes 0-3 are the block counter, read little-endian as ChaCha20 reads its state words (RFC 8439, Section 2.3), and bytes 4-15 the nonce.
			ChaCha20Cipher.GenerateBlock(_key, sample.Slice(4, 12), BinaryPrimitives.ReadUInt32LittleEndian(sample), block);
			block.Slice(0, mask.Length).CopyTo(mask);
			CryptographicOperations.ZeroMemory(block);
		}

		public override void Dispose()
		{
			CryptographicOperations.ZeroMemory(_key);
		}
	}
}
