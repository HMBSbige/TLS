using CryptoBase.KeyAgreements.Xdh;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Protocol;
using Hpke = Tls.Crypto.Hpke;

namespace Tls.Tests;

/// <summary>
/// A base-mode HPKE context with DHKEM(X25519, HKDF-SHA256) (RFC 9180, Sections 4.1, 5.1 and 5.2), derived with the BCL's HKDF independently of the library.
/// </summary>
/// <remarks>
/// Its keys are also the sender's, and it seals and opens at any sequence number, which neither CryptoBase context does, so a test can open what a client sealed and seal what the client would, or would not, have sealed next.
/// </remarks>
internal sealed class TestHpkeContext : IDisposable
{
	private const int NonceLength = 12;

	private readonly RecordCipher _cipher;
	private readonly byte[] _baseNonce;

	private TestHpkeContext(RecordCipher cipher, byte[] baseNonce)
	{
		_cipher = cipher;
		_baseNonce = baseNonce;
	}

	public ulong SequenceNumber { get; set; }

	/// <summary>Sets up the context of <paramref name="enc" /> as SetupBaseR does.</summary>
	/// <returns>Null when <paramref name="enc" /> is not 32 bytes or gives the all-zero shared secret.</returns>
	public static TestHpkeContext? Create(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> enc, EchCipherSuite suite, ReadOnlySpan<byte> info)
	{
		Span<byte> dh = stackalloc byte[32];
		Span<byte> recipientPublicKey = stackalloc byte[32];
		using (X25519 recipient = X25519.ImportPrivateKey(privateKey))
		{
			recipient.ExportPublicKey(recipientPublicKey);
			if (!recipient.TryDeriveSharedSecret(enc, dh))
			{
				return null;
			}
		}

		// ExtractAndExpand of DHKEM(X25519, HKDF-SHA256) over kem_context = enc || pkRm (Section 4.1).
		ReadOnlySpan<byte> kemSuiteId = [.. "KEM"u8, 0x00, 0x20];
		byte[] eaePrk = LabeledExtract(HashAlgorithmName.SHA256, kemSuiteId, [], "eae_prk"u8, dh);
		byte[] sharedSecret = LabeledExpand(HashAlgorithmName.SHA256, kemSuiteId, eaePrk, "shared_secret"u8, [.. enc, .. recipientPublicKey], 32);

		// KeySchedule of the base mode (Section 5.1), whose psk and psk_id are empty.
		HashAlgorithmName hash = suite.Kdf switch
		{
			Hpke.HkdfSha256 => HashAlgorithmName.SHA256,
			Hpke.HkdfSha384 => HashAlgorithmName.SHA384,
			Hpke.HkdfSha512 => HashAlgorithmName.SHA512,
			_ => throw new ArgumentOutOfRangeException(nameof(suite))
		};
		AeadKind aead = suite.Aead switch
		{
			Hpke.Aes128Gcm => AeadKind.Aes128Gcm,
			Hpke.Aes256Gcm => AeadKind.Aes256Gcm,
			Hpke.ChaCha20Poly1305 => AeadKind.ChaCha20Poly1305,
			_ => throw new ArgumentOutOfRangeException(nameof(suite))
		};
		ReadOnlySpan<byte> suiteId = [.. "HPKE"u8, 0x00, 0x20, (byte)(suite.Kdf >> 8), (byte)suite.Kdf, (byte)(suite.Aead >> 8), (byte)suite.Aead];
		byte[] context = [0x00, .. LabeledExtract(hash, suiteId, [], "psk_id_hash"u8, []), .. LabeledExtract(hash, suiteId, [], "info_hash"u8, info)];
		byte[] secret = LabeledExtract(hash, suiteId, sharedSecret, "secret"u8, []);
		byte[] key = LabeledExpand(hash, suiteId, secret, "key"u8, context, RecordCipher.GetKeySize(aead));
		return new TestHpkeContext(RecordCipher.Create(aead, key), LabeledExpand(hash, suiteId, secret, "base_nonce"u8, context, NonceLength));
	}

	/// <summary>Seal (Section 5.2) at the current sequence number, which then moves on.</summary>
	public byte[] Seal(ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> plaintext)
	{
		Span<byte> nonce = stackalloc byte[NonceLength];
		ComputeNonce(nonce);
		byte[] ciphertext = new byte[plaintext.Length + Hpke.TagLength];
		_cipher.Encrypt(nonce, plaintext, ciphertext.AsSpan(0, plaintext.Length), ciphertext.AsSpan(plaintext.Length), associatedData);
		++SequenceNumber;
		return ciphertext;
	}

	/// <summary>Open (Section 5.2) at the current sequence number, which moves on only when the ciphertext authenticates.</summary>
	public bool TryOpen(ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> ciphertext, [NotNullWhen(true)] out byte[]? plaintext)
	{
		plaintext = null;
		if (ciphertext.Length < Hpke.TagLength)
		{
			return false;
		}

		Span<byte> nonce = stackalloc byte[NonceLength];
		ComputeNonce(nonce);
		int length = ciphertext.Length - Hpke.TagLength;
		byte[] output = new byte[length];
		if (!_cipher.TryDecrypt(nonce, ciphertext.Slice(0, length), ciphertext.Slice(length), output, associatedData))
		{
			return false;
		}

		++SequenceNumber;
		plaintext = output;
		return true;
	}

	public void Dispose()
	{
		_cipher.Dispose();
	}

	/// <summary>The base nonce XOR the sequence number, big-endian in its last bytes.</summary>
	private void ComputeNonce(Span<byte> nonce)
	{
		_baseNonce.CopyTo(nonce);
		Span<byte> counter = nonce.Slice(NonceLength - sizeof(ulong));
		BinaryPrimitives.WriteUInt64BigEndian(counter, BinaryPrimitives.ReadUInt64BigEndian(counter) ^ SequenceNumber);
	}

	/// <summary>LabeledExtract (Section 4): Extract(salt, "HPKE-v1" || suite_id || label || ikm).</summary>
	private static byte[] LabeledExtract(HashAlgorithmName hash, ReadOnlySpan<byte> suiteId, byte[] salt, ReadOnlySpan<byte> label, ReadOnlySpan<byte> inputKeyMaterial)
	{
		return HKDF.Extract(hash, [.. "HPKE-v1"u8, .. suiteId, .. label, .. inputKeyMaterial], salt);
	}

	/// <summary>LabeledExpand (Section 4): Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L).</summary>
	private static byte[] LabeledExpand(HashAlgorithmName hash, ReadOnlySpan<byte> suiteId, byte[] pseudorandomKey, ReadOnlySpan<byte> label, ReadOnlySpan<byte> info, int length)
	{
		return HKDF.Expand(hash, pseudorandomKey, length, [(byte)(length >> 8), (byte)length, .. "HPKE-v1"u8, .. suiteId, .. label, .. info]);
	}
}
