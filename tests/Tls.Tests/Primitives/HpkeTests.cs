using CryptoBase.Hpke;
using System.Security.Cryptography;
using System.Text;
using Tls.Protocol;
using Hpke = Tls.Crypto.Hpke;
using HpkeKem = Tls.Crypto.HpkeKem;

namespace Tls.Tests.Primitives;

/// <summary>Checks CryptoBase-backed HPKE base mode against RFC 9180 Appendix A vectors for X25519, P-256 and P-521, with round trips for all five DHKEMs.</summary>
[RunsTls]
[RunsDtls]
public class HpkeTests
{
	// The encryption vectors use this plaintext with the associated data "Count-" followed by the decimal sequence number.
	private static readonly byte[] Plaintext = Convert.FromHexString("4265617574792069732074727574682c20747275746820626561757479");

	private static readonly byte[] Info = Convert.FromHexString("4f6465206f6e2061204772656369616e2055726e");

	private static readonly int[] Sequences = [0, 1, 2, 4, 255, 256];

	// The three exporter contexts of every vector, each exported to 32 bytes.
	private static readonly byte[][] ExporterContexts = [[], [0x00], "TestContext"u8.ToArray()];

	private static readonly Dictionary<string, Vector> Vectors = new()
	{
		// A.1.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM.
		["A.1.1"] = new(
			HpkeKem.X25519, Hpke.HkdfSha256, Hpke.Aes128Gcm,
			"37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
			"4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
			"3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
			[
				"f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
				"af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
				"498dfcabd92e8acedc281e85af1cb4e3e31c7dc394a1ca20e173cb72516491588d96a19ad4a683518973dcc180",
				"583bd32bc67a5994bb8ceaca813d369bca7b2a42408cddef5e22f880b631215a09fc0012bc69fccaa251c0246d",
				"7175db9717964058640a3a11fb9007941a5d1757fda1a6935c805c21af32505bf106deefec4a49ac38d71c9e0a",
				"957f9800542b0b8891badb026d79cc54597cb2d225b54c00c5238c25d05c30e3fbeda97d2e0e1aba483a2df9f2"
			],
			[
				"3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee",
				"2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5",
				"e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931"
			]),
		// A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305.
		["A.2.1"] = new(
			HpkeKem.X25519, Hpke.HkdfSha256, Hpke.ChaCha20Poly1305,
			"1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
			"8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
			"4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
			[
				"1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
				"6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
				"71146bd6795ccc9c49ce25dda112a48f202ad220559502cef1f34271e0cb4b02b4f10ecac6f48c32f878fae86b",
				"63357a2aa291f5a4e5f27db6baa2af8cf77427c7c1a909e0b37214dd47db122bb153495ff0b02e9e54a50dbe16",
				"18ab939d63ddec9f6ac2b60d61d36a7375d2070c9b683861110757062c52b8880a5f6b3936da9cd6c23ef2a95c",
				"7a4a13e9ef23978e2c520fd4d2e757514ae160cd0cd05e556ef692370ca53076214c0c40d4c728d6ed9e727a5b"
			],
			[
				"4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e",
				"8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69",
				"5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53"
			]),
		// A.3.1: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM.
		["A.3.1"] = new(
			HpkeKem.P256, Hpke.HkdfSha256, Hpke.Aes128Gcm,
			"04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
			"f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
			"04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
			[
				"5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
				"fa6f037b47fc21826b610172ca9637e82d6e5801eb31cbd3748271affd4ecb06646e0329cbdf3c3cd655b28e82",
				"895cabfac50ce6c6eb02ffe6c048bf53b7f7be9a91fc559402cbc5b8dcaeb52b2ccc93e466c28fb55fed7a7fec",
				"8787491ee8df99bc99a246c4b3216d3d57ab5076e18fa27133f520703bc70ec999dd36ce042e44f0c3169a6a8f",
				"2ad71c85bf3f45c6eca301426289854b31448bcf8a8ccb1deef3ebd87f60848aa53c538c30a4dac71d619ee2cd",
				"10f179686aa2caec1758c8e554513f16472bd0a11e2a907dde0b212cbe87d74f367f8ffe5e41cd3e9962a6afb2"
			],
			[
				"5e9bc3d236e1911d95e65b576a8a86d478fb827e8bdfe77b741b289890490d4d",
				"6cff87658931bda83dc857e6353efe4987a201b849658d9b047aab4cf216e796",
				"d8f1ea7942adbba7412c6d431c62d01371ea476b823eb697e1f6e6cae1dab85a"
			]),
		// A.6.1: DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, AES-256-GCM.
		["A.6.1"] = new(
			HpkeKem.P521, Hpke.HkdfSha512, Hpke.Aes256Gcm,
			"040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab8900aaeed46ed73a49055758425a0ce36507c54b29cc5b85a5cee6bae0cf1c21f2731ece2013dc3fb7c8d21654bb161b463962ca19e8c654ff24c94dd2898de12051f1ed0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522aef863dd5739d2f29b0",
			"01462680369ae375e4b3791070a7458ed527842f6a98a79ff5e0d4cbde83c27196a3916956655523a6a2556a7af62c5cadabe2ef9da3760bb21e005202f7b2462847",
			"0401b45498c1714e2dce167d3caf162e45e0642afc7ed435df7902ccae0e84ba0f7d373f646b7738bbbdca11ed91bdeae3cdcba3301f2457be452f271fa6837580e661012af49583a62e48d44bed350c7118c0d8dc861c238c72a2bda17f64704f464b57338e7f40b60959480c0e58e6559b190d81663ed816e523b6b6a418f66d2451ec64",
			[
				"170f8beddfe949b75ef9c387e201baf4132fa7374593dfafa90768788b7b2b200aafcc6d80ea4c795a7c5b841a",
				"d9ee248e220ca24ac00bbbe7e221a832e4f7fa64c4fbab3945b6f3af0c5ecd5e16815b328be4954a05fd352256",
				"142cf1e02d1f58d9285f2af7dcfa44f7c3f2d15c73d460c48c6e0e506a3144bae35284e7e221105b61d24e1c7a",
				"3bb3a5a07100e5a12805327bf3b152df728b1c1be75a9fd2cb2bf5eac0cca1fb80addb37eb2a32938c7268e3e5",
				"4f268d0930f8d50b8fd9d0f26657ba25b5cb08b308c92e33382f369c768b558e113ac95a4c70dd60909ad1adc7",
				"dbbfc44ae037864e75f136e8b4b4123351d480e6619ae0e0ae437f036f2f8f1ef677686323977a1ccbb4b4f16a"
			],
			[
				"05e2e5bd9f0c30832b80a279ff211cc65eceb0d97001524085d609ead60d0412",
				"fca69744bb537f5b7a1596dbf34eaa8d84bf2e3ee7f1a155d41bd3624aa92b63",
				"f389beaac6fcf6c0d9376e20f97e364f0609a88f1bc76d7328e9104df8477013"
			])
	};

	[Test]
	[Covers("9180-4-3")]
	[Covers("9180-4.1-1")]
	[Covers("9180-5.2-1")]
	[Covers("9180-7.1.2-1")]
	[Covers("9849-9-1")]
	[Arguments("A.1.1")]
	[Arguments("A.2.1")]
	[Arguments("A.3.1")]
	[Arguments("A.6.1")]
	public async Task BaseMode_MatchesRfc9180(string section)
	{
		// Only the recipient's side can take the vector's fixed keys: it sets up the context from its private key and the sender's enc, and checks decryption and exported secrets.
		// The private key is skRm: the big-endian scalar of P-256 and P-521, and for X25519 the unclamped bytes that erratum 7121 clamps; its public key is pkRm.
		Vector vector = Vectors[section];
		using HpkeRecipientContext receiver = vector.Kem.SetupBaseRecipient(Hex(vector.Enc), Hex(vector.RecipientPrivateKey), vector.KdfId, vector.AeadId, Info) ?? throw new InvalidOperationException();

		await Assert.That(PublicKeyOf(vector.Kem, Hex(vector.RecipientPrivateKey))).IsEqualTo(vector.RecipientPublicKey);
		for (int i = 0; i < Sequences.Length; ++i)
		{
			receiver.SequenceNumber = (ulong)Sequences[i];

			await Assert.That(OpensToPlaintext(receiver, Count(Sequences[i]), Hex(vector.Ciphertexts[i]))).IsTrue();
			await Assert.That(receiver.SequenceNumber).IsEqualTo((ulong)Sequences[i] + 1);
		}

		for (int i = 0; i < ExporterContexts.Length; ++i)
		{
			byte[] exported = new byte[32];
			receiver.Export(ExporterContexts[i], exported);

			await Assert.That(Convert.ToHexStringLower(exported)).IsEqualTo(vector.Exports[i]);
		}
	}

	[Test]
	[Arguments("A.1.1")]
	[Arguments("A.2.1")]
	public async Task TestContext_SealsTheCiphertextsOfRfc9180(string section)
	{
		// The tests that seal what a client would seal set up their own context from the enc, which must seal as the sender of the vector did.
		Vector vector = Vectors[section];
		using TestHpkeContext context = TestHpkeContext.Create(Hex(vector.RecipientPrivateKey), Hex(vector.Enc), new EchCipherSuite(vector.KdfId, vector.AeadId), Info) ?? throw new InvalidOperationException();

		for (int i = 0; i < Sequences.Length; ++i)
		{
			context.SequenceNumber = (ulong)Sequences[i];

			await Assert.That(Convert.ToHexStringLower(context.Seal(Count(Sequences[i]), Plaintext))).IsEqualTo(vector.Ciphertexts[i]);
		}
	}

	[Test]
	[Covers("9180-4.1-1")]
	[Arguments(TlsHpkeKem.DhKemP256)]
	[Arguments(TlsHpkeKem.DhKemP384)]
	[Arguments(TlsHpkeKem.DhKemP521)]
	[Arguments(TlsHpkeKem.DhKemX25519)]
	[Arguments(TlsHpkeKem.DhKemX448)]
	public async Task SenderAndRecipient_AgreeInEveryCipherSuite(TlsHpkeKem id)
	{
		// Appendix A omits P-384, X448 and some KEM/KDF/AEAD combinations.
		// Round trips cover every supported combination and check X25519 against an independent context.
		HpkeKem kem = Kem(id);
		(byte[] publicKey, byte[] privateKey) = GenerateKeyPair(kem);
		foreach (ushort kdf in (ushort[])[Hpke.HkdfSha256, Hpke.HkdfSha384, Hpke.HkdfSha512])
		{
			foreach (ushort aead in (ushort[])[Hpke.Aes128Gcm, Hpke.Aes256Gcm, Hpke.ChaCha20Poly1305])
			{
				using HpkeSenderContext sender = kem.SetupBaseSender(publicKey, kdf, aead, Info, out byte[] enc) ?? throw new InvalidOperationException();
				using HpkeRecipientContext receiver = kem.SetupBaseRecipient(enc, privateKey, kdf, aead, Info) ?? throw new InvalidOperationException();
				byte[] first = Hpke.Seal(sender, "aad"u8, Plaintext);
				byte[] second = Hpke.Seal(sender, "aad"u8, Plaintext);

				await Assert.That(enc.Length).IsEqualTo(kem.PublicKeyLength);
				await Assert.That((sender.Kdf, sender.Aead, receiver.Kdf, receiver.Aead)).IsEqualTo(((HpkeKdfId)kdf, (HpkeAeadId)aead, (HpkeKdfId)kdf, (HpkeAeadId)aead));
				await Assert.That(OpensToPlaintext(receiver, "aad"u8, first)).IsTrue();
				await Assert.That(OpensToPlaintext(receiver, "aad"u8, second)).IsTrue();
				if (id is TlsHpkeKem.DhKemX25519)
				{
					using TestHpkeContext context = TestHpkeContext.Create(privateKey, enc, new EchCipherSuite(kdf, aead), Info) ?? throw new InvalidOperationException();

					await Assert.That(Convert.ToHexString(context.Seal("aad"u8, Plaintext))).IsEqualTo(Convert.ToHexString(first));
				}
			}
		}
	}

	[Test]
	[CoversIndirectly("9180-9.7.1-1")]
	public async Task Open_LeavesTheSequenceNumberOnFailure()
	{
		(byte[] publicKey, byte[] privateKey) = GenerateKeyPair(HpkeKem.X25519);
		using HpkeSenderContext sender = HpkeKem.X25519.SetupBaseSender(publicKey, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info, out byte[] enc) ?? throw new InvalidOperationException();
		using HpkeRecipientContext receiver = HpkeKem.X25519.SetupBaseRecipient(enc, privateKey, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info) ?? throw new InvalidOperationException();
		byte[] first = Hpke.Seal(sender, "aad"u8, Plaintext);
		byte[] second = Hpke.Seal(sender, "aad"u8, Plaintext);
		byte[] tampered = [.. first];
		tampered[0] ^= 1;

		// A ciphertext that fails authentication, under the wrong associated data, out of order or shorter than the tag, opens to nothing and leaves the sequence number unchanged.
		await Assert.That(Hpke.TryOpen(receiver, "aad"u8, tampered, out _)).IsFalse();
		await Assert.That(Hpke.TryOpen(receiver, "other"u8, first, out _)).IsFalse();
		await Assert.That(Hpke.TryOpen(receiver, "aad"u8, second, out _)).IsFalse();
		await Assert.That(Hpke.TryOpen(receiver, "aad"u8, first.AsSpan(0, Hpke.TagLength - 1), out _)).IsFalse();
		await Assert.That(receiver.SequenceNumber).IsEqualTo(0UL);
		await Assert.That(OpensToPlaintext(receiver, "aad"u8, first)).IsTrue();
		await Assert.That(OpensToPlaintext(receiver, "aad"u8, second)).IsTrue();
	}

	[Test]
	[Covers("9180-4.1-2")]
	[Covers("9180-5.1-1")]
	[Covers("9180-7.1.1-1")]
	[Covers("9180-7.1.4-1")]
	[Covers("9180-7.1.4-4")]
	[Covers("9180-7.1.4-5")]
	[Arguments(TlsHpkeKem.DhKemX25519, "0100000000000000000000000000000000000000000000000000000000000000")]
	[Arguments(TlsHpkeKem.DhKemX448, "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")]
	[Arguments(TlsHpkeKem.DhKemX448, "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")]
	[Arguments(TlsHpkeKem.DhKemX448, "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff")]
	public async Task SmallOrderKeys_FailValidation(TlsHpkeKem id, string point)
	{
		// RFC 7748, Sections 6.1 and 6.2: a public key of small order gives the all-zero shared secret with every private key, so the sender refuses it as a recipient's key, and the recipient as an enc.
		HpkeKem kem = Kem(id);
		byte[] smallOrder = Convert.FromHexString(point);
		(byte[] publicKey, byte[] privateKey) = GenerateKeyPair(kem);

		await Assert.That(kem.IsValidPublicKey(publicKey)).IsTrue();
		await Assert.That(kem.IsValidPublicKey(smallOrder)).IsFalse();
		await Assert.That(kem.IsValidPublicKey(publicKey.AsSpan(1))).IsFalse();
		await Assert.That(kem.SetupBaseSender(smallOrder, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info, out byte[] enc)).IsNull();
		await Assert.That(enc.Length).IsEqualTo(0);
		await Assert.That(kem.SetupBaseRecipient(smallOrder, privateKey, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info)).IsNull();
		await Assert.That(kem.SetupBaseRecipient(new byte[kem.PublicKeyLength - 1], privateKey, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info)).IsNull();
	}

	[Test]
	[Covers("9180-4.1-2")]
	[Covers("9180-7.1.4-1")]
	[Covers("9180-7.1.4-2")]
	[Arguments(TlsHpkeKem.DhKemP256)]
	[Arguments(TlsHpkeKem.DhKemP384)]
	[Arguments(TlsHpkeKem.DhKemP521)]
	public async Task PointsThatFailPartialValidation_AreRefused(TlsHpkeKem id)
	{
		// RFC 9180, Section 7.1.4: partial public key validation of NIST SP 800-56A, Section 5.6.2.3.4.
		// A point off the curve, here a valid one with its last byte changed; the compressed encoding, which DHKEM's SerializePublicKey never writes; a coordinate of p or more; all zeros, which encode no point and stand where the point at infinity would; and the encoding without its 0x04 prefix.
		// Each fails as a recipient's key and as an enc.
		HpkeKem kem = Kem(id);
		(byte[] publicKey, byte[] privateKey) = GenerateKeyPair(kem);
		byte[] offCurve = [.. publicKey];
		offCurve[^1] ^= 1;
		int coordinate = (kem.PublicKeyLength - 1) / 2;
		byte[] compressed = [(byte)(2 + (publicKey[^1] & 1)), .. publicKey.AsSpan(1, coordinate)];
		byte[] beyondThePrime = [.. publicKey];
		beyondThePrime.AsSpan(1, coordinate).Fill(0xFF);
		Dictionary<string, byte[]> invalid = new()
		{
			["off the curve"] = offCurve,
			["compressed"] = compressed,
			["x of p or more"] = beyondThePrime,
			["zeros"] = new byte[kem.PublicKeyLength],
			["short"] = publicKey.AsSpan(1).ToArray()
		};

		await Assert.That(kem.IsValidPublicKey(publicKey)).IsTrue();
		foreach ((string name, byte[] point) in invalid)
		{
			await Assert.That(kem.IsValidPublicKey(point)).IsFalse().Because(name);
			await Assert.That(kem.SetupBaseSender(point, kem.KdfId, Hpke.Aes256Gcm, Info, out _)).IsNull().Because(name);
			await Assert.That(kem.SetupBaseRecipient(point, privateKey, kem.KdfId, Hpke.Aes256Gcm, Info)).IsNull().Because(name);
		}
	}

	[Test]
	[Covers("9180-5.2-2")]
	[Covers("9180-5.2-5")]
	public async Task Open_FailsOnceTheSequenceNumberIsExhausted()
	{
		// RFC 9180, Section 5.2 requires an error when the sequence number would overflow.
		// Only a recipient's sequence number can be set, as a stateless server sets it.
		(byte[] publicKey, byte[] privateKey) = GenerateKeyPair(HpkeKem.X25519);
		using HpkeSenderContext sender = HpkeKem.X25519.SetupBaseSender(publicKey, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info, out byte[] enc) ?? throw new InvalidOperationException();
		using HpkeRecipientContext receiver = HpkeKem.X25519.SetupBaseRecipient(enc, privateKey, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info) ?? throw new InvalidOperationException();
		byte[] ciphertext = Hpke.Seal(sender, [], Plaintext);
		receiver.SequenceNumber = ulong.MaxValue;

		await Assert.That(() => Hpke.TryOpen(receiver, [], ciphertext, out _)).Throws<CryptographicException>();
		await Assert.That(receiver.SequenceNumber).IsEqualTo(ulong.MaxValue);
	}

	[Test]
	[Covers("7748-5-5")]
	[Covers("7748-5-6")]
	[Covers("9180-7.1.2-2")]
	[Arguments(TlsHpkeKem.DhKemX25519)]
	[Arguments(TlsHpkeKem.DhKemX448)]
	public async Task PrivateKey_AndItsClampedForm_AreOneKey(TlsHpkeKem id)
	{
		// RFC 9180, Section 7.1.2: DeserializePrivateKey clamps its input as RFC 7748, Section 5 clamps the scalar, so the bytes as they are and clamped give the same public key and open the same messages.
		// The input sets the bits that clamping clears and clears the bit that it sets.
		HpkeKem kem = Kem(id);
		(byte[] publicKey, byte[] privateKey) = GenerateKeyPair(kem);
		byte[] clamped = [.. privateKey];
		if (id is TlsHpkeKem.DhKemX25519)
		{
			privateKey[0] |= 7;
			privateKey[^1] |= 0x80;
			privateKey[^1] &= 0xBF;
			clamped[0] &= 248;
			clamped[^1] &= 127;
			clamped[^1] |= 64;
		}
		else
		{
			privateKey[0] |= 3;
			privateKey[^1] &= 0x7F;
			clamped[0] &= 252;
			clamped[^1] |= 128;
		}

		string clampedPublicKey = PublicKeyOf(kem, clamped);
		using HpkeSenderContext sender = kem.SetupBaseSender(Convert.FromHexString(clampedPublicKey), Hpke.HkdfSha256, Hpke.Aes128Gcm, Info, out byte[] enc) ?? throw new InvalidOperationException();
		byte[] ciphertext = Hpke.Seal(sender, "aad"u8, Plaintext);
		using HpkeRecipientContext unclampedReceiver = kem.SetupBaseRecipient(enc, privateKey, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info) ?? throw new InvalidOperationException();
		using HpkeRecipientContext clampedReceiver = kem.SetupBaseRecipient(enc, clamped, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info) ?? throw new InvalidOperationException();

		await Assert.That(PublicKeyOf(kem, privateKey)).IsEqualTo(clampedPublicKey);
		await Assert.That(clampedPublicKey).IsEqualTo(Convert.ToHexStringLower(publicKey));
		await Assert.That(OpensToPlaintext(unclampedReceiver, "aad"u8, ciphertext)).IsTrue();
		await Assert.That(OpensToPlaintext(clampedReceiver, "aad"u8, ciphertext)).IsTrue();
	}

	[Test]
	[Covers("9180-7.1.2-3")]
	[Arguments("0000000000000000000000000000000000000000000000000000000000000000")]
	[Arguments("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")]
	public async Task X25519PrivateKey_IsNeverZeroModuloTheOrder(string privateKey)
	{
		// RFC 9180, Section 7.1.2: a private key equivalent to 0 modulo the order of the group gives the identity as its public key and as every shared secret.
		// The scalar is clamped (RFC 7748, Section 5) to a multiple of 8 between 2^254 and 2^255, never 0 modulo the order, even for bytes that encode 0 or the order itself, so such a key has a public key that HPKE encapsulates to, and opens what is sealed to it.
		byte[] key = Convert.FromHexString(privateKey);
		byte[] publicKey = Convert.FromHexString(PublicKeyOf(HpkeKem.X25519, key));
		using HpkeSenderContext sender = HpkeKem.X25519.SetupBaseSender(publicKey, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info, out byte[] enc) ?? throw new InvalidOperationException("The public key is of small order.");
		using HpkeRecipientContext receiver = HpkeKem.X25519.SetupBaseRecipient(enc, key, Hpke.HkdfSha256, Hpke.Aes128Gcm, Info) ?? throw new InvalidOperationException();

		await Assert.That(publicKey.AsSpan().ContainsAnyExcept((byte)0)).IsTrue();
		await Assert.That(OpensToPlaintext(receiver, "aad"u8, Hpke.Seal(sender, "aad"u8, Plaintext))).IsTrue();
	}

	[Test]
	[Covers("9180-7.1.2-3")]
	[Arguments(TlsHpkeKem.DhKemP256, "0000000000000000000000000000000000000000000000000000000000000000")]
	[Arguments(TlsHpkeKem.DhKemP256, "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")]
	[Arguments(TlsHpkeKem.DhKemP384, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973")]
	[Arguments(TlsHpkeKem.DhKemP521, "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409")]
	[Arguments(TlsHpkeKem.DhKemX448, "cc1361ad4a0ae38d543d1637ca09b38540da58bb266d3b11a78f28f3fdffffffffffffffffffffffffffffffffffffffffffffffffffffff")]
	public async Task PrivateKeyZeroModuloTheOrder_IsRefused(TlsHpkeKem id, string privateKey)
	{
		// RFC 9180, Section 7.1.2: deserialized private keys that are 0 modulo the order are caught early.
		// CryptoBase takes a scalar of a NIST curve only within [1, n - 1], so 0 and n are refused, and refuses the X448 keys that clamp to 4L, four times the order, whose public key is all zeros.
		HpkeKem kem = Kem(id);
		byte[] key = Convert.FromHexString(privateKey);
		(byte[] publicKey, _) = GenerateKeyPair(kem);
		using HpkeSenderContext sender = kem.SetupBaseSender(publicKey, kem.KdfId, Hpke.Aes256Gcm, Info, out byte[] enc) ?? throw new InvalidOperationException();

		await Assert.That(kem.TryGetPublicKey(key, new byte[kem.PublicKeyLength])).IsFalse();
		await Assert.That(kem.SetupBaseRecipient(enc, key, kem.KdfId, Hpke.Aes256Gcm, Info)).IsNull();
	}

	[Test]
	[Covers("9180-9.4-1")]
	public async Task OnlyTheAeadsOfSection73_AreSupported()
	{
		// RFC 9180, Section 9.4: AES-128-GCM, AES-256-GCM and ChaCha20Poly1305, which are IND-CCA2-secure; not the export-only 0xFFFF, nor any other.
		List<int> supported = [.. Enumerable.Range(0, ushort.MaxValue + 1).Where(static id => Hpke.IsSupportedAead((ushort)id))];

		await Assert.That(string.Join(",", supported)).IsEqualTo($"{Hpke.Aes128Gcm},{Hpke.Aes256Gcm},{Hpke.ChaCha20Poly1305}");
	}

	[Test]
	public async Task Find_TakesTheDhKemsOfRfc9180Alone()
	{
		// RFC 9180, Section 7.1: the five DHKEMs, with Npk = Nenc and Nsk; the post-quantum KEMs of drafts, such as ML-KEM-768 (0x0041) and X-Wing (0x647A), and every other identifier are no KEM of the library.
		List<string> found = [.. Enumerable.Range(0, ushort.MaxValue + 1).Select(static id => HpkeKem.Find((ushort)id)).OfType<HpkeKem>().Select(static kem => $"{kem.Id:X4}:{kem.PublicKeyLength}:{kem.PrivateKeyLength}")];

		await Assert.That(string.Join(",", found)).IsEqualTo("0010:65:32,0011:97:48,0012:133:66,0020:32:32,0021:56:56");
		await Assert.That(found).Count().IsEqualTo(Enum.GetValues<TlsHpkeKem>().Length);
	}

	[Test]
	[Covers("9180-9.3-1")]
	[Covers("9180-9.3-2")]
	public async Task Kdf_FitsAKem_WithAHashAsLongAsTheKemsOwn()
	{
		// RFC 9180, Section 9.3: the KDF has at least the security level of the KEM, which the KDF in the name of each DHKEM gives (Section 7.1).
		static string Fitting(HpkeKem kem)
		{
			return string.Join(",", ((ushort[])[Hpke.HkdfSha256, Hpke.HkdfSha384, Hpke.HkdfSha512, 0x0004]).Where(kem.Fits));
		}

		await Assert.That(Fitting(HpkeKem.X25519)).IsEqualTo("1,2,3");
		await Assert.That(Fitting(HpkeKem.P256)).IsEqualTo("1,2,3");
		await Assert.That(Fitting(HpkeKem.P384)).IsEqualTo("2,3");
		await Assert.That(Fitting(HpkeKem.P521)).IsEqualTo("3");
		await Assert.That(Fitting(HpkeKem.X448)).IsEqualTo("3");
	}

	[Test]
	[Covers("9180-9.2.3-2")]
	[Arguments(TlsHpkeKem.DhKemP256)]
	[Arguments(TlsHpkeKem.DhKemP384)]
	[Arguments(TlsHpkeKem.DhKemP521)]
	[Arguments(TlsHpkeKem.DhKemX25519)]
	[Arguments(TlsHpkeKem.DhKemX448)]
	public async Task SetupBaseSender_EncapsulatesWithAFreshKeyEachTime(TlsHpkeKem id)
	{
		// RFC 9180, Section 9.2.3: the randomness of Encap is not reused, so each context has an enc of its own.
		HpkeKem kem = Kem(id);
		(byte[] publicKey, _) = GenerateKeyPair(kem);
		using HpkeSenderContext first = kem.SetupBaseSender(publicKey, kem.KdfId, Hpke.Aes256Gcm, Info, out byte[] firstEnc) ?? throw new InvalidOperationException();
		using HpkeSenderContext second = kem.SetupBaseSender(publicKey, kem.KdfId, Hpke.Aes256Gcm, Info, out byte[] secondEnc) ?? throw new InvalidOperationException();

		await Assert.That(Convert.ToHexString(secondEnc)).IsNotEqualTo(Convert.ToHexString(firstEnc));
	}

	[Test]
	[Arguments(TlsHpkeKem.DhKemP256)]
	[Arguments(TlsHpkeKem.DhKemP384)]
	[Arguments(TlsHpkeKem.DhKemP521)]
	[Arguments(TlsHpkeKem.DhKemX25519)]
	[Arguments(TlsHpkeKem.DhKemX448)]
	public async Task GeneratedKeyPairs_BelongTogetherAndDiffer(TlsHpkeKem id)
	{
		HpkeKem kem = Kem(id);
		(byte[] firstPublicKey, byte[] firstPrivateKey) = GenerateKeyPair(kem);
		(byte[] secondPublicKey, _) = GenerateKeyPair(kem);

		await Assert.That(PublicKeyOf(kem, firstPrivateKey)).IsEqualTo(Convert.ToHexStringLower(firstPublicKey));
		await Assert.That(Convert.ToHexString(secondPublicKey)).IsNotEqualTo(Convert.ToHexString(firstPublicKey));
		await Assert.That(kem.IsValidPublicKey(kem.GeneratePublicKey())).IsTrue();
	}

	/// <summary>Whether <paramref name="ciphertext" /> opens to <see cref="Plaintext" />.</summary>
	private static bool OpensToPlaintext(HpkeRecipientContext receiver, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> ciphertext)
	{
		return Hpke.TryOpen(receiver, associatedData, ciphertext, out byte[]? opened) && opened.AsSpan().SequenceEqual(Plaintext);
	}

	private static HpkeKem Kem(TlsHpkeKem id)
	{
		return HpkeKem.Find((ushort)id) ?? throw new ArgumentOutOfRangeException(nameof(id));
	}

	private static (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair(HpkeKem kem)
	{
		byte[] publicKey = new byte[kem.PublicKeyLength];
		byte[] privateKey = new byte[kem.PrivateKeyLength];
		kem.GenerateKeyPair(publicKey, privateKey);
		return (publicKey, privateKey);
	}

	/// <summary>The public key of a private key, in lowercase hex.</summary>
	private static string PublicKeyOf(HpkeKem kem, byte[] privateKey)
	{
		byte[] publicKey = new byte[kem.PublicKeyLength];
		return kem.TryGetPublicKey(privateKey, publicKey) ? Convert.ToHexStringLower(publicKey) : throw new InvalidOperationException("Not a private key of the KEM.");
	}

	/// <summary>The associated data of the vectors for a sequence number.</summary>
	private static byte[] Count(int sequence)
	{
		return Encoding.ASCII.GetBytes($"Count-{sequence}");
	}

	private static byte[] Hex(string value)
	{
		return Convert.FromHexString(value);
	}

	/// <param name="Kem">The KEM of kem_id.</param>
	/// <param name="KdfId">kdf_id.</param>
	/// <param name="AeadId">aead_id.</param>
	/// <param name="Enc">pkEm, the enc of the sender's ephemeral key.</param>
	/// <param name="RecipientPrivateKey">skRm.</param>
	/// <param name="RecipientPublicKey">pkRm.</param>
	/// <param name="Ciphertexts">ct of the encryptions with the sequence numbers of <see cref="Sequences" />, in order.</param>
	/// <param name="Exports">exported_value of the exports with the exporter contexts of <see cref="ExporterContexts" />, in order.</param>
	private sealed record Vector(HpkeKem Kem, ushort KdfId, ushort AeadId, string Enc, string RecipientPrivateKey, string RecipientPublicKey, string[] Ciphertexts, string[] Exports);
}
