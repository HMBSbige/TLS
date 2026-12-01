using CryptoBase.Abstractions.Kems;
using CryptoBase.Abstractions.KeyAgreements;
using CryptoBase.Kems.Hybrid;
using CryptoBase.Kems.MLKem;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.KeyAgreements.Xdh;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>Both sides of each key exchange agree, with the sizes and the byte order RFC 10024 and RFC 9846 give.</summary>
// TLS and DTLS share this unframed key exchange.
[RunsTls]
[RunsDtls]
public class KeyShareTests
{
	[Test]
	[Covers("9954-3.2-1")]
	[Covers("9954-6-2")]
	[Covers("10024-4.3-1")]
	[Arguments(TlsKeyExchangeGroup.Secp256r1, 65, 65, 32)]
	[Arguments(TlsKeyExchangeGroup.Secp384r1, 97, 97, 48)]
	[Arguments(TlsKeyExchangeGroup.Secp521r1, 133, 133, 66)]
	[Arguments(TlsKeyExchangeGroup.X25519, 32, 32, 32)]
	[Arguments(TlsKeyExchangeGroup.X448, 56, 56, 56)]
	[Arguments(TlsKeyExchangeGroup.X25519MLKEM768, 1184 + 32, 1088 + 32, 32 + 32)]
	[Arguments(TlsKeyExchangeGroup.SecP256r1MLKEM768, 65 + 1184, 65 + 1088, 32 + 32)]
	[Arguments(TlsKeyExchangeGroup.SecP384r1MLKEM1024, 97 + 1568, 97 + 1568, 48 + 32)]
	public async Task BothSides_AgreeOnTheSharedSecret(TlsKeyExchangeGroup group, int clientLength, int serverLength, int secretLength)
	{
		using KeyShare client = KeyShare.Generate(group);
		(byte[] serverKeyExchange, byte[] serverSecret) = KeyShare.Respond(group, client.PublicKey) ?? throw new InvalidOperationException("The server rejected a valid key share.");
		byte[]? clientSecret = client.DeriveSharedSecret(serverKeyExchange);

		await Assert.That(client.PublicKey.Length).IsEqualTo(clientLength);
		await Assert.That(serverKeyExchange.Length).IsEqualTo(serverLength);
		await Assert.That(serverSecret.Length).IsEqualTo(secretLength);
		await Assert.That(Convert.ToHexString(clientSecret ?? [])).IsEqualTo(Convert.ToHexString(serverSecret));
	}

	[Test]
	[Covers("8422-5.1.2-1")]
	[Covers("8422-5.1.2-2")]
	[Covers("8422-5.11-1")]
	[Covers("8422-5.11-2")]
	[Covers("9846-4.3.8.2-1")]
	[Arguments(TlsKeyExchangeGroup.Secp256r1)]
	[Arguments(TlsKeyExchangeGroup.Secp384r1)]
	[Arguments(TlsKeyExchangeGroup.Secp521r1)]
	public async Task NistCurveShare_IsAnUncompressedPointAndTakesNoOtherPeerKey(TlsKeyExchangeGroup group)
	{
		using KeyShare client = KeyShare.Generate(group);
		byte[] point = client.PublicKey;
		int length = (point.Length - 1) / 2;
		byte[] offCurve = point.ToArray();
		offCurve[^1] ^= 1;
		byte[] infinity = new byte[point.Length];
		infinity[0] = 0x04;
		byte[] xBeyondThePrime = point.ToArray();
		// An x of all ones is not below the prime of any of the curves.
		xBeyondThePrime.AsSpan(1, length).Fill(0xFF);
		byte[] compressed = [(byte)(2 + (point[^1] & 1)), .. point.AsSpan(1, length)];
		List<byte[]> invalid = [[], [0x04], point.AsSpan(0, point.Length - 1).ToArray(), [.. point, 0], offCurve, infinity, xBeyondThePrime, compressed];
		foreach (byte prefix in (byte[])[0x00, 0x02, 0x03, 0x05, 0x06, 0x07])
		{
			invalid.Add([prefix, .. point.AsSpan(1)]);
		}

		// RFC 8422, Section 5.1.2 and RFC 9846, Section 4.3.8.2: the share is an uncompressed point, and either side takes only an uncompressed point on the curve with coordinates below the prime; null makes the handshake refuse the rest with illegal_parameter.
		await Assert.That(point[0]).IsEqualTo((byte)0x04);
		await Assert.That(KeyShare.Respond(group, point)).IsNotNull();

		foreach (byte[] peerKey in invalid)
		{
			await Assert.That(KeyShare.Respond(group, peerKey)).IsNull().Because(Convert.ToHexString(peerKey));
			await Assert.That(client.DeriveSharedSecret(peerKey)).IsNull().Because(Convert.ToHexString(peerKey));
		}
	}

	[Test]
	[Covers("8422-5.10-1")]
	[Covers("9846-7.4.2-1")]
	[Arguments(TlsKeyExchangeGroup.Secp256r1, "798f2e1f151f35f2e7b16683a4ad763b28ba2754e97b3f41b34b697efc3af95c", "1dc45a664ae29061cc5ff1f7a6888c0bd45d83c90557372ace8d2ff473016b93",
		"00145ea371c37bb24d76aa0d444c5da5d6f7b94a6ac420e236f2de86d00ad504")]
	[Arguments(TlsKeyExchangeGroup.Secp384r1, "bc7f0e102b1b8cd162a6fa0058d76db7ddd3ab490f96236858867466b4f1afde8fea0488cf809f64586579e417f1a302",
		"5c7ef3f65d831025d187896bb71c7ec3eeb3cd38c515e2a45de9c172d913833e7e26779d10ce75e2160473160b780503",
		"00cac6c39326356a0e4805d43940063afbaee73f8e9405dfc0e6060e1fabf7c8b8452dbd370629d9802ae34e7af2b850")]
	[Arguments(TlsKeyExchangeGroup.Secp521r1, "005420bd38c523cd54b22c218336757549eb6445a257d73d5c99fbd8d2c2cce13ecce52e1577da7a499dea8f22f4d1da75c2b6b7174de20a6049b79c1c30b750b23c",
		"01e0821e1df73161552986de2a6e709627d14d2e6b815013399919fd17440fd20ae6e397cbafe538d39cd3f23e54e4672b70e10053d9b0479d4e779e37da419a1280",
		"0098c97b721067ecb3572d74282b935f98bafa4d33257c67ce4a75cbd0ff5bf783ffb82e4d24675cfbbbc3c1ba7245491ffaf7fcad74b6d91a296d028e5361a480cb")]
	public async Task NistCurveSecret_KeepsItsLeadingZeros(TlsKeyExchangeGroup group, string clientKey, string serverKey, string secret)
	{
		// Two private keys whose shared secret, the x-coordinate of their product, starts with a zero byte; random keys give one in about 256 exchanges, and one in 2 on P-521, whose first byte holds one bit.
		using KeyShare client = NistCurveShare(group, Convert.FromHexString(clientKey));
		using KeyShare server = NistCurveShare(group, Convert.FromHexString(serverKey));

		// RFC 8422, Section 5.10 and RFC 9846, Section 7.4.2: the secret is the x-coordinate in a string as long as the field, its leading zeros kept.
		await Assert.That(Convert.ToHexStringLower(client.DeriveSharedSecret(server.PublicKey) ?? [])).IsEqualTo(secret);
		await Assert.That(Convert.ToHexStringLower(server.DeriveSharedSecret(client.PublicKey) ?? [])).IsEqualTo(secret);
	}

	[Test]
	[Covers("9954-3.2-2")]
	[Arguments(TlsKeyExchangeGroup.X25519MLKEM768, true)]
	[Arguments(TlsKeyExchangeGroup.SecP256r1MLKEM768, false)]
	[Arguments(TlsKeyExchangeGroup.SecP384r1MLKEM1024, false)]
	public Task HybridClient_FollowsTheByteOrderOfRfc10024(TlsKeyExchangeGroup group, bool kemFirst)
	{
		return group switch
		{
			TlsKeyExchangeGroup.X25519MLKEM768 => AssertClientByteOrder<X25519, MLKem768>(group, kemFirst),
			TlsKeyExchangeGroup.SecP256r1MLKEM768 => AssertClientByteOrder<EcdhP256, MLKem768>(group, kemFirst),
			_ => AssertClientByteOrder<EcdhP384, MLKem1024>(group, kemFirst)
		};
	}

	[Test]
	[Covers("9954-3.2-2")]
	[Arguments(TlsKeyExchangeGroup.X25519MLKEM768, true)]
	[Arguments(TlsKeyExchangeGroup.SecP256r1MLKEM768, false)]
	[Arguments(TlsKeyExchangeGroup.SecP384r1MLKEM1024, false)]
	public Task HybridServer_FollowsTheByteOrderOfRfc10024(TlsKeyExchangeGroup group, bool kemFirst)
	{
		return group switch
		{
			TlsKeyExchangeGroup.X25519MLKEM768 => AssertServerByteOrder<X25519, MLKem768>(group, kemFirst),
			TlsKeyExchangeGroup.SecP256r1MLKEM768 => AssertServerByteOrder<EcdhP256, MLKem768>(group, kemFirst),
			_ => AssertServerByteOrder<EcdhP384, MLKem1024>(group, kemFirst)
		};
	}

	[Test]
	[Covers("9954-3.2-1")]
	[Covers("10024-4.2-1")]
	[Covers("10024-4.2-2")]
	[Arguments(TlsKeyExchangeGroup.X25519MLKEM768, 0, 1120)]
	[Arguments(TlsKeyExchangeGroup.SecP256r1MLKEM768, 65, 1153)]
	[Arguments(TlsKeyExchangeGroup.SecP384r1MLKEM1024, 97, 1665)]
	public async Task Hybrid_RejectsAnEncapsulationKeyThatFailsTheModulusCheck(TlsKeyExchangeGroup group, int encapsulationKeyOffset, int serverLength)
	{
		using KeyShare client = KeyShare.Generate(group);
		byte[] tampered = client.PublicKey.ToArray();
		// FIPS 203, Section 7.2: 0xFFF exceeds q = 3329, so the encoded coefficients are out of range.
		tampered.AsSpan(encapsulationKeyOffset, 3).Fill(0xff);

		await Assert.That(KeyShare.Respond(group, tampered)).IsNull();
		// RFC 10024, Section 4.2: shares of the wrong length, the ciphertext included, are refused.
		await Assert.That(KeyShare.Respond(group, client.PublicKey.AsSpan(1).ToArray())).IsNull();
		await Assert.That(KeyShare.Respond(group, [.. client.PublicKey, 0])).IsNull();
		await Assert.That(client.DeriveSharedSecret(new byte[serverLength - 1])).IsNull();
		await Assert.That(client.DeriveSharedSecret(new byte[serverLength + 1])).IsNull();
	}

	[Test]
	[Covers("7748-5-3")]
	[Covers("7748-6.1-1")]
	[Covers("9846-7.4.2-2")]
	public async Task X25519_MatchesRfc7748()
	{
		// The X25519 that the X25519 groups take, CryptoBase's, against RFC 7748: the scalar multiplications of Section 5.2, whose scalars have bits that clamping clears and whose second u has the bit that decoding masks, and the Diffie-Hellman of Section 6.1.
		await Assert.That(Multiply<X25519>("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).IsEqualTo("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
		await Assert.That(Multiply<X25519>("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")).IsEqualTo("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");

		const string alice = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
		const string bob = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
		const string alicePublicKey = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
		const string bobPublicKey = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
		const string sharedSecret = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
		await Assert.That(PublicKeyOf<X25519>(alice)).IsEqualTo(alicePublicKey);
		await Assert.That(PublicKeyOf<X25519>(bob)).IsEqualTo(bobPublicKey);
		await Assert.That(Multiply<X25519>(alice, bobPublicKey)).IsEqualTo(sharedSecret);
		await Assert.That(Multiply<X25519>(bob, alicePublicKey)).IsEqualTo(sharedSecret);
	}

	[Test]
	[Covers("7748-5-6")]
	[Covers("7748-6.2-2")]
	[Covers("9846-7.4.2-2")]
	public async Task X448_MatchesRfc7748()
	{
		// The X448 that the x448 group takes, CryptoBase's, against RFC 7748: the scalar multiplications of Section 5.2, the first with a low bit that clamping clears and the second with a top bit that clamping sets, and the Diffie-Hellman of Section 6.2.
		await Assert.That(Multiply<X448>("3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3", "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086")).IsEqualTo("ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f");
		await Assert.That(Multiply<X448>("203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f", "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db")).IsEqualTo("884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d");

		const string alice = "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b";
		const string bob = "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d";
		const string alicePublicKey = "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0";
		const string bobPublicKey = "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609";
		const string sharedSecret = "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d";
		await Assert.That(PublicKeyOf<X448>(alice)).IsEqualTo(alicePublicKey);
		await Assert.That(PublicKeyOf<X448>(bob)).IsEqualTo(bobPublicKey);
		await Assert.That(Multiply<X448>(alice, bobPublicKey)).IsEqualTo(sharedSecret);
		await Assert.That(Multiply<X448>(bob, alicePublicKey)).IsEqualTo(sharedSecret);
	}

	[Test]
	[Covers("7748-5-1")]
	[Covers("7748-5-2")]
	[Covers("7748-5-C1")]
	[Covers("7748-6.1-1")]
	[Arguments(TlsKeyExchangeGroup.X25519)]
	[Arguments(TlsKeyExchangeGroup.X25519MLKEM768)]
	public async Task X25519Share_TakesPeerKeysMaskedAndReducedModuloP(TlsKeyExchangeGroup group)
	{
		using KeyShare share = KeyShare.Generate(group);
		(byte[] ciphertext, byte[] kemSecret) = EncapsulateToTheMLKemPart(share);
		byte[] publicKey = share.PublicKey.AsSpan(share.PublicKey.Length - X25519.PublicKeyLength).ToArray();
		byte[] expected = [.. kemSecret, .. publicKey];

		// RFC 7748, Section 5: 9, 9 with the top bit set, and p + 9 = 2^255 - 10 with and without it all decode to the base point, so the X25519 secret with each is X25519(k, 9), the public key of the share itself (Section 6.1), whose top bit is clear; a key of another length is refused.
		foreach (string u in (string[])["0900000000000000000000000000000000000000000000000000000000000000", "0900000000000000000000000000000000000000000000000000000000000080",
			"f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"])
		{
			byte[] peerKeyExchange = [.. ciphertext, .. Convert.FromHexString(u)];

			await Assert.That(Convert.ToHexString(share.DeriveSharedSecret(peerKeyExchange) ?? [])).IsEqualTo(Convert.ToHexString(expected)).Because(u);
		}

		await Assert.That(publicKey[^1] & 0x80).IsEqualTo(0);
		await Assert.That(share.DeriveSharedSecret([.. ciphertext, .. publicKey.AsSpan(1)])).IsNull();
		await Assert.That(share.DeriveSharedSecret([.. ciphertext, .. publicKey, 0])).IsNull();
	}

	[Test]
	[Covers("7748-5-1")]
	[Covers("7748-5-2")]
	[Covers("7748-5-C1")]
	[Covers("7748-6.2-2")]
	public async Task X448Share_TakesPeerKeysReducedModuloP()
	{
		using KeyShare share = KeyShare.Generate(TlsKeyExchangeGroup.X448);

		// RFC 7748, Section 5: 5 and p + 5 = 2^448 - 2^224 + 4, whose top bit is set and counts, decode to the base point, so the secret with each is X448(k, 5), the public key of the share itself (Section 6.2); a key of another length is refused.
		foreach (string u in (string[])["0500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "04000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"])
		{
			await Assert.That(Convert.ToHexString(share.DeriveSharedSecret(Convert.FromHexString(u)) ?? [])).IsEqualTo(Convert.ToHexString(share.PublicKey)).Because(u);
		}

		await Assert.That(share.PublicKey.Length).IsEqualTo(X448.PublicKeyLength);
		await Assert.That(share.DeriveSharedSecret(share.PublicKey.AsSpan(1))).IsNull();
		await Assert.That(share.DeriveSharedSecret([.. share.PublicKey, 0])).IsNull();
	}

	[Test]
	[Covers("7748-6.1-2")]
	[Covers("7748-7-1")]
	[Covers("9846-7.4.2-3")]
	[Covers("10024-4.2-4")]
	[Covers("10024-4.3-1")]
	[Arguments("0000000000000000000000000000000000000000000000000000000000000000")]
	[Arguments("0100000000000000000000000000000000000000000000000000000000000000")]
	[Arguments("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")]
	[Arguments("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")]
	[Arguments("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")]
	[Arguments("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")]
	[Arguments("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")]
	public async Task LowOrderX25519Key_IsRefusedAloneAndInTheHybrid(string point)
	{
		// The u-coordinates of small order, which give the all-zero secret with every private key (RFC 7748, Section 6.1): 0, 1, the two points of order 8, and p - 1, p and p + 1, the last two non-canonical; each also with the top bit set, which decoding masks.
		// RFC 9846, Section 7.4.2 and RFC 10024, Section 4.3 refuse the all-zero X25519 secret, beside an ML-KEM part too, whichever side sees it.
		byte[] topBitSet = Convert.FromHexString(point);
		topBitSet[^1] |= 0x80;
		using KeyShare x25519 = KeyShare.Generate(TlsKeyExchangeGroup.X25519);
		using KeyShare hybrid = KeyShare.Generate(TlsKeyExchangeGroup.X25519MLKEM768);
		(byte[] ciphertext, _) = EncapsulateToTheMLKemPart(hybrid);

		foreach (byte[] lowOrder in (byte[][])[Convert.FromHexString(point), topBitSet])
		{
			await Assert.That(x25519.DeriveSharedSecret(lowOrder)).IsNull();
			await Assert.That(KeyShare.Respond(TlsKeyExchangeGroup.X25519, lowOrder)).IsNull();
			await Assert.That(hybrid.DeriveSharedSecret([.. ciphertext, .. lowOrder])).IsNull();
			await Assert.That(KeyShare.Respond(TlsKeyExchangeGroup.X25519MLKEM768, [.. hybrid.PublicKey.AsSpan(0, MLKem768.EncapsulationKeyLength), .. lowOrder])).IsNull();
		}
	}

	[Test]
	[Covers("7748-6.2-1")]
	[Covers("7748-7-1")]
	[Covers("8422-5.11-3")]
	[Covers("9846-7.4.2-3")]
	[Arguments("0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")]
	[Arguments("0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")]
	[Arguments("fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff")]
	[Arguments("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff")]
	[Arguments("00000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff")]
	public async Task LowOrderX448Key_IsRefused(string point)
	{
		// X448 clamps scalars to multiples of the cofactor 4, so inputs 0, 1 and p - 1 yield an all-zero secret on the curve or its twist.
		// The inputs p and p + 1 are non-canonical encodings of 0 and 1 (RFC 7748, Section 5).
		// RFC 9846, Section 7.4.2 and RFC 8422, Section 5.11 refuse the all-zero secret, whichever side sees it.
		using KeyShare x448 = KeyShare.Generate(TlsKeyExchangeGroup.X448);

		await Assert.That(x448.DeriveSharedSecret(Convert.FromHexString(point))).IsNull();
		await Assert.That(KeyShare.Respond(TlsKeyExchangeGroup.X448, Convert.FromHexString(point))).IsNull();
	}

	[Test]
	[Covers("10024-4.2-3")]
	public async Task HybridKemDecapsulationThatThrows_IsAnInternalError()
	{
		using KemKeyShare<ThrowingKem> client = new(TlsKeyExchangeGroup.SecP256r1MLKEM768);
		(byte[] serverKeyExchange, _) = KemKeyShare<ThrowingKem>.Encapsulate(client.PublicKey) ?? throw new InvalidOperationException("The server rejected a valid key share.");

		// RFC 10024, Section 4.2: CryptoBase's hybrid KEM refuses a ciphertext of the wrong length or with a bad point by returning false, which gives illegal_parameter; a decapsulation that fails otherwise gives internal_error.
		AlertException? failure = await Assert.That(() => client.DeriveSharedSecret(serverKeyExchange)).Throws<AlertException>();

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	/// <summary>
	/// Answers the client's share with a server share built here by hand, in the order of RFC 10024: the ML-KEM part first in each concatenation with <paramref name="kemFirst" />, and the ECDHE part first otherwise (Sections 4.1 to 4.3).
	/// </summary>
	private static async Task AssertClientByteOrder<TKeyAgreement, TKem>(TlsKeyExchangeGroup group, bool kemFirst) where TKeyAgreement : class, IKeyAgreement<TKeyAgreement> where TKem : class, IKem<TKem>
	{
		using KeyShare client = KeyShare.Generate(group);
		int clientEcdhe = kemFirst ? TKem.EncapsulationKeyLength : 0;
		int clientKem = kemFirst ? 0 : TKeyAgreement.PublicKeyLength;
		using TKem encapsulation = TKem.ImportEncapsulationKey(client.PublicKey.AsSpan(clientKem, TKem.EncapsulationKeyLength));
		using TKeyAgreement server = TKeyAgreement.GenerateKey();
		byte[] serverKeyExchange = new byte[TKeyAgreement.PublicKeyLength + TKem.CiphertextLength];
		byte[] expected = new byte[TKeyAgreement.SharedSecretLength + TKem.SharedSecretLength];
		encapsulation.Encapsulate(serverKeyExchange.AsSpan(kemFirst ? 0 : TKeyAgreement.PublicKeyLength, TKem.CiphertextLength), expected.AsSpan(kemFirst ? 0 : TKeyAgreement.SharedSecretLength, TKem.SharedSecretLength));
		server.ExportPublicKey(serverKeyExchange.AsSpan(kemFirst ? TKem.CiphertextLength : 0, TKeyAgreement.PublicKeyLength));
		bool derived = server.TryDeriveSharedSecret(client.PublicKey.AsSpan(clientEcdhe, TKeyAgreement.PublicKeyLength), expected.AsSpan(kemFirst ? TKem.SharedSecretLength : 0, TKeyAgreement.SharedSecretLength));

		await Assert.That(derived).IsTrue();
		await Assert.That(Convert.ToHexString(client.DeriveSharedSecret(serverKeyExchange) ?? [])).IsEqualTo(Convert.ToHexString(expected));
	}

	/// <summary>Has the server answer a client share built here by hand, and checks its share and secret against that order.</summary>
	private static async Task AssertServerByteOrder<TKeyAgreement, TKem>(TlsKeyExchangeGroup group, bool kemFirst) where TKeyAgreement : class, IKeyAgreement<TKeyAgreement> where TKem : class, IKem<TKem>
	{
		using TKem kem = TKem.GenerateKey();
		using TKeyAgreement ecdhe = TKeyAgreement.GenerateKey();
		byte[] clientKeyExchange = new byte[TKeyAgreement.PublicKeyLength + TKem.EncapsulationKeyLength];
		kem.ExportEncapsulationKey(clientKeyExchange.AsSpan(kemFirst ? 0 : TKeyAgreement.PublicKeyLength, TKem.EncapsulationKeyLength));
		ecdhe.ExportPublicKey(clientKeyExchange.AsSpan(kemFirst ? TKem.EncapsulationKeyLength : 0, TKeyAgreement.PublicKeyLength));
		(byte[] serverKeyExchange, byte[] secret) = KeyShare.Respond(group, clientKeyExchange) ?? throw new InvalidOperationException("The server rejected a valid key share.");
		byte[] expected = new byte[TKeyAgreement.SharedSecretLength + TKem.SharedSecretLength];
		bool decapsulated = kem.TryDecapsulate(serverKeyExchange.AsSpan(kemFirst ? 0 : TKeyAgreement.PublicKeyLength, TKem.CiphertextLength), expected.AsSpan(kemFirst ? 0 : TKeyAgreement.SharedSecretLength, TKem.SharedSecretLength));
		bool derived = ecdhe.TryDeriveSharedSecret(serverKeyExchange.AsSpan(kemFirst ? TKem.CiphertextLength : 0, TKeyAgreement.PublicKeyLength), expected.AsSpan(kemFirst ? TKem.SharedSecretLength : 0, TKeyAgreement.SharedSecretLength));

		await Assert.That(decapsulated).IsTrue();
		await Assert.That(derived).IsTrue();
		await Assert.That(Convert.ToHexString(secret)).IsEqualTo(Convert.ToHexString(expected));
	}

	/// <summary>
	/// For X25519MLKEM768, a ciphertext that encapsulates to the ML-KEM part of the share, which comes first (RFC 10024, Section 4.1), with its secret; empty for X25519 alone.
	/// </summary>
	private static (byte[] Ciphertext, byte[] Secret) EncapsulateToTheMLKemPart(KeyShare share)
	{
		if (share.Group is not TlsKeyExchangeGroup.X25519MLKEM768)
		{
			return ([], []);
		}

		using MLKem768 encapsulation = MLKem768.ImportEncapsulationKey(share.PublicKey.AsSpan(0, MLKem768.EncapsulationKeyLength));
		byte[] ciphertext = new byte[MLKem768.CiphertextLength];
		byte[] secret = new byte[MLKem768.SharedSecretLength];
		encapsulation.Encapsulate(ciphertext, secret);
		return (ciphertext, secret);
	}

	/// <summary>X25519(k, u) of RFC 7748, Section 5, in lowercase hex.</summary>
	private static string Multiply<TKeyAgreement>(string privateKey, string u) where TKeyAgreement : class, IKeyAgreement<TKeyAgreement>
	{
		using TKeyAgreement key = TKeyAgreement.ImportPrivateKey(Convert.FromHexString(privateKey));
		byte[] output = new byte[TKeyAgreement.SharedSecretLength];
		return key.TryDeriveSharedSecret(Convert.FromHexString(u), output) ? Convert.ToHexStringLower(output) : "refused";
	}

	/// <summary>The public key of a private key, X25519(k, 9) or X448(k, 5), in lowercase hex.</summary>
	private static string PublicKeyOf<TKeyAgreement>(string privateKey) where TKeyAgreement : class, IKeyAgreement<TKeyAgreement>
	{
		using TKeyAgreement key = TKeyAgreement.ImportPrivateKey(Convert.FromHexString(privateKey));
		byte[] publicKey = new byte[TKeyAgreement.PublicKeyLength];
		key.ExportPublicKey(publicKey);
		return Convert.ToHexStringLower(publicKey);
	}

	/// <summary>The key share of a NIST curve that holds <paramref name="privateKey" />.</summary>
	private static KeyShare NistCurveShare(TlsKeyExchangeGroup group, byte[] privateKey)
	{
		return group switch
		{
			TlsKeyExchangeGroup.Secp256r1 => new EcdheKeyShare<EcdhP256>(group, EcdhP256.ImportPrivateKey(privateKey)),
			TlsKeyExchangeGroup.Secp384r1 => new EcdheKeyShare<EcdhP384>(group, EcdhP384.ImportPrivateKey(privateKey)),
			TlsKeyExchangeGroup.Secp521r1 => new EcdheKeyShare<EcdhP521>(group, EcdhP521.ImportPrivateKey(privateKey)),
			_ => throw new ArgumentOutOfRangeException(nameof(group))
		};
	}

	/// <summary>SecP256r1MLKEM768 of CryptoBase, but with a decapsulation that throws, as the KEM documents for a failure other than a public check.</summary>
	private sealed class ThrowingKem(SecP256r1MLKem768 kem) : IKem<ThrowingKem>
	{
		public static int EncapsulationKeyLength => SecP256r1MLKem768.EncapsulationKeyLength;

		public static int DecapsulationKeyLength => SecP256r1MLKem768.DecapsulationKeyLength;

		public static int PrivateSeedLength => SecP256r1MLKem768.PrivateSeedLength;

		public static int CiphertextLength => SecP256r1MLKem768.CiphertextLength;

		public static int SharedSecretLength => SecP256r1MLKem768.SharedSecretLength;

		public bool HasPrivateSeed => kem.HasPrivateSeed;

		public bool HasDecapsulationKey => kem.HasDecapsulationKey;

		public static ThrowingKem GenerateKey()
		{
			return new ThrowingKem(SecP256r1MLKem768.GenerateKey());
		}

		public static ThrowingKem ImportPrivateSeed(ReadOnlySpan<byte> source)
		{
			return new ThrowingKem(SecP256r1MLKem768.ImportPrivateSeed(source));
		}

		public static ThrowingKem ImportDecapsulationKey(ReadOnlySpan<byte> source)
		{
			return new ThrowingKem(SecP256r1MLKem768.ImportDecapsulationKey(source));
		}

		public static ThrowingKem ImportEncapsulationKey(ReadOnlySpan<byte> source)
		{
			return new ThrowingKem(SecP256r1MLKem768.ImportEncapsulationKey(source));
		}

		public int ExportPrivateSeed(Span<byte> destination)
		{
			return kem.ExportPrivateSeed(destination);
		}

		public int ExportDecapsulationKey(Span<byte> destination)
		{
			return kem.ExportDecapsulationKey(destination);
		}

		public int ExportEncapsulationKey(Span<byte> destination)
		{
			return kem.ExportEncapsulationKey(destination);
		}

		public void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret)
		{
			kem.Encapsulate(ciphertext, sharedSecret);
		}

		public bool TryDecapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
		{
			throw new CryptographicException("The decapsulation failed.");
		}

		public void Dispose()
		{
			kem.Dispose();
		}
	}
}
