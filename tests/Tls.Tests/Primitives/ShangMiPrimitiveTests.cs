using CryptoBase.Abstractions.Signatures;
using CryptoBase.KeyAgreements.Ecdh;
using CryptoBase.Signatures.Ecdsa;
using CryptoBase.SM2;
using CryptoBase.X509;
using System.Formats.Asn1;
using System.Net.Security;
using System.Text;
using Tls.Crypto;
using Tls.Records;

namespace Tls.Tests.Primitives;

/// <summary>
/// Checks the CryptoBase primitives used by RFC 8998 against SM4-GCM and SM4-CCM vectors from the RFC and SM3 and SM2 examples from their standards.
/// Also covers curveSM2 ECDHE and the signer identifier for sm2sig_sm3.
/// </summary>
[RunsTls]
public class ShangMiPrimitiveTests
{
	// RFC 8998, Appendix A: the two vectors share the nonce, the key, the plaintext and the associated data.
	private const string Nonce = "00001234567800000000ABCD";
	private const string Key = "0123456789ABCDEFFEDCBA9876543210";
	private const string Plaintext = "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDDEEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFFEEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA";
	private const string AssociatedData = "FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2";

	[Test]
	[Covers("8998-3.5.1-C1")]
	[Covers("8998-3.5.2-C1")]
	[Arguments(TlsCipherSuites.TLS_SM4_GCM_SM3, "17F399F08C67D5EE19D0DC9969C4BB7D5FD46FD3756489069157B282BB200735D82710CA5C22F0CCFA7CBF93D496AC15A56834CBCF98C397B4024A2691233B8D", "83DE3541E4C2B58177E065A9BF7B62EC")]
	[Arguments(TlsCipherSuites.TLS_SM4_CCM_SM3, "48AF93501FA62ADBCD414CCE6034D895DDA1BF8F132F042098661572E7483094FD12E518CE062C98ACEE28D95DF4416BED31A2F04476C18BB40C84A74B97DC5B", "16842D4FA186F56AB33256971FA110F4")]
	public async Task RecordCipherOfSm4_MatchesTheVectorOfRfc8998(TlsCipherSuite suite, string expectedCiphertext, string expectedTag)
	{
		// RFC 8998, Appendices A.1 and A.2 supply the expected ciphertexts and tags, checked through the AEAD that protects the suite's records.
		AeadKind aead = (CipherSuiteInfo.Find((ushort)suite) ?? throw new InvalidOperationException()).Aead;
		byte[] plaintext = Convert.FromHexString(Plaintext);
		byte[] nonce = Convert.FromHexString(Nonce);
		byte[] associatedData = Convert.FromHexString(AssociatedData);
		byte[] ciphertext = new byte[plaintext.Length];
		byte[] tag = new byte[RecordCipher.GetTagSize(aead)];
		byte[] decrypted = new byte[plaintext.Length];
		using RecordCipher cipher = RecordCipher.Create(aead, Convert.FromHexString(Key));
		cipher.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

		// RFC 8998, Sections 3.5.1 and 3.5.2: a key of 16 bytes, a nonce of 12 and a tag of 16.
		await Assert.That((RecordCipher.GetKeySize(aead), RecordCipher.NonceSize, tag.Length)).IsEqualTo((16, 12, 16));
		await Assert.That(Convert.ToHexString(ciphertext)).IsEqualTo(expectedCiphertext);
		await Assert.That(Convert.ToHexString(tag)).IsEqualTo(expectedTag);
		await Assert.That(cipher.TryDecrypt(nonce, ciphertext, tag, decrypted, associatedData)).IsTrue();
		await Assert.That(decrypted).IsSequenceEqualTo(plaintext);

		tag[^1] ^= 1;
		await Assert.That(cipher.TryDecrypt(nonce, ciphertext, tag, decrypted, associatedData)).IsFalse();
	}

	[Test]
	[Covers("8998-3.5-C1")]
	[Arguments("abc", "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")]
	[Arguments("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd", "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732")]
	public async Task Sm3_MatchesTheExamplesOfItsStandard(string message, string expected)
	{
		// The two SM3 examples from GB/T 32905-2016, Annex A appear in draft-sca-cfrg-sm3-02, Appendices A.1 and A.2.
		byte[] digest = new byte[HashFunctions.GetLength(HashKind.Sm3)];
		HashFunctions.Hash(HashKind.Sm3, Encoding.ASCII.GetBytes(message), digest);

		await Assert.That(digest.Length).IsEqualTo(32);
		await Assert.That(Convert.ToHexStringLower(digest)).IsEqualTo(expected);
	}

	[Test]
	[Covers("8998-3.4-2")]
	public async Task KeyScheduleOfSm3_IsHkdfOverHmacWithSm3()
	{
		// RFC 8998, Section 3.4 uses the TLS 1.3 key schedule with HKDF (RFC 5869) over HMAC-SM3 (RFC 2104).
		// No standard publishes an HKDF-SM3 vector, so the test builds HMAC-SM3 from the hash, whose examples the SM3 standard gives: a zero-padded key in a 64-byte block and the pads 0x36 and 0x5c.
		byte[] key = Convert.FromHexString(Key);
		ReadOnlySpan<byte> message = "ShangMi"u8;
		byte[] mac = new byte[32];
		byte[] pseudorandomKey = new byte[32];
		byte[] output = new byte[48];
		HashFunctions.Hmac(HashKind.Sm3, key, message, mac);
		HashFunctions.HkdfExtract(HashKind.Sm3, message, key, pseudorandomKey);
		HashFunctions.HkdfExpand(HashKind.Sm3, pseudorandomKey, output, "info"u8);
		byte[] expectedKey = Hmac(key, message);
		byte[] first = Hmac(expectedKey, [.. "info"u8, 1]);
		byte[] second = Hmac(expectedKey, [.. first, .. "info"u8, 2]);

		await Assert.That(mac).IsSequenceEqualTo(expectedKey);
		await Assert.That(pseudorandomKey).IsSequenceEqualTo(expectedKey);
		await Assert.That(output).IsSequenceEqualTo([.. first, .. second.AsSpan(0, 16)]);
		await Assert.That(new KeySchedule(HashKind.Sm3, stream: true).HashLength).IsEqualTo(32);
	}

	[Test]
	[Covers("8998-3.2.1-2")]
	[CoversIndirectly("8998-3.2.1-4")]
	public async Task Sm2Signature_MatchesTheExampleOfItsStandardWithTheDefaultIdentifier()
	{
		// The SM2 example on the recommended curve supplies the private key, public key and signature over "message digest" with identifier 1234567812345678 (GB/T 32918.5-2017, Annex A).
		byte[] privateKey = Convert.FromHexString("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
		byte[] signature = DerSignature("F5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3", "B1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA");
		using SM2Key key = SM2Key.ImportPrivateKey(privateKey);
		byte[] publicKey = new byte[SM2Key.PublicKeyLength];
		key.ExportPublicKey(publicKey);
		using CertificateKey peerKey = PeerKey(key);

		await Assert.That(Convert.ToHexString(publicKey)).IsEqualTo("0409F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020CCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13");
		await Assert.That(key.Verify("message digest"u8, signature)).IsTrue();
		await Assert.That(key.Verify("message digest"u8, signature, "1234567812345678"u8)).IsTrue();
		// RFC 8998, Section 3.2.1: the signature of a certificate takes that identifier, and the one of a TLS 1.3 handshake another, so the signature of the standard is no sm2sig_sm3 signature of its message.
		await Assert.That(peerKey.Type).IsEqualTo(CertificateKeyType.Sm2);
		await Assert.That(peerKey.Verify(SignatureScheme.Sm2SigSm3, "message digest"u8, signature)).IsFalse();
	}

	[Test]
	[Covers("8998-3.2.1-3")]
	public async Task Sm2SigSm3_SignsAndVerifiesWithTheIdentifierOfTls13()
	{
		// RFC 8998, Section 3.2.1: TLSv1.3+GM+Cipher+Suite is the identifier of the signer in the signatures of a TLS 1.3 handshake.
		using SM2Key key = SM2Key.GenerateKey();
		using CertificateKey localKey = CertificateKey.FromLocalRawKey(key, nameof(key)).Key;
		using CertificateKey peerKey = PeerKey(key);
		byte[] content = "the content of a CertificateVerify"u8.ToArray();
		byte[] signature = localKey.Sign(SignatureScheme.Sm2SigSm3, content);
		byte[] withDefaultIdentifier = new byte[SM2Key.MaxSignatureLength];
		int length = key.Sign(content, withDefaultIdentifier);

		await Assert.That(key.Verify(content, signature, "TLSv1.3+GM+Cipher+Suite"u8)).IsTrue();
		await Assert.That(key.Verify(content, signature)).IsFalse();
		await Assert.That(peerKey.Verify(SignatureScheme.Sm2SigSm3, content, signature)).IsTrue();
		await Assert.That(peerKey.Verify(SignatureScheme.Sm2SigSm3, content, withDefaultIdentifier.AsSpan(0, length))).IsFalse();
		await Assert.That(peerKey.Verify(SignatureScheme.Sm2SigSm3, "another content"u8, signature)).IsFalse();
	}

	[Test]
	[Covers("8998-3.2.1-1")]
	[Covers("8998-3.2.1-C1")]
	public async Task Sm2Key_MakesSm2SigSm3AloneAndIn13Alone()
	{
		// RFC 8998, Sections 3.2.1 and 3.3.3: an SM2 key is on the one curve of SM2 and signs with sm2sig_sm3; no ECDSA scheme takes it, and no SM2 scheme an ECDSA key.
		// TLS 1.2 has no such scheme (Section 3.1).
		using SM2Key key = SM2Key.GenerateKey();
		using EcdsaP256 ecdsa = EcdsaP256.GenerateKey();
		using CertificateKey sm2Key = CertificateKey.FromLocalRawKey(key, nameof(key)).Key;
		using CertificateKey ecdsaKey = CertificateKey.FromLocalRawKey(ecdsa, nameof(ecdsa)).Key;
		ushort[] offered = [(ushort)SignatureScheme.EcdsaSecp256r1Sha256, (ushort)SignatureScheme.Sm2SigSm3, (ushort)SignatureScheme.Ed25519];

		await Assert.That(SignatureSchemes.Fits(SignatureScheme.Sm2SigSm3, sm2Key, Versions.V13)).IsTrue();
		await Assert.That(SignatureSchemes.Fits(SignatureScheme.Sm2SigSm3, sm2Key, Versions.V12)).IsFalse();
		await Assert.That(SignatureSchemes.Fits(SignatureScheme.EcdsaSecp256r1Sha256, sm2Key, Versions.V13)).IsFalse();
		await Assert.That(SignatureSchemes.Fits(SignatureScheme.Sm2SigSm3, ecdsaKey, Versions.V13)).IsFalse();
		await Assert.That(SignatureSchemes.Select(offered, sm2Key, Versions.V13)).IsEqualTo(SignatureScheme.Sm2SigSm3);
		await Assert.That(SignatureSchemes.Select(offered, sm2Key, Versions.V12)).IsNull();
		await Assert.That(SignatureSchemes.Select([(ushort)SignatureScheme.EcdsaSecp256r1Sha256], sm2Key, Versions.V13)).IsNull();
		await Assert.That(sm2Key.Authenticates(KeyExchangeKind.EcdheEcdsa)).IsFalse();
		await Assert.That(sm2Key.Curve).IsNull();
	}

	[Test]
	[Covers("8998-3.2.1-3")]
	public async Task Sm2KeyThatIsNoSM2Key_IsRefused()
	{
		// sm2sig_sm3 signs with the identifier of TLS 1.3, which ISignatureKey.Sign has no parameter for, so a key that only wraps an SM2 key cannot make it.
		using SM2Key key = SM2Key.GenerateKey();
		Certificate certificate = TestCertificateFactory.CreateSm2SelfSigned(key);

		await Assert.That(() => CertificateKey.FromLocalRawKey(new WrappedKey(key), nameof(key))).Throws<NotSupportedException>();
		await Assert.That(() => TlsCertificateContext.Create([certificate], new WrappedKey(key))).Throws<NotSupportedException>();
	}

	[Test]
	[Covers("8998-3.2.1-2")]
	[Covers("8998-3.4-1")]
	public async Task CurveSM2_ExchangesAnUncompressedPointForTheXCoordinate()
	{
		// RFC 8998, Sections 3.3.1 and 3.4: an ECDHE on curveSM2, as that of the NIST curves (RFC 9846, Sections 4.3.8.2 and 7.4.2), not the key exchange protocol of SM2.
		using KeyShare client = KeyShare.Generate(TlsKeyExchangeGroup.CurveSM2);
		(byte[] keyExchange, byte[] serverSecret) = KeyShare.Respond(TlsKeyExchangeGroup.CurveSM2, client.PublicKey) ?? throw new InvalidOperationException();
		using EcdhSM2 other = EcdhSM2.GenerateKey();
		byte[] otherPublicKey = new byte[EcdhSM2.PublicKeyLength];
		other.ExportPublicKey(otherPublicKey);
		byte[] expected = new byte[EcdhSM2.SharedSecretLength];

		await Assert.That((client.PublicKey.Length, client.PublicKey[0], keyExchange.Length, keyExchange[0], serverSecret.Length)).IsEqualTo((65, (byte)4, 65, (byte)4, 32));
		await Assert.That(client.DeriveSharedSecret(keyExchange)).IsSequenceEqualTo(serverSecret);
		await Assert.That(other.TryDeriveSharedSecret(client.PublicKey, expected)).IsTrue();
		await Assert.That(client.DeriveSharedSecret(otherPublicKey)).IsSequenceEqualTo(expected);
		await Assert.That(KeyShare.IsEcdhe((ushort)TlsKeyExchangeGroup.CurveSM2)).IsFalse();
		await Assert.That(KeyShare.UsesMLKem(TlsKeyExchangeGroup.CurveSM2)).IsFalse();
	}

	[Test]
	[Covers("8998-3.2.1-2")]
	[Arguments("off the curve")]
	[Arguments("compressed")]
	[Arguments("short")]
	[Arguments("infinity")]
	public async Task CurveSM2KeyShareThatIsNoPointOfTheCurve_IsRefused(string change)
	{
		// RFC 9846, Section 4.3.8.2: the peer's public value is checked to be a point of the curve; the handshake answers null with illegal_parameter.
		using KeyShare own = KeyShare.Generate(TlsKeyExchangeGroup.CurveSM2);
		using KeyShare peer = KeyShare.Generate(TlsKeyExchangeGroup.CurveSM2);
		byte[] point = peer.PublicKey;
		byte[] share = change switch
		{
			"off the curve" => [.. point.AsSpan(0, point.Length - 1), (byte)(point[^1] ^ 1)],
			"compressed" => [(byte)(2 + (point[^1] & 1)), .. point.AsSpan(1, 32)],
			"short" => point[..^1],
			"infinity" => [0],
			_ => throw new ArgumentOutOfRangeException(nameof(change))
		};

		await Assert.That(own.DeriveSharedSecret(share)).IsNull();
		await Assert.That(KeyShare.Respond(TlsKeyExchangeGroup.CurveSM2, share)).IsNull();
	}

	[Test]
	[Covers("8998-4-C1")]
	[Arguments(TlsCipherSuites.TLS_SM4_GCM_SM3, TlsCipherSuite.TLS_AES_128_GCM_SHA256, "TLS_SM4_GCM_SM3")]
	[Arguments(TlsCipherSuites.TLS_SM4_CCM_SM3, TlsCipherSuite.TLS_AES_128_CCM_SHA256, "TLS_SM4_CCM_SM3")]
	public async Task RecordsOfSm4_HaveTheLimitsOfAes(TlsCipherSuite sm4Suite, TlsCipherSuite aesSuite, string name)
	{
		// RFC 8998 gives no usage limit; those of AES-GCM and AES-CCM (RFC 9846, Section 5.5) follow from the block size and the mode, which SM4 shares.
		CipherSuiteInfo sm4 = CipherSuiteInfo.Find((ushort)sm4Suite) ?? throw new InvalidOperationException();
		CipherSuiteInfo aes = CipherSuiteInfo.Find((ushort)aesSuite) ?? throw new InvalidOperationException();
		byte[] key = new byte[16];
		byte[] iv = new byte[12];
		using RecordProtection sm4Keys = RecordProtection.Create(sm4, 3, key, iv, key, stream: true);
		using RecordProtection aesKeys = RecordProtection.Create(aes, 3, key, iv, key, stream: true);

		await Assert.That((sm4Keys.SequenceLimit, sm4Keys.FailureLimit, sm4Keys.TagSize)).IsEqualTo((aesKeys.SequenceLimit, aesKeys.FailureLimit, 16));
		await Assert.That((sm4.Name, sm4.IsDtlsOk, sm4.IsDefault)).IsEqualTo((name, false, false));
		// RFC 9147, Section 4.2.3: a suite based on neither AES nor ChaCha20 defines its own record number encryption for DTLS, and RFC 8998 defines none.
		await Assert.That(() => RecordProtection.Create(sm4, 3, key, iv, key)).Throws<NotSupportedException>();
	}

	/// <summary>The public key of <paramref name="key" /> as a handshake imports that of a peer's certificate.</summary>
	private static CertificateKey PeerKey(SM2Key key)
	{
		byte[] subjectPublicKeyInfo = new byte[key.SubjectPublicKeyInfoLength];
		int length = key.ExportSubjectPublicKeyInfo(subjectPublicKeyInfo);
		return CertificateKey.FromSubjectPublicKeyInfo(SubjectPublicKeyInfo.Decode(subjectPublicKeyInfo.AsSpan(0, length))) ?? throw new InvalidOperationException();
	}

	/// <summary>SEQUENCE { r INTEGER, s INTEGER } in DER, as an SM2 signature goes.</summary>
	private static byte[] DerSignature(string r, string s)
	{
		AsnWriter writer = new(AsnEncodingRules.DER);
		using (writer.PushSequence())
		{
			writer.WriteIntegerUnsigned(Convert.FromHexString(r));
			writer.WriteIntegerUnsigned(Convert.FromHexString(s));
		}

		return writer.Encode();
	}

	/// <summary>HMAC (RFC 2104) built from SM3, whose block is 64 bytes long.</summary>
	private static byte[] Hmac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message)
	{
		Span<byte> innerPad = stackalloc byte[64];
		Span<byte> outerPad = stackalloc byte[64];
		innerPad.Fill(0x36);
		outerPad.Fill(0x5c);
		for (int i = 0; i < key.Length; ++i)
		{
			innerPad[i] ^= key[i];
			outerPad[i] ^= key[i];
		}

		Span<byte> inner = stackalloc byte[32];
		HashFunctions.Hash(HashKind.Sm3, innerPad, message, inner);
		byte[] outer = new byte[32];
		HashFunctions.Hash(HashKind.Sm3, outerPad, inner, outer);
		return outer;
	}

	/// <summary>A key that signs through another one, as a key on a device would: it exports the SubjectPublicKeyInfo of an SM2 key and is no <see cref="SM2Key" />.</summary>
	private sealed class WrappedKey(ISignatureKey inner) : ISignatureKey
	{
		public bool HasPrivateKey => inner.HasPrivateKey;

		public int SubjectPublicKeyInfoLength => inner.SubjectPublicKeyInfoLength;

		public int Pkcs8PrivateKeyLength => inner.Pkcs8PrivateKeyLength;

		public bool Supports(SignatureAlgorithm algorithm)
		{
			return inner.Supports(algorithm);
		}

		public int GetMaxSignatureLength(SignatureAlgorithm algorithm)
		{
			return inner.GetMaxSignatureLength(algorithm);
		}

		public int Sign(SignatureAlgorithm algorithm, ReadOnlySpan<byte> data, Span<byte> destination)
		{
			return inner.Sign(algorithm, data, destination);
		}

		public bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
		{
			return inner.Verify(algorithm, data, signature);
		}

		public int ExportSubjectPublicKeyInfo(Span<byte> destination)
		{
			return inner.ExportSubjectPublicKeyInfo(destination);
		}

		public int ExportPkcs8PrivateKey(Span<byte> destination)
		{
			return inner.ExportPkcs8PrivateKey(destination);
		}

		public void Dispose()
		{
		}
	}
}
