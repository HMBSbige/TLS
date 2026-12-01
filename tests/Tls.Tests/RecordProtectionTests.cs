using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Tests;

/// <summary>Compares sealed records with nonces, associated data and masks built independently from the RFCs with BCL primitives.</summary>
public class RecordProtectionTests
{
	private static readonly byte[] Payload = "hello, record layer"u8.ToArray();

	private static CipherSuiteInfo Suite(TlsCipherSuite id)
	{
		return CipherSuiteInfo.Find((ushort)id) ?? throw new InvalidOperationException();
	}

	[Test]
	[Covers("5246-6.1-1")]
	[Covers("5246-6.2.3.3-1")]
	[Covers("5246-6.2.3.3-3")]
	[Covers("7925-B-1")]
	[Covers("8442-5-2")]
	[Covers("9146-5-1")]
	[Covers("9325-7.2.1-1")]
	[Covers("9846-E-2")]
	[MatrixDataSource]
	public async Task AesOf12_UsesSaltExplicitNonceAndRecordNumberAssociatedData(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8)] TlsCipherSuite suite)
	{
		bool ccm8 = suite is TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8;
		if (ccm8 && !AesCcm.IsSupported)
		{
			// The platform's AES-CCM is the reference independent of CryptoBase, and macOS has none.
			Skip.Test("AES-CCM is not supported by the platform, which the test needs as a reference.");
		}

		byte[] key = RandomNumberGenerator.GetBytes(16);
		byte[] salt = RandomNumberGenerator.GetBytes(4);
		using RecordProtection protection = RecordProtection.Create(Suite(suite), 1, key, salt, [], protocol.IsStream);
		protection.NextSequence = 5;
		byte[] record = new byte[protection.Overhead + Payload.Length];

		int written = protection.Seal(ContentType.ApplicationData, Payload, record);

		// RFC 5288 nonce: salt || the record number; RFC 5246 associated data: record number, type, version, plaintext length; RFC 6655: the same with CCM and an 8-byte tag.
		// The record number is the implicit 64-bit sequence number in TLS (RFC 5246, Section 6.1), and the epoch and the sequence number in DTLS (RFC 6347, Section 4.1.2.1).
		ulong recordNumber = protocol.IsStream ? 5 : 1UL << 48 | 5;
		byte[] nonce = [.. salt, .. BigEndian(recordNumber)];
		byte[] associatedData = [.. BigEndian(recordNumber), 23, .. Version12(protocol), 0x00, (byte)Payload.Length];
		byte[] ciphertext = new byte[Payload.Length];
		byte[] tag = new byte[ccm8 ? 8 : 16];
		if (ccm8)
		{
			using AesCcm ccm = new(key);
			ccm.Encrypt(nonce, Payload, ciphertext, tag, associatedData);
		}
		else
		{
			using AesGcm gcm = new(key, tag.Length);
			gcm.Encrypt(nonce, Payload, ciphertext, tag, associatedData);
		}

		byte[] expected = [.. Header12(protocol, recordNumber, 8 + Payload.Length + tag.Length), .. BigEndian(recordNumber), .. ciphertext, .. tag];

		await Assert.That(Convert.ToHexString(record.AsSpan(0, written).ToArray())).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("5246-6.1-2")]
	[Covers("5246-6.1-3")]
	[Covers("5246-6.2.3.3-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ChaCha20Of12_XorsRecordNumberIntoIv(TestProtocol protocol)
	{
		if (!ChaCha20Poly1305.IsSupported)
		{
			Skip.Test("ChaCha20-Poly1305 is not supported by the platform.");
		}

		byte[] key = RandomNumberGenerator.GetBytes(32);
		byte[] iv = RandomNumberGenerator.GetBytes(12);
		using RecordProtection protection = RecordProtection.Create(Suite(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256), 1, key, iv, [], protocol.IsStream);
		byte[] record = new byte[protection.Overhead + Payload.Length];

		int written = protection.Seal(ContentType.ApplicationData, Payload, record);

		// RFC 7905: the IV XOR the record number left-padded to 12 bytes; no explicit nonce.
		// The first record under the keys has the sequence number 0, below the epoch of the keys in DTLS.
		ulong recordNumber = protocol.IsStream ? 0 : 1UL << 48;
		byte[] nonce = iv.ToArray();
		BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), BinaryPrimitives.ReadUInt64BigEndian(nonce.AsSpan(4)) ^ recordNumber);
		byte[] associatedData = [.. BigEndian(recordNumber), 23, .. Version12(protocol), 0x00, (byte)Payload.Length];
		byte[] ciphertext = new byte[Payload.Length];
		byte[] tag = new byte[16];
		using ChaCha20Poly1305 chacha = new(key);
		chacha.Encrypt(nonce, Payload, ciphertext, tag, associatedData);
		int header = Header12(protocol, recordNumber, 0).Length;

		await Assert.That(Convert.ToHexString(record.AsSpan(header, written - header).ToArray())).IsEqualTo(Convert.ToHexString([.. ciphertext, .. tag]));
	}

	[Test]
	[Covers("9147-2-C1")]
	[Covers("9147-4.2.3-C1")]
	[Covers("9147-4-6")]
	[Covers("9147-4-C2")]
	[Covers("9147-4-C3")]
	[Covers("9147-4-C4")]
	[Covers("9846-5.2-4")]
	[Covers("9846-5.3-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Gcm13_EncryptsInnerPlaintext_AndMasksTheSequenceOfADtlsRecord(TestProtocol protocol)
	{
		byte[] key = RandomNumberGenerator.GetBytes(16);
		byte[] iv = RandomNumberGenerator.GetBytes(12);
		byte[] recordNumberKey = RandomNumberGenerator.GetBytes(16);
		using RecordProtection protection = RecordProtection.Create(Suite(TlsCipherSuite.TLS_AES_128_GCM_SHA256), 3, key, iv, recordNumberKey, protocol.IsStream);
		protection.NextSequence = 0x1234;
		byte[] record = new byte[protection.Overhead + Payload.Length];

		int written = protection.Seal(ContentType.ApplicationData, Payload, record);

		// The header is the associated data: application_data and 1.2 in a TLS record (RFC 9846, Section 5.2), and the unified header before masking in a DTLS one (RFC 9147, Section 4).
		// The nonce is the IV XOR the sequence number, without the epoch (RFC 9846, Section 5.3; RFC 9147, Section 4).
		int length = Payload.Length + 1 + 16;
		byte[] header = protocol.IsStream ? [23, 0x03, 0x03, 0x00, (byte)length] : [0x2C | 3, 0x12, 0x34, 0x00, (byte)length];
		byte[] nonce = iv.ToArray();
		BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), BinaryPrimitives.ReadUInt64BigEndian(nonce.AsSpan(4)) ^ 0x1234);
		byte[] inner = [.. Payload, 23];
		byte[] ciphertext = new byte[inner.Length];
		byte[] tag = new byte[16];
		using AesGcm aes = new(key, 16);
		aes.Encrypt(nonce, inner, ciphertext, tag, header);
		using Aes ecb = Aes.Create();
		ecb.Key = recordNumberKey;
		byte[] mask = ecb.EncryptEcb(ciphertext.AsSpan(0, 16), PaddingMode.None);
		// A TLS record carries no sequence number to mask.
		byte[] sent = protocol.IsStream ? header : [header[0], (byte)(0x12 ^ mask[0]), (byte)(0x34 ^ mask[1]), header[3], header[4]];
		byte[] expected = [.. sent, .. ciphertext, .. tag];

		await Assert.That(Convert.ToHexString(record.AsSpan(0, written).ToArray())).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("9147-4.1-2")]
	[Covers("9147-4.1-3")]
	[Covers("9147-4.2-C1")]
	[Covers("9147-4.5.1-2")]
	public async Task Dtls13_OpenRecoversPayloadAndRejectsTampering()
	{
		CipherSuiteInfo suite = Suite(TlsCipherSuite.TLS_AES_128_CCM_SHA256);
		byte[] key = RandomNumberGenerator.GetBytes(16);
		byte[] iv = RandomNumberGenerator.GetBytes(12);
		byte[] recordNumberKey = RandomNumberGenerator.GetBytes(16);
		using RecordProtection sender = RecordProtection.Create(suite, 2, key, iv, recordNumberKey);
		using RecordProtection receiver = RecordProtection.Create(suite, 2, key, iv, recordNumberKey);
		byte[] record = new byte[sender.Overhead + Payload.Length];
		int written = sender.Seal(ContentType.Handshake, Payload, record);

		bool framed = RecordFramer.TryRead(record.AsSpan(0, written), 0, out RawRecord raw);
		byte[] header = raw.Header.ToArray();
		receiver.UnmaskSequence(raw.Payload, header.AsSpan(1, 2));
		ulong sequence = RecordFramer.ReconstructSequence(BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(1)), 16, new ReplayWindow());
		byte[] plaintext = new byte[raw.Payload.Length];
		bool opened = receiver.TryOpen13(sequence, header, raw.Payload, plaintext, out ContentType type, out int length);
		record[written - 1] ^= 1;
		bool tamperedOpened = receiver.TryOpen13(sequence, header, record.AsSpan(RecordProtection.Dtls13HeaderSize, written - RecordProtection.Dtls13HeaderSize), new byte[plaintext.Length], out _, out _);

		await Assert.That(framed).IsTrue();
		await Assert.That(opened).IsTrue();
		await Assert.That(type).IsEqualTo(ContentType.Handshake);
		await Assert.That(Convert.ToHexString(plaintext.AsSpan(0, length).ToArray())).IsEqualTo(Convert.ToHexString(Payload));
		await Assert.That(tamperedOpened).IsFalse();
	}

	[Test]
	[Covers("9146-3-4")]
	public async Task Dtls12Gcm_WithConnectionId_UsesTls12CidFormatAndAssociatedData()
	{
		byte[] key = RandomNumberGenerator.GetBytes(16);
		byte[] salt = RandomNumberGenerator.GetBytes(4);
		byte[] cid = [0xAA, 0xBB, 0xCC];
		using RecordProtection protection = RecordProtection.Create(Suite(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), 1, key, salt, []);
		protection.ConnectionId = cid;
		protection.NextSequence = 9;
		byte[] record = new byte[protection.Overhead + Payload.Length];

		int written = protection.Seal(ContentType.ApplicationData, Payload, record);

		// RFC 9146, Section 5.3: seq_num_placeholder, tls12_cid, cid_length, tls12_cid, version, epoch, sequence, cid, inner plaintext length.
		ulong recordNumber = 1UL << 48 | 9;
		byte[] inner = [.. Payload, 23];
		byte[] associatedData = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 25, (byte)cid.Length, 25, 0xfe, 0xfd, .. BigEndian(recordNumber), .. cid, 0x00, (byte)inner.Length];
		byte[] nonce = [.. salt, .. BigEndian(recordNumber)];
		byte[] ciphertext = new byte[inner.Length];
		byte[] tag = new byte[16];
		using AesGcm aes = new(key, 16);
		aes.Encrypt(nonce, inner, ciphertext, tag, associatedData);
		byte[] expected = [25, 0xfe, 0xfd, .. BigEndian(recordNumber), .. cid, 0x00, (byte)(8 + inner.Length + 16), .. BigEndian(recordNumber), .. ciphertext, .. tag];

		await Assert.That(Convert.ToHexString(record.AsSpan(0, written).ToArray())).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("9147-4-8")]
	[Covers("9147-4-C2")]
	public async Task Dtls13Gcm_WithConnectionId_PutsIdInTheAuthenticatedHeader()
	{
		byte[] key = RandomNumberGenerator.GetBytes(16);
		byte[] iv = RandomNumberGenerator.GetBytes(12);
		byte[] recordNumberKey = RandomNumberGenerator.GetBytes(16);
		byte[] cid = [0x01, 0x02];
		using RecordProtection protection = RecordProtection.Create(Suite(TlsCipherSuite.TLS_AES_128_GCM_SHA256), 3, key, iv, recordNumberKey);
		protection.ConnectionId = cid;
		byte[] record = new byte[protection.Overhead + Payload.Length];

		int written = protection.Seal(ContentType.ApplicationData, Payload, record);

		// RFC 9147, Section 4: the C bit is set and the connection ID precedes the sequence number.
		byte[] header = [0x3C | 3, .. cid, 0x00, 0x00, 0x00, (byte)(Payload.Length + 1 + 16)];
		byte[] inner = [.. Payload, 23];
		byte[] ciphertext = new byte[inner.Length];
		byte[] tag = new byte[16];
		using AesGcm aes = new(key, 16);
		aes.Encrypt(iv, inner, ciphertext, tag, header);
		using Aes ecb = Aes.Create();
		ecb.Key = recordNumberKey;
		byte[] mask = ecb.EncryptEcb(ciphertext.AsSpan(0, 16), PaddingMode.None);
		byte[] expected = [header[0], .. cid, mask[0], mask[1], header[5], header[6], .. ciphertext, .. tag];

		await Assert.That(Convert.ToHexString(record.AsSpan(0, written).ToArray())).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("9147-4.2.3-2")]
	[Covers("9846-5.4-1")]
	[Covers("9846-5.4-2")]
	public async Task Dtls13Ccm8_PadsShortRecordsToCoverTheMaskSample()
	{
		CipherSuiteInfo suite = Suite(TlsCipherSuite.TLS_AES_128_CCM_8_SHA256);
		byte[] key = RandomNumberGenerator.GetBytes(16);
		byte[] iv = RandomNumberGenerator.GetBytes(12);
		byte[] recordNumberKey = RandomNumberGenerator.GetBytes(16);
		using RecordProtection writer = RecordProtection.Create(suite, 3, key, iv, recordNumberKey);
		using RecordProtection reader = RecordProtection.Create(suite, 3, key, iv, recordNumberKey);
		byte[] record = new byte[writer.Overhead + 1];

		int written = writer.Seal(ContentType.ApplicationData, [0x42], record);
		int ciphertextLength = written - RecordProtection.Dtls13HeaderSize;
		byte[] header = record.AsSpan(0, RecordProtection.Dtls13HeaderSize).ToArray();
		reader.UnmaskSequence(record.AsSpan(RecordProtection.Dtls13HeaderSize, ciphertextLength), header.AsSpan(1, 2));
		byte[] plaintext = new byte[ciphertextLength];
		bool opened = reader.TryOpen13(BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(1)), header, record.AsSpan(RecordProtection.Dtls13HeaderSize, ciphertextLength), plaintext, out ContentType type, out int length);

		// RFC 9147, Section 4.2.3: the mask samples 16 bytes of ciphertext, so one byte, its type and padding fill 8 bytes before the 8-byte tag.
		await Assert.That(ciphertextLength).IsEqualTo(16);
		await Assert.That(opened).IsTrue();
		await Assert.That(type).IsEqualTo(ContentType.ApplicationData);
		await Assert.That(Convert.ToHexString(plaintext.AsSpan(0, length).ToArray())).IsEqualTo("42");
	}

	[Test]
	[Covers("9147-4.2.1-6")]
	[Covers("9147-4.5.3-2")]
	[Covers("9325-4.4-1")]
	[Covers("9846-5.3-2")]
	[Covers("9846-5.5-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Key13_AsksForAnUpdateAtHalfItsLimit(TestProtocol protocol)
	{
		using RecordProtection protection = RecordProtection.Create(Suite(TlsCipherSuite.TLS_AES_128_GCM_SHA256), 3, new byte[16], new byte[12], new byte[16], protocol.IsStream);
		protection.NextSequence = protection.SequenceLimit / 2 - 1;
		bool early = protection.NeedsKeyUpdate;
		++protection.NextSequence;

		// RFC 9147, Section 4.5.3: start the update well before the limit, so that it completes in time even with losses.
		await Assert.That(early).IsFalse();
		await Assert.That(protection.NeedsKeyUpdate).IsTrue();
	}

	[Test]
	[Covers("8442-5-2")]
	[Covers("9147-4.2.1-6")]
	[Covers("9147-4.5.3-1")]
	[Covers("9846-5.3-2")]
	[Covers("9846-5.5-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExhaustedKey_ProtectsNoMoreRecords(TestProtocol protocol)
	{
		using RecordProtection protection = RecordProtection.Create(Suite(TlsCipherSuite.TLS_AES_128_GCM_SHA256), 3, new byte[16], new byte[12], new byte[16], protocol.IsStream);
		protection.NextSequence = protection.SequenceLimit;

		// Not even an alert: the last record, kept for one, is spent.
		await Assert.That(() => protection.Seal(ContentType.ApplicationData, [1], new byte[64])).Throws<KeyUsageLimitException>();
		await Assert.That(() => protection.Seal(ContentType.Alert, [1, (byte)TlsAlertDescription.CloseNotify], new byte[64])).Throws<KeyUsageLimitException>();
	}

	[Test]
	[Covers("6347-4.1-8")]
	[Covers("9147-4.5.3-1")]
	[Covers("9147-4.5.3-C2")]
	[Covers("9325-4.4-1")]
	[Covers("9325-4.4-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Gcm12Key_Protects2To24Point5Records_TheLastForAnAlert(TestProtocol protocol)
	{
		using RecordProtection protection = RecordProtection.Create(Suite(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), 1, new byte[16], new byte[4], [], protocol.IsStream);
		protection.NextSequence = 23_726_564;
		protection.Seal(ContentType.ApplicationData, [1], new byte[64]);

		// RFC 9325, Section 4.4: the same confidentiality limit as in 1.3, which 1.2 without renegotiation cannot rekey past; the last of its 2^24.5 records, rounded down, carries the close_notify that ends the connection, and nothing goes after it.
		await Assert.That(() => protection.Seal(ContentType.ApplicationData, [1], new byte[64])).Throws<KeyUsageLimitException>();
		protection.Seal(ContentType.Alert, [1, (byte)TlsAlertDescription.CloseNotify], new byte[64]);
		await Assert.That(protection.NextSequence).IsEqualTo(23_726_566UL);
		await Assert.That(() => protection.Seal(ContentType.Alert, [1, (byte)TlsAlertDescription.CloseNotify], new byte[64])).Throws<KeyUsageLimitException>();
	}

	[Test]
	[Covers("6347-4.2.7-2")]
	[Covers("9147-4.5.3-3")]
	[Covers("9147-4.5.3-4")]
	[Covers("9147-4.5.3-7")]
	[Covers("9147-5.10-2")]
	[Covers("9325-4.4-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Ccm8_GivesUpAfter128ForgedRecords(TestProtocol protocol)
	{
		using RecordProtection protection = RecordProtection.Create(Suite(TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8), 1, RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(4), [], protocol.IsStream);
		byte[] forged = new byte[8 + 4 + 8];
		byte[] plaintext = new byte[forged.Length];
		int? reachedAt = null;
		for (int i = 0; i < 128 && reachedAt is null; ++i)
		{
			RandomNumberGenerator.Fill(forged);
			_ = protocol.IsStream
				? protection.TryOpenStream12(ContentType.ApplicationData, ProtocolVersion.Tls12, forged, plaintext, out _)
				: protection.TryOpen12(ContentType.ApplicationData, 0xfefd, 1UL << 48 | (uint)i, forged, plaintext, out _);
			reachedAt = protection.IsForgeryLimitReached ? i : null;
		}

		// RFC 9147, Appendix B.3: the forgery limit for AEAD_AES_128_CCM_8 is 2^7.
		await Assert.That(reachedAt).IsEqualTo(127);
	}

	[Test]
	[Covers("9147-4.5.3-4")]
	[Covers("9147-4.5.3-C1")]
	[Covers("9325-4.4-2")]
	[Arguments(TestProtocol.Tls, TlsCipherSuite.TLS_AES_128_GCM_SHA256, 1UL << 36)]
	[Arguments(TestProtocol.Tls, TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256, 1UL << 36)]
	[Arguments(TestProtocol.Tls, TlsCipherSuite.TLS_AES_128_CCM_SHA256, 11_863_283UL)]
	[Arguments(TestProtocol.Tls, TlsCipherSuite.TLS_AES_128_CCM_8_SHA256, 1UL << 7)]
	[Arguments(TestProtocol.Tls, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 1UL << 28)]
	[Arguments(TestProtocol.Tls, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, 1UL << 36)]
	[Arguments(TestProtocol.Tls, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM, 11_863_283UL)]
	[Arguments(TestProtocol.Dtls, TlsCipherSuite.TLS_AES_128_GCM_SHA256, 1UL << 36)]
	[Arguments(TestProtocol.Dtls, TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256, 1UL << 36)]
	[Arguments(TestProtocol.Dtls, TlsCipherSuite.TLS_AES_128_CCM_SHA256, 11_863_283UL)]
	[Arguments(TestProtocol.Dtls, TlsCipherSuite.TLS_AES_128_CCM_8_SHA256, 1UL << 7)]
	[Arguments(TestProtocol.Dtls, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 1UL << 28)]
	[Arguments(TestProtocol.Dtls, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, 1UL << 36)]
	[Arguments(TestProtocol.Dtls, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM, 11_863_283UL)]
	public async Task FailureLimit_IsTheOneTheAnalysisOfItsAeadGives(TestProtocol protocol, TlsCipherSuite id, ulong limit)
	{
		CipherSuiteInfo suite = Suite(id);
		byte[] recordNumberKey = suite.Protocol is Versions.V13 && !protocol.IsStream ? RandomNumberGenerator.GetBytes(suite.KeyLength) : [];
		using RecordProtection protection = RecordProtection.Create(suite, 1, RandomNumberGenerator.GetBytes(suite.KeyLength), RandomNumberGenerator.GetBytes(suite.FixedIvLength), recordNumberKey, protocol.IsStream);

		// RFC 9147, Section 4.5.3 and Appendix B: 2^36 for AES-GCM and ChaCha20-Poly1305, 2^23.5 for AES-CCM, rounded down, and 2^7 for CCM_8; RFC 9325, Section 4.4: 2^28 for the partly explicit AES-GCM nonces of 1.2.
		await Assert.That(protection.FailureLimit).IsEqualTo(limit);
	}

	/// <summary>The legacy_record_version of a 1.2 record of the protocol, which its associated data carries too.</summary>
	private static byte[] Version12(TestProtocol protocol)
	{
		return protocol.IsStream ? [0x03, 0x03] : [0xfe, 0xfd];
	}

	/// <summary>The header of a 1.2 application_data record of the protocol: the type, the version, in DTLS the record number, and the length.</summary>
	private static byte[] Header12(TestProtocol protocol, ulong recordNumber, int length)
	{
		byte[] number = protocol.IsStream ? [] : BigEndian(recordNumber);
		return [23, .. Version12(protocol), .. number, (byte)(length >> 8), (byte)length];
	}

	private static byte[] BigEndian(ulong value)
	{
		byte[] bytes = new byte[8];
		BinaryPrimitives.WriteUInt64BigEndian(bytes, value);
		return bytes;
	}
}
