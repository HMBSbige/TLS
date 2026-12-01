using System.Buffers.Binary;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Records;

/// <summary>The AEAD state of one direction of one epoch.</summary>
internal sealed class RecordProtection : IDisposable
{
	public const int Dtls12HeaderSize = 13;

	/// <summary>The unified header this library writes, with a 16-bit sequence number and an explicit length, not counting any connection ID.</summary>
	public const int Dtls13HeaderSize = 5;

	public const int TlsHeaderSize = 5;

	public const ulong MaxDtls12Sequence = (1UL << 48) - 1;

	private const int AssociatedDataSize12 = 13;

	/// <summary>The tls12_cid additional data without the connection ID (RFC 9146, Section 5.3).</summary>
	private const int ConnectionIdAssociatedDataSize = 23;

	private readonly RecordCipher _cipher;
	private readonly byte[] _iv;
	private readonly RecordNumberMask? _mask;

	//= 5246-6.2.3.3-3 6347-4.1-8 9147-4.2.1-6 9147-4.5.3-1 9147-4.5.3-4 9147-4.5.3-7 9147-4.5.3-C1 9147-4.5.3-C2 9147-5.10-2 9147-14-1
	//= 9325-4.4-2 9325-4.4-3 9846-5.3-2 9846-5.5-1
	private RecordProtection(Versions protocol, ulong epoch, AeadKind aead, RecordCipher cipher, byte[] iv, RecordNumberMask? mask, int explicitNonceLength, bool stream)
	{
		Protocol = protocol;
		IsStream = stream;
		Epoch = epoch;
		_cipher = cipher;
		_iv = iv;
		_mask = mask;
		ExplicitNonceLength = explicitNonceLength;
		TagSize = RecordCipher.GetTagSize(aead);
		// RFC 9147, Section 4.5.3 and Appendix B.
		// DTLS 1.2 AES-GCM permits 2^28 authentication failures with its partly explicit nonce (RFC 9325, Section 4.4).
		FailureLimit = aead switch
		{
			AeadKind.Aes128Ccm8 or AeadKind.Aes256Ccm8 => 1UL << 7,
			AeadKind.Aes128Ccm or AeadKind.Aes256Ccm or AeadKind.Sm4Ccm => CcmFailureLimit,
			AeadKind.Aes128Gcm or AeadKind.Aes256Gcm when protocol is Versions.V12 => 1UL << 28,
			_ => 1UL << 36
		};
		// RFC 9846, Section 5.5 and RFC 9147, Appendix B give the AEAD usage limits.
		// This implementation closes (D)TLS 1.2 connections at the AES-GCM usage limit because it does not renegotiate (RFC 9325, Section 4.4).
		// ChaCha20-Poly1305 runs out of 48-bit DTLS 1.2 sequence numbers first, and that bound serves TLS and DTLS 1.3 too.
		// SM4 shares the AES block size and modes, so it takes their limits.
		SequenceLimit = aead switch
		{
			AeadKind.Aes128Ccm or AeadKind.Aes256Ccm or AeadKind.Aes128Ccm8 or AeadKind.Aes256Ccm8 or AeadKind.Sm4Ccm => 1UL << 23,
			AeadKind.Aes128Gcm or AeadKind.Aes256Gcm or AeadKind.Sm4Gcm => GcmRecordLimit,
			_ => MaxDtls12Sequence
		};
	}

	/// <summary>2^24.5 records, rounded down.</summary>
	//= 9147-4.5.3-1 9325-4.4-3
	private const ulong GcmRecordLimit = 23_726_566;

	/// <summary>2^23.5 records that fail authentication, rounded down: the AES-CCM limit of RFC 9147, Appendix B.2.</summary>
	//= 9147-4.5.3-4
	private const ulong CcmFailureLimit = 11_863_283;

	public Versions Protocol { get; }

	public bool IsStream { get; }

	/// <inheritdoc cref="CipherSuiteInfo.ExplicitNonceLength" />
	public int ExplicitNonceLength { get; }

	public ulong Epoch { get; }

	public int TagSize { get; }

	/// <summary>The next sequence number to send, or for TLS read keys the next one to open.</summary>
	//= 5246-6.1-2 9147-4.2-C1 9846-5.3-1
	public ulong NextSequence { get; set; }

	/// <summary>The number of records this key may protect; the last is reserved for an alert.</summary>
	public ulong SequenceLimit { get; }

	public ulong FailureLimit { get; }

	/// <summary>Whether a 1.3 key has used half its records, so a KeyUpdate completes well before the limit (RFC 9846, Section 5.5; RFC 9147, Section 4.5.3).</summary>
	//= 9147-4.2.1-6 9147-4.5.3-2 9325-4.4-1 9846-5.3-2 9846-5.5-1
	public bool NeedsKeyUpdate => NextSequence >= SequenceLimit / 2;

	//= 9147-4.5.3-3
	private ulong _failures;

	/// <summary>The most plaintext one record carries; a DTLS 1.2 record with a connection ID counts its content type in it (RFC 9146, Section 5).</summary>
	//= 6347-4.1.1.1-4 8449-4-5 9146-5-2 9147-4.4-4
	public int MaxPlaintextLength => Protocol is Versions.V12 && ConnectionId.Length is not 0 ? DtlsEngine.MaxPlaintextRecordSize - 1 : DtlsEngine.MaxPlaintextRecordSize;

	public bool HasInnerContentType => Protocol is Versions.V13 || ConnectionId.Length is not 0;

	/// <summary>The connection ID the peer asked for in the records this key writes; empty for none.</summary>
	public byte[] ConnectionId { get; set; } = [];

	/// <summary>The most bytes a protected record adds to its payload; a short DTLS 1.3 CCM_8 record pads within it.</summary>
	//= 5246-6.2.3-1 6347-4.1.1.1-5
	public int Overhead => GetOverhead(ConnectionId.Length);

	//= 5246-6.2.3-1 6347-4.1.1.1-5
	public int GetOverhead(int connectionIdLength)
	{
		return IsStream
			? TlsHeaderSize + (Protocol is Versions.V12 ? ExplicitNonceLength : 1) + TagSize
			: Protocol is Versions.V12
			? Dtls12HeaderSize + connectionIdLength + ExplicitNonceLength + (connectionIdLength is 0 ? 0 : 1) + TagSize
			: Dtls13HeaderSize + connectionIdLength + Math.Max(1, MinInnerLength13) + TagSize;
	}

	/// <summary>The smallest DTLSInnerPlaintext whose ciphertext covers the record number mask sample (RFC 9147, Section 4.2.3).</summary>
	//= 9147-4.2.3-2
	private int MinInnerLength13 => RecordNumberMask.SampleSize - TagSize;

	/// <summary>The shortest DTLS 1.3 ciphertext worth opening: a content type and the tag, and no less than the mask sample.</summary>
	//= 9147-4.2.3-1
	public int MinCiphertextLength13 => Math.Max(RecordNumberMask.SampleSize, TagSize + 1);

	//= 9147-4.2.3-C4 9846-5.3-1
	public static RecordProtection Create(CipherSuiteInfo suite, ulong epoch, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> recordNumberKey, bool stream = false)
	{
		RecordCipher cipher = RecordCipher.Create(suite.Aead, key);
		RecordNumberMask? mask = suite.Protocol is Versions.V13 && !stream ? RecordNumberMask.Create(suite.Aead, recordNumberKey) : null;
		return new RecordProtection(suite.Protocol, epoch, suite.Aead, cipher, iv.ToArray(), mask, suite.ExplicitNonceLength, stream);
	}

	/// <summary>
	/// Writes a protected record and returns its length; the destination must hold <see cref="Overhead" />, the payload and the padding.
	/// In version 1.3, <paramref name="padding" /> counts zeros after the content type (RFC 9846, Section 5.4).
	/// A short DTLS 1.3 record gets more, up to what the record number mask sample needs.
	/// </summary>
	/// <exception cref="KeyUsageLimitException">The key reached <see cref="SequenceLimit" />; its last record takes only an alert.</exception>
	public int Seal(ContentType type, ReadOnlySpan<byte> payload, Span<byte> destination, int padding = 0)
	{
		return Seal(type, payload, destination, ConnectionId, padding);
	}

	/// <summary>As <see cref="Seal(ContentType, ReadOnlySpan{byte}, Span{byte}, int)" />, but with <paramref name="connectionId" /> for this record alone.</summary>
	/// <remarks>
	/// A new-path challenge can use a spare peer connection ID to avoid linking paths (RFC 9853, Section 9).
	/// Passing it per record keeps <see cref="ConnectionId" /> for what that record triggers on the current path.
	/// </remarks>
	//= 5246-6.1-1 5246-6.1-3 6347-4.1-8 8442-5-2 9147-4.2.1-6 9147-4.2.1-8 9147-4.5.3-1 9325-4.4-1 9846-5.3-2 9846-5.5-1
	public int Seal(ContentType type, ReadOnlySpan<byte> payload, Span<byte> destination, ReadOnlySpan<byte> connectionId, int padding = 0)
	{
		if (padding < 0 || (padding is not 0 && Protocol is not Versions.V13))
		{
			throw new ArgumentOutOfRangeException(nameof(padding));
		}

		ulong sequence = NextSequence;
		if (sequence >= (type is ContentType.Alert ? SequenceLimit : SequenceLimit - 1))
		{
			// The last record stays for an alert, so close_notify can still go out (RFC 9846, Section 5.5; RFC 9325, Section 4.4).
			throw new KeyUsageLimitException();
		}

		NextSequence = sequence + 1;
		if (IsStream)
		{
			return Protocol is Versions.V12 ? SealStream12(type, sequence, payload, destination) : SealStream(type, sequence, payload, padding, destination);
		}

		return Protocol is Versions.V12 ? Seal12(type, sequence, payload, connectionId, destination) : Seal13(type, sequence, payload, padding, connectionId, destination);
	}

	/// <summary>The length of the DTLS 1.3 record that <see cref="Seal(ContentType, ReadOnlySpan{byte}, Span{byte}, int)" /> writes.</summary>
	public int GetRecordLength13(int payloadLength, int padding)
	{
		return Dtls13HeaderSize + ConnectionId.Length + GetInnerLength13(payloadLength, padding) + TagSize;
	}

	/// <summary>The DTLSInnerPlaintext length, raised so that a short tag still leaves ciphertext for the mask sample.</summary>
	private int GetInnerLength13(int payloadLength, int padding)
	{
		return Math.Max(payloadLength + 1 + padding, MinInnerLength13);
	}

	//= 7925-B-1 8442-5-2 9146-3-3 9146-5-1 9325-7.2.1-1
	private int Seal12(ContentType type, ulong sequence, ReadOnlySpan<byte> payload, ReadOnlySpan<byte> connectionId, Span<byte> destination)
	{
		ulong recordNumber = Epoch << 48 | sequence;
		if (connectionId.Length is not 0)
		{
			return Seal12WithConnectionId(type, recordNumber, payload, connectionId, destination);
		}

		int length = ExplicitNonceLength + payload.Length + TagSize;
		WriteDtls12Header(destination, type, ProtocolVersion.Dtls12, recordNumber, length);
		Encrypt12(type, ProtocolVersion.Dtls12, recordNumber, payload, destination.Slice(Dtls12HeaderSize, length));
		return Dtls12HeaderSize + length;
	}

	/// <summary>Writes a (D)TLS 1.2 GenericAEADCipher fragment: the explicit nonce, if any, then the ciphertext and tag (RFC 5246, Section 6.2.3.3).</summary>
	private void Encrypt12(ContentType type, ushort version, ulong recordNumber, ReadOnlySpan<byte> payload, Span<byte> fragment)
	{
		Span<byte> nonce = stackalloc byte[RecordCipher.NonceSize];
		BuildNonce12(recordNumber, nonce);
		if (ExplicitNonceLength is not 0)
		{
			BinaryPrimitives.WriteUInt64BigEndian(fragment, recordNumber);
		}

		Span<byte> associatedData = stackalloc byte[AssociatedDataSize12];
		BuildAssociatedData12(recordNumber, type, version, payload.Length, associatedData);
		_cipher.Encrypt(nonce, payload, fragment.Slice(ExplicitNonceLength, payload.Length), fragment.Slice(ExplicitNonceLength + payload.Length), associatedData);
	}

	/// <summary>Writes a tls12_cid record: the payload and its type are encrypted as DTLSInnerPlaintext (RFC 9146, Sections 4 and 5.3).</summary>
	//= 5246-6-1 7925-B-1 9146-3-2 9146-3-4 9325-7.2.1-1
	private int Seal12WithConnectionId(ContentType type, ulong recordNumber, ReadOnlySpan<byte> payload, ReadOnlySpan<byte> connectionId, Span<byte> destination)
	{
		int cid = connectionId.Length;
		int headerLength = Dtls12HeaderSize + cid;
		int innerLength = payload.Length + 1;
		int length = ExplicitNonceLength + innerLength + TagSize;
		destination[0] = (byte)ContentType.Tls12Cid;
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(1), ProtocolVersion.Dtls12);
		BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(3), recordNumber);
		connectionId.CopyTo(destination.Slice(11));
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(11 + cid), (ushort)length);
		Span<byte> fragment = destination.Slice(headerLength, length);
		if (ExplicitNonceLength is not 0)
		{
			BinaryPrimitives.WriteUInt64BigEndian(fragment, recordNumber);
		}

		Span<byte> inner = fragment.Slice(ExplicitNonceLength, innerLength);
		payload.CopyTo(inner);
		inner[payload.Length] = (byte)type;
		Span<byte> nonce = stackalloc byte[RecordCipher.NonceSize];
		BuildNonce12(recordNumber, nonce);
		Span<byte> associatedData = stackalloc byte[ConnectionIdAssociatedDataSize + cid];
		BuildConnectionIdAssociatedData(ProtocolVersion.Dtls12, recordNumber, connectionId, innerLength, associatedData);
		_cipher.Encrypt(nonce, inner, inner, fragment.Slice(ExplicitNonceLength + innerLength), associatedData);
		return headerLength + length;
	}

	//= 9147-4-6 9147-4-8 9147-4-C2 9147-4-C3 9147-4-C4 9147-4.2.3-2 9846-5.2-1 9846-5.4-1 9846-5.4-2 9846-5.4-7
	private int Seal13(ContentType type, ulong sequence, ReadOnlySpan<byte> payload, int padding, ReadOnlySpan<byte> connectionId, Span<byte> destination)
	{
		int cid = connectionId.Length;
		int headerLength = Dtls13HeaderSize + cid;
		int innerLength = GetInnerLength13(payload.Length, padding);
		int length = innerLength + TagSize;
		Span<byte> header = destination.Slice(0, headerLength);
		// 001 C S=1 L=1, then the low epoch bits.
		header[0] = (byte)((cid is 0 ? 0x2C : 0x3C) | (int)(Epoch & 3));
		connectionId.CopyTo(header.Slice(1));
		BinaryPrimitives.WriteUInt16BigEndian(header.Slice(1 + cid), (ushort)sequence);
		BinaryPrimitives.WriteUInt16BigEndian(header.Slice(3 + cid), (ushort)length);
		Span<byte> body = destination.Slice(headerLength, length);
		Encrypt13(type, sequence, payload, innerLength, header, body);
		ApplyRecordNumberMask(body, header.Slice(1 + cid, 2));
		return headerLength + length;
	}

	/// <summary>Writes a TLSCiphertext under the implicit sequence number (RFC 9846, Sections 5.2 and 5.3).</summary>
	//= 8998-3.5.1-1 8998-3.5.1-2 8998-3.5.2-1 9846-5.4-2
	private int SealStream(ContentType type, ulong sequence, ReadOnlySpan<byte> payload, int padding, Span<byte> destination)
	{
		int innerLength = payload.Length + 1 + padding;
		int length = innerLength + TagSize;
		Span<byte> header = destination.Slice(0, TlsHeaderSize);
		WriteTlsHeader(header, ContentType.ApplicationData, length);
		Encrypt13(type, sequence, payload, innerLength, header, destination.Slice(TlsHeaderSize, length));
		return TlsHeaderSize + length;
	}

	/// <summary>Encrypts the (D)TLSInnerPlaintext, <paramref name="innerLength" /> bytes of payload, type and zeros, into <paramref name="body" />, then the tag.</summary>
	private void Encrypt13(ContentType type, ulong sequence, ReadOnlySpan<byte> payload, int innerLength, ReadOnlySpan<byte> header, Span<byte> body)
	{
		Span<byte> inner = body.Slice(0, innerLength);
		payload.CopyTo(inner);
		inner[payload.Length] = (byte)type;
		inner.Slice(payload.Length + 1).Clear();
		Span<byte> nonce = stackalloc byte[RecordCipher.NonceSize];
		BuildXorNonce(sequence, nonce);
		_cipher.Encrypt(nonce, inner, inner, body.Slice(innerLength), header);
	}

	/// <summary>Writes a TLS 1.2 GenericAEADCipher, whose explicit nonce, where the suite has one, is the sequence number (RFC 5246, Section 6.2.3.3; RFC 5288, Section 3).</summary>
	//= 9325-7.2.1-1
	private int SealStream12(ContentType type, ulong sequence, ReadOnlySpan<byte> payload, Span<byte> destination)
	{
		int length = ExplicitNonceLength + payload.Length + TagSize;
		WriteTlsHeader(destination, type, length);
		Encrypt12(type, ProtocolVersion.Tls12, sequence, payload, destination.Slice(TlsHeaderSize, length));
		return TlsHeaderSize + length;
	}

	/// <summary>Deprotects a TLS 1.2 record under the next implicit sequence number.</summary>
	/// <remarks>The additional data takes the version as received (RFC 5246, Section 6.2.3.3), so a record whose version was altered fails to open.</remarks>
	/// <exception cref="KeyUsageLimitException">The sequence number would wrap.</exception>
	//= 5246-6.2.3.3-4 5487-2-2 9846-E-2
	public bool TryOpenStream12(ContentType type, ushort version, ReadOnlySpan<byte> fragment, Span<byte> plaintext, out int written)
	{
		return TryOpen12(type, version, NextSequence, fragment, plaintext, out written);
	}

	/// <summary>Deprotects a TLSCiphertext under the next implicit sequence number; <paramref name="header" /> is its record header, the additional data.</summary>
	/// <remarks>The usage limit binds the sender (RFC 9846, Section 5.5), so the receiver stops only where the 64-bit sequence number would wrap.</remarks>
	/// <exception cref="KeyUsageLimitException">The sequence number would wrap.</exception>
	//= 9846-5.5-3 9846-E-2
	public bool TryOpenStream(ReadOnlySpan<byte> header, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, out ContentType type, out int written)
	{
		return TryOpen13(NextSequence, header, ciphertext, plaintext, out type, out written);
	}

	/// <summary>Writes a TLS record header; legacy_record_version is 1.2 unless given (RFC 9846, Section 5.1).</summary>
	//= 9846-5.1-15 9846-E-4
	public static void WriteTlsHeader(Span<byte> destination, ContentType type, int length, ushort version = ProtocolVersion.Tls12)
	{
		destination[0] = (byte)type;
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(1), version);
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(3), (ushort)length);
	}

	//= 9146-3-7 9147-4.5.3-3
	public bool TryOpen12WithConnectionId(ushort version, ulong recordNumber, ReadOnlySpan<byte> connectionId, ReadOnlySpan<byte> fragment, Span<byte> plaintext, out ContentType type, out int written)
	{
		type = default;
		written = 0;
		int innerLength = fragment.Length - ExplicitNonceLength - TagSize;
		if (innerLength < 1 || plaintext.Length < innerLength)
		{
			return false;
		}

		Span<byte> nonce = stackalloc byte[RecordCipher.NonceSize];
		BuildReceivedNonce12(recordNumber, fragment, nonce);
		Span<byte> associatedData = stackalloc byte[ConnectionIdAssociatedDataSize + connectionId.Length];
		BuildConnectionIdAssociatedData(version, recordNumber, connectionId, innerLength, associatedData);
		Span<byte> inner = plaintext.Slice(0, innerLength);
		if (!_cipher.TryDecrypt(nonce, fragment.Slice(ExplicitNonceLength, innerLength), fragment.Slice(ExplicitNonceLength + innerLength), inner, associatedData))
		{
			CountFailure();
			return false;
		}

		written = ReadInnerContentType(inner, out type);
		return true;
	}

	/// <summary>seq_num_placeholder, tls12_cid, cid_length, tls12_cid, version, epoch, sequence number, cid and the inner plaintext length.</summary>
	private static void BuildConnectionIdAssociatedData(ushort version, ulong recordNumber, ReadOnlySpan<byte> connectionId, int innerLength, Span<byte> associatedData)
	{
		associatedData.Slice(0, 8).Fill(0xff);
		associatedData[8] = (byte)ContentType.Tls12Cid;
		associatedData[9] = (byte)connectionId.Length;
		associatedData[10] = (byte)ContentType.Tls12Cid;
		BinaryPrimitives.WriteUInt16BigEndian(associatedData.Slice(11), version);
		BinaryPrimitives.WriteUInt64BigEndian(associatedData.Slice(13), recordNumber);
		connectionId.CopyTo(associatedData.Slice(21));
		BinaryPrimitives.WriteUInt16BigEndian(associatedData.Slice(21 + connectionId.Length), (ushort)innerLength);
	}

	/// <summary>Deprotects a DTLS 1.2 record fragment, or a TLS 1.2 one whose record number is the implicit sequence number.</summary>
	//= 9146-3-8
	public bool TryOpen12(ContentType type, ushort version, ulong recordNumber, ReadOnlySpan<byte> fragment, Span<byte> plaintext, out int written)
	{
		written = 0;
		int length = fragment.Length - ExplicitNonceLength - TagSize;
		if (length < 0 || plaintext.Length < length)
		{
			return false;
		}

		ThrowIfImplicitSequenceWraps(recordNumber);
		Span<byte> nonce = stackalloc byte[RecordCipher.NonceSize];
		BuildReceivedNonce12(recordNumber, fragment, nonce);
		Span<byte> associatedData = stackalloc byte[AssociatedDataSize12];
		BuildAssociatedData12(recordNumber, type, version, length, associatedData);
		if (!_cipher.TryDecrypt(nonce, fragment.Slice(ExplicitNonceLength, length), fragment.Slice(ExplicitNonceLength + length), plaintext.Slice(0, length), associatedData))
		{
			CountFailure();
			return false;
		}

		AdvanceImplicitSequence();
		written = length;
		return true;
	}

	public void UnmaskSequence(ReadOnlySpan<byte> ciphertext, Span<byte> sequenceBits)
	{
		ApplyRecordNumberMask(ciphertext, sequenceBits);
	}

	/// <summary>Deprotects a DTLS 1.3 record whose <paramref name="header" /> holds the unmasked sequence bits, or a TLS 1.3 record.</summary>
	//= 9147-4.5.3-3 9846-5.4-5
	public bool TryOpen13(ulong sequence, ReadOnlySpan<byte> header, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, out ContentType type, out int written)
	{
		type = default;
		written = 0;
		int innerLength = ciphertext.Length - TagSize;
		if (innerLength < 1 || plaintext.Length < innerLength)
		{
			return false;
		}

		ThrowIfImplicitSequenceWraps(sequence);
		Span<byte> nonce = stackalloc byte[RecordCipher.NonceSize];
		BuildXorNonce(sequence, nonce);
		Span<byte> inner = plaintext.Slice(0, innerLength);
		if (!_cipher.TryDecrypt(nonce, ciphertext.Slice(0, innerLength), ciphertext.Slice(innerLength), inner, header))
		{
			CountFailure();
			return false;
		}

		AdvanceImplicitSequence();
		written = ReadInnerContentType(inner, out type);
		return true;
	}

	/// <summary>TLS: refuses to open a record under the last implicit sequence number, after which the number would wrap (RFC 9846, Section 5.3).</summary>
	private void ThrowIfImplicitSequenceWraps(ulong sequence)
	{
		if (IsStream && sequence is ulong.MaxValue)
		{
			throw new KeyUsageLimitException();
		}
	}

	/// <summary>TLS read keys count the records that open; a DTLS record carries its own number.</summary>
	private void AdvanceImplicitSequence()
	{
		if (IsStream)
		{
			++NextSequence;
		}
	}

	/// <summary>Strips the zero padding of (D)TLSInnerPlaintext and returns the content length; the last non-zero byte is the content type.</summary>
	//= 9846-5.4-5 9846-5.4-6
	private static int ReadInnerContentType(ReadOnlySpan<byte> inner, out ContentType type)
	{
		int index = inner.LastIndexOfAnyExcept((byte)0);
		if (index < 0)
		{
			throw AlertException.Unexpected("Record has no content type.");
		}

		type = (ContentType)inner[index];
		return index;
	}

	private void ApplyRecordNumberMask(ReadOnlySpan<byte> ciphertext, Span<byte> sequenceBits)
	{
		if (_mask is null)
		{
			throw new InvalidOperationException("Record number encryption applies to DTLS 1.3 only.");
		}

		Span<byte> mask = stackalloc byte[2];
		_mask.Compute(ciphertext.Slice(0, RecordNumberMask.SampleSize), mask.Slice(0, sequenceBits.Length));
		for (int i = 0; i < sequenceBits.Length; ++i)
		{
			sequenceBits[i] ^= mask[i];
		}
	}

	/// <summary>Whether half the allowed authentication failures happened, when DTLS 1.3 asks the peer for new keys (RFC 9147, Section 4.5.3).</summary>
	//= 9147-4.5.3-5
	public bool NeedsPeerKeyUpdate => _failures >= FailureLimit / 2;

	public bool IsForgeryLimitReached => _failures >= FailureLimit;

	//= 9147-4.5.3-3
	private void CountFailure()
	{
		++_failures;
	}

	//= 5246-6.2.3.3-1 8442-5-2
	private void BuildNonce12(ulong recordNumber, Span<byte> nonce)
	{
		if (ExplicitNonceLength is 0)
		{
			BuildXorNonce(recordNumber, nonce);
			return;
		}

		_iv.CopyTo(nonce);
		BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(_iv.Length), recordNumber);
	}

	private void BuildReceivedNonce12(ulong recordNumber, ReadOnlySpan<byte> fragment, Span<byte> nonce)
	{
		if (ExplicitNonceLength is 0)
		{
			BuildXorNonce(recordNumber, nonce);
			return;
		}

		_iv.CopyTo(nonce);
		fragment.Slice(0, ExplicitNonceLength).CopyTo(nonce.Slice(_iv.Length));
	}

	/// <summary>Builds the nonce as the IV XOR the left-padded record number (RFC 9846, Section 5.3; RFC 7905, Section 2).
	/// In DTLS 1.3 the record number is the sequence number alone.</summary>
	//= 8998-3.5.1-3 8998-3.5.1-4 8998-3.5.1-5 8998-3.5.2-2 9147-4-C4
	private void BuildXorNonce(ulong recordNumber, Span<byte> nonce)
	{
		_iv.AsSpan(0, 4).CopyTo(nonce);
		BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(4), BinaryPrimitives.ReadUInt64BigEndian(_iv.AsSpan(4)) ^ recordNumber);
	}

	/// <summary>(D)TLS 1.2 AEAD additional data: record number, type, version and plaintext length (RFC 5246, Section 6.2.3.3; RFC 6347, Section 4.1.2.1).</summary>
	//= 9146-5-1 9846-E-2
	private static void BuildAssociatedData12(ulong recordNumber, ContentType type, ushort version, int length, Span<byte> associatedData)
	{
		BinaryPrimitives.WriteUInt64BigEndian(associatedData, recordNumber);
		associatedData[8] = (byte)type;
		BinaryPrimitives.WriteUInt16BigEndian(associatedData.Slice(9), version);
		BinaryPrimitives.WriteUInt16BigEndian(associatedData.Slice(11), (ushort)length);
	}

	//= 9846-5.1-15 9846-E-4
	public static void WriteDtls12Header(Span<byte> destination, ContentType type, ushort version, ulong recordNumber, int length)
	{
		destination[0] = (byte)type;
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(1), version);
		BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(3), recordNumber);
		BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(11), (ushort)length);
	}

	public void Dispose()
	{
		_cipher.Dispose();
		_mask?.Dispose();
		CryptographicOperations.ZeroMemory(_iv);
	}
}
