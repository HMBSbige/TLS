using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Records;

/// <summary>
/// The read side of the TLS record layer: frames records, switches read keys at message boundaries, as records carry no epoch, and reassembles handshake messages across records.
/// </summary>
internal sealed class StreamRecords : IDisposable
{
	/// <summary>Maximum TLSPlaintext fragment length in bytes (RFC 9846, Section 5.1).</summary>
	public const int MaxPlaintextLength = 1 << 14;

	/// <summary>Maximum TLS 1.3 ciphertext fragment length, including expansion (RFC 9846, Section 5.2).</summary>
	public const int MaxCiphertextLength = MaxPlaintextLength + 256;

	/// <summary>Maximum TLS 1.2 ciphertext fragment length, also used before version negotiation (RFC 5246, Section 6.2.3).</summary>
	public const int MaxCiphertextLength12 = MaxPlaintextLength + 2048;

	/// <summary>early_data (RFC 9846, Section 4.3.10): never negotiated, but a server skips the data.</summary>
	public const ExtensionType EarlyDataExtension = (ExtensionType)42;

	/// <summary>The most early data a server skips; it advertises no max_early_data_size.</summary>
	private const int MaxSkippedEarlyData = 1 << 14;

	/// <summary>The early data bytes still skippable, or -1 when not skipping.</summary>
	private int _earlyDataToSkip = -1;

	/// <summary>Handshake bytes not yet taken as messages.
	/// After the handshake the buffer goes back to <see cref="ArrayPool{T}.Shared" />, cleared, whenever no message is partial.</summary>
	private readonly PooledBuffer _handshake = new();

	private ushort _nextMessageSequence;
	private RecordProtection? _read;

	/// <summary>Read keys deferred until the handshake completes (TLS 1.3) or until the peer's ChangeCipherSpec (TLS 1.2; RFC 5246, Section 7.1).</summary>
	private RecordProtection? _deferred;

	/// <summary>The epoch of the read keys: 0 before any, 1 for TLS 1.2 keys, and in TLS 1.3 2 for the handshake keys and 3 and up for the application keys.</summary>
	public ulong ReadEpoch => _read?.Epoch ?? 0;

	public ulong ReadSequence => _read?.NextSequence ?? 0;

	/// <summary>Server, TLS 1.3: whether an unprotected alert is still accepted under the client's handshake keys (<see cref="AcceptPlaintextAlerts" />).</summary>
	private bool _plaintextAlerts;

	/// <summary>TLS 1.2: the first byte of an alert split across records (RFC 5246, Section 6.2.1), or -1.</summary>
	private int _alertFragment = -1;

	/// <summary>
	/// The longest TLSInnerPlaintext, padding included, of a TLS 1.3 record that opened.
	/// Records that open before the limit is settled, such as a server's flight up to and including its EncryptedExtensions, are checked against it later (EngineCore.RecordSizeLimits).
	/// </summary>
	public int LongestProtectedPlaintext { get; private set; }

	/// <summary>Whether part of a handshake message has arrived; nothing may interrupt it in TLS 1.3 (RFC 9846, Section 5.1), nor a ChangeCipherSpec in 1.2.</summary>
	//= 9846-5.1-4
	public bool HasPartialHandshake => !_handshake.IsEmpty;

	/// <summary>Tests: the handshake buffer's size, 0 when none is held.</summary>
	public int HandshakeBufferCapacity => _handshake.Capacity;

	/// <summary>TLS 1.2: whether an alert's second byte is still to come; no ChangeCipherSpec may interrupt it.</summary>
	public bool HasPartialAlert => _alertFragment >= 0;

	public bool AwaitsChangeCipherSpec => _deferred is { Protocol: Versions.V12 };

	/// <summary>
	/// Server, at the first ClientHello: skips the early data sent with it (RFC 9846, Section 4.3.10), up to <see cref="MaxSkippedEarlyData" /> bytes.
	/// Before keys, after a HelloRetryRequest, application_data records are skipped until the second ClientHello begins; under the handshake keys, records that fail to open are skipped until one opens.
	/// </summary>
	/// <remarks>Handshake bytes left after the ClientHello begin the next message, so nothing is skipped after them (Section 5.1).</remarks>
	//= 9846-4.3.10-6 9846-5.1-4
	public void SkipEarlyData()
	{
		_earlyDataToSkip = HasPartialHandshake ? -1 : MaxSkippedEarlyData;
	}

	/// <summary>
	/// Server, TLS 1.3, with the client's handshake keys just installed: accepts unprotected alerts until a record opens under the keys, as a client that gives up before it has those keys sends its alert in the clear (RFC 9846, Appendix A.1).
	/// </summary>
	/// <remarks>
	/// Such an alert is unauthenticated, but an on-path attacker can end the handshake anyway; it only chooses the alert.
	/// The alert must be two bytes and arrive at a handshake message boundary (RFC 9846, Section 5.1).
	/// </remarks>
	//= 9846-5-6 9846-5.2-3 9846-A.1-1
	public void AcceptPlaintextAlerts()
	{
		_plaintextAlerts = _read is { Protocol: Versions.V13 };
	}

	/// <summary>The length of the record at the start of <paramref name="source" />, or 0 when it has not arrived whole.</summary>
	/// <exception cref="AlertException">The record type is unsupported or the declared ciphertext length exceeds the protocol limit (RFC 9846, Section 5 and RFC 5246, Section 6.2.3).</exception>
	//= 5246-6-2 5246-E.1-5 8996-4-6 8996-5-6 9325-3.1.1-1 9846-5-6 9846-5.1-17 9846-E-1 9846-E.2-4 9846-E.5-6 9846-E.5-7 9846-E.5-11
	public int GetRecordLength(ReadOnlySpan<byte> source)
	{
		if (source.IsEmpty)
		{
			return 0;
		}

		// RFC 9846, Section 5: checking the type before the record is whole stops a peer speaking another protocol, such as HTTP, at once.
		if (source[0] is not ((byte)ContentType.ChangeCipherSpec or (byte)ContentType.Alert or (byte)ContentType.Handshake or (byte)ContentType.ApplicationData))
		{
			throw AlertException.Unexpected($"Unexpected record type {source[0]}.");
		}

		if (source.Length < RecordProtection.TlsHeaderSize)
		{
			return 0;
		}

		int length = BinaryPrimitives.ReadUInt16BigEndian(source.Slice(3));
		if (length > (_read is { Protocol: Versions.V13 } ? MaxCiphertextLength : MaxCiphertextLength12))
		{
			throw AlertException.RecordOverflow("Record too long.");
		}

		return source.Length < RecordProtection.TlsHeaderSize + length ? 0 : RecordProtection.TlsHeaderSize + length;
	}

	public int GetMaxPlaintextLength(int recordLength)
	{
		int opened = GetOpenedLength(recordLength);
		return _read is { Protocol: Versions.V13 } ? Math.Max(0, opened - 1) : opened;
	}

	/// <summary>
	/// The bytes <see cref="Open" /> writes for a record of <paramref name="recordLength" /> bytes: in 1.2 its content, in 1.3 its TLSInnerPlaintext with type and padding (RFC 9846, Section 5.2).
	/// </summary>
	public int GetOpenedLength(int recordLength)
	{
		int fragment = recordLength - RecordProtection.TlsHeaderSize;
		return _read is null ? fragment : Math.Max(0, fragment - _read.TagSize - (_read.Protocol is Versions.V12 ? _read.ExplicitNonceLength : 0));
	}

	public bool MayCarryApplicationData(ReadOnlySpan<byte> record)
	{
		return _read is not null && record[0] is (byte)ContentType.ApplicationData;
	}

	/// <summary>Opens a whole record into <paramref name="plaintext" /> and returns the content type and length it carries.</summary>
	/// <remarks>
	/// A dummy ChangeCipherSpec, and an alert that <see cref="AcceptPlaintextAlerts" /> allows, come back unprotected for the caller to judge.
	/// Any other unprotected record under keys, and any record that fails to open, ends the connection (RFC 9846, Sections 5 and 5.2), except early data being skipped (<see cref="SkipEarlyData" />), which writes nothing.
	/// A record longer than <paramref name="limit" /> allows gets record_overflow before decryption, except while early data is skipped, when the first record that opens is checked after (RFC 8449, Section 4; RFC 6066, Section 4).
	/// </remarks>
	//= 5246-6-2 5246-6.2.1-2 6066-4-8 8449-4-6 9325-4.4-2 9846-4.7.3-8 9846-5-1 9846-5-6 9846-5.1-19 9846-5.2-3 9846-5.4-7
	public ContentType Open(ReadOnlySpan<byte> record, Span<byte> plaintext, RecordSizeLimit limit, out int written)
	{
		ContentType type = (ContentType)record[0];
		ReadOnlySpan<byte> fragment = record.Slice(RecordProtection.TlsHeaderSize);
		if (_read is { Protocol: Versions.V12 } keys12)
		{
			_earlyDataToSkip = -1;
			if (fragment.Length - keys12.ExplicitNonceLength - keys12.TagSize > limit.GetMaxProtectedPlaintextLength())
			{
				throw AlertException.RecordOverflow("Record longer than the negotiated limit.");
			}

			return Open12(keys12, type, BinaryPrimitives.ReadUInt16BigEndian(record.Slice(1)), fragment, plaintext, out written);
		}

		if (_read is null && type is ContentType.ApplicationData && _earlyDataToSkip >= 0)
		{
			return Skip(fragment, out written);
		}

		if (_read is null || type is ContentType.ChangeCipherSpec || (type is ContentType.Alert && _plaintextAlerts))
		{
			if (type is not (ContentType.Handshake or ContentType.Alert or ContentType.ChangeCipherSpec))
			{
				throw AlertException.Unexpected($"Unexpected unprotected record of type {type}.");
			}

			// A max_fragment_length bounds unprotected records too, a record_size_limit only protected ones (RFC 6066, Section 4; RFC 8449, Section 4).
			if (fragment.Length > MaxPlaintextLength || (limit.IsFragmentLength && fragment.Length > limit.Value))
			{
				throw AlertException.RecordOverflow("Record too long.");
			}

			if (_read is null && type is ContentType.Handshake)
			{
				// After a HelloRetryRequest this record begins the second ClientHello and ends the early data: no other record may come between the ClientHello's records (RFC 9846, Section 5.1).
				_earlyDataToSkip = -1;
			}

			fragment.CopyTo(plaintext);
			written = fragment.Length;
			return type;
		}

		if (type is not ContentType.ApplicationData)
		{
			throw AlertException.Unexpected($"Unexpected unprotected record of type {type} under protection.");
		}

		// TLSInnerPlaintext, its type and padding included, is at most 2^14 + 1 bytes and at most the negotiated limit (RFC 9846, Section 5.4; RFC 8449, Section 4).
		bool overflows = fragment.Length - _read.TagSize > Math.Min(MaxPlaintextLength + 1, limit.GetMaxProtectedPlaintextLength());
		if (overflows && _earlyDataToSkip < 0)
		{
			throw AlertException.RecordOverflow("Record plaintext too long.");
		}

		if (!_read.TryOpenStream(record.Slice(0, RecordProtection.TlsHeaderSize), fragment, plaintext, out ContentType inner, out written))
		{
			return _earlyDataToSkip >= 0 ? Skip(fragment, out written) : throw new AlertException(TlsAlertDescription.BadRecordMac, "A record failed to decrypt.");
		}

		// The client protects what it sends from now on, so an alert in the clear is a forgery or a fault.
		_plaintextAlerts = false;
		// EncryptedExtensions can establish the limit after earlier records have opened.
		LongestProtectedPlaintext = Math.Max(LongestProtectedPlaintext, fragment.Length - _read.TagSize);

		if (_earlyDataToSkip >= 0)
		{
			// The first record that opens ends the early data, and is held to the bounds that the skipped ones were not.
			_earlyDataToSkip = -1;
			if (overflows)
			{
				throw AlertException.RecordOverflow("Record plaintext too long.");
			}
		}

		return inner;
	}

	//= 9846-4.3.10-6 9846-5.2-2 9846-5.2-5
	private ContentType Skip(ReadOnlySpan<byte> fragment, out int written)
	{
		// Before the keys, the records are held to the bound of TLS 1.2 (GetRecordLength); early data is TLS 1.3, whose bound is lower.
		if (fragment.Length > MaxCiphertextLength)
		{
			throw AlertException.RecordOverflow("Record too long.");
		}

		written = 0;
		_earlyDataToSkip -= fragment.Length;
		return _earlyDataToSkip >= 0 ? default : throw AlertException.Unexpected("Too much early data skipped.");
	}

	/// <summary>Opens a TLS 1.2 record, whose header gives its type and version, both of which it authenticates (RFC 5246, Section 6.2.3.3).</summary>
	//= 5246-6-2 5246-6.2.1-2 5246-6.2.3.3-4 5487-2-2 9325-4.4-2
	private static ContentType Open12(RecordProtection keys, ContentType type, ushort version, ReadOnlySpan<byte> fragment, Span<byte> plaintext, out int written)
	{
		if (type is not (ContentType.Handshake or ContentType.Alert or ContentType.ApplicationData or ContentType.ChangeCipherSpec))
		{
			throw AlertException.Unexpected($"Unexpected record of type {type}.");
		}

		if (!keys.TryOpenStream12(type, version, fragment, plaintext, out written))
		{
			throw new AlertException(TlsAlertDescription.BadRecordMac, "A record failed to decrypt.");
		}

		if (written > MaxPlaintextLength)
		{
			throw AlertException.RecordOverflow("Record plaintext too long.");
		}

		return type;
	}

	public void AddHandshake(ReadOnlySpan<byte> data)
	{
		_handshake.Add(data);
	}

	/// <summary>Releases the handshake buffer whenever it empties, starting immediately.</summary>
	public void CompleteHandshake()
	{
		_handshake.ReleaseWhenEmpty();
	}

	/// <summary>TLS 1.2: keeps the first byte of an alert, which a record ends with, until the record that carries its second byte.</summary>
	//= 5246-6.2.1-1
	public void KeepAlertFragment(byte level)
	{
		_alertFragment = level;
	}

	//= 5246-6.2.1-1
	public bool TryTakeAlertFragment(out byte level)
	{
		if (_alertFragment < 0)
		{
			level = 0;
			return false;
		}

		level = (byte)_alertFragment;
		_alertFragment = -1;
		return true;
	}

	/// <summary>Takes the next handshake message whose bytes have all arrived, under the epoch of the current read keys.</summary>
	/// <exception cref="AlertException">The next message is longer than <paramref name="maxSize" />.</exception>
	//= 5246-6.2.1-1 9846-5.1-2
	public bool TryTakeMessage(int maxSize, [NotNullWhen(true)] out HandshakeMessage? message)
	{
		message = null;
		ReadOnlySpan<byte> pending = _handshake.Pending;
		if (pending.Length < 4)
		{
			return false;
		}

		int length = pending[1] << 16 | pending[2] << 8 | pending[3];
		if (length > maxSize)
		{
			// No RFC names an alert for a length that parses but exceeds the receiver's limit; DTLS reassembly answers the same.
			throw AlertException.IllegalParameter($"Handshake message of {length} bytes exceeds the configured limit.");
		}

		if (pending.Length < 4 + length)
		{
			return false;
		}

		message = new HandshakeMessage((HandshakeType)pending[0], _nextMessageSequence++, pending.Slice(4, length).ToArray(), ReadEpoch);
		_handshake.Consume(4 + length);
		return true;
	}

	/// <summary>Installs the next read keys, or defers them until the handshake completes or, for TLS 1.2, until the peer's ChangeCipherSpec.</summary>
	/// <remarks>
	/// Records carry no epoch, so keys change at the message that changes them, which must end its record (RFC 9846, Section 5.1).
	/// The keys are owned from this call on, and disposed of if a partly received message refuses them.
	/// </remarks>
	//= 9846-4.7.3-8 9846-5.1-5 9846-5.1-6 9846-5.1-7
	public void InstallRead(RecordProtection keys, bool untilHandshakeCompletes)
	{
		if (untilHandshakeCompletes || keys.Protocol is Versions.V12)
		{
			_deferred?.Dispose();
			_deferred = keys;
			return;
		}

		Switch(keys);
	}

	public void ActivateDeferredRead()
	{
		if (_deferred is { Protocol: Versions.V13 } keys)
		{
			_deferred = null;
			Switch(keys);
		}
	}

	public void ActivateAtChangeCipherSpec()
	{
		if (_deferred is not { Protocol: Versions.V12 } keys)
		{
			throw new InvalidOperationException("No keys wait for a ChangeCipherSpec.");
		}

		_deferred = null;
		Switch(keys);
	}

	//= 9846-5.1-5 9846-5.1-6 9846-5.1-7
	private void Switch(RecordProtection keys)
	{
		if (HasPartialHandshake)
		{
			// Nothing else owns the refused keys, so they are disposed of here (RFC 9846, Section 6).
			//= 9846-6-4
			keys.Dispose();
			throw AlertException.Unexpected("A handshake message spans a change of keys.");
		}

		_read?.Dispose();
		_read = keys;
		_plaintextAlerts = false;
	}

	public void Dispose()
	{
		_read?.Dispose();
		_read = null;
		_deferred?.Dispose();
		_deferred = null;
		_handshake.Release();
	}
}
