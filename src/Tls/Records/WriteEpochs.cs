using Tls.Protocol;

namespace Tls.Records;

/// <summary>
/// Manages write keys, unprotected DTLS record numbers, and deferred <see cref="KeyUpdateDue" /> notifications.
/// </summary>
/// <param name="stream">Whether the records are TLS ones, whose unprotected records have the TLS header and no sequence number.</param>
internal sealed class WriteEpochs(bool stream = false) : IDisposable
{
	private readonly Dictionary<ulong, RecordProtection> _keys = [];
	private ulong _plaintextSequence;

	/// <summary>The nesting depth of writes in progress (<see cref="BeginWrite" />).</summary>
	private int _writes;

	private bool _keyUpdateDue;

	/// <summary>
	/// Called when a write ends that sealed a non-alert record leaving <see cref="Application" /> at half its records or beyond, to start a KeyUpdate (RFC 9846, Section 5.5; RFC 9147, Section 4.5.3).
	/// </summary>
	/// <remarks>Waiting for the end of the write keeps the KeyUpdate from splitting a TLS handshake message or overtaking a datagram not yet queued.</remarks>
	public Action? KeyUpdateDue { get; set; }

	/// <summary>
	/// The keys of application data and post-handshake messages; a KeyUpdate replaces them once the peer acknowledges it in DTLS, and as soon as it goes out in TLS.
	/// </summary>
	public RecordProtection? Application { get; set; }

	/// <summary>1.2: whether our ChangeCipherSpec went out, after which records are protected.</summary>
	public bool ChangeCipherSpecSent { get; set; }

	/// <summary>Whether our close_notify went out (<see cref="Close" />); every later write throws (RFC 9846, Section 6.1).</summary>
	public bool IsClosed { get; private set; }

	/// <summary>The highest epoch used to seal a record, or zero before the first protected record.</summary>
	//= 9846-6.2-2
	public ulong HighestWritten { get; private set; }

	/// <summary>TLS: the legacy_record_version of unprotected records, 1.2 but for those of an initial ClientHello, which may say 1.0 (RFC 9846, Section 5.1).</summary>
	public ushort PlaintextVersion { get; set; } = ProtocolVersion.Tls12;

	/// <summary>The bound the peer negotiated for the records it receives; one handshake sets it for every epoch.</summary>
	public RecordSizeLimit Limit { get; set; }

	public RecordProtection this[ulong epoch] => _keys[epoch];

	public IEnumerable<RecordProtection> All => _keys.Values;

	//= 9147-7-6
	public ulong Highest
	{
		get
		{
			ulong highest = 0;
			foreach (ulong epoch in _keys.Keys)
			{
				highest = Math.Max(highest, epoch);
			}

			return highest;
		}
	}

	public void Install(RecordProtection keys)
	{
		_keys[keys.Epoch] = keys;
	}

	/// <summary>Bytes a record of the epoch adds to its payload, at most.</summary>
	public int GetOverhead(ulong epoch)
	{
		return epoch is not 0 ? _keys[epoch].Overhead : stream ? RecordProtection.TlsHeaderSize : RecordProtection.Dtls12HeaderSize;
	}

	//= 8449-4-1
	public int GetMaxContentLength(ulong epoch)
	{
		return Limit.GetMaxContentLength(epoch is 0 ? null : _keys[epoch]);
	}

	/// <summary>Advances the next unprotected sequence number to at least <paramref name="sequence" /> to match a client's ClientHello (RFC 6347, Section 4.2.1).</summary>
	public void FollowPlaintextSequence(ulong sequence)
	{
		_plaintextSequence = Math.Max(_plaintextSequence, sequence);
	}

	/// <summary>Whether records of the epoch can carry padding: DTLS 1.3 protected ones, whose DTLSInnerPlaintext ends in zeros (RFC 9147, Section 4).</summary>
	public bool CanPad(ulong epoch)
	{
		return epoch is not 0 && _keys[epoch] is { Protocol: Versions.V13, IsStream: false };
	}

	/// <summary>Whether records of the epoch can carry padding in TLS: TLS 1.3 protected ones, whose TLSInnerPlaintext ends in zeros (RFC 9846, Section 5.4).</summary>
	public bool CanPadStream(ulong epoch)
	{
		return epoch is not 0 && _keys[epoch] is { Protocol: Versions.V13, IsStream: true };
	}

	/// <summary>The length of the record <see cref="Write" /> writes in an epoch that <see cref="CanPad" />.</summary>
	public int GetPaddedRecordLength(ulong epoch, int payloadLength, int padding)
	{
		return _keys[epoch].GetRecordLength13(payloadLength, padding);
	}

	/// <summary>Writes one record and returns its length; the destination must hold <see cref="GetOverhead" />, the payload and the padding.</summary>
	/// <remarks>
	/// <paramref name="padding" /> counts zeros after the content type; only in an epoch that <see cref="CanPad" /> or <see cref="CanPadStream" />.
	/// In DTLS, <paramref name="initialClientHello" /> selects DTLS 1.0 for the unprotected record header (RFC 9147, Section 4).
	/// </remarks>
	//= 5246-6.1-C1 5246-7.1-1 5246-E.1-6 5764-4.1-2 5764-4.1-3 6347-4.1-8 6347-4.2.1-13 7507-3-2 8996-5-3 9146-3-4 9147-4-1 9147-4-2 9147-4-C1
	//= 9147-4.2.1-5 9147-4.2.3-C4 9147-5.2-C3 9846-5.1-15 9846-5.1-16 9846-5.1-20 9846-5.1-21 9846-E-4 9846-E.5-10
	public int Write(ulong epoch, ContentType type, ReadOnlySpan<byte> payload, Span<byte> destination, out ulong sequence, int padding = 0, bool initialClientHello = false)
	{
		ThrowIfClosed();
		ChangeCipherSpecSent |= type is ContentType.ChangeCipherSpec;
		if (epoch is 0)
		{
			ArgumentOutOfRangeException.ThrowIfNotEqual(padding, 0);
			if (stream)
			{
				sequence = 0;
				RecordProtection.WriteTlsHeader(destination, type, payload.Length, PlaintextVersion);
				payload.CopyTo(destination.Slice(RecordProtection.TlsHeaderSize));
				return RecordProtection.TlsHeaderSize + payload.Length;
			}

			// A mirrored ClientHello sequence number can exhaust the 48-bit plaintext sequence space (RFC 9147, Section 4).
			if (_plaintextSequence > RecordProtection.MaxDtls12Sequence)
			{
				throw AlertException.InternalError("Plaintext record sequence numbers are exhausted.");
			}

			sequence = _plaintextSequence++;
			RecordProtection.WriteDtls12Header(destination, type, initialClientHello ? ProtocolVersion.Dtls10 : ProtocolVersion.Dtls12, sequence, payload.Length);
			payload.CopyTo(destination.Slice(RecordProtection.Dtls12HeaderSize));
			return RecordProtection.Dtls12HeaderSize + payload.Length;
		}

		RecordProtection keys = _keys[epoch];
		sequence = keys.NextSequence;
		int length = keys.Seal(type, payload, destination, padding);
		HighestWritten = Math.Max(HighestWritten, epoch);
		Sealed(keys, type);
		return length;
	}

	/// <summary>Seals a record under <see cref="Application" /> straight into the caller's buffer, as a write of its own.</summary>
	public int SealApplication(ContentType type, ReadOnlySpan<byte> payload, Span<byte> destination)
	{
		RecordProtection keys = Application ?? throw new InvalidOperationException("No application keys.");
		return SealApplication(type, payload, destination, keys.ConnectionId);
	}

	/// <summary>As <see cref="SealApplication(ContentType, ReadOnlySpan{byte}, Span{byte})" />, with <paramref name="connectionId" /> for this record alone.</summary>
	public int SealApplication(ContentType type, ReadOnlySpan<byte> payload, Span<byte> destination, ReadOnlySpan<byte> connectionId)
	{
		ThrowIfClosed();
		RecordProtection keys = Application ?? throw new InvalidOperationException("No application keys.");
		BeginWrite();
		int length = keys.Seal(type, payload, destination, connectionId);
		HighestWritten = Math.Max(HighestWritten, keys.Epoch);
		Sealed(keys, type);
		EndWrite();
		return length;
	}

	//= 9846-6.1-6
	public void Close()
	{
		IsClosed = true;
	}

	private void ThrowIfClosed()
	{
		if (IsClosed)
		{
			throw new InvalidOperationException("The write side is closed: nothing follows close_notify.");
		}
	}

	/// <summary>Begins a write, one record or several; <see cref="KeyUpdateDue" /> waits until the outermost write ends.</summary>
	/// <remarks>A write that throws never reaches <see cref="EndWrite" />, so no KeyUpdate starts while a half-written writer unwinds; the session fails and only its alert goes out.</remarks>
	public void BeginWrite()
	{
		++_writes;
	}

	public void EndWrite()
	{
		if (--_writes is not 0 || !_keyUpdateDue)
		{
			return;
		}

		_keyUpdateDue = false;
		KeyUpdateDue?.Invoke();
	}

	//= 9147-4.5.3-2 9325-4.4-1 9846-5.5-1
	private void Sealed(RecordProtection keys, ContentType type)
	{
		if (type is not ContentType.Alert && keys == Application && keys.NeedsKeyUpdate)
		{
			_keyUpdateDue = true;
		}
	}

	public void RemoveEarlierThan(ulong epoch)
	{
		foreach ((ulong earlier, RecordProtection keys) in _keys)
		{
			if (earlier < epoch)
			{
				_keys.Remove(earlier);
				keys.Dispose();
			}
		}
	}

	/// <summary>Disposes the keys of the epochs before the application epoch, except those that <paramref name="inUse" /> still needs.</summary>
	/// <remarks>Retransmissions keep the epoch of their first transmission (RFC 9147, Section 4.2.1), so keys stay while a flight needs them.</remarks>
	public void RemoveEarlierThanApplication(Func<ulong, bool> inUse)
	{
		if (Application is not { } current)
		{
			return;
		}

		foreach ((ulong epoch, RecordProtection keys) in _keys)
		{
			if (epoch < current.Epoch && !inUse(epoch))
			{
				_keys.Remove(epoch);
				keys.Dispose();
			}
		}
	}

	public void Dispose()
	{
		foreach (RecordProtection keys in _keys.Values)
		{
			keys.Dispose();
		}

		_keys.Clear();
		Application = null;
	}
}
