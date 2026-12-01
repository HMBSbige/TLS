using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Records;

/// <summary>
/// The write side of the TLS record layer over a stream: packs flights, alerts and post-handshake messages into as few records as hold them, with ECH padding and middlebox compatibility ChangeCipherSpecs, and queues the bytes for the caller to drain.
/// Application data bypasses it.
/// </summary>
/// <remarks>
/// <paramref name="pool" /> defaults to the shared array pool; tests pass their own to count allocations.
/// </remarks>
internal sealed class StreamRecordWriter(WriteEpochs epochs, bool isServer, ArrayPool<byte>? pool = null) : IDisposable
{
	/// <summary>The size the buffer starts at, which holds a typical flight.</summary>
	private const int InitialCapacity = 4096;

	/// <summary>The TLSInnerPlaintext step of padded records after Encrypted Client Hello, close to the DTLS datagram size (RFC 9849, Section 6.1.3).</summary>
	public const int PaddingBlock = 1024;

	private readonly ArrayPool<byte> _pool = pool ?? ArrayPool<byte>.Shared;

	/// <summary>
	/// The records waiting to go out.
	/// The buffer stays through the handshake; afterwards it goes back to the pool each time it drains, so an idle connection holds none.
	/// </summary>
	private readonly PooledBuffer _output = new(InitialCapacity, pool);

	private bool _initialFlightWritten;

	/// <summary>The bytes of <see cref="Queued" /> that went out or were dropped.</summary>
	private long _drained;

	/// <summary>
	/// The <see cref="Queued" /> position where the partly sent record ends, or <see cref="_drained" /> between records.
	/// A record whose first bytes went out always goes out whole, even through <see cref="Clear" />, as the peer could parse nothing after a cut record.
	/// </summary>
	private long _recordEnd;

	public bool HasPendingOutput => !_output.IsEmpty;

	public long PendingLength => Queued - _drained;

	/// <summary>Total bytes queued so far; marks where the last queued record ends, for <see cref="IsWaiting" />.</summary>
	public long Queued { get; private set; }

	/// <summary>Whether some of what was queued before <paramref name="end" />, a <see cref="Queued" /> value, has not gone out yet.</summary>
	public bool IsWaiting(long end)
	{
		return _drained < Math.Min(end, Queued);
	}

	/// <summary>Tests: the output buffer's size, 0 when none is held.</summary>
	public int BufferCapacity => _output.Capacity;

	/// <summary>Server: whether a dummy ChangeCipherSpec follows its first handshake message, unless it negotiates TLS 1.2 (RFC 9846, Appendix E.4).</summary>
	public bool ChangeCipherSpecAfterFirstMessage { get; set; }

	/// <summary>
	/// Client in middlebox compatibility mode: whether a dummy ChangeCipherSpec goes before its next flight or its first protected record, whichever comes first, unless it negotiates TLS 1.2 (RFC 9846, Appendix E.4).
	/// </summary>
	public bool ChangeCipherSpecBeforeNextFlight { get; set; }

	/// <summary>Writes <paramref name="flight" />: the handshake messages of each epoch in as few records as hold them, and its ChangeCipherSpec, if any.</summary>
	/// <remarks>
	/// The flight is one write of the record layer (<see cref="WriteEpochs.BeginWrite" />), so that what its end starts follows all of its records.
	/// <paramref name="tls12" /> tells whether the handshake negotiated TLS 1.2, which has no dummy ChangeCipherSpec.
	/// </remarks>
	//= 5246-6-1 5246-6.2.1-1 5246-E.1-6 8996-4-3 9846-5-5 9846-5.1-2 9846-5.1-5 9846-5.1-8 9846-5.1-15 9846-5.1-16 9846-5.1-20 9846-E-4 9846-E.4-1
	public void WriteFlight(OutgoingFlight flight, bool tls12)
	{
		epochs.BeginWrite();
		// RFC 9846, Section 5.1 recommends TLS 1.0 in the record header of the initial ClientHello.
		epochs.PlaintextVersion = isServer || _initialFlightWritten ? ProtocolVersion.Tls12 : ProtocolVersion.Tls10;
		_initialFlightWritten = true;
		if (ChangeCipherSpecBeforeNextFlight)
		{
			ChangeCipherSpecBeforeNextFlight = false;
			if (!tls12)
			{
				Write(ContentType.ChangeCipherSpec, [1], 0);
			}
		}

		int index = 0;
		while (index < flight.Messages.Count)
		{
			FlightMessage first = flight.Messages[index];
			ulong epoch = first.Epoch;
			if (first.ContentType is ContentType.ChangeCipherSpec)
			{
				// TLS 1.2: our records are protected from the next one on (RFC 5246, Section 7.1).
				Write(ContentType.ChangeCipherSpec, first.Body, epoch);
				++index;
				continue;
			}

			int end = index;
			int length = 0;
			while (end < flight.Messages.Count && flight.Messages[end] is { ContentType: ContentType.Handshake } message && message.Epoch == epoch)
			{
				length += 4 + message.Body.Length;
				++end;
			}

			if (end == index)
			{
				throw new InvalidOperationException($"A TLS flight carries no {first.ContentType} message.");
			}

			Write(new MessageBytes(flight.Messages, index), length, epoch, flight.Padded && epochs.CanPadStream(epoch) ? flight.PaddedLength : null);
			index = end;
			epochs.PlaintextVersion = ProtocolVersion.Tls12;
			if (epoch is 0 && ChangeCipherSpecAfterFirstMessage && !tls12)
			{
				ChangeCipherSpecAfterFirstMessage = false;
				Write(ContentType.ChangeCipherSpec, [1], 0);
			}
		}

		epochs.EndWrite();
	}

	/// <summary>Takes new write keys: a client in middlebox compatibility mode sends its pending dummy ChangeCipherSpec before the first record under TLS 1.3 keys, even an alert.</summary>
	/// <remarks>A client that a HelloRetryRequest answered sent it before its second ClientHello already.</remarks>
	//= 9846-E.4-1
	public void OnWriteKeys(RecordProtection keys)
	{
		if (ChangeCipherSpecBeforeNextFlight && keys.Protocol is Versions.V13)
		{
			ChangeCipherSpecBeforeNextFlight = false;
			Write(ContentType.ChangeCipherSpec, [1], 0);
		}
	}

	/// <summary>Splits content into records of the epoch that hold no more than the peer takes, and queues them, as one write of the record layer.</summary>
	//= 5246-6.2.1-1 5246-6.2.1-2 5246-6.2.1-3 9846-5.1-2 9846-5.1-3 9846-5.1-9 9846-5.1-18 9846-5.4-3 9846-5.4-7
	public void Write(ContentType type, ReadOnlySpan<byte> content, ulong epoch)
	{
		epochs.BeginWrite();
		int maxContent = epochs.GetMaxContentLength(epoch);
		while (!content.IsEmpty)
		{
			ReadOnlySpan<byte> chunk = content.Slice(0, Math.Min(content.Length, maxContent));
			Span<byte> record = _output.Reserve(epochs.GetOverhead(epoch) + chunk.Length);
			Advance(epochs.Write(epoch, type, chunk, record, out _));
			content = content.Slice(chunk.Length);
		}

		epochs.EndWrite();
	}

	/// <summary>
	/// As <see cref="Write(ContentType, ReadOnlySpan{byte}, ulong)" />, for the handshake messages of a flight, or padded (<see cref="WritePadded" />) when <paramref name="paddedLength" /> is given.
	/// A pooled scratch buffer holds one record at a time, bounding temporary storage for large certificate chains.
	/// </summary>
	//= 5246-6.2.1-1 5246-6.2.1-2 5246-6.2.1-3 9846-5.1-2 9846-5.1-3 9846-5.1-9 9846-5.1-18 9846-5.4-3 9846-5.4-7
	private void Write(MessageBytes messages, int length, ulong epoch, int? paddedLength)
	{
		int maxContent = epochs.GetMaxContentLength(epoch);
		int largest = Math.Min(length, maxContent);
		byte[] scratch = _pool.Rent(largest);
		try
		{
			if (paddedLength is { } minimumLength)
			{
				WritePadded(ref messages, length, epoch, minimumLength, scratch);
				return;
			}

			while (length > 0)
			{
				Span<byte> content = scratch.AsSpan(0, Math.Min(length, maxContent));
				messages.Read(content);
				Span<byte> record = _output.Reserve(epochs.GetOverhead(epoch) + content.Length);
				Advance(epochs.Write(epoch, ContentType.Handshake, content, record, out _));
				length -= content.Length;
			}
		}
		finally
		{
			// Cleared so the next renter reads nothing of the messages, which a protected epoch hides.
			CryptographicOperations.ZeroMemory(scratch.AsSpan(0, largest));
			_pool.Return(scratch);
		}
	}

	/// <summary>
	/// Spreads <paramref name="whole" /> handshake bytes evenly across nonempty TLS 1.3 records and rounds each inner plaintext up to a <see cref="PaddingBlock" /> boundary, capped at the record limit.
	/// It then adds padding toward <paramref name="minimumLength" /> wherever the records still have room.
	/// </summary>
	/// <remarks>Every record carries some content, as no handshake record may be empty, even with padding (RFC 9846, Section 5.4).</remarks>
	//= 9846-5.4-1 9849-10.11-1
	private void WritePadded(ref MessageBytes messages, int whole, ulong epoch, int minimumLength, Span<byte> scratch)
	{
		int maxContent = epochs.GetMaxContentLength(epoch);
		int overhead = epochs.GetOverhead(epoch);
		// The padding counts toward the record limit (RFC 8449, Section 4), as the content type does, so a record's content and padding take at most maxContent.
		int count = Math.Min(Math.Max(Ceiling(whole, maxContent), Ceiling(minimumLength, maxContent + overhead)), whole);
		Span<int> paddings = count <= 64 ? stackalloc int[count] : new int[count];
		int total = 0;
		for (int index = 0; index < count; ++index)
		{
			int length = Share(whole, count, index);
			int inner = Math.Min(Ceiling(length + 1, PaddingBlock) * PaddingBlock, maxContent + 1);
			paddings[index] = inner - 1 - length;
			total += length + paddings[index] + overhead;
		}

		for (int index = count - 1; index >= 0 && total < minimumLength; --index)
		{
			int more = Math.Min(minimumLength - total, maxContent - Share(whole, count, index) - paddings[index]);
			paddings[index] += more;
			total += more;
		}

		for (int index = 0; index < count; ++index)
		{
			Span<byte> content = scratch.Slice(0, Share(whole, count, index));
			messages.Read(content);
			Span<byte> record = _output.Reserve(overhead + content.Length + paddings[index]);
			Advance(epochs.Write(epoch, ContentType.Handshake, content, record, out _, paddings[index]));
		}

		static int Ceiling(int value, int step)
		{
			return (value + step - 1) / step;
		}

		static int Share(int length, int count, int index)
		{
			return length / count + (index < length % count ? 1 : 0);
		}
	}

	private void Advance(int length)
	{
		_output.Advance(length);
		Queued += length;
	}

	public int Drain(Span<byte> destination)
	{
		ReadOnlySpan<byte> pending = _output.Pending;
		int length = Math.Min(pending.Length, destination.Length);
		pending.Slice(0, length).CopyTo(destination);
		// Walk the headers of the records these bytes reach into; each header is still pending, as no byte of its record went out before.
		while (_recordEnd < _drained + length)
		{
			ReadOnlySpan<byte> header = pending.Slice((int)(_recordEnd - _drained), RecordProtection.TlsHeaderSize);
			_recordEnd += RecordProtection.TlsHeaderSize + BinaryPrimitives.ReadUInt16BigEndian(header.Slice(3));
		}

		_output.Consume(length);
		_drained += length;
		return length;
	}

	/// <summary>Releases the output buffer whenever it drains, starting immediately.</summary>
	public void CompleteHandshake()
	{
		_output.ReleaseWhenEmpty();
	}

	/// <summary>
	/// Drops what waits to go out, as after close_notify, and releases the buffer.
	/// The rest of a partly sent record stays and goes out whole, as the peer could parse nothing after a cut record.
	/// The buffer is then released once that rest drains, even during a handshake, where it would otherwise stay rented until disposal.
	/// </summary>
	public void Clear()
	{
		if (_recordEnd > _drained)
		{
			_output.Truncate((int)(_recordEnd - _drained));
			_output.ReleaseWhenEmpty();
			Queued = _recordEnd;
			return;
		}

		_output.Release();
		_drained = Queued;
		_recordEnd = Queued;
	}

	public void Dispose()
	{
		_output.Release();
	}

	/// <summary>Reads the handshake messages of a flight, each after its header, as one byte sequence without copying them all first.</summary>
	private struct MessageBytes(List<FlightMessage> messages, int index)
	{
		private const int HeaderLength = 4;

		private int _index = index;

		/// <summary>The offset into the message at <see cref="_index" />, its header included.</summary>
		private int _offset;

		public void Read(Span<byte> destination)
		{
			Span<byte> header = stackalloc byte[HeaderLength];
			while (!destination.IsEmpty)
			{
				FlightMessage message = messages[_index];
				int length;
				if (_offset < HeaderLength)
				{
					header[0] = (byte)message.Type;
					BufferWriter.WriteUInt24(header.Slice(1), (uint)message.Body.Length);
					length = Math.Min(HeaderLength - _offset, destination.Length);
					header.Slice(_offset, length).CopyTo(destination);
				}
				else
				{
					length = Math.Min(HeaderLength + message.Body.Length - _offset, destination.Length);
					message.Body.AsSpan(_offset - HeaderLength, length).CopyTo(destination);
				}

				destination = destination.Slice(length);
				_offset += length;
				if (_offset == HeaderLength + message.Body.Length)
				{
					++_index;
					_offset = 0;
				}
			}
		}
	}
}
