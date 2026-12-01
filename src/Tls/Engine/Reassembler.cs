using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>Reassembles handshake fragments into messages in message_seq order (RFC 9147, Sections 5.2 and 5.5).</summary>
/// <remarks>
/// <para>
/// Messages are stored in <see cref="ChunkSize" /> chunks, each allocated on its first byte with a bitmap of the bytes received, so memory follows the bytes received rather than the lengths that headers claim, except for each message's chunk tables.
/// Buffered memory is bounded (RFC 9147, Section 11) and counts chunks, bitmaps and tables, not bytes, because forged cleartext fragments can be one byte each and far apart.
/// The next expected message has its own <see cref="MemoryFor" /> allowance based on its length.
/// Later messages share one maximum-size message allowance.
/// </para>
/// <para>
/// Fragment comparison and copying touch only the chunks spanned by the fragment, and the received prefix advances monotonically.
/// The next expected message is never refused for room, so an honest peer always completes it.
/// A forger can fill the later-message budget with one byte per chunk (about 64 fragments at the 64 KiB default); those messages then arrive again in retransmissions once they come next.
/// 1 KiB chunks keep the bitmap at an eighth of the bytes and the array overhead under 5%.
/// </para>
/// </remarks>
internal sealed class Reassembler(int maxMessageSize)
{
	//= 6347-4.2.2-2 9147-7-2
	public const int DefaultWindow = 16;

	public const int ChunkSize = 1024;

	/// <summary>Approximate per-array overhead on a 64-bit runtime: header, type pointer and length.</summary>
	private const int ArrayOverhead = 24;

	private const int ReferenceSize = 8;

	private readonly Dictionary<int, Pending> _pending = [];

	/// <summary>The epoch of the peer's last processed KeyUpdate, 0 before any; no later message may arrive in it or earlier.</summary>
	private ulong _endedEpoch;

	/// <summary>The memory that the messages after the next expected one share.</summary>
	private readonly int _laterBudget = MemoryFor(maxMessageSize);

	/// <summary>The message_seq of the next expected message.</summary>
	/// <remarks>
	/// Reaches 65536 after 65535 is processed, because message_seq must not wrap (erratum 8048 to RFC 9147, Section 5.2).
	/// Every later fragment then counts as a retransmission, so a repeated 0 cannot pass for a new message.
	/// </remarks>
	public int NextSequence { get; private set; }

	/// <summary>The memory held by buffered messages, including complete messages awaiting processing, as <see cref="MemoryFor" /> counts it.</summary>
	public int BufferedBytes { get; private set; }

	/// <summary>How many messages, from the next expected one on, have their fragments buffered.</summary>
	//= 6347-4.2.2-2
	public int Window { get; set; } = DefaultWindow;

	/// <summary>Fragments of lower epochs only reveal retransmissions; they start or extend no message.</summary>
	public ulong MinimumEpoch { get; private set; }

	/// <summary>Whom the content of a handshake record is attributed to, which decides what an invalid fragment in it does.</summary>
	public enum Origin
	{
		/// <summary>A malformed or conflicting fragment ends the handshake.</summary>
		Peer,

		/// <summary>
		/// The peer, which may restart the message with other bytes under the same message_seq, as a client does with ClientHello until the server accepts one.
		/// An invalid fragment is dropped unacknowledged; a complete message counts as the peer's.
		/// </summary>
		PeerStartingOver,

		/// <summary>
		/// Anyone, as for an unprotected record once the peer protects its records.
		/// An invalid fragment is dropped unacknowledged.
		/// A message started or extended by such a fragment is <see cref="HandshakeMessage.Provisional" /> and yields to a conflicting peer fragment.
		/// A key change discards it if an unauthenticated fragment started it.
		/// </summary>
		Anyone
	}

	/// <summary>Raises <see cref="MinimumEpoch" /> at a peer key change, such as after a DTLS 1.3 ServerHello (RFC 9147, Section 6.1).</summary>
	/// <remarks>
	/// Handshake messages must not span key changes (RFC 9846, Section 5.1), so a buffered peer message from a lower epoch is unexpected_message.
	/// A message that <see cref="Origin.Anyone" /> started is dropped instead.
	/// </remarks>
	/// <exception cref="AlertException">A peer message from a lower epoch is buffered.</exception>
	//= 9846-5.1-6 9846-5.1-7
	public void RaiseMinimumEpoch(ulong epoch)
	{
		foreach (Pending pending in _pending.Values)
		{
			if (pending.Epoch < epoch && !pending.StartedByAnyone)
			{
				throw AlertException.Unexpected("A handshake message follows the key change in the old epoch.");
			}
		}

		MinimumEpoch = Math.Max(MinimumEpoch, epoch);
		foreach ((int sequence, Pending pending) in _pending)
		{
			if (pending.Epoch < MinimumEpoch)
			{
				Remove(sequence);
			}
		}
	}

	/// <summary>The memory a complete message of <paramref name="length" /> bytes holds: chunks, bitmaps and tables.</summary>
	public static int MemoryFor(int length)
	{
		int chunks = ChunkCount(length);
		return chunks is 0 ? 0 : TableCost(length) + (chunks - 1) * ChunkCost(ChunkSize) + ChunkCost(length - (chunks - 1) * ChunkSize);
	}

	/// <summary>Resets the expected sequence, as after a stateless cookie exchange.</summary>
	public void Reset(ushort nextSequence)
	{
		DiscardBuffered();
		NextSequence = nextSequence;
	}

	/// <summary>Drops every buffered message, the next expected one included, without advancing.</summary>
	public void DiscardBuffered()
	{
		_pending.Clear();
		BufferedBytes = 0;
	}

	/// <param name="record">The content of the record: one or more handshake fragments.</param>
	/// <param name="epoch">0 for an unprotected record.</param>
	/// <param name="origin">
	/// How the caller judges an unprotected record.
	/// A record that carries only later messages counts as <see cref="Origin.Anyone" /> regardless (<see cref="IsDetached" />).
	/// </param>
	/// <param name="match">The types that <see cref="ReassemblyOutcome.Matched" /> reports; null matches none.</param>
	/// <remarks>
	/// Record content counts as the peer's by default, unprotected handshake records included (the editor's copy of draft-ietf-tls-rfc9147bis, Section 4.5.2).
	/// A malformed fragment is decode_error, a header conflict illegal_parameter, and a message that spans a key change unexpected_message (RFC 9846, Section 5.1).
	/// Changing bytes that already arrived is illegal_parameter (RFC 9147, Section 5.5); only buffered messages are compared, because processed bytes are not kept.
	/// Fragments of processed messages, or outside the window or the budget, are not errors.
	/// </remarks>
	//= 5246-6.2.1-1 6347-4.1.2.1-2 6347-4.1.2.7-1 6347-4.2.2-1 6347-4.2.2-2 6347-4.2.2-3 6347-4.2.3-5 9147-4.5.2-1 9147-5.2-1 9147-5.2-2
	//= 9147-5.2-3 9147-5.5-3 9147-5.5-6 9147-5.5-7 9147-7-1 9147-7-2 9147-7-3 9147-7.1-2
	public ReassemblyOutcome AddRecord(ReadOnlySpan<byte> record, ulong epoch, Origin origin = Origin.Peer, Func<HandshakeType, bool>? match = null)
	{
		if (epoch is 0 && IsDetached(record))
		{
			origin = Origin.Anyone;
		}

		bool dropInvalid = origin is not Origin.Peer;
		bool anyone = origin is Origin.Anyone;
		bool retransmitted = false;
		bool acknowledgeable = true;
		bool outOfOrder = false;
		bool matched = false;
		ushort firstMessage = ushort.MaxValue;
		ushort lastMessage = 0;
		BufferReader reader = new(record);
		try
		{
			while (!reader.IsEmpty)
			{
				HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
				ReadOnlySpan<byte> fragment = reader.ReadBytes(header.FragmentLength);
				if (header.FragmentOffset + header.FragmentLength > header.Length)
				{
					throw AlertException.Decode("Handshake fragment exceeds its message.");
				}

				if (header.Length > maxMessageSize)
				{
					// No RFC names an alert for exceeding a local limit; the TLS record layer uses the same one.
					throw AlertException.IllegalParameter("Handshake message exceeds the configured limit.");
				}

				firstMessage = Math.Min(firstMessage, header.Sequence);
				lastMessage = Math.Max(lastMessage, header.Sequence);
				matched |= match?.Invoke(header.Type) is true;
				if (header.Sequence < NextSequence)
				{
					retransmitted = true;
				}
				else if (epoch is not 0 && epoch <= _endedEpoch)
				{
					throw EndedEpochViolation();
				}
				else if (epoch >= MinimumEpoch && header.Sequence - NextSequence < Window && TryGetPending(header, fragment, epoch, dropInvalid, anyone, out Pending? pending)
					&& (header.Sequence == NextSequence || LaterBytes + pending.Cost(header.FragmentOffset, fragment.Length) <= _laterBudget))
				{
					if (!pending.Agrees(header.FragmentOffset, fragment))
					{
						throw AlertException.IllegalParameter("A handshake fragment changes bytes of its message that arrived before.");
					}

					// An empty fragment cannot reveal a gap.
					outOfOrder |= fragment.Length is not 0 && !FollowsReceived(header, pending);
					BufferedBytes += pending.Add(header.FragmentOffset, fragment, anyone);
				}
				else
				{
					// A fragment that is neither processed nor buffered must not be acknowledged (RFC 9147, Section 7).
					acknowledgeable = false;
				}
			}
		}
		catch (AlertException) when (dropInvalid)
		{
			return new ReassemblyOutcome(retransmitted, Acknowledgeable: false, OutOfOrder: false, firstMessage, lastMessage, matched);
		}

		return new ReassemblyOutcome(retransmitted, acknowledgeable, outOfOrder, firstMessage, lastMessage, matched);
	}

	/// <summary>
	/// The memory that messages after the next expected one hold.
	/// Their fixed budget keeps forged fragments from taking the room that the next message needs to be buffered until whole (RFC 9147, Section 5.5).
	/// </summary>
	//= 9147-5.5-3
	private int LaterBytes => BufferedBytes - (_pending.TryGetValue(NextSequence, out Pending? next) ? next.HeldBytes : 0);

	/// <summary>Whether everything before the fragment has arrived: the earlier messages whole, and its own message up to it.</summary>
	//= 9147-7.1-2
	private bool FollowsReceived(HandshakeFragmentHeader header, Pending pending)
	{
		for (int sequence = NextSequence; sequence != header.Sequence; ++sequence)
		{
			if (!_pending.TryGetValue(sequence, out Pending? earlier) || !earlier.IsComplete)
			{
				return false;
			}
		}

		return pending.HasReceived(header.FragmentOffset);
	}

	/// <summary>
	/// Finds or starts the fragment's message.
	/// On a header or epoch mismatch, drops the fragment when <paramref name="dropInvalid" />; otherwise replaces a provisional message or fails the handshake.
	/// <paramref name="anyone" /> makes a new message provisional.
	/// </summary>
	//= 9846-5.1-5 9846-5.1-6 9846-5.1-7 9147-5.5-7
	private bool TryGetPending(HandshakeFragmentHeader header, ReadOnlySpan<byte> fragment, ulong epoch, bool dropInvalid, bool anyone, [NotNullWhen(true)] out Pending? pending)
	{
		if (_pending.TryGetValue(header.Sequence, out Pending? existing))
		{
			// Bytes that anyone may have sent are not the peer's to change (RFC 9147, Section 5.5), so a disagreeing peer fragment replaces them.
			if (existing.Type == header.Type && existing.Length == header.Length && existing.Epoch == epoch
				&& (dropInvalid || !existing.Provisional || existing.Agrees(header.FragmentOffset, fragment)))
			{
				pending = existing;
				return true;
			}

			if (dropInvalid)
			{
				pending = null;
				return false;
			}

			if (!existing.Provisional)
			{
				// RFC 9846, Section 5.1: a message that spans a key change is unexpected_message.
				throw existing.Epoch != epoch
					? AlertException.Unexpected("A handshake message spans a key change.")
					: AlertException.IllegalParameter("Handshake fragments disagree on the message header.");
			}

			Remove(header.Sequence);
		}

		pending = new Pending(header.Type, header.Length, epoch, anyone);
		_pending[header.Sequence] = pending;
		return true;
	}

	/// <summary>
	/// Whether an unprotected record carries only fragments of messages after the next expected one, so nothing ties it to the peer's flight.
	/// </summary>
	/// <remarks>
	/// The peer's answer to a flight starts at the next expected message.
	/// Stale copies of another handshake's flight, which a socket that a client took over may still hold, are numbered from that handshake's own start and may arrive first.
	/// RFC 9147, Section 5.2 and RFC 6347, Section 4.2.2 permit discarding messages ahead of the next expected one, so they may be treated as provisional.
	/// A record that carries the next expected message ties the rest of its fragments to it, as the ServerHello record does up to its key change (RFC 9846, Section 5.1).
	/// A record whose first header is truncated is not detached, so its error counts as the peer's.
	/// </remarks>
	//= 6347-4.2.2-3 9147-4.2.1-1 9147-5.2-3
	private bool IsDetached(ReadOnlySpan<byte> record)
	{
		int lowest = HandshakeMessage.LowestSequence(record);
		return lowest >= 0 && lowest > NextSequence;
	}

	private void Remove(int sequence)
	{
		if (_pending.Remove(sequence, out Pending? pending))
		{
			BufferedBytes -= pending.HeldBytes;
		}
	}

	public HandshakeType? NextBufferedType => _pending.TryGetValue(NextSequence, out Pending? next) ? next.Type : null;

	/// <summary>
	/// Returns the next expected message once complete, leaving it buffered for <see cref="Advance" /> or <see cref="DropNext" />.
	/// The caller drops a <see cref="HandshakeMessage.Provisional" /> message that it cannot take as is, so the peer's own message with that message_seq can still arrive.
	/// </summary>
	//= 6347-4.2.2-3 9147-5.2-1 9147-5.2-3
	public bool TryPeek([MaybeNullWhen(false)] out HandshakeMessage message)
	{
		if (_pending.TryGetValue(NextSequence, out Pending? pending) && pending.IsComplete)
		{
			message = new HandshakeMessage(pending.Type, (ushort)NextSequence, pending.Assemble(), pending.Epoch) { Provisional = pending.Provisional };
			return true;
		}

		message = null;
		return false;
	}

	/// <summary>Consumes the message that <see cref="TryPeek" /> returned.</summary>
	public void Advance()
	{
		Remove(NextSequence);
		++NextSequence;
	}

	/// <summary>Drops the buffered fragments of the next expected message without advancing.</summary>
	public void DropNext()
	{
		Remove(NextSequence);
	}

	public bool HasBuffered(Func<HandshakeType, bool> match)
	{
		foreach (Pending pending in _pending.Values)
		{
			if (match(pending.Type))
			{
				return true;
			}
		}

		return false;
	}

	//= 9147-5.2-1
	public bool TryDequeue([MaybeNullWhen(false)] out HandshakeMessage message)
	{
		if (!TryPeek(out message))
		{
			return false;
		}

		Advance();
		return true;
	}

	/// <summary>Ends the epoch of a processed peer KeyUpdate: a later message in that or an earlier epoch is unexpected_message.</summary>
	/// <remarks>
	/// "A KeyUpdate message terminates the post-handshake stream in an epoch" (draft-ietf-tls-rfc9147bis-02, Section 8; erratum 8047 to RFC 9147).
	/// Unprotected fragments are exempt, because after the handshake they start no message.
	/// </remarks>
	/// <exception cref="AlertException">Fragments of a later message from such an epoch are buffered.</exception>
	public void EndEpoch(ulong epoch)
	{
		foreach (Pending pending in _pending.Values)
		{
			if (pending.Epoch is not 0 && pending.Epoch <= epoch)
			{
				throw EndedEpochViolation();
			}
		}

		_endedEpoch = Math.Max(_endedEpoch, epoch);
	}

	private static AlertException EndedEpochViolation()
	{
		return AlertException.Unexpected("A handshake message follows the peer's KeyUpdate in its epoch.");
	}

	private static int ChunkCount(int length)
	{
		return (length + ChunkSize - 1) / ChunkSize;
	}

	private static int BitmapLength(int chunkLength)
	{
		return (chunkLength + 63) / 64;
	}

	private static int ChunkCost(int chunkLength)
	{
		return chunkLength + BitmapLength(chunkLength) * sizeof(ulong) + 2 * ArrayOverhead;
	}

	private static int TableCost(int length)
	{
		return 2 * (ChunkCount(length) * ReferenceSize + ArrayOverhead);
	}

	/// <param name="Retransmitted">A fragment belonged to a processed message.</param>
	/// <param name="Acknowledgeable">Every fragment was buffered or already processed.</param>
	/// <param name="OutOfOrder">A fragment arrived after a gap, a sign of loss (RFC 9147, Section 7.1).</param>
	/// <param name="FirstMessage">With <paramref name="LastMessage" />, tells whether the record carries a single message.</param>
	/// <param name="LastMessage">The highest message sequence in the record, used when an ACK must wait for processing through that message.</param>
	/// <param name="Matched">A fragment's type matched the caller's filter.</param>
	public readonly record struct ReassemblyOutcome(bool Retransmitted, bool Acknowledgeable, bool OutOfOrder, ushort FirstMessage, ushort LastMessage, bool Matched);

	/// <summary>A message being reassembled.</summary>
	//= 6347-4.2.3-5 9147-5.5-3
	private sealed class Pending(HandshakeType type, int length, ulong epoch, bool startedByAnyone)
	{
		/// <summary>Each chunk is allocated on its first byte; the table on the message's first byte.</summary>
		private byte[]?[]? _chunks;

		/// <summary>One bit for each byte of a chunk, set once the byte arrived.</summary>
		private ulong[]?[]? _received;

		private int _receivedBytes;

		/// <summary>The length of the fully received prefix.</summary>
		private int _prefix;

		public HandshakeType Type { get; } = type;

		public int Length { get; } = length;

		public ulong Epoch { get; } = epoch;

		/// <summary>
		/// A key change drops such a message instead of failing the handshake (<see cref="RaiseMinimumEpoch" />).
		/// A message that the peer started must end before the key change, whatever other bytes joined it.
		/// </summary>
		public bool StartedByAnyone { get; } = startedByAnyone;

		/// <summary>
		/// Set once an <see cref="Origin.Anyone" /> fragment starts or extends the message.
		/// A disagreeing peer fragment then replaces it.
		/// </summary>
		public bool Provisional { get; private set; } = startedByAnyone;

		/// <summary>The memory held, as <see cref="MemoryFor" /> counts it.</summary>
		public int HeldBytes { get; private set; }

		public bool IsComplete => _receivedBytes == Length;

		public bool HasReceived(int offset)
		{
			return offset <= _prefix;
		}

		/// <summary>The memory that keeping a fragment would add: the empty chunks it touches, and the tables on the first byte.</summary>
		public int Cost(int offset, int count)
		{
			if (count is 0)
			{
				return 0;
			}

			int cost = _chunks is null ? TableCost(Length) : 0;
			for (int index = offset / ChunkSize; index * ChunkSize < offset + count; ++index)
			{
				if (_chunks?[index] is null)
				{
					cost += ChunkCost(ChunkLength(index));
				}
			}

			return cost;
		}

		/// <summary>Whether the fragment matches every byte that arrived before.</summary>
		//= 6347-4.2.3-6 9147-5.5-4 9147-5.5-6 9147-5.5-7
		public bool Agrees(int offset, ReadOnlySpan<byte> fragment)
		{
			if (_chunks is null || _received is null)
			{
				return true;
			}

			int end = offset + fragment.Length;
			for (int index = offset / ChunkSize; index * ChunkSize < end; ++index)
			{
				if (_chunks[index] is not { } data || _received[index] is not { } received)
				{
					continue;
				}

				int chunkStart = index * ChunkSize;
				int stop = Math.Min(end - chunkStart, data.Length);
				for (int from = Find(received, Math.Max(offset - chunkStart, 0), stop, set: true); from < stop;)
				{
					int to = Find(received, from, stop, set: false);
					if (!fragment.Slice(chunkStart + from - offset, to - from).SequenceEqual(data.AsSpan(from, to - from)))
					{
						return false;
					}

					from = Find(received, to, stop, set: true);
				}
			}

			return true;
		}

		/// <summary>Keeps the fragment's new bytes and returns the memory added.</summary>
		//= 6347-4.2.3-6 9147-5.5-4
		public int Add(int offset, ReadOnlySpan<byte> fragment, bool anyone)
		{
			if (fragment.IsEmpty)
			{
				return 0;
			}

			int held = HeldBytes;
			int receivedBefore = _receivedBytes;
			if (_chunks is null || _received is null)
			{
				_chunks = new byte[ChunkCount(Length)][];
				_received = new ulong[_chunks.Length][];
				HeldBytes += TableCost(Length);
			}

			int end = offset + fragment.Length;
			for (int index = offset / ChunkSize; index * ChunkSize < end; ++index)
			{
				byte[]? data = _chunks[index];
				ulong[]? received = _received[index];
				if (data is null || received is null)
				{
					int chunkLength = ChunkLength(index);
					_chunks[index] = data = new byte[chunkLength];
					_received[index] = received = new ulong[BitmapLength(chunkLength)];
					HeldBytes += ChunkCost(chunkLength);
				}

				int chunkStart = index * ChunkSize;
				int stop = Math.Min(end - chunkStart, data.Length);
				for (int from = Find(received, Math.Max(offset - chunkStart, 0), stop, set: false); from < stop;)
				{
					int to = Find(received, from, stop, set: true);
					fragment.Slice(chunkStart + from - offset, to - from).CopyTo(data.AsSpan(from));
					Mark(received, from, to);
					_receivedBytes += to - from;
					from = Find(received, to, stop, set: false);
				}
			}

			// The prefix only grows, so finding its end costs one pass over the bitmaps in total.
			while (_prefix < Length && _received[_prefix / ChunkSize] is { } bits)
			{
				int chunkStart = _prefix / ChunkSize * ChunkSize;
				int chunkLength = ChunkLength(_prefix / ChunkSize);
				int gap = Find(bits, _prefix - chunkStart, chunkLength, set: false);
				_prefix = chunkStart + gap;
				if (gap < chunkLength)
				{
					break;
				}
			}

			// A new byte from an unauthenticated fragment makes the message provisional, even one the peer started.
			Provisional |= anyone && _receivedBytes != receivedBefore;
			return HeldBytes - held;
		}

		public byte[] Assemble()
		{
			switch (_chunks)
			{
				case null:
					return [];
				case [byte[] only]:
					return only;
			}

			byte[] body = new byte[Length];
			for (int index = 0; index < _chunks.Length; ++index)
			{
				(_chunks[index] ?? throw new UnreachableException()).CopyTo(body, index * ChunkSize);
			}

			return body;
		}

		private int ChunkLength(int index)
		{
			return Math.Min(ChunkSize, Length - index * ChunkSize);
		}

		/// <summary>The first bit in [<paramref name="from" />, <paramref name="end" />) equal to <paramref name="set" />; <paramref name="end" /> if none.</summary>
		//= 9147-5.5-4
		private static int Find(ulong[] bits, int from, int end, bool set)
		{
			while (from < end)
			{
				ulong word = (set ? bits[from >> 6] : ~bits[from >> 6]) & (ulong.MaxValue << (from & 63));
				if (word is not 0)
				{
					return Math.Min(end, (from & ~63) + BitOperations.TrailingZeroCount(word));
				}

				from = (from & ~63) + 64;
			}

			return end;
		}

		//= 9147-5.5-4
		private static void Mark(ulong[] bits, int start, int end)
		{
			for (int bit = start; bit < end; bit = (bit & ~63) + 64)
			{
				int count = Math.Min(64 - (bit & 63), end - bit);
				bits[bit >> 6] |= (count is 64 ? ulong.MaxValue : (1UL << count) - 1) << (bit & 63);
			}
		}
	}
}
