using System.Runtime.InteropServices;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>The independent retransmission state machines of a session (RFC 9147, Section 5.8.4), in the order that waiting flights start.</summary>
internal enum FlightCategory
{
	Handshake,
	NewSessionTicket,
	NewConnectionId,
	RequestConnectionId,

	/// <summary>Post-handshake client authentication: the server's CertificateRequest or the client's answer.</summary>
	ClientAuthentication,

	/// <summary>Last, as it ends its epoch's messages: flights behind it would wait for its keys, and for good where the peer keeps asking for KeyUpdates.</summary>
	KeyUpdate
}

/// <summary>A flight kept for retransmission until the peer acknowledges it (RFC 9147, Sections 5.8 and 7).</summary>
internal sealed class OutgoingFlight(FlightCategory category)
{
	/// <summary>All the fragments sent under DTLS 1.3, in record number order within each epoch.</summary>
	/// <remarks>
	/// A later copy may have different fragment boundaries, and records of other flights or application data may intervene.
	/// An ACK of any copy counts until the flight ends (RFC 9147, Section 7.2).
	/// </remarks>
	private readonly Dictionary<ulong, List<SentFragment>> _records = [];

	/// <summary>How many more fragments may go out before the current pass is the last (RFC 9147, Section 7.3).</summary>
	/// <remarks>
	/// Limit retries, not which sent records an ACK can name. Allow 256 fragments plus 16 copies at 32 bytes per fragment
	/// (the room even a long connection ID must leave), enough for the default timer's nine copies or the ten records sent per partial ACK.
	/// Finish the pass even when it runs out: at most one more fragment per remaining byte or empty message, including those never sent.
	/// The flight then waits for ACKs or its usual deadline.
	/// </remarks>
	private int _fragmentBudget = 256;

	/// <summary>The last transmission taken for lost; what later ones carried may still be on the way.</summary>
	private int _lostThrough;

	public FlightCategory Category { get; } = category;

	public List<FlightMessage> Messages { get; } = [];

	/// <summary>Whether the peer has acknowledged every message, explicitly or by responding.</summary>
	public bool IsAcknowledged { get; set; }

	/// <summary>Set on flights that end the exchange and must be acknowledged with an ACK (RFC 9147, Section 7.1).</summary>
	public bool NeedsAck { get; init; }

	/// <summary>The message of the peer's next flight that answers this one; null when any message does.</summary>
	/// <remarks>A DTLS 1.2 client sets it on ServerHello, once it knows which message ends the server's flight.</remarks>
	public HandshakeType? AnsweredBy { get; set; }

	/// <summary>False for a flight nothing answers; it is resent only when the peer repeats its own (RFC 6347, Section 4.2.4).</summary>
	public bool ArmsTimer { get; init; } = true;

	/// <summary>
	/// DTLS: whether the flight is the client's initial ClientHello (the first, or the answer to a HelloVerifyRequest, but not to a HelloRetryRequest).
	/// Its records say DTLS 1.0 in legacy_record_version, retransmissions included (RFC 9147, Section 4).
	/// </summary>
	public bool InitialClientHello { get; init; }

	/// <summary>
	/// Whether the flight's protected 1.3 records are padded to hide message lengths after Encrypted Client Hello (RFC 9849, Section 6.1.3).
	/// DTLS pads to the room each datagram has; TLS pads to steps of <see cref="Records.StreamRecordWriter.PaddingBlock" /> bytes.
	/// </summary>
	public bool Padded { get; init; }

	/// <summary>The minimum number of datagrams the padded part takes when sent whole, so their count hides its length; 0 packs normally.</summary>
	public int PaddedDatagrams { get; init; }

	/// <summary>TLS: the minimum wire length of the padded records, so their length hides that of the messages; 0 pads to the steps alone.</summary>
	public int PaddedLength { get; init; }

	public Action? OnAcknowledged { get; init; }

	/// <summary>When the flight first went out, for measuring the round trip (RFC 9147, Section 5.8.2).</summary>
	public long? SentAt { get; set; }

	/// <summary>When the flight first went out or an ACK last acknowledged new bytes of it.</summary>
	/// <remarks>
	/// A post-handshake flight fails after HandshakeTimeout without progress.
	/// Only new bytes count, so the peer cannot postpone the deadline with repeated ACKs.
	/// </remarks>
	public long? ProgressedAt { get; set; }

	/// <summary>How many transmissions carried a part of the flight, which is the number of the last one.</summary>
	public int Transmissions { get; private set; }

	/// <summary>Whether a part of the flight was taken for lost, to go out again; how long the acknowledgement took then says nothing of the round trip.</summary>
	public bool Retransmitted => _lostThrough is not 0;

	/// <summary>Whether the acknowledgement of a flight that was not <see cref="Retransmitted" /> measures a round trip, rather than only bound it (<see cref="RetransmissionTimer.Lower" />).</summary>
	/// <remarks>Several transmissions wait for each other, and the peer may delay its ACK of a post-handshake flight other than client authentication (RFC 9147, Section 7.1).</remarks>
	public bool MeasuresRoundTrip => Transmissions is 1 && Category is FlightCategory.Handshake or FlightCategory.ClientAuthentication;

	/// <summary>Prevents measuring the round trip twice when an acknowledgement is withdrawn and given again.</summary>
	public bool RoundTripMeasured { get; set; }

	/// <summary>When the retransmission timer fires; null while it is stopped.</summary>
	/// <remarks>An acknowledgement leaves it unchanged, so a flight whose acknowledgement is withdrawn keeps its timer.</remarks>
	public long? RetransmitAt
	{
		get => CanTransmit ? field : null;
		private set;
	}

	/// <summary>When the retransmission timer last started.</summary>
	public long TimerStartedAt { get; private set; }

	public int TimerRetransmissions { get; set; }

	/// <summary>
	/// Whether early application data from the peer brought <see cref="RetransmitAt" /> forward (<see cref="BringForward" />).
	/// That retransmission does not count in <see cref="TimerRetransmissions" />: the peer already uses new keys, so the flight reached it.
	/// </summary>
	public bool BroughtForward { get; private set; }

	/// <summary>Starts the timer over at <paramref name="now" />, unless nothing answers the flight (<see cref="ArmsTimer" />).</summary>
	public void StartTimer(RetransmissionTimer timer, long now)
	{
		RetransmitAt = ArmsTimer ? timer.Deadline(now) : null;
		TimerStartedAt = now;
		BroughtForward = false;
	}

	public void BringForward(long at)
	{
		RetransmitAt = at;
		BroughtForward = true;
	}

	public bool UsesEpoch(ulong epoch)
	{
		foreach (FlightMessage message in Messages)
		{
			if (message.Epoch == epoch)
			{
				return true;
			}
		}

		return false;
	}

	/// <summary>Whether a peer message of this type implicitly acknowledges the flight (RFC 9147, Section 7.1).</summary>
	/// <remarks>A CompressedCertificate stands in for the Certificate it replaces (RFC 8879, Section 4).</remarks>
	//= 9147-7.1-4 9147-7.2-5
	public bool IsAnsweredBy(HandshakeType type)
	{
		return !NeedsAck && (AnsweredBy is not { } answer || answer == type || (answer, type) is (HandshakeType.Certificate, HandshakeType.CompressedCertificate));
	}

	public void AddHandshake(HandshakeType type, ushort sequence, byte[] body, ulong epoch)
	{
		Messages.Add(new FlightMessage(ContentType.Handshake, type, sequence, body, epoch));
		_fragmentBudget += 16 * (1 + body.Length / 32);
	}

	//= 5246-6.2.1-3
	public void AddChangeCipherSpec()
	{
		Messages.Add(new FlightMessage(ContentType.ChangeCipherSpec, default, 0, [1], 0));
	}

	public bool HasUnsent => Messages.Exists(static message => message.HasUnsent);

	/// <summary>Whether there is room for a retry or the current pass still has bytes to send.</summary>
	/// <remarks>A change of MTU or a late ACK may finish the last pass without restarting the timer.</remarks>
	public bool CanTransmit => _fragmentBudget > 0 || HasUnsent;

	/// <summary>Whether the flight is due, but no transmission has had room for it yet (RFC 9147, Section 5.8.3).</summary>
	public bool AwaitsRoom
	{
		get => field && CanTransmit;
		set;
	}

	/// <summary>
	/// Begins a transmission, which goes on with the pass over the flight, or starts a new pass over every unacknowledged byte when nothing is left to send or <paramref name="resume" /> is false.
	/// </summary>
	public void BeginTransmission(bool resume)
	{
		AwaitsRoom = false;
		if (!resume || !HasUnsent)
		{
			TakeForLost(Transmissions);
		}

		++Transmissions;
	}

	/// <summary>The ServerHello, while it is unacknowledged and the transmission is the second of a pass, which is the one to repeat it; otherwise null.</summary>
	/// <remarks>
	/// Without the ServerHello the peer can read nothing else of the flight, so a lost part of it should not wait for the next pass.
	/// Later transmissions leave it out: at the smallest MTU a ServerHello with a large key share takes most of the records of a transmission, so the rest of the flight would hardly advance.
	/// </remarks>
	public FlightMessage? ServerHelloToRepeat => _fragmentBudget > 0 && Transmissions == _lostThrough + 2 && Messages is [{ Type: HandshakeType.ServerHello, IsAcknowledged: false } serverHello, ..] ? serverHello : null;

	/// <summary>Takes the transmissions up to a number for lost: what they carried goes out again, unless it is acknowledged or a later one carries it.</summary>
	/// <returns>Whether anything was lost.</returns>
	private bool TakeForLost(int transmission)
	{
		if (transmission <= _lostThrough || _fragmentBudget <= 0)
		{
			return false;
		}

		int unsent = UnsentLength;
		foreach (FlightMessage message in Messages)
		{
			message.MarkUnsent();
		}

		// Only the tail of each epoch is still on the way. Never walk the history of earlier losses.
		foreach (List<SentFragment> sent in _records.Values)
		{
			for (int index = sent.Count - 1; index >= 0 && sent[index].Transmission > transmission; --index)
			{
				SentFragment fragment = sent[index];
				if (fragment.Message >= 0)
				{
					Messages[fragment.Message].MarkSent(fragment.Start, fragment.End);
				}
			}
		}

		if (UnsentLength == unsent)
		{
			// All that these transmissions carried is acknowledged, or on the way again.
			return false;
		}

		_lostThrough = transmission;
		return true;
	}

	private int UnsentLength => Messages.Sum(static message => message.UnsentLength);

	public void TrackRecord(ulong epoch, ulong sequence, ReadOnlySpan<(int Message, int Start, int End)> fragments)
	{
		if (!_records.TryGetValue(epoch, out List<SentFragment>? sent))
		{
			_records.Add(epoch, sent = []);
		}

		foreach ((int message, int start, int end) in fragments)
		{
			sent.Add(new SentFragment(sequence, Transmissions, message, start, end));
		}

		_fragmentBudget -= fragments.Length;
	}

	/// <summary>Tests: records that no ACK has listed.</summary>
	public IEnumerable<(ulong Epoch, ulong Sequence)> UnacknowledgedRecords
	{
		get
		{
			foreach ((ulong epoch, List<SentFragment> sent) in _records)
			{
				ulong? previous = null;
				foreach (SentFragment fragment in sent)
				{
					if (fragment.Message >= 0 && previous != fragment.Sequence)
					{
						yield return (epoch, fragment.Sequence);
						previous = fragment.Sequence;
					}
				}
			}
		}
	}

	private Span<SentFragment> FindRecord(ulong epoch, ulong sequence)
	{
		if (!_records.TryGetValue(epoch, out List<SentFragment>? sent))
		{
			return [];
		}

		Span<SentFragment> fragments = CollectionsMarshal.AsSpan(sent);
		int first = fragments.BinarySearch(new RecordNumber(sequence));
		if (first < 0 || fragments[first].Message < 0)
		{
			return [];
		}

		// The search can land on any fragment of a record.
		int end = first + 1;
		while (first > 0 && fragments[first - 1].Sequence == sequence)
		{
			--first;
		}

		while (end < fragments.Length && fragments[end].Sequence == sequence)
		{
			++end;
		}

		return fragments.Slice(first, end - first);
	}

	/// <summary>Takes the records that an ACK lists.</summary>
	/// <remarks>
	/// The ACK shows the rest of the newest transmission that it lists a record of to be lost, and that of the transmissions before; what went out later may still be on the way.
	/// Resending that too would answer each of several ACKs in a row, such as one for each record (RFC 9147, Section 7), with the same records again.
	/// An ACK of records whose bytes other copies brought before shows that loss too, but it is no progress (<see cref="ProgressedAt" />).
	/// </remarks>
	/// <returns>Whether the ACK acknowledges bytes that were not acknowledged before, or shows a loss that was not known.</returns>
	//= 9147-5.10-3 9147-7.2-1 9147-7.2-2 9147-7.2-4
	public bool Acknowledge(AckRecordNumbers recordNumbers, long now)
	{
		bool acknowledged = false;
		int newest = 0;
		foreach ((ulong epoch, ulong sequence) in recordNumbers)
		{
			foreach (ref SentFragment fragment in FindRecord(epoch, sequence))
			{
				newest = Math.Max(newest, fragment.Transmission);
				acknowledged |= Messages[fragment.Message].Acknowledge(fragment.Start, fragment.End);
				fragment.Message = -1;
			}
		}

		if (acknowledged)
		{
			ProgressedAt = now;
		}

		IsAcknowledged = Messages.TrueForAll(static message => message.IsAcknowledged);
		bool lost = !IsAcknowledged && TakeForLost(newest);
		return acknowledged || lost;
	}

	/// <summary>
	/// Frees the message bodies once the flight is acknowledged for good.
	/// The flight stays the last of its category, with its state but without large bodies such as a certificate chain.
	/// </summary>
	public void Release()
	{
		Messages.Clear();
		Messages.TrimExcess();
		_records.Clear();
	}

	/// <summary>A fragment's message index is -1 once an ACK lists its record.</summary>
	private record struct SentFragment(ulong Sequence, int Transmission, int Message, int Start, int End);

	private readonly record struct RecordNumber(ulong Sequence) : IComparable<SentFragment>
	{
		public int CompareTo(SentFragment fragment)
		{
			return Sequence.CompareTo(fragment.Sequence);
		}
	}
}

internal sealed class FlightMessage(ContentType contentType, HandshakeType type, ushort sequence, byte[] body, ulong epoch)
{
	private readonly RangeSet _acknowledged = new();

	/// <summary>Bytes acknowledged, or sent in a transmission not taken for lost.</summary>
	private readonly RangeSet _covered = new();

	public ContentType ContentType { get; } = contentType;

	public HandshakeType Type { get; } = type;

	public ushort Sequence { get; } = sequence;

	//= 9147-5.5-5
	public byte[] Body { get; } = body;

	public ulong Epoch { get; } = epoch;

	public bool IsAcknowledged => ContentType is not ContentType.Handshake || _acknowledged.Covers(0, Body.Length);

	/// <summary>Whether part of the message is left to send; an empty message counts as one fragment.</summary>
	public bool HasUnsent => !_covered.Covers(0, Body.Length);

	/// <summary>The bytes left to send.</summary>
	public int UnsentLength => Body.Length - _covered.CoveredLength;

	/// <summary>The first range from <paramref name="offset" /> that is left to send; empty when none.</summary>
	//= 6347-4.2.3-3 6347-4.2.3-4 9147-5.5-1 9147-5.8.1-1 9147-7.2-1
	public (int Start, int End) NextUnsent(int offset)
	{
		return _covered.FirstGap(offset, Body.Length);
	}

	//= 6347-4.2.3-4 9147-5.5-1
	public void MarkSent(int start, int end)
	{
		_covered.Add(start, end);
	}

	/// <summary>Marks a range acknowledged; returns whether any of it (or, for an empty message, the message) was not acknowledged before.</summary>
	public bool Acknowledge(int start, int end)
	{
		if (_acknowledged.Covers(start, end))
		{
			return false;
		}

		_acknowledged.Add(start, end);
		_covered.Add(start, end);
		return true;
	}

	/// <summary>Leaves everything but the acknowledged bytes to send.</summary>
	//= 9147-5.5-5
	public void MarkUnsent()
	{
		_covered.CopyFrom(_acknowledged);
	}
}
