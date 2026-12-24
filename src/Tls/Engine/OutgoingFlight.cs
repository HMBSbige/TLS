using Tls.Protocol;

namespace Tls.Engine;

/// <summary>The independent retransmission state machines of a session (RFC 9147, Section 5.8.4).</summary>
internal enum FlightCategory
{
	Handshake,
	NewSessionTicket,
	KeyUpdate,
	NewConnectionId,
	RequestConnectionId,

	/// <summary>Post-handshake client authentication: the server's CertificateRequest or the client's answer.</summary>
	ClientAuthentication
}

/// <summary>A flight kept for retransmission until the peer acknowledges it (RFC 9147, Sections 5.8 and 7).</summary>
internal sealed class OutgoingFlight(FlightCategory category)
{
	/// <summary>The sent records an ACK may still refer to, keyed by record number.</summary>
	/// <remarks>
	/// A record taken for lost stays until the next loss, as its ACK may still be on the way.
	/// One whose bytes the ACK of another copy covered stays as long, as its own ACK still shows what is lost.
	/// So the map holds each byte at most twice, and those of a ServerHello at most four times, however often the flight is resent.
	/// </remarks>
	private readonly Dictionary<(ulong Epoch, ulong Sequence), TrackedRecord> _records = [];

	/// <summary>The number of the last transmission; 0 before the first.</summary>
	private int _transmission;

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

	/// <summary>Whether the acknowledgement measures a round trip.</summary>
	/// <remarks>Post-handshake flights other than client authentication do not supply a measurement because their ACK may be delayed (RFC 9147, Section 7.1).</remarks>
	public bool MeasuresRoundTrip => Category is FlightCategory.Handshake or FlightCategory.ClientAuthentication;

	/// <summary>Whether the flight was resent; its acknowledgement then measures no round trip.</summary>
	public bool Retransmitted { get; set; }

	/// <summary>Prevents measuring the round trip twice when an acknowledgement is withdrawn and given again.</summary>
	public bool RoundTripMeasured { get; set; }

	/// <summary>When the retransmission timer fires; null while it is stopped.
	/// Setting it clears <see cref="BroughtForward" />.</summary>
	/// <remarks>An acknowledgement leaves it unchanged, so a flight whose acknowledgement is withdrawn keeps its timer.</remarks>
	public long? RetransmitAt
	{
		get;
		set
		{
			field = value;
			BroughtForward = false;
		}
	}

	public int TimerRetransmissions { get; set; }

	/// <summary>
	/// Whether early application data from the peer brought <see cref="RetransmitAt" /> forward (<see cref="BringForward" />).
	/// That retransmission does not count in <see cref="TimerRetransmissions" />: the peer already uses new keys, so the flight reached it.
	/// </summary>
	public bool BroughtForward { get; private set; }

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
	}

	//= 5246-6.2.1-3
	public void AddChangeCipherSpec()
	{
		Messages.Add(new FlightMessage(ContentType.ChangeCipherSpec, default, 0, [1], 0));
	}

	public bool HasUnsent => Messages.Exists(static message => message.HasUnsent);

	/// <summary>
	/// Begins a transmission, which goes on with the pass over the flight, or starts a new pass over every unacknowledged byte when nothing is left to send or <paramref name="resume" /> is false.
	/// </summary>
	public void BeginTransmission(bool resume)
	{
		if (!resume || !HasUnsent)
		{
			TakeForLost(_transmission);
		}

		++_transmission;
	}

	/// <summary>The ServerHello, while it is unacknowledged and the transmission is the second of a pass, which is the one to repeat it; otherwise null.</summary>
	/// <remarks>
	/// Without the ServerHello the peer can read nothing else of the flight, so a lost part of it should not wait for the next pass.
	/// Later transmissions leave it out: at the smallest MTU a ServerHello with a large key share takes most of the records of a transmission, so the rest of the flight would hardly advance.
	/// </remarks>
	public FlightMessage? ServerHelloToRepeat => _transmission == _lostThrough + 2 && Messages is [{ Type: HandshakeType.ServerHello, IsAcknowledged: false } serverHello, ..] ? serverHello : null;

	/// <summary>Takes the transmissions up to a number for lost: what they carried goes out again, unless it is acknowledged or a later one carries it.</summary>
	private void TakeForLost(int transmission)
	{
		if (transmission <= _lostThrough)
		{
			return;
		}

		foreach (FlightMessage message in Messages)
		{
			message.MarkUnsent();
		}

		foreach (((ulong Epoch, ulong Sequence) number, TrackedRecord record) in _records)
		{
			if (record.Transmission <= _lostThrough)
			{
				_records.Remove(number);
			}
			else if (record.Transmission > transmission)
			{
				foreach ((int message, int start, int end) in record.Fragments)
				{
					Messages[message].MarkSent(start, end);
				}
			}
		}

		_lostThrough = transmission;
	}

	public void TrackRecord(ulong epoch, ulong sequence, (int Message, int Start, int End)[] fragments)
	{
		_records[(epoch, sequence)] = new TrackedRecord(_transmission, fragments);
	}

	public IEnumerable<(ulong Epoch, ulong Sequence)> UnacknowledgedRecords => _records.Keys;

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
		foreach ((ulong Epoch, ulong Sequence) number in recordNumbers)
		{
			if (_records.Remove(number, out TrackedRecord record))
			{
				newest = Math.Max(newest, record.Transmission);
				foreach ((int message, int start, int end) in record.Fragments)
				{
					acknowledged |= Messages[message].Acknowledge(start, end);
				}
			}
		}

		if (acknowledged)
		{
			ProgressedAt = now;
		}
		else if (newest <= _lostThrough)
		{
			return false;
		}

		IsAcknowledged = Messages.TrueForAll(static message => message.IsAcknowledged);
		if (IsAcknowledged)
		{
			ForgetRecords();
			return true;
		}

		TakeForLost(newest);
		return true;
	}

	public void ForgetRecords()
	{
		_records.Clear();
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
		_records.TrimExcess();
	}

	private readonly record struct TrackedRecord(int Transmission, (int Message, int Start, int End)[] Fragments);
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
	public bool HasUnsent => Body.Length is 0 ? !_covered.Covers(0, 0) : NextUnsent(0) is (var start, var end) && start < end;

	/// <summary>The bytes left to send.</summary>
	public int UnsentLength
	{
		get
		{
			int length = 0;
			for ((int start, int end) = NextUnsent(0); start < end; (start, end) = NextUnsent(end))
			{
				length += end - start;
			}

			return length;
		}
	}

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
