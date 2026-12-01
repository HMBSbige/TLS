using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

internal sealed partial class EngineCore
{
	private (ulong Epoch, ulong Sequence)? _newestRecord;

	public ReadOnlyMemory<byte> LocalConnectionId => _connectionIds.IsNegotiated ? _connectionIds.Local : default;

	public ReadOnlyMemory<byte> PeerConnectionId => _connectionIds.IsNegotiated ? _connectionIds.Peer : default;

	public bool CanUpdatePeerAddress { get; private set; }

	/// <summary>The connection ID that received records carry; the framer parses records by its length.</summary>
	private ReadOnlySpan<byte> ReceiveConnectionId => _connectionIds.Receive;

	/// <summary>Tests: the peer's unused spare connection IDs.</summary>
	internal int SparePeerConnectionIdCount => _connectionIds.SpareCount;

	//= 9147-9-9 9147-11-8
	public bool UseNewPeerConnectionId()
	{
		using CallEntry entry = EnterCall();
		ThrowIfUnavailable();
		EnsureHandshakeComplete();
		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			// Taking a spare asks the peer for another, whose flight reads the clock and may seal a record at once (see ConnectionIds.RequestSpares).
			return _connectionIds.UseNew();
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	public static bool TryGetConnectionId(ReadOnlySpan<byte> datagram, int length, out ReadOnlySpan<byte> connectionId)
	{
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
		connectionId = default;
		if (!RecordFramer.TryRead(datagram, length, out RawRecord record) || record.ConnectionId.IsEmpty)
		{
			return false;
		}

		connectionId = record.ConnectionId;
		return true;
	}

	/// <summary>Connection IDs (RFC 9146; RFC 9147, Section 9), including NewConnectionId and RequestConnectionId.</summary>
	private sealed class ConnectionIds(EngineCore session, DtlsEngineOptions options)
	{
		/// <summary>The most a record adds to its content besides a connection ID: DTLS 1.2 header, explicit nonce, tag and inner content type.</summary>
		private const int MaxRecordOverheadWithoutConnectionId = RecordProtection.Dtls12HeaderSize + 8 + 16 + 1;

		/// <summary>The least room for handshake fragment bodies that a peer connection ID must leave in a record.</summary>
		private const int MinFragmentSize = 32;

		/// <summary>A request for more than this is excessive (RFC 9147, Section 9).</summary>
		private const int MaxIssuedPerAnswer = 8;

		/// <summary>The most connection IDs issued beyond the negotiated one: none is ever retired, so each stays valid until the connection ends.</summary>
		private const int MaxIssued = 16;

		/// <summary>How many of the newest written peer connection IDs a new one is compared with.</summary>
		private const int MaxRememberedUsed = 32;

		/// <summary>The ConnectionIdUsage of NewConnectionId (RFC 9147, Section 9).</summary>
		private const byte CidImmediate = 0;

		private const byte CidSpare = 1;

		private readonly EngineCore _session = session;
		private readonly DtlsConnectionIdGenerator? _generator = options.ConnectionIdGenerator;
		private readonly int _spareTarget = options.SpareConnectionIdCount;
		/// <summary>None in TLS, where connection_id does not apply (RFC 9146, Section 10.2), so a TLS server ignores it as unknown.</summary>
		private readonly Versions _protocols = session._settings.IsStream ? Versions.None : (Versions)options.ConnectionIdProtocols;

		/// <summary>Connection IDs issued with NewConnectionId; the peer may write these as well as <see cref="Local" />.</summary>
		private readonly List<byte[]> _issued = [];

		/// <summary>The peer's unused spare connection IDs, oldest first.</summary>
		private readonly Queue<byte[]> _spares = new();

		/// <summary>The newest peer connection IDs written before; none comes back as a spare, so none is reused for a new path.</summary>
		private readonly Queue<byte[]> _used = new();

		/// <summary>NewConnectionId answers sent or queued but not yet acknowledged.</summary>
		private int _answers;

		private bool _requestUnfulfilled;

		/// <summary>
		/// The connection ID associated with the challenge matched by the last path_response or path_drop.
		/// Null when it carried none of its own, or when a cid_immediate NewConnectionId retired it.
		/// </summary>
		public byte[]? AnsweredNewPath { get; set; }

		/// <summary>The connection ID the peer writes into records sent here.</summary>
		public byte[] Local { get; } = options.ConnectionId.ToArray();

		/// <summary>The connection ID this session writes into records it sends.</summary>
		public byte[] Peer { get; private set; } = [];

		public bool IsNegotiated { get; private set; }

		public int SpareCount => _spares.Count;

		public ReadOnlySpan<byte> Receive => IsNegotiated ? Local : [];

		//= 9146-3-1
		public byte[] Extension => ExtensionCodec.WriteByteList(Local);

		/// <summary>Whether to offer connection_id: only if every offered version may use it, so the server cannot pick a version where it is refused.</summary>
		//= 9146-8-1 9146-8-2 9147-5.1-14 9853-9-2
		public bool MayOffer(bool dtls12, bool dtls13)
		{
			return (!dtls12 || _protocols.HasFlag(Versions.V12)) && (!dtls13 || _protocols.HasFlag(Versions.V13));
		}

		/// <summary>RFC 9146, Section 8.</summary>
		//= 9146-8-1 9146-8-2 9853-9-2
		public bool MayAnswer(Versions protocol)
		{
			return _protocols.HasFlag(protocol);
		}

		/// <summary>Whether a record with this connection ID is for this session: the negotiated one, or one issued since.</summary>
		public bool Receives(ReadOnlySpan<byte> connectionId)
		{
			if (connectionId.SequenceEqual(Receive))
			{
				return true;
			}

			foreach (byte[] issued in _issued)
			{
				if (connectionId.SequenceEqual(issued))
				{
					return true;
				}
			}

			return false;
		}

		//= 9146-3-2
		public void Accept(ReadOnlySpan<byte> extension)
		{
			// RFC 9146, Section 3: an empty connection ID asks for none.
			Peer = ExtensionCodec.ParseByteList(extension, allowEmpty: true);
			CheckFits(Peer.Length);
			IsNegotiated = true;
		}

		public void Apply(RecordProtection keys)
		{
			if (IsNegotiated)
			{
				keys.ConnectionId = Peer;
			}
		}

		/// <summary>Takes new peer connection IDs: one at once for cid_immediate, the others as spares (RFC 9147, Section 9).</summary>
		/// <remarks>
		/// cid_immediate replaces the current peer ID and retires spares and probed-path IDs for all future records (<see cref="ReturnRoutability.RetireConnectionIds" />).
		/// DTLS 1.3 has no message to retire an ID, so the peer is not told.
		/// The last <see cref="MaxRememberedUsed" /> used IDs remain ineligible as spares.
		/// A cid_immediate that answered no request of ours is followed by a request for spares (<see cref="RequestSpares" />); one that answered ours is not, so that partial answers start no request loop.
		/// </remarks>
		//= 9147-9-1 9147-9-2 9147-9-3 9147-9-8 9147-9-12 9147-9-16
		public void HandleNewConnectionId(HandshakeMessage message)
		{
			// Only an endpoint that receives a non-empty connection ID may hand out new ones.
			if (Peer.Length is 0)
			{
				throw AlertException.Unexpected("NewConnectionId without a negotiated connection ID.");
			}

			BufferReader reader = new(message.Body);
			BufferReader list = new(reader.ReadVector16());
			byte usage = reader.ReadUInt8();
			reader.EnsureEmpty();
			// RFC 9846, Section 6: a value outside the enum is illegal_parameter.
			if (usage > CidSpare)
			{
				throw AlertException.IllegalParameter("Unknown NewConnectionId usage.");
			}

			List<byte[]> connectionIds = [];
			while (!list.IsEmpty)
			{
				connectionIds.Add(list.ReadVector8().ToArray());
			}

			// Any answer fulfills the request, however many IDs it holds.
			bool answered = _requestUnfulfilled;
			_requestUnfulfilled = false;
			int next = 0;
			if (usage is CidImmediate)
			{
				byte[] first = connectionIds is [var head, ..] && head.Length is not 0 ? head : throw AlertException.IllegalParameter("cid_immediate without a connection ID.");
				CheckFits(first.Length);
				_spares.Clear();
				AnsweredNewPath = null;
				_session._returnRoutability.RetireConnectionIds();
				Switch(first);
				next = 1;
			}

			// RFC 9147, Section 9: spares keep the order given; those beyond what this session keeps are discarded.
			for (; next < connectionIds.Count; ++next)
			{
				AddSpare(connectionIds[next]);
			}

			if (usage is CidImmediate && !answered)
			{
				RequestSpares();
			}
		}

		/// <summary>
		/// Answers a RequestConnectionId with a cid_spare NewConnectionId of up to the number asked, capped at <see cref="MaxIssuedPerAnswer" /> per answer and <see cref="MaxIssued" /> in all (RFC 9147, Section 9).
		/// </summary>
		/// <remarks>
		/// Without a generator the answer holds none, which RFC 9147, Section 9 allows.
		/// After either side's close_notify a request gets no answer: after ours nothing more goes out (RFC 9846, Section 6.1); after the peer's, a reordered request may still arrive (RFC 9147, Section 5.10), but its IDs would serve only records that the peer writes, of which this side reads none after its close_notify.
		/// </remarks>
		//= 9147-5.8.4-4 9147-9-5 9147-9-6 9147-9-8 9147-9-11 9147-9-14 9147-9-15 9147-9-16
		public void HandleRequestConnectionId(HandshakeMessage message)
		{
			if (Receive.Length is 0)
			{
				throw AlertException.Unexpected("RequestConnectionId without a negotiated connection ID.");
			}

			if (message.Body is not [var wanted])
			{
				throw AlertException.Decode("Malformed RequestConnectionId.");
			}

			if (_session._localClosed || _session._peerClosed)
			{
				return;
			}

			// RFC 9147, Section 9: no new request comes while one is unfulfilled.
			// The peer may ask again once our answer arrives, before its ACK reaches us, so one more answer may wait behind the outstanding one; a peer that asks beyond that is refused.
			if (_answers >= 2)
			{
				throw new AlertException(TlsAlertDescription.TooManyCidsRequested, "Too many RequestConnectionId messages.");
			}

			// The IDs are generated when the answer goes out, so an answer dropped while it waits, as at a close_notify, adds none to those this session receives or to MaxIssued.
			// The answer counts as soon as it is queued.
			_session.SendWhenIdle(FlightCategory.NewConnectionId, () => _session.SendPostHandshakeMessage(new OutgoingFlight(FlightCategory.NewConnectionId) { NeedsAck = true, OnAcknowledged = () => --_answers }, HandshakeType.NewConnectionId, Issue(wanted)));
			++_answers;
		}

		/// <summary>
		/// Asks the peer for missing spares: after the handshake, after a new path took a spare, and after a cid_immediate NewConnectionId that answered no request of ours dropped the spares (RFC 9147, Section 9; RFC 9853, Section 9).
		/// </summary>
		/// <remarks>
		/// DTLS 1.3 only, only while this session writes a non-empty connection ID, and only while no request of ours is unfulfilled (RFC 9147, Section 9).
		/// The request waits for the ACK of the previous one (Section 5.8.4).
		/// </remarks>
		//= 9147-5.8.4-5 9147-9-7 9147-9-10 9147-9-12 9147-9-15 9853-9-1
		public void RequestSpares()
		{
			if (_session._protocol is not Versions.V13 || !IsNegotiated || Peer.Length is 0 || _requestUnfulfilled || _spares.Count >= _spareTarget || _session._localClosed)
			{
				return;
			}

			// Built when it goes out, so it asks for what is missing then.
			// Unfulfilled as soon as it is queued.
			_session.SendWhenIdle(FlightCategory.RequestConnectionId, () => _session.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [(byte)Math.Max(1, _spareTarget - _spares.Count)]));
			_requestUnfulfilled = true;
		}

		/// <summary>Peeks so that a challenge too big for its buffer leaves the spare in place.</summary>
		//= 9853-9-1
		public byte[]? PeekSpare()
		{
			return _spares.TryPeek(out byte[]? spare) ? spare : null;
		}

		/// <summary>
		/// Takes the oldest spare for a challenge to a new path.
		/// It counts as written from now on, and the replacement request goes out with the current connection ID, on the current path.
		/// </summary>
		//= 9147-9-3 9147-9-10 9853-9-1
		public byte[] TakeSpare()
		{
			byte[] spare = _spares.Dequeue();
			Remember(spare);
			RequestSpares();
			return spare;
		}

		/// <summary>Moves every later record to a connection ID no other path saw; see <see cref="EngineCore.UseNewPeerConnectionId" />.</summary>
		/// <remarks>
		/// The new ID goes onto the write keys before another spare is requested, as the request may go out at once on the new path, where the old ID would link the two paths (RFC 9147, Section 9).
		/// </remarks>
		//= 9147-9-9 9147-11-8 9853-9-1
		public bool UseNew()
		{
			if (_session._protocol is not Versions.V13 || !IsNegotiated || Peer.Length is 0)
			{
				return false;
			}

			byte[]? answered = _session.PathResponded ? AnsweredNewPath : null;
			AnsweredNewPath = null;
			if (answered is not null)
			{
				// The challenge that took it already asked for another spare.
				Switch(answered);
				return true;
			}

			if (!_spares.TryDequeue(out byte[]? spare))
			{
				RequestSpares();
				return false;
			}

			Switch(spare);
			RequestSpares();
			return true;
		}

		/// <summary>Applies to every later record, retransmissions included.</summary>
		//= 9147-4-8 9147-9-1 9147-9-9 9853-9-1
		private void Switch(byte[] connectionId)
		{
			Remember(Peer);
			Peer = connectionId;
			_session.ConnectionInfoVersion++;
			foreach (RecordProtection keys in _session._writeEpochs.All)
			{
				keys.ConnectionId = Peer;
			}
		}

		private void Remember(byte[] connectionId)
		{
			if (_used.Count is MaxRememberedUsed)
			{
				_used.Dequeue();
			}

			_used.Enqueue(connectionId);
		}

		/// <summary>Keeps a spare that is new and leaves room for handshake fragments (<see cref="Fits" />); others are discarded (RFC 9147, Section 9).</summary>
		/// <remarks>
		/// An empty ID would change the record format, not the connection ID, so it is no spare.
		/// A spare that does not fit is dropped rather than refused, as nothing obliges this session to use it; a cid_immediate ID must be used, so <see cref="CheckFits" /> refuses it.
		/// </remarks>
		//= 9147-9-3 9147-9-4
		private void AddSpare(byte[] connectionId)
		{
			if (connectionId.Length is 0 || !Fits(connectionId.Length, _session._datagramMtu) || _spares.Count >= DtlsEngineOptions.MaxSpareConnectionIdCount
				|| connectionId.AsSpan().SequenceEqual(Peer) || Contains(_spares, connectionId) || Contains(_used, connectionId))
			{
				return;
			}

			_spares.Enqueue(connectionId);
		}

		private static bool Contains(Queue<byte[]> connectionIds, byte[] connectionId)
		{
			foreach (byte[] known in connectionIds)
			{
				if (known.AsSpan().SequenceEqual(connectionId))
				{
					return true;
				}
			}

			return false;
		}

		/// <summary>The body of a cid_spare NewConnectionId with up to <paramref name="wanted" /> new connection IDs.</summary>
		/// <remarks>Generator exceptions propagate as application failures (<see cref="ApplicationFailure" />).</remarks>
		//= 9147-9-11 9147-9-13
		private byte[] Issue(int wanted)
		{
			int count = Math.Min(wanted, Math.Min(MaxIssuedPerAnswer, MaxIssued - _issued.Count));
			BufferWriter writer = new();
			int list = writer.BeginVector(2);
			for (int i = 0; _generator is { } generator && i < count; ++i)
			{
				byte[] connectionId = new byte[Local.Length];
				if (!Generate(generator, connectionId) || Receives(connectionId))
				{
					break;
				}

				_issued.Add(connectionId);
				writer.WriteVector8(connectionId);
			}

			writer.EndVector(list, 2);
			writer.WriteUInt8(CidSpare);
			return writer.ToArray();
		}

		/// <summary>Wraps what the generator throws inside an engine call as the application's (<see cref="EngineCall" />).</summary>
		private static bool Generate(DtlsConnectionIdGenerator generator, Span<byte> connectionId)
		{
			using EngineCall.Scope application = EngineCall.EnterApplicationCode(out bool withinCall);
			try
			{
				return generator(connectionId);
			}
			catch (Exception exception) when (withinCall)
			{
				throw new ApplicationFailure(exception);
			}
		}

		/// <summary>
		/// The longest peer connection ID this session writes or may switch to (<see cref="UseNew" />); 0 before negotiation.
		/// IDs taken by challenges to new paths are counted by <see cref="ReturnRoutability.LongestConnectionId" />.
		/// </summary>
		public int LongestWritable
		{
			get
			{
				if (!IsNegotiated)
				{
					return 0;
				}

				int longest = Math.Max(Peer.Length, AnsweredNewPath?.Length ?? 0);
				foreach (byte[] spare in _spares)
				{
					longest = Math.Max(longest, spare.Length);
				}

				return longest;
			}
		}

		/// <summary>
		/// Whether <paramref name="mtu" />-byte datagrams, capped at the handshake back-off size, leave room for a <see cref="MinFragmentSize" />-byte handshake fragment beside a <paramref name="length" />-byte peer connection ID.
		/// </summary>
		/// <remarks>
		/// Connection IDs of any length must be sendable (RFC 9146, Section 3), but the datagram size bounds what fits.
		/// Room for a fragment is also room for application data, so an application data record never exceeds the datagram.
		/// </remarks>
		//= 9146-3-2
		public static bool Fits(int length, int mtu)
		{
			return Math.Min(mtu, BackoffMtu) - MaxRecordOverheadWithoutConnectionId - length - HandshakeMessage.HeaderSize >= MinFragmentSize;
		}

		/// <summary>Refuses a peer connection ID that leaves no room for handshake fragments (<see cref="Fits" />).</summary>
		//= 9146-3-2
		private void CheckFits(int length)
		{
			if (!Fits(length, _session._datagramMtu))
			{
				throw AlertException.HandshakeFailure($"A {length}-byte connection ID leaves no room for handshake fragments in {_session._datagramMtu}-byte datagrams.");
			}
		}
	}
}
