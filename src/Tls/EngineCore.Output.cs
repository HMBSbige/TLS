using System.Buffers;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

internal sealed partial class EngineCore
{
	internal const int MinDatagramMtu = 256;

	/// <summary>The largest UDP payload over IPv4.</summary>
	internal const int MaxDatagramMtu = 65507;

	/// <summary>Unanswered retransmissions of a flight after which handshake records shrink (RFC 9147, Section 4.4: "2-3 seems appropriate").</summary>
	//= 9147-4.4-14
	private const int RetransmissionsBeforeBackoff = 2;

	/// <summary>The datagram size handshake records back off to: IPv4's 576-byte minimum reassembly size less the base IP and UDP headers.</summary>
	//= 9147-4.4-7 9147-4.4-14
	private const int BackoffMtu = 548;

	/// <summary>RFC 9147, Section 5.8.3: "DTLS stacks SHOULD NOT send more than 10 records in a single transmission."</summary>
	//= 9147-5.8.3-1
	internal const int MaxRecordsPerTransmission = 10;

	/// <summary>The bytes of one record number in an ACK: the epoch and the sequence number (RFC 9147, Section 7).</summary>
	private const int RecordNumberSize = 16;

	//= 9147-4-9
	private readonly Queue<QueuedDatagram> _output = new();
	private readonly WriteEpochs _writeEpochs;
	private readonly OutgoingFlights _flights = new();
	private readonly RetransmissionTimer _timer;
	private readonly Acknowledgements _acknowledgements = new();

	/// <summary>The next DTLS message_seq, or 65536 when exhausted (RFC 9147, Section 5.2).
	/// Unused in TLS.</summary>
	private int _nextSendSequence;
	private int _datagramMtu;

	/// <summary>Resent when input keeps coming after the failure.</summary>
	private FailureAlert? _failureAlert;

	/// <summary>Whether handshake records have backed off to <see cref="BackoffMtu" />, after unanswered retransmissions or a datagram the transport refused.</summary>
	private bool _mtuBackedOff;

	private int _packedMtu;

	/// <summary>The category sent first by the next multi-flight transmission: the first one the previous transmission had no room for (<see cref="TransmitInTurn" />).</summary>
	private int _transmissionTurn;

	/// <summary>Whether an acknowledgement is being processed, and the flights that it starts wait to be sent together afterwards (<see cref="GatherFlights" />).</summary>
	private bool _gathering;

	//= 7925-A.1-1 9147-4.3-3
	private int HandshakeMtu => _mtuBackedOff ? Math.Min(_datagramMtu, BackoffMtu) : _datagramMtu;

	/// <summary>How many record numbers the ACK list keeps: at least those that one ACK holds, and enough for a flight of long messages in short records.</summary>
	/// <remarks>
	/// The ACKs that follow list what one had no room for (<see cref="Acknowledgements.RetainUnlisted" />), but a record that the list dropped looks lost.
	/// A peer that resends a message until every record of it is acknowledged, as OpenSSL does, would then never stop.
	/// </remarks>
	//= 9147-7-3 9147-7-4
	private int AckListLimit => Math.Max(1024, HandshakeMtu / RecordNumberSize);

	/// <summary>Sends a flight and, in DTLS, retains it for retransmission in place of the previous flight of its category (RFC 9147, Section 5.8.1).</summary>
	/// <remarks>
	/// A handshake flight implicitly acknowledges the peer's previous flight, so pending ACK records are dropped (RFC 9147, Section 7).
	/// After the handshake an ACK may cover several flights, so the list stays.
	/// </remarks>
	//= 9147-3.1-C1 9147-5.8.2-9 9147-7-4 9147-7.1-5 9147-7.1-7
	private void SendFlight(OutgoingFlight flight)
	{
		if (!_flights.IsOpen(flight.Category))
		{
			return;
		}

		if (_stream is not null)
		{
			SendStreamFlight(flight);
			return;
		}

		long time = TimeProvider.GetTimestamp();
		if (flight.Category is FlightCategory.Handshake)
		{
			_acknowledgements.Clear();
			// A repeat of the peer's flight in the same input showed the loss of the flight that this one replaces.
			_flightLossShown = false;
		}

		// RFC 9147, Section 5.8.2: a flight after a long idle period may reset the timer.
		if (flight.ArmsTimer)
		{
			_timer.Resume(time);
		}

		_flights.Start(flight);
		if (_gathering)
		{
			// Its progress deadline counts from now, so the timer does not take the session for idle meanwhile.
			flight.ProgressedAt = time;
			flight.AwaitsRoom = true;
			return;
		}

		Transmit(flight, lossShown: false, time);
		flight.StartTimer(_timer, time);
	}

	/// <summary>
	/// Holds flights started while an acknowledgement is processed, until <see cref="FlightGathering.Send" /> sends them together; a nested gathering joins the outer one.
	/// Disposing ends the gathering, also when processing throws.
	/// </summary>
	private FlightGathering GatherFlights()
	{
		bool owner = !_gathering;
		_gathering = true;
		return new FlightGathering(this, owner);
	}

	private readonly ref struct FlightGathering(EngineCore core, bool owner)
	{
		/// <summary>Ends the gathering and sends its flights, and those that an earlier transmission had no room for, with <paramref name="others" />; a nested gathering sends only the latter.</summary>
		/// <param name="others">One bit per category, such as the rest of partly acknowledged flights.</param>
		public void Send(int others = 0)
		{
			Dispose();
			core.SendGathered(owner ? others | core._flights.AwaitingRoom : others);
		}

		public void Dispose()
		{
			if (owner)
			{
				core._gathering = false;
			}
		}
	}

	/// <summary>
	/// Sends what an acknowledgement released (what is left of partly acknowledged flights, RFC 9147, Section 7.2, the flights it started, and those that wait for room) in one transmission of at most <see cref="MaxRecordsPerTransmission" /> records (Section 5.8.3).
	/// The timers of these flights restart: a flight left out goes with the next acknowledgement or expiry, not at once, which would send ten more records for the same acknowledgement.
	/// </summary>
	/// <param name="flights">One bit per category.</param>
	//= 9147-5.8.3-1 9147-7.2-2
	private void SendGathered(int flights)
	{
		if (flights is 0)
		{
			return;
		}

		long now = TimeProvider.GetTimestamp();
		TransmitInTurn(flights, resume: true, now);
		StartTimers(flights, now);
	}

	/// <summary>Starts the timers of <paramref name="flights" />, one bit per category, over at <paramref name="now" />, the clock reading of their transmission.</summary>
	private void StartTimers(int flights, long now)
	{
		ReadOnlySpan<OutgoingFlight?> all = _flights.All;
		for (int i = 0; i < all.Length; ++i)
		{
			if ((flights & (1 << i)) is not 0)
			{
				all[i]?.StartTimer(_timer, now);
			}
		}
	}

	/// <summary>
	/// The earliest time since which a timer-driven flight has made no progress (<see cref="OutgoingFlight.ProgressedAt" />).
	/// A flight fails at the deadline counted from then, so a long flight goes on while its ACKs bring progress.
	/// </summary>
	//= 9147-5.10-3
	private long? UnacknowledgedSince()
	{
		long? oldest = null;
		foreach (OutgoingFlight? flight in _flights.All)
		{
			if (flight is { IsAcknowledged: false, ArmsTimer: true, ProgressedAt: { } progressedAt } && (oldest is not { } current || progressedAt < current))
			{
				oldest = progressedAt;
			}
		}

		return oldest;
	}

	/// <summary>
	/// Sends a post-handshake flight now, or once the previous flight of its category is acknowledged (RFC 9147, Section 5.8.4) and a pending KeyUpdate's keys apply: no post-handshake message follows a KeyUpdate in its epoch (draft-ietf-tls-rfc9147bis-02, Section 8).
	/// </summary>
	/// <remarks>Building the flight at transmission time selects the active write epoch.</remarks>
	//= 9147-5.8.4-2 9147-5.8.4-4 9147-5.8.4-5 9147-9-5 9846-4.7.2-5
	private void SendWhenIdle(FlightCategory category, Action send)
	{
		if (!_flights.IsOpen(category))
		{
			return;
		}

		if (_stream is not null)
		{
			send();
			return;
		}

		if (_flights.IsBusy(category) || _keyUpdates.IsPending)
		{
			_flights.Wait(category, send);
			return;
		}

		send();
	}

	/// <summary>
	/// Ends the flights at our close_notify, after which we send no more messages (RFC 9846, Section 6.1), and drops write keys only retransmissions used (RFC 9147, Section 4.2.1).
	/// A later ACK acknowledges nothing, so no acknowledgement action, such as a KeyUpdate key switch, runs.
	/// </summary>
	//= 9147-4.2.1-5 9846-7.2-1
	private void EndFlights()
	{
		_flights.End();
		ReleaseUnusedWriteKeys();
	}

	/// <summary>
	/// Ends the flights at the peer's close_notify, after which it acknowledges nothing (RFC 9846, Section 6.1; RFC 9147, Section 5.10).
	/// Only the client's answers to CertificateRequests continue, as the client must send them (RFC 9846, Section 4.7.2) and the server still reads them.
	/// </summary>
	/// <remarks>
	/// Reordering can deliver a request after the close_notify (RFC 9147, Section 5.10), so an answer may still start.
	/// Each answer is resent on its timer until its deadline ends it quietly (<see cref="EndUnacknowledgeableFlights" />).
	/// None starts while a KeyUpdate of ours is pending, as nothing may follow it in its epoch (draft-ietf-tls-rfc9147bis-02, Section 8).
	/// </remarks>
	//= 9147-4.2.1-5 9147-5.10-4 9846-4.7.2-2 9846-7.2-1
	private void EndFlightsAtPeerClosure()
	{
		FlightCategory? answers = _settings.IsServer ? null : FlightCategory.ClientAuthentication;
		_flights.EndAllBut(answers, keptStarts: !_keyUpdates.IsPending);
		ReleaseUnusedWriteKeys();
	}

	/// <summary>Starts the idle period that may reset the timer (RFC 9147, Section 5.8.2) once no flight waits for it.</summary>
	private void IdleTimerOnceNothingWaits()
	{
		if (UnacknowledgedSince() is null)
		{
			_timer.Idle();
		}
	}

	/// <summary>After the peer's close_notify, quietly ends flights past their deadline and sends the next waiting answer.</summary>
	//= 9147-5.10-3 9846-4.7.2-2
	private void EndUnacknowledgeableFlights(long now)
	{
		foreach (OutgoingFlight? flight in _flights.All)
		{
			if (flight is { IsAcknowledged: false, ArmsTimer: true, ProgressedAt: { } since } && now >= HandshakeTimeoutAt(since))
			{
				_flights.Remove(flight);
			}
		}

		IdleTimerOnceNothingWaits();
		ReleaseUnusedWriteKeys();
		SendWaiting();
	}

	/// <summary>Sends the next waiting flight of each idle category, unless a pending KeyUpdate of ours holds them for its keys.</summary>
	//= 9147-5.8.4-4
	private void SendWaiting()
	{
		while (!_keyUpdates.IsPending && _flights.TryTakeWaiting(out Action? send))
		{
			send();
		}
	}

	/// <summary>Marks a flight acknowledged, then applies the keys of a pending KeyUpdate that waited for it and sends waiting flights.</summary>
	/// <remarks>
	/// The flight releases its messages (<see cref="OutgoingFlight.Release" />), except before the version is known: a ServerHello that selects DTLS 1.2 takes the acknowledgement back (<see cref="AwaitWholeFlight12" />).
	/// </remarks>
	//= 6347-4.2.4.1-2 7925-11-2 9147-5.8.2-7 9147-5.8.2-8 9147-5.8.2-9 9147-5.8.3-1 9147-7.2-3
	private void CompleteFlight(OutgoingFlight flight)
	{
		flight.IsAcknowledged = true;
		if (_protocol is not Versions.None)
		{
			flight.Release();
		}

		// A flight acknowledged without a retransmission adjusts the timer to its round trip (RFC 9147, Section 5.8.2).
		if (flight is { Retransmitted: false, RoundTripMeasured: false, SentAt: { } sentAt })
		{
			TimeSpan elapsed = TimeProvider.GetElapsedTime(sentAt);
			if (flight.MeasuresRoundTrip)
			{
				_timer.Measure(elapsed);
			}
			else
			{
				_timer.Lower(elapsed);
			}

			flight.RoundTripMeasured = true;
		}

		IdleTimerOnceNothingWaits();

		using FlightGathering gathering = GatherFlights();
		flight.OnAcknowledged?.Invoke();
		_keyUpdates.TryActivateNextWriteKeys();
		ReleaseUnusedWriteKeys();
		SendWaiting();
		gathering.Send();
	}

	/// <summary>
	/// Makes the handshake flight wait for <paramref name="last" />, the end of the peer's DTLS 1.2 flight: part of that flight neither ends the wait nor restarts the timer (RFC 6347, Section 4.2.4).
	/// </summary>
	/// <remarks>
	/// The ServerHello acknowledged the flight before it told the version, as in DTLS 1.3 (RFC 9147, Section 7.2).
	/// That acknowledgement is taken back, and the timer continues with the round trip the ServerHello measured.
	/// </remarks>
	//= 6347-4.2.4-C1
	private void AwaitWholeFlight12(HandshakeType last)
	{
		if (_stream is not null)
		{
			return;
		}

		if (_flights[FlightCategory.Handshake] is not { } flight)
		{
			return;
		}

		flight.AnsweredBy = last;
		if (flight.IsAcknowledged)
		{
			flight.IsAcknowledged = false;
			_timer.CancelIdle();
		}
	}

	/// <summary>
	/// Disposes earlier write keys once no outstanding flight needs them for retransmission (RFC 9147, Section 4.2.1) and the application keys write everything that follows, ACKs and alerts included.
	/// </summary>
	//= 9147-4.2.1-5 9846-7.2-1
	private void ReleaseUnusedWriteKeys()
	{
		_writeEpochs.RemoveEarlierThanApplication(IsWriteEpochInUse);
	}

	/// <summary>
	/// TLS 1.3: disposes the handshake write keys once our Finished has gone out, as the application keys write everything after it, alerts included (RFC 9846, Section 6), and nothing is resent over a stream (Section 7.2).
	/// DTLS keeps them for retransmission (<see cref="ReleaseUnusedWriteKeys" />).
	/// </summary>
	//= 9846-7.2-1
	private void ReleaseHandshakeWriteKeys()
	{
		if (_stream is not null)
		{
			_writeEpochs.RemoveEarlierThan(HandshakeEpoch + 1);
		}
	}

	//= 9147-4.2.1-5 9846-7.2-1
	private bool IsWriteEpochInUse(ulong epoch)
	{
		foreach (OutgoingFlight? flight in _flights.All)
		{
			if (flight is { IsAcknowledged: false } && flight.UsesEpoch(epoch))
			{
				return true;
			}
		}

		return false;
	}

	/// <summary>Resends the flights whose timer fired, in one transmission, and backs the timer off for those that start over (<see cref="RetransmissionTimer.BackOff" />; RFC 9147, Sections 5.8.1 and 5.8.2).</summary>
	/// <remarks>
	/// The flights take turns at the <see cref="MaxRecordsPerTransmission" /> records (Section 5.8.3, <see cref="TransmitInTurn" />).
	/// The parts of a longer flight follow each other at one interval, as together they send it once.
	/// A peer that sends no ACK before it has the whole flight gets them by the timer alone, and doubling it at each part would outlast the handshake.
	/// Only flights that send records count as retransmitted for MTU backoff and round-trip measurement.
	/// A flight left out goes with the next ACK that brings any flight on, or at the next expiry, whose turn starts with it, rather than at once, which would send ten more records on each call.
	/// </remarks>
	//= 6347-4.1.1.1-11 7925-11-2 9147-4.4-14 9147-5.8.2-1 9147-5.8.3-1
	private void RetransmitDue(long now)
	{
		ReadOnlySpan<OutgoingFlight?> flights = _flights.All;
		int due = 0;
		int startingOver = 0;
		for (int i = 0; i < flights.Length; ++i)
		{
			if (flights[i] is { IsAcknowledged: false, RetransmitAt: { } at } flight && now >= at)
			{
				due |= 1 << i;
				startingOver |= flight.HasUnsent ? 0 : 1 << i;
				// RFC 9147, Section 4.4: unanswered retransmissions with an unknown path MTU suggest smaller records may get through.
				// A timer that early application data brought forward is no such sign, as the data shows the flight arrived.
				if (!flight.BroughtForward && flight.TimerRetransmissions >= RetransmissionsBeforeBackoff)
				{
					BackOffMtu("unanswered retransmissions");
				}
			}
		}

		if (due is 0)
		{
			return;
		}

		int sent = TransmitInTurn(due, resume: true, now);
		int count = 0;
		for (int i = 0; i < flights.Length; ++i)
		{
			if ((sent & (1 << i)) is not 0 && flights[i] is { Transmissions: > 1 } flight)
			{
				++count;
				if (!flight.BroughtForward)
				{
					++flight.TimerRetransmissions;
				}

				if ((startingOver & (1 << i)) is not 0)
				{
					_timer.BackOff(flight.TimerStartedAt, now);
				}
			}
		}

		_logger.FlightsRetransmitted(count, PeerEndPoint, _timer.Value);
		StartTimers(due, now);
	}

	/// <returns>Whether flight datagrams were dropped and resent, so DtlsTransport must drop those it already dequeued.</returns>
	//= 6347-4.1.1.1-10 9147-4.4-7 9147-4.4-13 9846-4.7.3-5
	public bool HandleDatagramTooBig()
	{
		using CallEntry entry = EnterCall();
		ObjectDisposedException.ThrowIf(_disposed, Owner);
		if (_failure is not null || !_started)
		{
			return false;
		}

		_keyUpdates.EndSend(accepted: false);
		BackOffMtu("a datagram too big for the path");
		if (HandshakeMtu >= _packedMtu)
		{
			return false;
		}

		try
		{
			using EngineCall.Scope call = EngineCall.Begin();
			long now = TimeProvider.GetTimestamp();
			DropQueuedFlights();
			TransmitInTurn(_flights.Unacknowledged, resume: false, now);
			return true;
		}
		catch (Exception exception)
		{
			throw Halt(exception);
		}
	}

	/// <summary>
	/// Drops queued flight datagrams, which <see cref="HandleDatagramTooBig" /> resends smaller, and keeps one-off records (ACK, alert, path_challenge answer) in order.
	/// Nothing resends those: a path_challenge gets exactly one answer (RFC 9853, Section 5.4), and it is short enough to fit the backed-off size beside the peer's connection ID (<see cref="ConnectionIds.Fits" />).
	/// </summary>
	//= 9853-5.4-2
	private void DropQueuedFlights()
	{
		for (int left = _output.Count; left > 0; --left)
		{
			QueuedDatagram queued = _output.Dequeue();
			if (!queued.OfFlight)
			{
				_output.Enqueue(queued);
			}
		}
	}

	private void BackOffMtu(string cause)
	{
		if (!_mtuBackedOff)
		{
			_mtuBackedOff = true;
			_logger.HandshakeRecordsShrunk(PeerEndPoint, HandshakeMtu, cause);
		}
	}

	/// <summary>Sends flights in one transmission of at most <see cref="MaxRecordsPerTransmission" /> records in DTLS 1.3 (RFC 9147, Section 5.8.3).</summary>
	/// <remarks>
	/// Flights take turns in category order, starting with the first one the previous transmission had no room for, so a long flight holds none of the others back (Section 5.8.4).
	/// The whole transmission uses the caller's clock reading, so the deadlines the caller arms agree.
	/// </remarks>
	/// <param name="due">One bit per category (<see cref="OutgoingFlights.All" />).</param>
	/// <param name="resume">As for <see cref="Transmit(FlightPacker, OutgoingFlight, bool, bool, long)" />.</param>
	/// <param name="now">As for <see cref="Transmit(FlightPacker, OutgoingFlight, bool, bool, long)" />.</param>
	/// <returns>The flights that sent at least one record, one bit each.</returns>
	//= 9147-5.8.3-1
	private int TransmitInTurn(int due, bool resume, long now)
	{
		ReadOnlySpan<OutgoingFlight?> flights = _flights.All;
		FlightPacker packer = CreatePacker();
		int sent = 0;
		int? leftOut = null;
		for (int turn = 0; turn < flights.Length; ++turn)
		{
			int i = (_transmissionTurn + turn) % flights.Length;
			if ((due & (1 << i)) is 0 || flights[i] is not { CanTransmit: true } flight)
			{
				continue;
			}

			if (packer.IsFull)
			{
				flight.AwaitsRoom = true;
				leftOut ??= i;
				continue;
			}

			Transmit(packer, flight, resume, lossShown: false, now);
			sent |= 1 << i;
		}

		packer.Finish();
		_transmissionTurn = leftOut ?? _transmissionTurn;
		return sent;
	}

	//= 9147-4.2.1-5 9147-5.8.3-1
	private void Transmit(OutgoingFlight flight, bool lossShown, long now)
	{
		FlightPacker packer = CreatePacker();
		Transmit(packer, flight, resume: true, lossShown, now);
		packer.Finish();
	}

	/// <summary>
	/// Packs <paramref name="flight" /> into the transmission of <paramref name="packer" />.
	/// Callers check <see cref="FlightPacker.IsFull" /> so only flights that send a record count as retransmissions.
	/// </summary>
	/// <remarks>
	/// <paramref name="resume" /> goes on with what is left of the flight rather than starting over (<see cref="OutgoingFlight.BeginTransmission" />); the rest goes out on the next timer, as ACKs arrive, or as the peer repeats its flight (RFC 9147, Section 5.8.3).
	/// <paramref name="lossShown" /> tells that the peer asks for the flight again, as one does that lacks the ServerHello.
	/// <paramref name="now" /> is the transmission's clock reading, which a first transmission records as the flight's start.
	/// </remarks>
	//= 9147-4.2.1-5 9147-5.8.3-1
	private void Transmit(FlightPacker packer, OutgoingFlight flight, bool resume, bool lossShown, long now)
	{
		flight.SentAt ??= flight.ProgressedAt = now;
		flight.BeginTransmission(resume);
		// Unless the peer shows a loss, the ServerHello must not put off the end of the flight by a timer: a peer that sends no ACK before it has the whole flight (RFC 9147, Section 7.3) would wait for it even when nothing is lost.
		if (flight.ServerHelloToRepeat is { } serverHello && (lossShown || !packer.FitsOnlyWithout(serverHello, flight)))
		{
			serverHello.MarkUnsent();
		}

		// Only ACKs under DTLS 1.3 keys read which fragments a record carried: DTLS 1.2 has none, and none tells of a ClientHello sent before the version is known (RFC 9147, Section 7).
		packer.Pack(flight, trackRecords: _protocol is Versions.V13);
	}

	/// <summary>
	/// DTLS 1.3 limits a transmission to <see cref="MaxRecordsPerTransmission" /> records, as its ACKs let the rest follow.
	/// DTLS 1.2 has no ACKs (RFC 6347, Section 4.2.4) and sends the whole flight, as does a ClientHello before the version is known.
	/// </summary>
	//= 7925-A.1-1 9147-4.4-13 9147-5.8.3-1
	private FlightPacker CreatePacker()
	{
		_packedMtu = HandshakeMtu;
		return new FlightPacker(_writeEpochs, _packedMtu, _protocol is Versions.V13 ? MaxRecordsPerTransmission : int.MaxValue, _output);
	}

	/// <summary>Tests: seals any content under the current write keys, as a faulty peer would.</summary>
	internal byte[] ProtectRecord(ContentType type, ReadOnlySpan<byte> content)
	{
		RecordProtection keys = _writeEpochs.Application ?? throw new InvalidOperationException();
		byte[] datagram = new byte[keys.Overhead + content.Length];
		int length = keys.Seal(type, content, datagram);
		return datagram.AsSpan(0, length).ToArray();
	}

	/// <summary>Tests: seals any content under the write keys of an epoch, as a faulty peer would.</summary>
	internal byte[] ProtectRecord(ContentType type, ReadOnlySpan<byte> content, ulong epoch)
	{
		byte[] datagram = new byte[_writeEpochs.GetOverhead(epoch) + content.Length];
		int length = _writeEpochs.Write(epoch, type, content, datagram, out _);
		return datagram.AsSpan(0, length).ToArray();
	}

	/// <summary>
	/// Sends a record under <see cref="AlertEpoch" />.
	/// DTLS queues it as its own datagram and returns it; TLS writes it to the stream and returns an empty array.
	/// After our close_notify it sends nothing and returns null (<see cref="CloseWriteSide" />).
	/// </summary>
	//= 9846-4.5.3-4 9846-5-5 9846-A.1-1 9853-4-1
	private byte[]? SendRecord(ContentType type, ReadOnlySpan<byte> payload)
	{
		//= 9846-6.1-6 9846-6.1-7
		if (_writeEpochs.IsClosed)
		{
			return null;
		}

		ulong epoch = AlertEpoch;
		if (_streamWriter is { } writer)
		{
			// TLS resends nothing, so the record is not kept.
			writer.Write(type, payload, epoch);
			return [];
		}

		// Brackets the write, so a KeyUpdate that the record triggers is queued after it.
		_writeEpochs.BeginWrite();
		byte[] datagram = new byte[_writeEpochs.GetOverhead(epoch) + payload.Length];
		int length = _writeEpochs.Write(epoch, type, payload, datagram, out _);
		// The overhead reserves the minimum inner plaintext of a short-tag DTLS 1.3 record (RecordProtection.GetOverhead), so the array may need trimming.
		byte[] queued = length == datagram.Length ? datagram : datagram.AsSpan(0, length).ToArray();
		_output.Enqueue(new QueuedDatagram(queued, OfFlight: false));
		_writeEpochs.EndWrite();
		return queued;
	}

	/// <summary>The write epoch for <see cref="SendRecord" /> and direct alerts: the highest whose keys the peer can have.</summary>
	/// <remarks>
	/// A 1.3 server writes unprotected until the ServerHello and the first records under its handshake keys have gone out, so the client can read an alert, for instance when signing the CertificateVerify fails (RFC 9846, Section 6.2).
	/// A client installs keys only from what the server sent, so the server has them.
	/// 1.2 switches with its own ChangeCipherSpec (RFC 5246, Section 7.1), so its alerts go unprotected until then (RFC 6347, Section 4.1).
	/// </remarks>
	//= 5246-7.1-1 5246-7.1-2 9846-5-5 9846-6.2-2 9846-A.1-1
	private ulong AlertEpoch => _protocol switch
	{
		Versions.V12 when _writeEpochs.Application is null && !_writeEpochs.ChangeCipherSpecSent => 0,
		Versions.V13 when _settings.IsServer && _writeEpochs.HighestWritten is 0 => 0,
		_ => _writeEpochs.Application?.Epoch ?? _writeEpochs.Highest
	};

	/// <summary>Sends an alert as <see cref="SendRecord" /> does and logs it; null after our close_notify.</summary>
	//= 9846-5-5 9846-5.1-10 9846-5.1-11 9846-5.1-12 9846-5.4-3 9846-6.2-6
	private byte[]? SendAlert(byte level, TlsAlertDescription description)
	{
		if (SendRecord(ContentType.Alert, [level, (byte)description]) is not { } datagram)
		{
			return null;
		}

		QueueAlert((TlsAlertLevel)level, description, received: false);
		return datagram;
	}

	/// <summary>Acknowledges the listed handshake records: the current flight's, or after the handshake those of the peer's recent flights (RFC 9147, Section 7).</summary>
	/// <remarks>
	/// The ACK holds as many record numbers as fit in one record and datagram, under the highest epoch we send in (Section 7).
	/// It lists first the records no ACK has listed, the newest of them when not all fit, and fills the room left with the most recently acknowledged (Section 7.1).
	/// During the handshake our next flight acknowledges the records it had no room for; after it, the next ACK lists them.
	/// After our close_notify nothing goes out (RFC 9846, Section 6.1).
	/// </remarks>
	//= 8449-4-1 9147-4.3-2 9147-7-3 9147-7-5 9147-7-6 9147-7-7 9147-7.1-9 9846-4.5.3-4 9846-5-5
	private void SendAck()
	{
		if (_stream is not null)
		{
			return;
		}

		if (_localClosed)
		{
			_acknowledgements.Cancel();
			return;
		}

		ulong ackEpoch = _writeEpochs.Application?.Epoch ?? _writeEpochs.Highest;
		int capacity = Math.Max(0, (Math.Min(HandshakeMtu - _writeEpochs.GetOverhead(ackEpoch), _writeEpochs.GetMaxContentLength(ackEpoch)) - 2) / RecordNumberSize);
		// Held records go into this ACK unless they wait for their messages to be processed.
		_acknowledgements.ListBuffered(AckListLimit);
		long now = TimeProvider.GetTimestamp();
		byte[] ack = ArrayPool<byte>.Shared.Rent(_acknowledgements.GetLength(capacity));
		try
		{
			SendRecord(ContentType.Ack, ack.AsSpan(0, _acknowledgements.Take(ack, capacity, now)));
		}
		finally
		{
			ArrayPool<byte>.Shared.Return(ack);
		}

		// With room for no record, the next ACK would list none either.
		if (IsHandshakeComplete && capacity > 0)
		{
			_acknowledgements.RetainUnlisted(now + Timestamps.ToTicks(TimeProvider, AckDelay));
		}
	}

	/// <summary>Tests: rewrites each outgoing handshake message body, as a faulty peer would.</summary>
	/// <remarks>The handshake transcript takes the rewritten body, but that of a post-handshake authentication takes the body before the rewrite, except a Certificate's, which is rewritten before any compression.</remarks>
	internal Func<HandshakeType, byte[], byte[]>? OutgoingMessageFilter { get; set; }

	/// <summary>Tests: sees each resumed session secret a server takes from a ticket, cache or store, to check it is erased.</summary>
	internal Action<byte[]>? ResumptionSecretTaken { get; set; }

	/// <summary>Tests: sees each secret a server keeps for later connections, to check it is erased whatever the clock throws.</summary>
	internal Action<byte[]>? SessionSecretTaken { get; set; }

	/// <summary>Adds a handshake message to a flight and returns its message_seq in DTLS, zero in TLS.</summary>
	/// <remarks>
	/// TLS has no message_seq (RFC 9846, Section 4), so a TLS connection may send any number of messages.
	/// <paramref name="filtered" /> tells whether <see cref="OutgoingMessageFilter" /> already rewrote <paramref name="body" />.
	/// </remarks>
	//= 9147-5.2-C1 9846-4.7.2-5
	private ushort AddMessage(OutgoingFlight flight, HandshakeType type, byte[] body, ulong epoch, bool filtered = false)
	{
		// The 16-bit DTLS message_seq must not wrap because the peer would treat a new message as a retransmission.
		bool numbered = _stream is null;
		if (numbered && _nextSendSequence > ushort.MaxValue)
		{
			throw AlertException.InternalError("The handshake message sequence is exhausted.");
		}

		body = (filtered ? null : OutgoingMessageFilter?.Invoke(type, body)) ?? body;
		// The handshake header and transcript carry a 24-bit length (RFC 9846, Section 4; RFC 9147, Section 5.2); a longer body would be truncated silently.
		if (body.Length > BufferWriter.MaxUInt24)
		{
			throw new EncodingLimitException(body.Length, BufferWriter.MaxUInt24);
		}

		ushort sequence = numbered ? (ushort)_nextSendSequence++ : (ushort)0;
		flight.AddHandshake(type, sequence, body, epoch);
		if (!IsHandshakeComplete)
		{
			_context.Transcript.Add(type, sequence, body);
		}

		return sequence;
	}

	/// <summary>Sends a post-handshake message that the peer acknowledges; tests also use it to act as a faulty peer.</summary>
	internal void SendPostHandshakeMessage(HandshakeType type, byte[] body)
	{
		FlightCategory category = type switch
		{
			HandshakeType.NewSessionTicket => FlightCategory.NewSessionTicket,
			HandshakeType.KeyUpdate => FlightCategory.KeyUpdate,
			HandshakeType.NewConnectionId => FlightCategory.NewConnectionId,
			HandshakeType.RequestConnectionId => FlightCategory.RequestConnectionId,
			_ => FlightCategory.ClientAuthentication
		};
		SendPostHandshakeMessage(new OutgoingFlight(category) { NeedsAck = true }, type, body);
	}

	/// <summary>Tests: the post-handshake flights waiting for their category; a failed or disposed session keeps none.</summary>
	internal int WaitingFlightCount => _flights.WaitingCount;

	/// <summary>Tests: the message bytes flights keep for retransmission; a flight acknowledged for good keeps none.</summary>
	internal int FlightMessageBytes => _flights.MessageBytes;

	/// <summary>Tests: the unacknowledged record numbers of a category's last flight, to acknowledge as a peer would.</summary>
	internal (ulong Epoch, ulong Sequence)[] GetUnacknowledgedRecords(FlightCategory category)
	{
		return [.. _flights[category]?.UnacknowledgedRecords ?? []];
	}

	private void SendPostHandshakeMessage(OutgoingFlight flight, HandshakeType type, byte[] body)
	{
		SendPostHandshakeMessages(flight, type, [body]);
	}

	/// <summary>Sends post-handshake messages of one type as one flight (RFC 9147, Section 5.8.4).</summary>
	//= 9147-5.8.4-1
	private void SendPostHandshakeMessages(OutgoingFlight flight, HandshakeType type, List<byte[]> bodies)
	{
		ulong epoch = _writeEpochs.Application?.Epoch ?? throw new InvalidOperationException();
		foreach (byte[] body in bodies)
		{
			AddMessage(flight, type, body, epoch);
		}

		SendFlight(flight);
	}

	//= 9846-6-4
	private void ReleaseKeys()
	{
		_stream?.Dispose();
		_readEpochs.Dispose();
		_writeEpochs.Dispose();
		ClearSecrets();
	}
}
