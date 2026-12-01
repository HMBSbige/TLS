using Microsoft.Extensions.Logging;
using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Authentication;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>TCP's maximum segment lifetime (RFC 9293, Section 3.4.2) bounds how long earlier read epochs stay (RFC 9147, Section 4.2.1).</summary>
	//= 9147-4.2.1-2
	private static readonly TimeSpan MaximumSegmentLifetime = TimeSpan.FromMinutes(2);

	private readonly ReadEpochs _readEpochs;

	private ulong? _peerUpdateRequestedFor;

	private byte[]? _scratch;

	/// <summary>The span of <see cref="_scratch" /> that opening may write; only it is cleared on return to the pool.</summary>
	private int _scratchLength;

	/// <summary>Set when the input shows a lost flight (a repeated peer flight or an empty ACK), so ours is resent once the input is processed.</summary>
	private bool _flightLossShown;

	/// <summary>Set by the first protected record, or by a 1.3 ServerHello that moves the server to its handshake keys.</summary>
	private bool _peerProtects;

	private bool _recordAccepted;

	private long? _peerRetransmissionAnsweredAt;

	/// <summary>The number of the peer's close_notify record; records numbered after it are ignored, whatever their order of arrival.</summary>
	private (ulong Epoch, ulong Sequence)? _closeNotifyRecord;

	private ulong _lastPlaintextRecordSequence;

	private enum RecordOutcomeKind
	{
		None,
		ApplicationData,
		DestinationTooSmall,
		Closed
	}

	private readonly record struct RecordOutcome(RecordOutcomeKind Kind, int Length);

	/// <summary>Tests: the pool for records that do not open into the caller's buffer.</summary>
	internal ArrayPool<byte> RecordPool { get; set; } = ArrayPool<byte>.Shared;

	private Span<byte> RentScratch(int length)
	{
		_scratch = RecordPool.Rent(length);
		_scratchLength = length;
		return _scratch.AsSpan(0, length);
	}

	/// <summary>Returns the number of datagram bytes consumed.
	/// A framing error discards the remainder of the datagram.</summary>
	//= 6347-4.1.2.1-2 6347-4.1.2.7-1 6347-5-3 9147-4-8 9147-4-10 9147-4.1-3 9147-4.1-4 9147-4.5.2-1 9147-11-7 9853-5-1
	private int ProcessDatagramRecord(ReadOnlySpan<byte> datagram, Span<byte> applicationDestination, out RecordOutcome outcome)
	{
		outcome = default;
		if (!RecordFramer.TryRead(datagram, ReceiveConnectionId.Length, out RawRecord record))
		{
			DiscardRecord(RecordDiscardReason.Unframed, datagram.Length);
			return datagram.Length;
		}

		if ((record.IsUnified || record.Type is ContentType.Tls12Cid) && !_connectionIds.Receives(record.ConnectionId))
		{
			// RFC 9147, Section 4: a record of another association discards the rest of the datagram.
			DiscardRecord(RecordDiscardReason.ForeignConnectionId, datagram.Length);
			return datagram.Length;
		}

		_recordAccepted = false;
		try
		{
			if (record.IsUnified)
			{
				ProcessUnifiedRecord(record, applicationDestination, ref outcome);
			}
			else
			{
				ProcessDtls12Record(record, applicationDestination, ref outcome);
			}
		}
		finally
		{
			// The scratch holds plaintext, so what opening may have written is cleared before it returns to the pool.
			if (_scratch is { } scratch)
			{
				_scratch = null;
				CryptographicOperations.ZeroMemory(scratch.AsSpan(0, _scratchLength));
				RecordPool.Return(scratch);
			}
		}

		if (_recordAccepted && outcome.Kind is not RecordOutcomeKind.DestinationTooSmall)
		{
			AuthenticatedBytes += record.Length;
		}

		return record.Length;
	}

	//= 5246-6.2.1-2 5246-6.2.3-1 5246-6.2.3.3-4 5487-2-2 6066-4-8 6066-4-9 6066-11.2-C1 6347-4.1-2 6347-4.1-4 6347-4.1-5 6347-4.1-C1 6347-4.1.2.1-1 6347-4.1.2.1-2
	//= 6347-4.1.2.6-3 6347-4.1.2.6-4 6347-4.1.2.6-8 6347-4.1.2.7-1 6347-4.2.4-2 6347-4.2.4-3 6347-5-3 8449-4-7 9146-3-5 9146-3-6 9146-3-7
	//= 9146-6-2 9147-4-3 9147-4.1-4 9147-4.5.1-3 9147-4.5.1-6 9147-4.5.2-1 9147-4.5.2-4 9147-5.10-4 9147-6.1-1 9147-11-7 9846-5.1-17
	//= 9846-5.1-19 9846-6.1-1 9846-E-2
	private void ProcessDtls12Record(RawRecord record, Span<byte> applicationDestination, ref RecordOutcome outcome)
	{
		if (record.Epoch is 0)
		{
			if (GetPlaintextDiscardReason(record.Type, record.Payload) is { } reason)
			{
				DiscardRecord(reason, record.Length);
				return;
			}

			// No record number may repeat within an epoch, epoch 0 included (RFC 9147, Section 4.5.1; RFC 6347, Section 4.1.2.6), so a repeated datagram does not pass for a retransmission.
			// Epoch 0 tracks recent numbers individually so a forged high number cannot displace the entire replay window.
			if (!_readEpochs.Plaintext.TryAdd(record.Sequence))
			{
				IgnoreRecord(RecordDiscardReason.Replayed, record.Length);
				return;
			}

			if (record.Type is ContentType.Handshake)
			{
				_lastPlaintextRecordSequence = record.Sequence;
			}

			// The content is judged after the replay check, so a copy is discarded rather than judged again.
			Dispatch(record.Type, record.Payload, 0, record.Sequence, ref outcome);
			return;
		}

		// DTLS 1.3 protects every record after epoch 0 with the unified header.
		if (_protocol is Versions.V13 || _readEpochs.Find(record.Epoch) is not { Keys.Protocol: Versions.V12 } epoch)
		{
			DiscardRecord(RecordDiscardReason.UnknownEpoch, record.Length);
			return;
		}

		if (record.Type is ContentType.Tls12Cid)
		{
			ProcessDtls12ConnectionIdRecord(record, epoch, applicationDestination, ref outcome);
			return;
		}

		// RFC 9146, Section 3: once a connection ID is expected, protected records without one are invalid.
		if (ReceiveConnectionId.Length is not 0)
		{
			DiscardRecord(RecordDiscardReason.MissingConnectionId, record.Length);
			return;
		}

		RecordProtection keys = epoch.Keys;
		int length = record.Payload.Length - keys.ExplicitNonceLength - keys.TagSize;
		// A DTLS 1.2 replay is discarded before authentication (RFC 6347, Section 4.1.2.6).
		// Unauthenticated oversized records are discarded silently (RFC 8449, Section 4 and RFC 6066, Section 4).
		if (length is < 0 or > MaxPlaintextRecordSize || length > _readEpochs.Limit.GetMaxProtectedPlaintextLength())
		{
			DiscardRecord(length < 0 ? RecordDiscardReason.TooShort : RecordDiscardReason.TooLong, record.Length);
			return;
		}

		if (epoch.Window.IsReplay(record.Sequence))
		{
			IgnoreRecord(RecordDiscardReason.Replayed, record.Length);
			return;
		}

		if (IsAfterCloseNotify(record.Epoch, record.Sequence))
		{
			IgnoreRecord(RecordDiscardReason.AfterCloseNotify, record.Length);
			return;
		}

		// Application data ahead of the handshake's end is opened only to tell whether it is genuine.
		bool direct = record.Type is ContentType.ApplicationData && IsHandshakeComplete;
		if (direct && applicationDestination.Length < length)
		{
			outcome = new RecordOutcome(RecordOutcomeKind.DestinationTooSmall, 0);
			return;
		}

		Span<byte> target = direct ? applicationDestination : RentScratch(length);
		if (!keys.TryOpen12(record.Type, record.Version, record.RecordNumber, record.Payload, target, out int written))
		{
			DiscardRecord(RecordDiscardReason.AuthenticationFailed, record.Length);
			CheckForgeryLimit(epoch);
			return;
		}

		if (record.Type is ContentType.ApplicationData && !IsHandshakeComplete)
		{
			IgnoreRecord(RecordDiscardReason.BeforeFinished, record.Length);
			DropEarlyApplicationData();
			return;
		}

		AcceptRecord(epoch, record.Sequence);
		if (direct)
		{
			outcome = new RecordOutcome(RecordOutcomeKind.ApplicationData, written);
			return;
		}

		Dispatch(record.Type, target.Slice(0, written), epoch.Epoch, record.Sequence, ref outcome);
	}

	/// <summary>
	/// Returns why an unprotected record cannot be taken in the current state, or null.
	/// Such records are discarded before their number is kept, so they consume none of the peer's record numbers (RFC 9147, Sections 4.5.1 and 4.5.2; RFC 6347, Section 4.1.2.7).
	/// </summary>
	//= 6347-4.1-2 6347-4.1.2.1-2 6347-4.1.2.7-1 6347-4.1.2.7-4 9147-4.1-4 9147-4.5.1-6 9147-4.5.2-1 9147-4.5.2-4 9846-5-1 9846-5.1-12 9846-5.4-4
	private RecordDiscardReason? GetPlaintextDiscardReason(ContentType type, ReadOnlySpan<byte> payload)
	{
		bool taken = type switch
		{
			ContentType.Handshake => true,
			// Alerts come under the current keys (RFC 9846, Section 6), so once the peer protects its records an unprotected alert is a forgery.
			ContentType.Alert => CountsUnprotectedContent,
			// DTLS 1.2 uses ChangeCipherSpec only as a marker.
			// DTLS 1.3 has none (RFC 9147, Section 4.1).
			ContentType.ChangeCipherSpec => _protocol is not Versions.V13,
			// An empty ACK asks for the server's flight again.
			// draft-ietf-tls-rfc9147bis-02, Section 7 ignores epoch 0 ACKs until DTLS 1.3 is selected.
			// Once the peer protects its records, it acknowledges under its keys.
			ContentType.Ack => _protocol is Versions.V13 && CountsUnprotectedContent,
			// Application data, tls12_cid and return_routability_check come only protected.
			_ => false
		};
		if (!taken)
		{
			return RecordDiscardReason.Unprotected;
		}

		// At most 2^14 bytes (RFC 6347, Section 4.1) and the negotiated max_fragment_length (RFC 6066, Section 4).
		// No record_overflow: the record is unauthenticated.
		if (payload.Length > _readEpochs.Limit.GetMaxContentLength(keys: null))
		{
			return RecordDiscardReason.TooLong;
		}

		// A handshake record carries content (RFC 9846, Section 5.4) and a ChangeCipherSpec is the byte 1 (RFC 5246, Section 7.1).
		// Once unprotected content no longer counts, a record that breaks these rules is discarded instead of failing the handshake.
		return CountsUnprotectedContent ? null : type switch
		{
			ContentType.Handshake when payload.IsEmpty => RecordDiscardReason.Empty,
			ContentType.ChangeCipherSpec when payload is not [1] => RecordDiscardReason.MalformedChangeCipherSpec,
			_ => null
		};
	}

	/// <summary>Whether content errors in unprotected records count as the peer's and fail the handshake: only until the peer protects its records.</summary>
	/// <remarks>
	/// RFC 9147, Section 4.5.2 discards invalid records silently, but the draft-ietf-tls-rfc9147bis editor's copy (tlswg/dtls13-spec PR 330) limits that to records the record layer cannot process; DTLS 1.2 follows it too.
	/// A forger gains nothing, as until then an unprotected fatal alert ends the handshake anyway.
	/// Afterwards such errors are discarded, as they would let a forger end what it no longer can.
	/// A server also drops malformed fragments until it accepts a ClientHello (<see cref="ServerHandshake.ClientHelloAccepted" />).
	/// </remarks>
	//= 6347-4.1.2.7-1 9147-4.5.2-1 9147-4.5.2-4 9147-5.5-7
	private bool CountsUnprotectedContent => !IsHandshakeComplete && !_peerProtects;

	//= 6066-4-8 6066-4-9 6347-4.1.2.6-3 6347-4.1.2.6-4 6347-4.1.2.6-8 8449-4-7 9146-3-7 9146-5-2 9146-6-2 9147-4-3 9147-4.5.1-3 9147-5.10-4
	//= 9846-6.1-1 9846-E-2
	private void ProcessDtls12ConnectionIdRecord(RawRecord record, ReadEpoch epoch, Span<byte> applicationDestination, ref RecordOutcome outcome)
	{
		RecordProtection keys = epoch.Keys;
		// RFC 9146, Section 5: the DTLSInnerPlaintext, padding included, is at most 2^14 bytes and at most the negotiated limit.
		int innerLength = record.Payload.Length - keys.ExplicitNonceLength - keys.TagSize;
		if (innerLength is < 1 or > MaxPlaintextRecordSize || innerLength > _readEpochs.Limit.GetMaxProtectedPlaintextLength())
		{
			DiscardRecord(innerLength < 1 ? RecordDiscardReason.TooShort : RecordDiscardReason.TooLong, record.Length);
			return;
		}

		if (epoch.Window.IsReplay(record.Sequence))
		{
			IgnoreRecord(RecordDiscardReason.Replayed, record.Length);
			return;
		}

		if (IsAfterCloseNotify(epoch.Epoch, record.Sequence))
		{
			IgnoreRecord(RecordDiscardReason.AfterCloseNotify, record.Length);
			return;
		}

		bool direct = IsHandshakeComplete && applicationDestination.Length >= innerLength;
		Span<byte> target = direct ? applicationDestination : RentScratch(innerLength);
		if (!keys.TryOpen12WithConnectionId(record.Version, record.RecordNumber, record.ConnectionId, record.Payload, target, out ContentType type, out int written))
		{
			DiscardRecord(RecordDiscardReason.AuthenticationFailed, record.Length);
			CheckForgeryLimit(epoch);
			return;
		}

		DeliverDecrypted(epoch, record.Sequence, record.Length, type, target.Slice(0, written), direct, applicationDestination, ref outcome);
	}

	/// <summary>
	/// Finishes a record whose inner content type was protected.
	/// <paramref name="sequence" /> is the full sequence number; a DTLS 1.3 header carries only its low bits.
	/// </summary>
	//= 5246-6-2 6347-4.1-5 6347-4.2.4-2 6347-4.2.4-3 9147-5.8.1-3 9147-5.8.1-4 9846-5-3 9846-5-6 9846-5.1-13 9853-3-4
	private void DeliverDecrypted(ReadEpoch epoch, ulong sequence, int recordLength, ContentType type, ReadOnlySpan<byte> content, bool direct, Span<byte> applicationDestination, ref RecordOutcome outcome)
	{
		if (type is ContentType.ApplicationData)
		{
			if (epoch.Keys.Protocol is Versions.V13 && epoch.Epoch < 3)
			{
				throw AlertException.Unexpected("Application data under handshake keys.");
			}

			if (!IsHandshakeComplete)
			{
				IgnoreRecord(RecordDiscardReason.BeforeFinished, recordLength);
				DropEarlyApplicationData();
				return;
			}

			if (!direct)
			{
				if (applicationDestination.Length < content.Length)
				{
					outcome = new RecordOutcome(RecordOutcomeKind.DestinationTooSmall, 0);
					return;
				}

				content.CopyTo(applicationDestination);
			}

			AcceptRecord(epoch, sequence);
			outcome = new RecordOutcome(RecordOutcomeKind.ApplicationData, content.Length);
			return;
		}

		AcceptRecord(epoch, sequence);
		if (type is not (ContentType.Handshake or ContentType.Alert or ContentType.Ack or ContentType.ReturnRoutabilityCheck) || (type is ContentType.Ack && epoch.Keys.Protocol is Versions.V12))
		{
			throw AlertException.Unexpected($"Unexpected content type {type}.");
		}

		Dispatch(type, content, epoch.Epoch, sequence, ref outcome);
	}

	/// <summary>
	/// Drops authenticated application data that arrives ahead of the peer's Finished (RFC 9147, Section 5.8.1; RFC 6347, Section 4.1).
	/// It signals loss or reordering, so our last flight is resent after <see cref="AckDelay" /> unless its timer fires sooner or the Finished acknowledges it first (RFC 6347, Section 4.2.4).
	/// The record stays unaccepted, as it was not delivered.
	/// </summary>
	//= 6347-4.2.4-3 9147-5.8.1-4
	private void DropEarlyApplicationData()
	{
		if (_flights[FlightCategory.Handshake] is { IsAcknowledged: false, RetransmitAt: { } due } flight)
		{
			long soon = Timestamps.After(TimeProvider, AckDelay);
			if (soon < due)
			{
				flight.BringForward(soon);
			}
		}
	}

	/// <summary>Marks a deprotected record as received and tracks the newest one for address updates (RFC 9146, Section 6).</summary>
	/// <remarks>
	/// The first record accepted under new DTLS 1.3 application keys retires the earlier application epochs after the maximum segment lifetime, which keeps them for reordered records (RFC 9147, Sections 8 and 4.2.1).
	/// </remarks>
	//= 6347-4.1.2.6-8 6347-4.1.2.6-C1 9146-6-1 9147-4.2.1-1 9147-4.2.1-2 9147-4.2.2-3 9147-4.5.1-6 9147-8-5 9147-8-6 9846-7.2-1 9853-5-1
	private void AcceptRecord(ReadEpoch epoch, ulong sequence)
	{
		if (!epoch.Window.HasValue && epoch.Epoch >= 3 && epoch.Keys.Protocol is Versions.V13)
		{
			_readEpochs.RetireApplicationEpochsBefore(epoch.Epoch, Timestamps.After(TimeProvider, MaximumSegmentLifetime));
		}

		epoch.Window.Accept(sequence);
		_peerProtects = true;
		_recordAccepted = true;
		if (_newestRecord is not { } newest || epoch.Epoch > newest.Epoch || (epoch.Epoch == newest.Epoch && sequence > newest.Sequence))
		{
			_newestRecord = (epoch.Epoch, sequence);
			CanUpdatePeerAddress = true;
		}
	}

	//= 6066-4-8 6066-4-9 8449-4-7 9147-4-4 9147-4-C3 9147-4.1-3 9147-4.2.1-3 9147-4.2.3-1 9147-4.5.1-3 9147-4.5.1-4 9147-4.5.2-1
	//= 9147-4.5.2-4 9147-5.8.1-3 9147-5.8.1-4 9147-5.10-4 9147-6.1-1 9147-7.1-12 9147-11-7 9846-4.3.10-6 9846-4.7.3-1 9846-5.2-2 9846-5.2-3
	//= 9846-5.2-5 9846-5.4-7 9846-5.5-3 9846-6.1-1
	private void ProcessUnifiedRecord(RawRecord record, Span<byte> applicationDestination, ref RecordOutcome outcome)
	{
		if ((_readEpochs.FindByLowBits(record.Epoch) ?? _readEpochs.FindStagedByLowBits(record.Epoch)) is not { } epoch)
		{
			DiscardRecord(RecordDiscardReason.UnknownEpoch, record.Length);
			return;
		}

		if (record.Payload.Length < epoch.Keys.MinCiphertextLength13)
		{
			DiscardRecord(RecordDiscardReason.TooShort, record.Length);
			return;
		}

		// The inner plaintext, its type and padding included, is at most 2^14 + 1 bytes and at most the negotiated limit (RFC 9846, Section 5.4; RFC 8449, Section 4).
		// The record is unauthenticated, so it earns no record_overflow (RFC 6066, Section 4).
		if (record.Payload.Length - epoch.Keys.TagSize > Math.Min(MaxPlaintextRecordSize + 1, _readEpochs.Limit.GetMaxProtectedPlaintextLength()))
		{
			DiscardRecord(RecordDiscardReason.TooLong, record.Length);
			return;
		}

		RecordProtection keys = epoch.Keys;
		int cid = record.ConnectionId.Length;
		Span<byte> header = stackalloc byte[record.Header.Length];
		record.Header.CopyTo(header);
		keys.UnmaskSequence(record.Payload, header.Slice(1 + cid, record.SequenceLength));
		ulong partial = record.SequenceLength is 2 ? BinaryPrimitives.ReadUInt16BigEndian(header.Slice(1 + cid)) : header[1 + cid];
		ulong sequence = RecordFramer.ReconstructSequence(partial, record.SequenceLength * 8, epoch.Window);
		int innerLength = record.Payload.Length - keys.TagSize;
		bool direct = epoch.Epoch >= 3 && IsHandshakeComplete && applicationDestination.Length >= innerLength;
		Span<byte> target = direct ? applicationDestination : RentScratch(innerLength);
		if (!keys.TryOpen13(sequence, header, record.Payload, target, out ContentType type, out int written))
		{
			DiscardRecord(RecordDiscardReason.AuthenticationFailed, record.Length);
			CheckForgeryLimit(epoch);
			return;
		}

		// The limit may arrive later, with the EncryptedExtensions, which then checks this record against it.
		_readEpochs.NoteProtectedPlaintext(innerLength);

		// Records under the client's application keys ahead of its Finished are dropped unaccepted (RFC 9147, Section 5.8.1).
		if (epoch == _readEpochs.Staged)
		{
			IgnoreRecord(RecordDiscardReason.BeforeFinished, record.Length);
			if (type is ContentType.ApplicationData)
			{
				DropEarlyApplicationData();
			}

			return;
		}

		// RFC 9147, Section 4.5.1: the replay check follows deprotection, so discarding a record does not leak timing about its encrypted number.
		if (epoch.Window.IsReplay(sequence))
		{
			IgnoreRecord(RecordDiscardReason.Replayed, record.Length);
			return;
		}

		if (IsAfterCloseNotify(epoch.Epoch, sequence))
		{
			IgnoreRecord(RecordDiscardReason.AfterCloseNotify, record.Length);
			return;
		}

		DeliverDecrypted(epoch, sequence, record.Length, type, target.Slice(0, written), direct, applicationDestination, ref outcome);
	}

	//= 5246-6-1 5246-6-2 5246-6.2.1-5 9147-4.1-4 9147-7.1-11 9846-5-1 9846-5-2 9846-5-4 9846-5-6 9846-5.4-4 9853-3-4 9853-4-1
	private void Dispatch(ContentType type, ReadOnlySpan<byte> data, ulong epoch, ulong sequence, ref RecordOutcome outcome)
	{
		// RFC 9846, Section 5.4: handshake and alert records carry content.
		// Unprotected records that do not count were discarded earlier.
		if (data.IsEmpty && type is ContentType.Handshake or ContentType.Alert)
		{
			throw AlertException.Unexpected($"Empty {type} record.");
		}

		switch (type)
		{
			case ContentType.Handshake:
				HandleHandshakeRecord(data, epoch, sequence);
				break;
			case ContentType.Alert:
				HandleAlert(data, epoch, sequence, ref outcome);
				break;
			case ContentType.ChangeCipherSpec when epoch is not 0:
				// RFC 5246, Section 7.1: a protected DTLS 1.2 ChangeCipherSpec could only belong to a renegotiation, which is not supported.
				throw AlertException.Unexpected("Protected ChangeCipherSpec.");
			case ContentType.ChangeCipherSpec when data is not [1]:
				// RFC 5246, Section 7.1: a ChangeCipherSpec is the single byte 1.
				throw AlertException.Unexpected("Unexpected ChangeCipherSpec record.");
			case ContentType.ChangeCipherSpec:
				// DTLS 1.2 uses ChangeCipherSpec only as a marker.
				break;
			case ContentType.Ack when epoch is 0:
				// An unprotected empty ACK asks for the server's flight again.
				// It proves nothing, so it acknowledges no record and is paced like a repeated flight.
				_flightLossShown = true;
				break;
			case ContentType.Ack when _protocol is Versions.V13:
				HandleAck(data, epoch);
				break;
			case ContentType.Ack:
				// DTLS 1.2 has no ACK (RFC 5246, Section 6).
				throw AlertException.Unexpected($"Unexpected content type {type}.");
			// RFC 9853, Sections 3 and 4: only once negotiated and only under application keys.
			// One that overtook the last handshake record is dropped like early application data (RFC 6347, Section 4.1).
			case ContentType.ReturnRoutabilityCheck when IsHandshakeComplete && !CanCheckReturnRoutability:
				throw AlertException.Unexpected("return_routability_check was not negotiated.");
			case ContentType.ReturnRoutabilityCheck:
				if (IsHandshakeComplete && epoch >= (_protocol is Versions.V13 ? 3UL : 1UL))
				{
					_returnRoutability.Handle(data);
				}

				break;
		}
	}

	//= 5246-7.2.2-4 5246-7.2.2-C3 5246-7.2.2-C4 5246-7.4-2 5246-7.4.1.1-3 5246-7.4.1.1-5 5246-7.4.1.1-C1 5246-7.4.1.1-C2 5746-3.7-1 5746-4.2-1 5746-4.2-2
	//= 5746-4.4-1 5746-5-1 6347-4.1-1 7925-17-1 7925-17-2 9147-5.8.1-2 9147-7-1 9147-7-3 9147-7-5 9147-7.1-1 9147-7.1-2 9147-7.1-3 9147-7.1-5
	//= 9147-7.1-7 9147-7.1-9 9147-7.1-11 9147-7.2-5 9147-8-1 9846-4-2 9846-4.2.2-4 9846-4.2.2-5
	private void HandleHandshakeRecord(ReadOnlySpan<byte> data, ulong epoch, ulong sequence)
	{
		if (_settings.IsServer)
		{
			Server.FollowClientHelloSequence(data, epoch);
		}

		// RFC 5246, Section 7.4.1.1: the HelloRequest would otherwise take message_seq 0, which the server's first message needs.
		// Once DTLS 1.3 is certain, it is handled by message_seq like any other message.
		if (data is [(byte)HandshakeType.HelloRequest, ..] && IgnoresHelloRequest)
		{
			return;
		}

		if (_protocol is Versions.V12 && IsHandshakeComplete && epoch is not 0 && data is [(byte)HandshakeType.HelloRequest or (byte)HandshakeType.ClientHello, ..])
		{
			// A ClientHello or HelloRequest has message_seq 0 (RFC 6347, Section 4.2.2) and would pass for a retransmission.
			// Renegotiation is refused with a warning (RFC 5246, Section 7.2.2); the message only the other side may send is unexpected.
			// Each request gets its own warning, as an earlier one may have been lost; DtlsTransport answers a datagram before reading the next, so warnings do not queue up.
			if (data[0] != (byte)RenegotiationRequest)
			{
				throw AlertException.Unexpected($"Unexpected {(HandshakeType)data[0]} after the handshake.");
			}

			SendAlert(1, TlsAlertDescription.NoRenegotiation);
			return;
		}

		// While unprotected content counts, a bad unprotected fragment fails the handshake, except at a server that has not accepted a ClientHello.
		// Once the peer protects its records, an unprotected record may be anyone's, so bad fragments are dropped (TryDequeueMessage).
		Reassembler.Origin origin = epoch is not 0 ? Reassembler.Origin.Peer
			: !CountsUnprotectedContent ? Reassembler.Origin.Anyone
			: _server is { ClientHelloAccepted: false } ? Reassembler.Origin.PeerStartingOver
			: Reassembler.Origin.Peer;
		Reassembler.ReassemblyOutcome outcome = _reassembler.AddRecord(data, epoch, origin, IsAcknowledgedOnceProcessed);
		// RFC 9147, Section 7: a DTLS 1.3 client acknowledges the ServerHello records too.
		// Before version selection, a client offering DTLS 1.3 tracks eligible epoch 0 handshake records for a later ACK.
		bool listed = outcome.Acknowledgeable && (epoch is not 0 ? _protocol is Versions.V13 : _client is { Offered13: true } && !_peerProtects);
		// After the handshake, records carrying a KeyUpdate or client-authentication Finished are acknowledged only once all their messages are processed: after a KeyUpdate the peer moves to keys we lack until then (RFC 9147, Section 8).
		// Other records go into the next ACK, so partial messages are acknowledged (Section 7.1) and the sender can go on (Section 5.8.3).
		bool held = listed && _protocol is Versions.V13 && IsHandshakeComplete;
		if (held)
		{
			_acknowledgements.Hold(epoch, sequence, outcome.FirstMessage, outcome.LastMessage, outcome.Matched, HandshakeMtu / RecordNumberSize);
		}
		else if (listed)
		{
			_acknowledgements.Add(epoch, sequence, HandshakeMtu / RecordNumberSize);
		}

		// RFC 9147, Section 7.2: any record of the answering flight acknowledges ours.
		// That includes an unprotected one: a forged fragment stops our retransmissions, but a forger can end the handshake then anyway (CountsUnprotectedContent).
		// DTLS 1.2 waits for the whole answer instead (RFC 6347, Section 4.2.4; AwaitWholeFlight12), and a partial HelloVerifyRequest gives none, as its stateless server cannot repeat it.
		//= 6347-4.2.4-C1
		if (outcome.Acknowledgeable && (_protocol is Versions.V13 || (_protocol is Versions.None && _client is { Offered13: true })))
		{
			foreach (OutgoingFlight? flight in _flights.All)
			{
				if (flight is { IsAcknowledged: false } && HasBufferedAnswer(flight))
				{
					CompleteFlight(flight);
				}
			}
		}

		// RFC 9147, Section 7.1: a fragment ahead of a gap shows a loss, so acknowledge at once and the peer resends only the rest.
		if (_protocol is Versions.V13 && epoch is not 0 && outcome.Acknowledgeable && outcome.OutOfOrder)
		{
			AcknowledgeDisruption();
		}

		// After a DTLS 1.3 handshake an unprotected repeat may be forged and asks for nothing.
		// A repeated post-handshake message has its own state machine (RFC 9147, Section 5.8.4) and needs our ACK again, not our outstanding flight.
		if (outcome.Retransmitted && !(_protocol is Versions.V13 && IsHandshakeComplete && epoch is 0 or >= 3))
		{
			_flightLossShown = true;
		}

		ProcessQueuedMessages();
		// RFC 9147, Section 7.1: an incomplete flight, or one whose answer waits for the application, gets an ACK after a quarter of the retransmission timer unless our next flight acknowledges it first.
		// During the handshake a repeated flight is answered by repeating ours instead.
		if (listed && !held && _protocol is Versions.V13 && (IsHandshakeComplete || !outcome.Retransmitted))
		{
			ScheduleAck();
		}
	}

	/// <summary>
	/// Whether a buffered fragment answers <paramref name="flight" />: any message of the answer in DTLS 1.3, and before the version is known only the ServerHello (or HelloRetryRequest) at the message_seq the client expects next.
	/// </summary>
	/// <remarks>
	/// A ServerHello further ahead answers no ClientHello we sent (RFC 9147, Section 7.2): it may be a stale copy from another handshake on a reused socket, and taking it would stop retransmitting the first ClientHello.
	/// Once DTLS 1.3 is selected, only protected fragments start messages (<see cref="Reassembler.RaiseMinimumEpoch" />), so any buffered message is part of the answer.
	/// </remarks>
	//= 6347-4.2.4-C1 9147-7.2-5
	private bool HasBufferedAnswer(OutgoingFlight flight)
	{
		return _protocol is Versions.V13
			? _reassembler.HasBuffered(flight.IsAnsweredBy)
			: flight.IsAnsweredBy(HandshakeType.ServerHello) && _reassembler.NextBufferedType is HandshakeType.ServerHello;
	}

	/// <summary>Processes the complete messages in order and schedules an ACK for post-handshake records whose messages are all processed.</summary>
	/// <remarks>Post-handshake ACKs wait for the ACK timer, as RFC 9147, Section 7 allows, so one ACK often covers several records.</remarks>
	//= 9147-5.7-C1 9147-7-3 9147-7.1-3 9147-7.1-4 9147-8-1
	private void ProcessQueuedMessages()
	{
		if (_stream is not null)
		{
			ProcessStreamMessages();
			return;
		}

		ProcessCompleteMessages();
		if (_failure is not null)
		{
			return;
		}

		// A message waiting for the application, such as the Finished of a post-handshake authentication, is not processed yet.
		int firstUnprocessed = _reassembler.NextSequence - (_suspension is null ? 0 : 1);
		if (_acknowledgements.ListProcessed(firstUnprocessed, HandshakeMtu / RecordNumberSize) || _acknowledgements.HoldsBuffered)
		{
			ScheduleAck();
		}
	}

	/// <summary>
	/// Whether a post-handshake record of this message type is acknowledged only once the message is processed, because the ACK means more than receipt.
	/// The peer of a KeyUpdate switches keys on its ACK, which must not precede our new read keys (RFC 9147, Section 8).
	/// The ACK of the client's Finished ends post-handshake authentication, so the application validates the certificate first.
	/// </summary>
	//= 9147-7-3
	private static bool IsAcknowledgedOnceProcessed(HandshakeType type)
	{
		return type is HandshakeType.KeyUpdate or HandshakeType.Finished;
	}

	/// <summary>
	/// Dequeues the next complete message.
	/// A <see cref="HandshakeMessage.Provisional" /> message, built from records that may be anyone's, is dropped unless the handshake takes it as it is, all its checks included, before it changes any state.
	/// </summary>
	/// <remarks>
	/// Such a message may be a stale copy from another handshake on a reused socket, or forged once the peer protects its records (a DTLS 1.2 peer's ChangeCipherSpec and Finished may overtake its last unprotected messages, RFC 6347, Section 4.1).
	/// It is dropped without an alert, as RFC 9147, Section 5.2 and RFC 6347, Section 4.2.2 allow discarding a message ahead of the next one.
	/// Its message_seq stays expected.
	/// </remarks>
	//= 6347-4.1-4 6347-4.2.2-3 9147-4.5.2-1 9147-5.2-3
	private bool TryDequeueMessage([MaybeNullWhen(false)] out HandshakeMessage message)
	{
		if (!_reassembler.TryPeek(out message))
		{
			return false;
		}

		if (message.Provisional && !IsHandshakeComplete && !(_settings.IsServer ? Server.Takes(message) : Client.Takes(message)))
		{
			_reassembler.DropNext();
			message = null;
			return false;
		}

		_reassembler.Advance();
		return true;
	}

	//= 9147-7.2-5 9846-5.1-6
	private void ProcessCompleteMessages()
	{
		while (_suspension is null && _failure is null && TryDequeueMessage(out HandshakeMessage? message))
		{
			foreach (OutgoingFlight? flight in _flights.All)
			{
				if (flight is { IsAcknowledged: false } && flight.IsAnsweredBy(message.Type))
				{
					CompleteFlight(flight);
				}
			}

			if (IsHandshakeComplete)
			{
				HandlePostHandshake(message);
				continue;
			}

			// DTLS 1.2: the peer's ChangeCipherSpec may be lost or reordered, so the key change shows in the messages.
			// Once a message of epoch 1 (the Finished) arrives, epoch 0 messages buffered after it are no longer the peer's (Reassembler.RaiseMinimumEpoch).
			if (_protocol is Versions.V12 && message.Epoch is not 0 && _reassembler.MinimumEpoch is 0)
			{
				_reassembler.RaiseMinimumEpoch(1);
			}

			if (_settings.IsServer)
			{
				Server.HandleMessage(message);
			}
			else
			{
				Client.HandleMessage(message);
			}
		}
	}

	/// <summary>Handles the alerts of an alert record, in order.</summary>
	/// <remarks>
	/// In 1.3 an alert is two bytes alone in its record (RFC 9846, Section 5.1).
	/// In 1.2 a record may coalesce several alerts (RFC 5246, Section 6.2.1), and a closure alert makes the rest ignored (Section 7.2.1).
	/// Over a stream an alert may span records, so an odd trailing byte is kept (<see cref="StreamRecords.KeepAlertFragment" />).
	/// Datagrams may be lost or reordered, so an odd-length DTLS 1.2 alert record is malformed.
	/// </remarks>
	//= 5246-6.2.1-1 5246-6.2.1-5 5246-7.2.1-1 6347-4.1.2.7-4 9147-4.5.2-1 9147-4.5.2-4 9846-5.1-12
	private void HandleAlert(ReadOnlySpan<byte> data, ulong epoch, ulong sequence, ref RecordOutcome outcome)
	{
		if (UsesRecordRules12 ? _stream is null && data.Length % 2 is not 0 : data.Length is not 2)
		{
			throw AlertException.Decode("Malformed alert.");
		}

		if (_stream is { } stream && stream.TryTakeAlertFragment(out byte level))
		{
			if (HandleAlertMessage(level, data[0], epoch, sequence, ref outcome))
			{
				return;
			}

			data = data.Slice(1);
		}

		for (; data.Length >= 2; data = data.Slice(2))
		{
			if (HandleAlertMessage(data[0], data[1], epoch, sequence, ref outcome))
			{
				return;
			}
		}

		if (!data.IsEmpty)
		{
			(_stream ?? throw new InvalidOperationException()).KeepAlertFragment(data[0]);
		}
	}

	/// <summary>Returns whether the alert closed the connection, after which the rest of its record is ignored.</summary>
	//= 5246-7.2.1-1 5246-7.2.2-6 7925-6-6 9147-5.10-4 9846-6-1 9846-6-2 9846-6-7 9846-6-8 9846-6-9 9846-6.1-1 9846-6.1-2 9846-6.1-4 9846-6.1-5
	//= 9846-6.1-7 9846-6.2-6
	private bool HandleAlertMessage(byte level, byte alert, ulong epoch, ulong sequence, ref RecordOutcome outcome)
	{
		TlsAlertDescription description = (TlsAlertDescription)alert;
		QueueAlert((TlsAlertLevel)level, description, received: true);
		if (description is TlsAlertDescription.CloseNotify)
		{
			// The peer's close_notify precludes further handshake messages, so a pending handshake fails immediately (RFC 9846, Section 6.1).
			// Our write side closes too, preceded by our close_notify (RFC 9846, Section 6.1; RFC 5246, Section 7.2.1).
			if (!IsHandshakeComplete)
			{
				if (!_localClosed)
				{
					try
					{
						SendAlert(1, TlsAlertDescription.CloseNotify);
						CloseWriteSide();
					}
					catch (Exception sendFailure) when (IsAlertSendFailure(sendFailure))
					{
						// The alert is best effort, as in FailWith.
					}
				}

				throw FailWith(new TlsException(TlsError.AlertReceived, TlsAlertDescription.CloseNotify, "The peer closed the connection during the handshake."), description: null);
			}

			// DTLS still reads records numbered before the close_notify until ClosureReadDeadline, and ends our flights, as the peer acknowledges nothing more.
			// TLS has neither, so it reads no clock here.
			if (_stream is null && !_peerClosed)
			{
				ClosureReadDeadline = TimeProvider.GetTimestamp() + Timestamps.ToTicks(TimeProvider, ReadingAfterTheEnd);
			}

			_peerClosed = true;
			_closeNotifyRecord = _closeNotifyRecord is { } earlier && IsBefore(earlier, (epoch, sequence)) ? earlier : (epoch, sequence);
			if (_stream is null)
			{
				EndFlightsAtPeerClosure();
			}

			outcome = new RecordOutcome(RecordOutcomeKind.Closed, 0);
			// RFC 5246, Section 7.2.1: 1.2 answers with its own close_notify, while 1.3 may go on writing (RFC 9846, Section 6.1).
			if (_protocol is Versions.V12 && IsHandshakeComplete && !_localClosed)
			{
				SendAlert(1, TlsAlertDescription.CloseNotify);
				CloseWriteSide();
			}

			return true;
		}

		// A 1.2 warning does not end the connection.
		// 1.3 ignores the level, and user_canceled is a closure alert (RFC 9846, Section 6).
		if (Uses13Alerts ? description is TlsAlertDescription.UserCanceled : level is 1)
		{
			CountWarningAlert();
			return false;
		}

		throw FailReceived(description);
	}

	/// <summary>Logs an invalid record discarded, as RFC 9147, Section 4.5.2 and RFC 6347, Sections 4.1.2.1 and 4.1.2.7 allow "for diagnostic purposes".</summary>
	/// <remarks>At Debug, off by default, as anyone can send such records at line rate.</remarks>
	//= 6347-4.1.2.1-3 6347-4.1.2.7-2 9147-4.5.2-2
	private void DiscardRecord(RecordDiscardReason reason, int length)
	{
		if (_logger.IsEnabled(LogLevel.Debug))
		{
			_logger.RecordDiscarded(length, PeerEndPoint, reason);
		}
	}

	/// <summary>Logs a valid record that is not processed, such as a network duplicate; at Trace, as such records are common.</summary>
	private void IgnoreRecord(RecordDiscardReason reason, int length)
	{
		if (_logger.IsEnabled(LogLevel.Trace))
		{
			_logger.RecordIgnored(length, PeerEndPoint, reason);
		}
	}

	/// <summary>Releases expired read keys; <see cref="HandleTimeout" /> does too, but input may come first.</summary>
	//= 9147-4.2.1-2
	private void RemoveRetiredReadEpochs()
	{
		if (_readEpochs.NextRetirement is { } at && TimeProvider.GetTimestamp() is var now && now >= at)
		{
			_readEpochs.RemoveRetired(now);
		}
	}

	/// <summary>
	/// Whether a record is numbered after the peer's close_notify; RFC 9147, Section 5.10 ignores such records by number rather than order of receipt, so reordered records numbered before it are still read.
	/// </summary>
	//= 9147-5.10-4 9846-6.1-1
	private bool IsAfterCloseNotify(ulong epoch, ulong sequence)
	{
		return _closeNotifyRecord is { } closeNotify && IsBefore(closeNotify, (epoch, sequence));
	}

	//= 9147-5.10-4 9846-6.1-1
	private static bool IsBefore((ulong Epoch, ulong Sequence) first, (ulong Epoch, ulong Sequence) second)
	{
		return first.Epoch < second.Epoch || (first.Epoch == second.Epoch && first.Sequence < second.Sequence);
	}

	/// <summary>
	/// Whether the looser 1.2 record rules apply: alerts may share a record, span stream records, and other record types may interleave with a handshake message (RFC 5246, Section 6.2.1; RFC 9846, Section 5.1).
	/// Before the version is known, only when this side cannot negotiate 1.3, as the peer may otherwise follow the 1.3 rules.
	/// </summary>
	//= 5246-6.2.1-1 5246-6.2.1-5 9846-5.1-3 9846-5.1-4 9846-5.1-12
	private bool UsesRecordRules12 => _protocol switch
	{
		Versions.V12 => true,
		Versions.None => _client is { } client ? !client.Offered13 : !_settings.EnabledProtocols.HasFlag(Versions.V13),
		_ => false
	};

	/// <summary>Whether alerts follow the 1.3 rules: once negotiated, and before that for a client that expects 1.3.</summary>
	//= 9846-6-7
	private bool Uses13Alerts => _protocol is Versions.V13 || (_protocol is Versions.None && _client is { Expects13: true });

	//= 9846-6-2 9846-6.2-1
	private Exception FailReceived(TlsAlertDescription alert)
	{
		string message = $"The peer sent a fatal {alert} alert.";
		TlsException error = new(TlsError.AlertReceived, alert, message);
		return FailWith(!IsHandshakeComplete && IsAuthenticationAlert(alert) ? new AuthenticationException(message, error) : error, description: null, Ending.FatalAlertReceived);
	}

	/// <summary>Acknowledges the records that a protected ACK received in <paramref name="epoch" /> lists.</summary>
	/// <remarks>
	/// During the handshake an ACK goes in the epoch of its records or a later one (RFC 9147, Section 7), so a handshake-epoch ACK that lists a later epoch is illegal_parameter (draft-ietf-tls-rfc9147bis-02, Section 7.2, erratum 8108).
	/// Only ACKs carried in handshake or earlier epochs are subject to this check.
	/// Application epochs advance independently, allowing an epoch 3 ACK for epoch 4 records (RFC 9147, Section 8, Figure 14 and tlswg/dtls13-spec issue 331).
	/// </remarks>
	//= 9846-4.7.2-7
	private void HandleAck(ReadOnlySpan<byte> data, ulong epoch)
	{
		BufferReader reader = new(data);
		ReadOnlySpan<byte> list = reader.ReadVector16();
		reader.EnsureEmpty();
		if (list.Length % AckRecordNumbers.Size is not 0)
		{
			throw AlertException.Decode("Malformed ACK.");
		}

		AckRecordNumbers numbers = new(list);
		if (epoch <= HandshakeEpoch)
		{
			foreach ((ulong recordEpoch, _) in numbers)
			{
				if (recordEpoch > epoch)
				{
					throw AlertException.IllegalParameter("An ACK of the handshake lists a record of a later epoch.");
				}
			}
		}

		// After the peer's close_notify an ACK acknowledges nothing, even one sent before it (EndFlightsAtPeerClosure).
		if (_peerClosed)
		{
			return;
		}

		AcknowledgeRecords(numbers);
	}

	/// <summary>
	/// Completes the flights that the ACK covers whole.
	/// The rest of partly covered flights is resent at once (RFC 9147, Section 7.2) in one transmission (<see cref="SendGathered" />), and their progress deadline counts from now.
	/// An ACK that acknowledges no new bytes changes nothing.
	/// </summary>
	//= 9147-5.8.3-1 9147-7.2-2 9147-7.2-3 9846-4.7.2-7
	private void AcknowledgeRecords(AckRecordNumbers numbers)
	{
		ReadOnlySpan<OutgoingFlight?> flights = _flights.All;
		long? now = null;
		int inPart = 0;
		using FlightGathering gathering = GatherFlights();
		for (int i = 0; i < flights.Length; ++i)
		{
			if (flights[i] is not { IsAcknowledged: false } flight || !flight.Acknowledge(numbers))
			{
				continue;
			}

			if (flight.IsAcknowledged)
			{
				CompleteFlight(flight);
			}
			else
			{
				//= 9147-5.10-3
				flight.ProgressedAt = now ??= TimeProvider.GetTimestamp();
				inPart |= 1 << i;
			}
		}

		gathering.Send(inPart);
	}

	/// <summary>Sends what the processed input calls for: a retransmission or an ACK.</summary>
	//= 6347-4.2.4-1 9147-7.1-7
	private void EndInput()
	{
		if (_failure is not null)
		{
			return;
		}

		// A repeated peer flight means ours was lost, unless the peer has answered or acknowledged it (RFC 6347, Section 4.2.4).
		// The timer restarts so it does not fire right after this retransmission (RFC 9147, Section 5.8.1).
		if (_flightLossShown)
		{
			_flightLossShown = false;
			if (_flights[FlightCategory.Handshake] is { IsAcknowledged: false } flight && TimeProvider.GetTimestamp() is var now && MayAnswerPeerRetransmission(now))
			{
				_logger.FlightResent(PeerEndPoint);
				Transmit(flight, now);
				if (flight.ArmsTimer)
				{
					flight.RetransmitAt = _timer.Deadline(now);
				}
			}
		}

		if (_acknowledgements.IsUrgent)
		{
			SendAck();
		}
	}

	/// <summary>Starts the ACK timer: a quarter of the retransmission timer (RFC 9147, Section 7.1).</summary>
	/// <remarks>After a long idle period the retransmission timer may reset first (RFC 9147, Section 5.8.2), so the ACK does not wait on old backoff.</remarks>
	//= 9147-5.8.2-9 9147-7.1-3
	private void ScheduleAck()
	{
		if (!_localClosed)
		{
			_timer.Refresh();
			_acknowledgements.Schedule(Timestamps.After(TimeProvider, AckDelay));
		}
	}

	/// <summary>
	/// Acknowledges the incoming flight once the input is processed, as a gap shows a loss (RFC 9147, Section 7.1).
	/// Within <see cref="AckDelay" /> of the last ACK it defers to the ACK timer, so the datagrams after one loss draw one ACK, not one each.
	/// </summary>
	//= 9147-7.1-1 9147-7.1-3
	private void AcknowledgeDisruption()
	{
		long now = TimeProvider.GetTimestamp();
		if (_acknowledgements.LastSentAt is { } sentAt && TimeProvider.GetElapsedTime(sentAt, now) < AckDelay)
		{
			ScheduleAck();
			return;
		}

		if (!_localClosed)
		{
			_acknowledgements.Hurry();
		}
	}

	/// <summary>A quarter of the retransmission timer, as RFC 9147, Section 7.1 suggests.</summary>
	//= 9147-7.1-3
	private TimeSpan AckDelay => _timer.Value / 4;

	/// <summary>Tests: the delay until the ACK timer fires, or null while it is stopped.</summary>
	//= 9147-7.1-3
	internal TimeSpan? AckTimeout => _acknowledgements.Due is { } due ? Timestamps.Until(TimeProvider, due) : null;

	/// <summary>
	/// Whether to answer a repeated peer flight now: at most once per half retransmission timer, as the flight spans several datagrams and an unprotected one can be forged (RFC 9147, Section 5.8.1).
	/// </summary>
	private bool MayAnswerPeerRetransmission(long now)
	{
		if (_peerRetransmissionAnsweredAt is { } answeredAt && TimeProvider.GetElapsedTime(answeredAt, now) < _timer.Value / 2)
		{
			return false;
		}

		_peerRetransmissionAnsweredAt = now;
		return true;
	}

	/// <summary>
	/// Once failures reach half the forgery limit, DTLS 1.3 requests fresh keys at most once for the current application read epoch.
	/// At the limit the key is dropped if the peer has moved on, and the connection closes otherwise (RFC 9147, Section 4.5.3).
	/// </summary>
	/// <remarks>
	/// The connection closes without an alert: Section 4.5.3 asks for none, and the failing records may all be forgeries, which over UDP Section 4.5.2 recommends not answering.
	/// </remarks>
	//= 5487-2-2 6347-4.1.2.1-4 6347-4.1.2.7-4 6347-4.2.7-2 6347-5-3 9146-6-2 9147-4.5.2-4 9147-4.5.3-4 9147-4.5.3-5 9147-5.10-2 9147-8-6
	//= 9325-4.4-2 9846-4.7.3-6 9846-5.2-3
	private void CheckForgeryLimit(ReadEpoch epoch)
	{
		bool superseded = _readEpochs.HasNewerThan(epoch.Epoch);
		if (epoch.Keys.IsForgeryLimitReached)
		{
			if (!superseded)
			{
				throw FailWith(new TlsException(TlsError.ForgeryLimitReached, message: "Too many records failed authentication."), description: null);
			}

			_readEpochs.Remove(epoch);
			return;
		}

		if (_protocol is Versions.V13 && IsHandshakeComplete && epoch.Epoch >= 3 && !superseded && epoch.Keys.NeedsPeerKeyUpdate && _peerUpdateRequestedFor != epoch.Epoch && _keyUpdates.Start(requestPeerUpdate: true))
		{
			_peerUpdateRequestedFor = epoch.Epoch;
		}
	}
}
