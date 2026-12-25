//= 9147-5.8.3-1
using System.Buffers;
using System.Runtime.InteropServices;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Engine;

/// <summary>Packs the flights of one transmission into records, and the records into datagrams no larger than the MTU.</summary>
/// <remarks>
/// Consecutive fragments of one epoch share a record, up to the datagram, 2^14 bytes, or the peer's record_size_limit (RFC 9147, Section 5.5; RFC 6347, Section 4.2.3; RFC 8449, Section 4).
/// A ChangeCipherSpec, or a fragment of another epoch or flight, starts a new record.
/// A new record stays in the current datagram if its overhead and first content (a fragment header and one body byte, or the ChangeCipherSpec) still fit.
/// An empty handshake message needs only a fragment header.
/// At most <c>maxRecords</c> records fit in one transmission.
/// <para>
/// A <see cref="OutgoingFlight.Padded" /> flight pads protected DTLS 1.3 records to their initial capacity to conceal message lengths (RFC 9849, Section 6.1.3).
/// A record is padded only when the padding takes no room that the next record needs in the same datagram.
/// The exception is a full record, which pads the few bytes it lacks, fewer than a fragment header and one byte.
/// </para>
/// <para>
/// A flight with <see cref="OutgoingFlight.PaddedDatagrams" /> spreads its padded fragments evenly over that many datagrams, or over its share when only part of it is sent.
/// Each datagram takes the remaining body divided by the datagrams left, then pads its record to the end.
/// Larger flights may exceed the target datagram count.
/// </para>
/// <para>
/// The datagram and record buffers are pooled, as every flight, retransmission and post-handshake message is a transmission; <see cref="Finish" /> returns them.
/// </para>
/// </remarks>
internal sealed class FlightPacker(WriteEpochs epochs, int mtu, int maxRecords, Queue<QueuedDatagram> output)
{
	private byte[] _datagram = ArrayPool<byte>.Shared.Rent(mtu);
	private byte[] _payload = ArrayPool<byte>.Shared.Rent(Math.Min(mtu, DtlsEngine.MaxPlaintextRecordSize));
	private readonly List<(int Message, int Start, int End)> _fragments = [];
	private int _used;
	private int _records;
	private ushort? _keyUpdate;

	/// <summary>Whether a record has been written; the transmission is then one record-layer write until <see cref="Finish" />.</summary>
	private bool _writing;

	/// <summary>The flight of the open record; null when no record is open.</summary>
	private OutgoingFlight? _recordFlight;

	private bool _trackRecord;
	private ulong _recordEpoch;
	private int _recordLength;
	private int _recordCapacity;

	/// <summary>Whether the open record belongs to a padded flight in an epoch whose records carry padding.</summary>
	private bool _padRecord;

	private bool _spreading;

	/// <summary>The fragment body of the spread flight not yet flushed, the current datagram's included.</summary>
	private int _spreadBody;

	/// <summary>The datagrams left for the spread flight, the current one included.</summary>
	private int _spreadDatagrams;

	/// <summary>The fragment body of the spread flight in the current datagram.</summary>
	private int _datagramBody;

	/// <summary>Whether the transmission has opened <c>maxRecords</c> records, which ends it.</summary>
	public bool IsFull => _records >= maxRecords;

	/// <summary>
	/// Packs what <paramref name="flight" /> has left to send, within the record budget.
	/// <paramref name="trackRecords" /> notes each record's fragments for ACKs.
	/// </summary>
	//= 5246-6.2.1-1 5246-7.1-1 6347-4.2.3-3 6347-4.2.3-4 6347-4.2.5-1 9147-4.2.1-5 9147-4.3-1 9147-4.3-2 9147-4.3-4 9147-5.5-1 9147-5.8.1-1
	//= 9147-7.2-1 9846-5-5 9846-5.1-2 9846-5.1-3 9846-5.1-4 9846-5.1-8 9846-5.1-9
	public void Pack(OutgoingFlight flight, bool trackRecords)
	{
		BeginSpread(flight);
		try
		{
			PackMessages(flight, trackRecords);
		}
		finally
		{
			_spreading = false;
			_datagramBody = 0;
		}
	}

	/// <summary>Whether a transmission holds all that <paramref name="flight" /> has left to send, but not beside <paramref name="repeated" />, a message that it would carry again.</summary>
	//= 9147-5.8.3-1
	public bool FitsOnlyWithout(FlightMessage repeated, OutgoingFlight flight)
	{
		return Fits(flight, repeated: null) && !Fits(flight, repeated);
	}

	/// <summary>Whether what <paramref name="flight" /> has left to send, and the whole of <paramref name="repeated" />, take no more records than a transmission may have, by the layout of <see cref="PackMessages" />.</summary>
	/// <remarks>
	/// What a message has left counts as one fragment, so the count lacks the headers of further fragments where ACKs left gaps.
	/// A spread flight counts at least the datagrams it has left, as the choice that the answer decides must not show the length they hide.
	/// </remarks>
	private bool Fits(OutgoingFlight flight, FlightMessage? repeated)
	{
		int records = 0;
		int unprotected = 0;
		int used = 0;
		int room = 0;
		ulong epoch = 0;
		foreach (FlightMessage message in flight.Messages)
		{
			int left = message == repeated ? message.Body.Length : message.UnsentLength;
			while (left > 0)
			{
				if (message.Epoch != epoch || room <= HandshakeMessage.HeaderSize)
				{
					if (++records > maxRecords)
					{
						return false;
					}

					epoch = message.Epoch;
					room = GetCapacity(epoch, minimumBody: 1, ref used);
					used += epochs.GetOverhead(epoch);
					unprotected += epoch is 0 ? 1 : 0;
				}

				int length = Math.Min(room, HandshakeMessage.HeaderSize + left);
				room -= length;
				used += length;
				left -= length - HandshakeMessage.HeaderSize;
			}
		}

		return unprotected + GetSpread(flight).Datagrams <= maxRecords;
	}

	/// <summary>Writes the last record, queues the last datagram and ends the record-layer write.</summary>
	/// <remarks>
	/// A KeyUpdate that the records called for (<see cref="WriteEpochs.KeyUpdateDue" />) starts at the end of the write, so it goes out after all of them.
	/// </remarks>
	public void Finish()
	{
		CloseRecord(nextRecordRoom: null);
		Flush();
		ArrayPool<byte>.Shared.Return(_datagram);
		ArrayPool<byte>.Shared.Return(_payload);
		_datagram = _payload = [];
		if (_writing)
		{
			_writing = false;
			epochs.EndWrite();
		}
	}

	/// <returns>False once the record budget runs out before the flight is sent whole.</returns>
	private bool PackMessages(OutgoingFlight flight, bool trackRecords)
	{
		for (int index = 0; index < flight.Messages.Count; ++index)
		{
			FlightMessage message = flight.Messages[index];
			if (!message.HasUnsent)
			{
				continue;
			}

			if (message.ContentType is ContentType.ChangeCipherSpec)
			{
				if (!WriteChangeCipherSpec(message))
				{
					return false;
				}

				continue;
			}

			if (message.Body.Length is 0)
			{
				// An empty message is a fragment header alone.
				if (OpenRecord(flight, trackRecords, message.Epoch, minimumBody: 0) < 0)
				{
					return false;
				}

				Append(index, message, 0, 0);
				continue;
			}

			bool spread = _spreading && epochs.CanPad(message.Epoch);
			for ((int start, int end) = message.NextUnsent(0); start < end; (start, end) = message.NextUnsent(end))
			{
				for (int offset = start; offset < end;)
				{
					if (spread && _datagramBody >= DatagramShare)
					{
						CloseRecord(nextRecordRoom: null);
						Flush();
					}

					int room = OpenRecord(flight, trackRecords, message.Epoch, minimumBody: 1);
					if (room < 0)
					{
						return false;
					}

					int chunk = Math.Min(room, end - offset);
					if (spread)
					{
						chunk = Math.Min(chunk, DatagramShare - _datagramBody);
						_datagramBody += chunk;
					}

					Append(index, message, offset, chunk);
					offset += chunk;
				}
			}
		}

		return true;
	}

	/// <summary>The current datagram's share of the spread flight: the remaining body over the datagrams left, rounded up.</summary>
	private int DatagramShare => (_spreadBody + _spreadDatagrams - 1) / _spreadDatagrams;

	/// <summary>Starts spreading the fragments of a <see cref="OutgoingFlight.PaddedDatagrams" /> flight.</summary>
	private void BeginSpread(OutgoingFlight flight)
	{
		(_spreadBody, _spreadDatagrams) = GetSpread(flight);
		_spreading = _spreadBody is not 0;
		_datagramBody = 0;
	}

	/// <summary>
	/// The unsent padded body of a <see cref="OutgoingFlight.PaddedDatagrams" /> flight, and the proportional share of its datagrams to spread it over; zeros when nothing is spread.
	/// </summary>
	//= 9846-5.4-1
	private (int Body, int Datagrams) GetSpread(OutgoingFlight flight)
	{
		if (flight.PaddedDatagrams is 0)
		{
			return default;
		}

		int total = 0;
		int unsent = 0;
		foreach (FlightMessage message in flight.Messages)
		{
			if (message.ContentType is not ContentType.Handshake || !epochs.CanPad(message.Epoch))
			{
				continue;
			}

			total += message.Body.Length;
			unsent += message.UnsentLength;
		}

		return unsent is 0 ? default : (unsent, (int)((((long)flight.PaddedDatagrams * unsent) + total - 1) / total));
	}

	private bool WriteChangeCipherSpec(FlightMessage message)
	{
		CloseRecord(epochs.GetOverhead(message.Epoch) + message.Body.Length);
		if (_records >= maxRecords)
		{
			return false;
		}

		if (mtu - _used < epochs.GetOverhead(message.Epoch) + message.Body.Length)
		{
			Flush();
		}

		BeginWrite();
		_used += epochs.Write(message.Epoch, ContentType.ChangeCipherSpec, message.Body, _datagram.AsSpan(_used, mtu - _used), out _);
		++_records;
		message.MarkSent(0, message.Body.Length);
		return true;
	}

	/// <summary>Keeps the open record if it fits another fragment of <paramref name="minimumBody" /> bytes, or opens a new one.</summary>
	/// <returns>The fragment body room in the open record; -1 when the budget allows no further record.</returns>
	//= 5246-6.2.1-1 5246-6.2.1-2 6347-4.1-C1 6347-4.1.1-1 6347-4.1.1-C2 6347-4.2.3-1 6347-4.2.3-2 8449-4-1 8449-4-11 9147-4.3-6 9147-4.4-4 9147-5.5-2
	//= 9846-5.1-5 9846-5.1-18 9846-5.4-7
	private int OpenRecord(OutgoingFlight flight, bool trackRecords, ulong epoch, int minimumBody)
	{
		if (_recordFlight is not null && (_recordFlight != flight || _recordEpoch != epoch))
		{
			CloseRecord(epochs.GetOverhead(epoch) + HandshakeMessage.HeaderSize + minimumBody);
		}
		else if (_recordFlight is not null && _recordCapacity - _recordLength < HandshakeMessage.HeaderSize + minimumBody)
		{
			// A full record lacks less than a fragment needs; padding then makes every full record as long as its capacity.
			CloseRecord(nextRecordRoom: null);
		}

		if (_recordFlight is null)
		{
			if (_records >= maxRecords)
			{
				return -1;
			}

			int used = _used;
			int capacity = GetCapacity(epoch, minimumBody, ref used);
			if (used is 0)
			{
				Flush();
			}

			++_records;
			_recordFlight = flight;
			_trackRecord = trackRecords;
			_recordEpoch = epoch;
			_recordLength = 0;
			_recordCapacity = capacity;
			_padRecord = flight.Padded && epochs.CanPad(epoch);
		}

		return _recordCapacity - _recordLength - HandshakeMessage.HeaderSize;
	}

	/// <summary>The content that fits in a record after <paramref name="used" /> bytes of its datagram; if they leave no room for a fragment, the record starts a new datagram and they become 0.</summary>
	private int GetCapacity(ulong epoch, int minimumBody, ref int used)
	{
		int overhead = epochs.GetOverhead(epoch);
		if (mtu - used - overhead < HandshakeMessage.HeaderSize + minimumBody)
		{
			used = 0;
		}

		// A record holds at most 2^14 bytes (RFC 9846, Section 5.1), or less under a negotiated limit, whatever room the datagram has.
		int capacity = Math.Min(mtu - used - overhead, epochs.GetMaxContentLength(epoch));
		return capacity >= HandshakeMessage.HeaderSize + minimumBody ? capacity : throw AlertException.InternalError("The datagram size leaves no room for a handshake fragment.");
	}

	//= 5246-6.2.1-3 9147-5.5-1 9147-5.5-5 9846-5.1-5 9846-5.4-3
	private void Append(int index, FlightMessage message, int offset, int length)
	{
		Span<byte> fragment = _payload.AsSpan(_recordLength, HandshakeMessage.HeaderSize + length);
		HandshakeMessage.WriteHeader(fragment, message.Type, message.Body.Length, message.Sequence, offset, length);
		message.Body.AsSpan(offset, length).CopyTo(fragment.Slice(HandshakeMessage.HeaderSize));
		_recordLength += fragment.Length;
		_fragments.Add((index, offset, offset + length));
		message.MarkSent(offset, offset + length);
		if (message.Type is HandshakeType.KeyUpdate)
		{
			_keyUpdate = message.Sequence;
		}
	}

	/// <summary>Writes the open record, padded when it belongs to a padded flight and the padding takes no room that the next record needs.</summary>
	/// <param name="nextRecordRoom">
	/// The room that the next record needs in this datagram; null when the open record is full or the last one, so padding costs nothing.
	/// </param>
	//= 8449-4-1 9147-5.5-2 9846-5.1-5 9846-5.4-1 9846-5.4-3 9846-5.4-7 9849-10.11-1
	private void CloseRecord(int? nextRecordRoom)
	{
		if (_recordFlight is not { } flight)
		{
			return;
		}

		int padding = 0;
		if (_padRecord && (nextRecordRoom is not { } room || _records >= maxRecords || mtu - _used - epochs[_recordEpoch].GetRecordLength13(_recordLength) < room))
		{
			padding = _recordCapacity - _recordLength;
		}

		BeginWrite();
		//= 9147-4-2
		_used += epochs.Write(_recordEpoch, ContentType.Handshake, _payload.AsSpan(0, _recordLength), _datagram.AsSpan(_used, mtu - _used), out ulong sequence, padding, flight.InitialClientHello);
		if (_trackRecord)
		{
			flight.TrackRecord(_recordEpoch, sequence, CollectionsMarshal.AsSpan(_fragments));
		}

		_fragments.Clear();
		_recordFlight = null;
	}

	/// <summary>Opens the single record-layer write that <see cref="Finish" /> ends.</summary>
	private void BeginWrite()
	{
		if (!_writing)
		{
			_writing = true;
			epochs.BeginWrite();
		}
	}

	//= 9147-4-9 9147-4.3-5 9147-5.5-2
	private void Flush()
	{
		if (_used is 0)
		{
			return;
		}

		output.Enqueue(new QueuedDatagram(_datagram.AsSpan(0, _used).ToArray(), OfFlight: true, _keyUpdate));
		_used = 0;
		_keyUpdate = null;
		if (_spreading && _datagramBody is not 0)
		{
			_spreadBody -= _datagramBody;
			_spreadDatagrams = Math.Max(1, _spreadDatagrams - 1);
			_datagramBody = 0;
		}
	}
}
