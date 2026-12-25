using System.Diagnostics.CodeAnalysis;

namespace Tls.Engine;

/// <summary>The last flight of each category, and the post-handshake sends that wait for their category to go idle.</summary>
/// <remarks>
/// Each category sends one flight at a time, and categories run independently (RFC 9147, Section 5.8.4).
/// A pending KeyUpdate of ours holds the other categories back until its keys apply (EngineCore.SendWhenIdle).
/// </remarks>
internal sealed class OutgoingFlights
{
	private const int CategoryCount = (int)FlightCategory.KeyUpdate + 1;

	private readonly OutgoingFlight?[] _flights = new OutgoingFlight?[CategoryCount];
	private readonly Queue<Action>?[] _waiting = new Queue<Action>?[CategoryCount];

	/// <summary>A bit per category whose flights may still start or wait; <see cref="EndAllBut" /> clears them.</summary>
	private int _open = (1 << CategoryCount) - 1;

	/// <summary>The last flight of each category, acknowledged or not.</summary>
	public ReadOnlySpan<OutgoingFlight?> All => _flights;

	public OutgoingFlight? this[FlightCategory category] => _flights[(int)category];

	public bool HasUnacknowledged => Unacknowledged is not 0;

	/// <summary>A bit per category whose flight awaits acknowledgement.</summary>
	public int Unacknowledged => Where(static flight => !flight.IsAcknowledged);

	/// <summary>A bit per category whose flight is due but awaits room in a transmission (<see cref="OutgoingFlight.AwaitsRoom" />).</summary>
	public int AwaitingRoom => Where(static flight => flight is { IsAcknowledged: false, AwaitsRoom: true });

	/// <summary>The message bytes that the flights keep, acknowledged or not.</summary>
	public int MessageBytes
	{
		get
		{
			int bytes = 0;
			foreach (OutgoingFlight? flight in _flights)
			{
				if (flight is null)
				{
					continue;
				}

				foreach (FlightMessage message in flight.Messages)
				{
					bytes += message.Body.Length;
				}
			}

			return bytes;
		}
	}

	private int Where(Predicate<OutgoingFlight> condition)
	{
		int flights = 0;
		for (int category = 0; category < CategoryCount; ++category)
		{
			if (_flights[category] is { } flight && condition(flight))
			{
				flights |= 1 << category;
			}
		}

		return flights;
	}

	public bool IsBusy(FlightCategory category)
	{
		return _flights[(int)category] is { IsAcknowledged: false };
	}

	/// <summary>Makes a flight the current one of its category; the one it replaces is acknowledged or abandoned.</summary>
	public void Start(OutgoingFlight flight)
	{
		_flights[(int)flight.Category] = flight;
	}

	/// <summary>
	/// Defers a send until the category is idle or a pending KeyUpdate has its keys.
	/// The flight is built when sent, so it uses the write epoch of that moment.
	/// </summary>
	//= 9147-5.8.4-4
	public void Wait(FlightCategory category, Action send)
	{
		(_waiting[(int)category] ??= new Queue<Action>()).Enqueue(send);
	}

	/// <summary>Takes the next deferred send of the first idle category that has one.</summary>
	//= 9147-5.8.4-4
	public bool TryTakeWaiting([NotNullWhen(true)] out Action? send)
	{
		for (int category = 0; category < CategoryCount; ++category)
		{
			if (!IsBusy((FlightCategory)category) && _waiting[category] is { } waiting && waiting.TryDequeue(out send))
			{
				return true;
			}
		}

		send = null;
		return false;
	}

	public int Waiting(FlightCategory category)
	{
		return _waiting[(int)category]?.Count ?? 0;
	}

	public int WaitingCount
	{
		get
		{
			int count = 0;
			foreach (Queue<Action>? waiting in _waiting)
			{
				count += waiting?.Count ?? 0;
			}

			return count;
		}
	}

	public bool IsOpen(FlightCategory category)
	{
		return (_open & (1 << (int)category)) is not 0;
	}

	/// <summary>
	/// Ends every flight and drops every deferred send; no flight starts afterwards.
	/// Used after our close_notify (RFC 9846, Section 6.1), a failure, or disposal.
	/// </summary>
	public void End()
	{
		EndAllBut(kept: null, keptStarts: false);
	}

	/// <summary>
	/// Ends every flight but that of <paramref name="kept" />, and closes the other categories to new flights.
	/// If <paramref name="keptStarts" /> is false, the kept category closes too.
	/// Closing a category discards its deferred sends.
	/// The peer's close_notify uses this to keep only the answers to its requests (EngineCore.EndFlightsAtPeerClosure).
	/// </summary>
	/// <remarks>An ended flight is neither acknowledged nor resent, so a later ACK runs no <see cref="OutgoingFlight.OnAcknowledged" />.</remarks>
	public void EndAllBut(FlightCategory? kept, bool keptStarts)
	{
		int keptBit = kept is { } category ? 1 << (int)category : 0;
		_open &= keptStarts ? keptBit : 0;
		for (int index = 0; index < CategoryCount; ++index)
		{
			if ((keptBit & (1 << index)) is 0)
			{
				_flights[index] = null;
			}

			if ((_open & (1 << index)) is 0)
			{
				_waiting[index]?.Clear();
			}
		}
	}

	/// <summary>Ends a flight that the peer can no longer acknowledge, at its deadline (EngineCore.EndUnacknowledgeableFlights).</summary>
	public void Remove(OutgoingFlight flight)
	{
		if (_flights[(int)flight.Category] == flight)
		{
			_flights[(int)flight.Category] = null;
		}
	}

	/// <summary>The earliest retransmission deadline of the unacknowledged flights; null when none runs.</summary>
	public long? NextRetransmission
	{
		get
		{
			long? next = null;
			foreach (OutgoingFlight? flight in _flights)
			{
				if (flight is { IsAcknowledged: false, RetransmitAt: { } due } && (next is not { } earliest || due < earliest))
				{
					next = due;
				}
			}

			return next;
		}
	}
}
