using Tls.Crypto;
using Tls.Engine;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>The client's ticket cache, which deletes a ticket and its secret when the ticket expires (RFC 5077, Section 3.3).</summary>
// Client contexts of both protocols keep their tickets in a ResumptionCache, which reads no protocol from them.
[RunsTls]
[RunsDtls]
public class ResumptionCacheTests
{
	[Test]
	[Covers("5077-3.3-7")]
	public async Task ExpiredTicket_IsRemovedAndClearedWithoutALookup()
	{
		ManualTimeProvider time = new();
		using ResumptionCache cache = new();
		ClientTicket first = Ticket(time, TimeSpan.FromMinutes(1));
		ClientTicket second = Ticket(time, TimeSpan.FromMinutes(10));
		cache.Add("a.example", first, time);
		cache.Add("b.example", second, time);

		time.Advance(TimeSpan.FromMinutes(2));
		int afterFirst = cache.Count;
		bool firstCleared = IsCleared(first);
		bool secondCleared = IsCleared(second);
		time.Advance(TimeSpan.FromMinutes(9));

		// RFC 5077, Section 3.3: "A client SHOULD delete the ticket and associated state when the time expires", here with no handshake looking for either ticket; the timer stops once the cache is empty.
		await Assert.That(afterFirst).IsEqualTo(1);
		await Assert.That(firstCleared).IsTrue();
		await Assert.That(secondCleared).IsFalse();
		await Assert.That(cache.Count).IsEqualTo(0);
		await Assert.That(IsCleared(second)).IsTrue();
		await Assert.That(time.ArmedTimers).IsEqualTo(0);
	}

	[Test]
	[Covers("5077-3.3-7")]
	public async Task ExpiredTicket_IsRemovedWhenAnotherServerIsLookedUp()
	{
		ManualTimeProvider time = new();
		using ResumptionCache cache = new();
		ClientTicket expired = Ticket(time, TimeSpan.FromMinutes(1));
		cache.Add("a.example", expired, time);

		// A session whose clock is past the expiry looks for a ticket to another server before the timer fires.
		ClientTicket? other = cache.Take("b.example", time.GetUtcNow() + TimeSpan.FromMinutes(2));

		await Assert.That(other).IsNull();
		await Assert.That(cache.Count).IsEqualTo(0);
		await Assert.That(IsCleared(expired)).IsTrue();
	}

	[Test]
	public async Task DisposedCache_StopsItsTimer()
	{
		ManualTimeProvider time = new();
		ResumptionCache cache = new();
		ClientTicket ticket = Ticket(time, TimeSpan.FromMinutes(1));
		cache.Add("a.example", ticket, time);
		int armed = time.ArmedTimers;

		cache.Dispose();

		await Assert.That(armed).IsEqualTo(1);
		await Assert.That(time.ArmedTimers).IsEqualTo(0);
		await Assert.That(IsCleared(ticket)).IsTrue();
	}

	[Test]
	public async Task DisposedCache_WhoseTimerFailsToStop_ClearsItsTickets_AndThenThrowsWhatTheClockThrew()
	{
		FailingClock time = new();
		ResumptionCache cache = new();
		ClientTicket ticket = Ticket(time, TimeSpan.FromMinutes(1));
		cache.Add("a.example", ticket, time);
		time.FailsToStopTimers = true;

		// What the application's clock throws as the timer of the cache stops reaches the caller once the secrets are cleared, rather than skip them: the settings of a configuration dispose the cache once, as they go, and never come back to it.
		await Assert.That(cache.Dispose).ThrowsExactly<ClockFailure>();
		await Assert.That(IsCleared(ticket)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(0);
	}

	[Test]
	[Covers("9846-C.4-2")]
	public async Task OneServer_KeepsItsEightNewestTickets_AndGivesTheNewestFirst()
	{
		ManualTimeProvider time = new();
		using ResumptionCache cache = new();
		ClientTicket[] tickets = [.. Enumerable.Range(0, 10).Select(_ => Ticket(time, TimeSpan.FromMinutes(10)))];
		foreach (ClientTicket ticket in tickets)
		{
			cache.Add("a.example", ticket, time);
		}

		int cached = cache.Count;
		List<ClientTicket> taken = [];
		while (cache.Take("a.example", time.GetUtcNow()) is { } ticket)
		{
			taken.Add(ticket);
		}

		// The cache stays bounded however many tickets a server sends: the two oldest go, with their secrets.
		await Assert.That(cached).IsEqualTo(8);
		await Assert.That(taken).IsEquivalentTo(tickets.Skip(2).Reverse(), EqualityComparer<ClientTicket>.Default, CollectionOrdering.Matching);
		await Assert.That(IsCleared(tickets[0]) && IsCleared(tickets[1])).IsTrue();
		await Assert.That(taken).DoesNotContain(IsCleared);
	}

	[Test]
	public async Task FullCache_DropsTheOldestTicketOfAnyServer()
	{
		ManualTimeProvider time = new();
		using ResumptionCache cache = new();
		ClientTicket oldest = Ticket(time, TimeSpan.FromMinutes(10));
		cache.Add("a.example", oldest, time);
		time.Advance(TimeSpan.FromMilliseconds(1));
		ClientTicket second = Ticket(time, TimeSpan.FromMinutes(10));
		cache.Add("a.example", second, time);
		for (int i = 0; i < 255; ++i)
		{
			time.Advance(TimeSpan.FromMilliseconds(1));
			cache.Add($"{i}.example", Ticket(time, TimeSpan.FromMinutes(10)), time);
		}

		// 256 tickets at most across all servers: the first ticket of a.example goes, its second stays.
		await Assert.That(cache.Count).IsEqualTo(256);
		await Assert.That(IsCleared(oldest)).IsTrue();
		await Assert.That(cache.Take("a.example", time.GetUtcNow())).IsSameReferenceAs(second);
	}

	[Test]
	public async Task FullCache_KeepsTheNewTicketOfAServerWhoseOnlyTicketWasTheOldest()
	{
		ManualTimeProvider time = new();
		using ResumptionCache cache = new();
		(ClientTicket oldest, ClientTicket next) = FillAndAddToTheOldest(cache, time);
		int cached = cache.Count;

		ClientTicket? taken = cache.Take("a.example", time.GetUtcNow());

		// The eviction of the only ticket of a.example makes room for its next one, which the server name then gives.
		await Assert.That(cached).IsEqualTo(256);
		await Assert.That(IsCleared(oldest)).IsTrue();
		await Assert.That(taken).IsSameReferenceAs(next);
		await Assert.That(cache.Count).IsEqualTo(255);
	}

	[Test]
	[Covers("5077-3.3-7")]
	public async Task FullCache_ClearsTheNewTicketOfAServerWhoseOnlyTicketWasTheOldest_WhenItExpires()
	{
		ManualTimeProvider time = new();
		using ResumptionCache cache = new();
		(_, ClientTicket next) = FillAndAddToTheOldest(cache, time);

		time.Advance(TimeSpan.FromMinutes(11));

		// Expiration removes the ticket, erases its secret and decrements the cache count (RFC 5077, Section 3.3).
		await Assert.That(IsCleared(next)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(0);
		await Assert.That(time.ArmedTimers).IsEqualTo(0);
	}

	[Test]
	public async Task TicketThatTheCacheCannotKeep_AsTheClockThrows_HasItsSecretCleared()
	{
		FailingClock time = new();
		using ResumptionCache cache = new();
		ClientTicket ticket = Ticket(time, TimeSpan.FromMinutes(10));
		time.Fails = true;

		// The cache owns the secret from the call on, as the session lets go of it: one that it cannot keep, as the application's clock throws as the cache reads it, is cleared at once rather than left to nobody.
		await Assert.That(() => cache.Add("a.example", ticket, time)).ThrowsExactly<ClockFailure>();
		await Assert.That(IsCleared(ticket)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(0);
	}

	[Test]
	[Covers("9846-6-5")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task TicketThatTheCacheCannotKeep_AsTheClockThrowsAsTheTimerIsCreatedOrSet_IsNotKept(bool timerSet)
	{
		FailingClock time = new();
		using ResumptionCache cache = new();
		// A ticket held before has the cache create its timer, which the clock then fails to set again; without one, it fails to create the timer.
		ClientTicket held = Ticket(time, TimeSpan.FromMinutes(20));
		if (timerSet)
		{
			cache.Add("b.example", held, time);
		}

		ClientTicket ticket = Ticket(time, TimeSpan.FromMinutes(10));
		time.FailsToCreateTimers = !timerSet;
		time.FailsToSetTimers = timerSet;
		await Assert.That(() => cache.Add("a.example", ticket, time)).ThrowsExactly<ClockFailure>();
		time.FailsToCreateTimers = false;
		time.FailsToSetTimers = false;
		ClientTicket? kept = cache.Take("a.example", time.GetUtcNow());

		// A failed insertion must erase the ticket secret immediately.
		// Neither expiration nor fatal-alert cleanup can reach a ticket the session failed to cache (RFC 9846, Section 6).
		// The ticket held before keeps its timer.
		await Assert.That(kept).IsNull();
		await Assert.That(IsCleared(ticket)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(timerSet ? 1 : 0);
		await Assert.That(time.IsArmedFor(TimeSpan.FromMinutes(20))).IsEqualTo(timerSet);
	}

	[Test]
	[Covers("5077-3.3-7")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task TicketOfAnotherClockThatTheCacheCannotKeep_AsThatClockFailsToCreateOrSetTheTimer_LeavesTheTimerOfTheTicketsHeld(bool timerSet)
	{
		// The engines that share a configuration may run on clocks of their own, and the timer of the cache runs on the clock of the session that added the last ticket, which a ticket of an engine of another clock moves it to.
		// That clock fails to create the timer, or to set the one that it created.
		ManualTimeProvider first = new();
		FailingClock second = new();
		using ResumptionCache cache = new();
		ClientTicket held = Ticket(first, TimeSpan.FromMinutes(5));
		cache.Add("a.example", held, first);
		ClientTicket ticket = Ticket(second, TimeSpan.FromMinutes(10));
		second.FailsToCreateTimers = !timerSet;
		second.FailsToSetTimers = timerSet;
		await Assert.That(() => cache.Add("b.example", ticket, second)).ThrowsExactly<ClockFailure>();
		second.FailsToCreateTimers = false;
		second.FailsToSetTimers = false;
		first.Advance(TimeSpan.FromHours(1));
		second.Advance(TimeSpan.FromHours(1));

		// The original timer still expires the existing ticket and erases its secret (RFC 5077, Section 3.3).
		// The cache discards the new ticket and erases its secret when the replacement timer fails.
		await Assert.That(IsCleared(ticket)).IsTrue();
		await Assert.That(IsCleared(held)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(0);
		await Assert.That(first.ArmedTimers).IsEqualTo(0);
	}

	/// <summary>
	/// Fills the cache with a ticket of a.example, the oldest, and 255 of other servers, then adds another ticket of a.example, for which the oldest is evicted; returns both tickets of a.example.
	/// </summary>
	private static (ClientTicket Oldest, ClientTicket Next) FillAndAddToTheOldest(ResumptionCache cache, ManualTimeProvider time)
	{
		ClientTicket oldest = Ticket(time, TimeSpan.FromMinutes(10));
		cache.Add("a.example", oldest, time);
		for (int i = 0; i < 255; ++i)
		{
			time.Advance(TimeSpan.FromMilliseconds(1));
			cache.Add($"{i}.example", Ticket(time, TimeSpan.FromMinutes(10)), time);
		}

		time.Advance(TimeSpan.FromMilliseconds(1));
		ClientTicket next = Ticket(time, TimeSpan.FromMinutes(10));
		cache.Add("a.example", next, time);
		return (oldest, next);
	}

	[Test]
	[Covers("9846-6-5")]
	public async Task Remove_DropsOnlyTheTicketsOfThatSource()
	{
		ManualTimeProvider time = new();
		using ResumptionCache cache = new();
		object failed = new();
		ClientTicket[] mine = [Ticket(time, TimeSpan.FromMinutes(10), failed), Ticket(time, TimeSpan.FromMinutes(10), failed)];
		ClientTicket other = Ticket(time, TimeSpan.FromMinutes(10), new object());
		cache.Add("a.example", mine[0], time);
		cache.Add("a.example", other, time);
		cache.Add("a.example", mine[1], time);

		cache.Remove("a.example", failed);

		// A failed session drops every ticket it received (RFC 5246, Section 7.2), not those another session of the same server left.
		await Assert.That(mine).All(IsCleared);
		await Assert.That(cache.Take("a.example", time.GetUtcNow())).IsSameReferenceAs(other);
		await Assert.That(cache.Count).IsEqualTo(0);
		await Assert.That(IsCleared(other)).IsFalse();
	}

	private static ClientTicket Ticket(TimeProvider time, TimeSpan lifetime, object? source = null)
	{
		DateTimeOffset now = time.GetUtcNow();
		return new ClientTicket
		{
			Protocol = Versions.V13,
			Suite = CipherSuiteInfo.All[0],
			Ticket = [1, 2, 3],
			Secret = [.. Enumerable.Repeat((byte)0x5a, 32)],
			ReceivedAt = now,
			AuthenticatedAt = now,
			ExpiresAt = now + lifetime,
			PeerChain = [],
			Source = source
		};
	}

	private static bool IsCleared(ClientTicket ticket)
	{
		return !ticket.Secret.AsSpan().ContainsAnyExcept((byte)0);
	}
}
