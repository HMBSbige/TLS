using Tls.Crypto;
using Tls.Engine;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>
/// The server's session-ID cache returns copies, clears expired secrets and evicts the oldest session at capacity (RFC 5246, Section 7.4.1.2).
/// </summary>
// TLS and DTLS 1.2 share this protocol-independent cache implementation.
[RunsTls]
[RunsDtls]
public class SessionCacheTests
{
	private static readonly TimeSpan Lifetime = TimeSpan.FromHours(1);

	[Test]
	public async Task FullCache_LetsTheOldestSessionGo_RatherThanTheOneThatExpiresFirst()
	{
		ManualTimeProvider time = new();
		using SessionCache cache = new(2, Lifetime);
		SessionTicketState oldest = State(time, Lifetime);
		SessionTicketState shortLived = State(time, TimeSpan.FromMinutes(1));
		cache.Add(Id(0), oldest, time);
		cache.Add(Id(1), shortLived, time);

		cache.Add(Id(2), State(time, Lifetime), time);

		await Assert.That(cache.Count).IsEqualTo(2);
		await Assert.That(cache.Find(Id(0), time.GetUtcNow())).IsNull();
		await Assert.That(IsCleared(oldest)).IsTrue();
		await Assert.That(cache.Find(Id(1), time.GetUtcNow())).IsNotNull();
		await Assert.That(IsCleared(shortLived)).IsFalse();
		await Assert.That(cache.Find(Id(2), time.GetUtcNow())).IsNotNull();
	}

	[Test]
	public async Task FullCache_OfManySessions_LetsTheOldestGoInTheOrderTheyCame()
	{
		const int capacity = 16_384;
		const int added = capacity + 1_000;
		ManualTimeProvider time = new();
		using SessionCache cache = new(capacity, Lifetime);
		for (int index = 0; index < added; ++index)
		{
			cache.Add(Id(index), State(time, Lifetime), time);
		}

		int[] found = [.. Enumerable.Range(0, added).Where(index => cache.Find(Id(index), time.GetUtcNow()) is not null)];

		await Assert.That(cache.Count).IsEqualTo(capacity);
		await Assert.That(found).IsEquivalentTo(Enumerable.Range(added - capacity, capacity), EqualityComparer<int>.Default, CollectionOrdering.Matching);
	}

	[Test]
	public async Task ExpiredSession_IsRemovedAndClearedWithoutALookup_InTheOrderOfExpiry()
	{
		ManualTimeProvider time = new();
		using SessionCache cache = new(8, Lifetime);
		// Expiry order can differ from insertion order after a clock adjustment or across resumption chains.
		SessionTicketState longer = State(time, TimeSpan.FromMinutes(10));
		SessionTicketState shorter = State(time, TimeSpan.FromMinutes(1));
		cache.Add(Id(0), longer, time);
		cache.Add(Id(1), shorter, time);

		time.Advance(TimeSpan.FromMinutes(2));
		int afterShorter = cache.Count;
		bool shorterCleared = IsCleared(shorter);
		bool longerCleared = IsCleared(longer);
		bool armed = time.IsArmedFor(TimeSpan.FromMinutes(8));
		time.Advance(TimeSpan.FromMinutes(9));

		await Assert.That(afterShorter).IsEqualTo(1);
		await Assert.That(shorterCleared).IsTrue();
		await Assert.That(longerCleared).IsFalse();
		await Assert.That(armed).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(0);
		await Assert.That(IsCleared(longer)).IsTrue();
		await Assert.That(time.ArmedTimers).IsEqualTo(0);
	}

	[Test]
	public async Task ExpiredSession_IsRemovedWhenAnotherIsAdded_AndTakesNoRoom()
	{
		ManualTimeProvider time = new();
		using SessionCache cache = new(2, Lifetime);
		SessionTicketState expiring = State(time, TimeSpan.FromMinutes(1));
		SessionTicketState kept = State(time, Lifetime);
		cache.Add(Id(0), expiring, time);
		cache.Add(Id(1), kept, time);

		// Insertion checks expiry even before the cache timer fires.
		ManualTimeProvider later = new();
		later.Advance(TimeSpan.FromMinutes(2));
		cache.Add(Id(2), State(later, Lifetime), later);

		await Assert.That(IsCleared(expiring)).IsTrue();
		await Assert.That(IsCleared(kept)).IsFalse();
		await Assert.That(cache.Count).IsEqualTo(2);
		await Assert.That(cache.Find(Id(1), later.GetUtcNow())).IsNotNull();
	}

	[Test]
	public async Task ExpiredSession_IsNotFound_ButItsSuiteIs_UntilItIsRemoved()
	{
		ManualTimeProvider time = new();
		using SessionCache cache = new(2, Lifetime);
		SessionTicketState state = State(time, TimeSpan.FromMinutes(1));
		cache.Add(Id(0), state, time);

		DateTimeOffset past = time.GetUtcNow() + TimeSpan.FromMinutes(1);

		await Assert.That(cache.Find(Id(0), past)).IsNull();
		await Assert.That(cache.FindSuite(Id(0))).IsSameReferenceAs(state.Suite);
		await Assert.That(IsCleared(state)).IsFalse();
	}

	[Test]
	public async Task SessionAddedAgainUnderItsId_ReplacesTheOld_ClearsItsSecret_AndCountsAsNewest()
	{
		ManualTimeProvider time = new();
		using SessionCache cache = new(2, Lifetime);
		SessionTicketState replaced = State(time, Lifetime);
		SessionTicketState replacement = State(time, Lifetime, 0x33);
		cache.Add(Id(0), replaced, time);
		cache.Add(Id(1), State(time, Lifetime), time);
		cache.Add(Id(0), replacement, time);
		int count = cache.Count;

		cache.Add(Id(2), State(time, Lifetime), time);
		SessionTicketState? found = cache.Find(Id(0), time.GetUtcNow());

		await Assert.That(count).IsEqualTo(2);
		await Assert.That(IsCleared(replaced)).IsTrue();
		await Assert.That(found?.Secret.AsSpan().SequenceEqual(replacement.Secret)).IsTrue();
		await Assert.That(cache.Find(Id(1), time.GetUtcNow())).IsNull();
		await Assert.That(cache.Find(Id(2), time.GetUtcNow())).IsNotNull();
	}

	[Test]
	public async Task Find_GivesACopy_WhoseSecretTheCacheDoesNotShare()
	{
		ManualTimeProvider time = new();
		using SessionCache cache = new(2, Lifetime);
		SessionTicketState state = State(time, Lifetime);
		cache.Add(Id(0), state, time);

		SessionTicketState? found = cache.Find(Id(0), time.GetUtcNow());
		byte[]? secret = found?.Secret;
		Array.Clear(secret ?? []);

		await Assert.That(secret).IsNotNull();
		await Assert.That(secret).IsNotSameReferenceAs(state.Secret);
		await Assert.That(IsCleared(state)).IsFalse();
	}

	[Test]
	public async Task Find_OfAnIdOfAnotherLength_FindsNothing()
	{
		ManualTimeProvider time = new();
		using SessionCache cache = new(2, Lifetime);
		cache.Add(Id(0), State(time, Lifetime), time);

		await Assert.That(cache.Find(Id(0).AsSpan(0, 16), time.GetUtcNow())).IsNull();
		await Assert.That(cache.FindSuite([.. Id(0), 0])).IsNull();
		await Assert.That(cache.Find([], time.GetUtcNow())).IsNull();
	}

	[Test]
	[Covers("5246-7.2-1")]
	public async Task Remove_DropsTheSession_AndClearsItsSecret()
	{
		ManualTimeProvider time = new();
		using SessionCache cache = new(2, Lifetime);
		SessionTicketState removed = State(time, TimeSpan.FromMinutes(1));
		SessionTicketState kept = State(time, Lifetime);
		cache.Add(Id(0), removed, time);
		cache.Add(Id(1), kept, time);

		cache.Remove(Id(0));
		cache.Remove(Id(2));
		// Removing the earliest expiry changes the timer deadline.
		time.Advance(TimeSpan.FromMinutes(2));

		await Assert.That(cache.Find(Id(0), time.GetUtcNow())).IsNull();
		await Assert.That(cache.FindSuite(Id(0))).IsNull();
		await Assert.That(IsCleared(removed)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(1);
		await Assert.That(IsCleared(kept)).IsFalse();
		await Assert.That(time.IsArmedFor(Lifetime - TimeSpan.FromMinutes(2))).IsTrue();
	}

	[Test]
	public async Task DisposedCache_ClearsItsSessions_StopsItsTimer_AndClearsWhatIsAddedAfter()
	{
		ManualTimeProvider time = new();
		SessionCache cache = new(2, Lifetime);
		SessionTicketState held = State(time, Lifetime);
		cache.Add(Id(0), held, time);
		int armed = time.ArmedTimers;

		cache.Dispose();
		SessionTicketState late = State(time, Lifetime);
		cache.Add(Id(1), late, time);

		await Assert.That(armed).IsEqualTo(1);
		await Assert.That(time.ArmedTimers).IsEqualTo(0);
		await Assert.That(IsCleared(held)).IsTrue();
		await Assert.That(IsCleared(late)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(0);
	}

	[Test]
	public async Task DisposedCache_WhoseTimerFailsToStop_ClearsItsSessions_AndThenThrowsWhatTheClockThrew()
	{
		FailingClock time = new();
		SessionCache cache = new(2, Lifetime);
		SessionTicketState held = State(time, Lifetime);
		cache.Add(Id(0), held, time);
		time.FailsToStopTimers = true;

		// The configuration disposes the cache only once, so the secrets are cleared before what the clock threw reaches the caller.
		await Assert.That(cache.Dispose).Throws<ClockFailure>();
		await Assert.That(IsCleared(held)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(0);
	}

	[Test]
	public async Task SessionThatTheCacheCannotKeep_AsTheClockThrows_HasItsSecretCleared()
	{
		FailingClock time = new();
		using SessionCache cache = new(2, Lifetime);
		SessionTicketState state = State(time, Lifetime);
		time.Fails = true;

		// The server transfers ownership on insertion, so the cache must clear the secret even if reading the clock fails.
		await Assert.That(() => cache.Add(Id(0), state, time)).Throws<ClockFailure>();
		await Assert.That(IsCleared(state)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(0);
	}

	[Test]
	[Covers("5246-7.2-1")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task SessionThatTheCacheCannotKeep_AsTheClockThrowsAsTheTimerIsCreatedOrSet_IsNotKept(bool timerSet)
	{
		FailingClock time = new();
		using SessionCache cache = new(2, Lifetime);
		// A populated cache reschedules its timer, while an empty cache creates one.
		// The replacement reuses the session ID and expires first.
		SessionTicketState held = State(time, Lifetime * 2);
		if (timerSet)
		{
			cache.Add(Id(0), held, time);
		}

		SessionTicketState state = State(time, Lifetime);
		time.FailsToCreateTimers = !timerSet;
		time.FailsToSetTimers = timerSet;
		await Assert.That(() => cache.Add(Id(0), state, time)).Throws<ClockFailure>();
		time.FailsToCreateTimers = false;
		time.FailsToSetTimers = false;
		SessionTicketState? found = cache.Find(Id(0), time.GetUtcNow());

		// The server takes a session that the call throws for as refused and would never invalidate it at a fatal alert (RFC 5246, Section 7.2), so the cache clears it rather than keep it.
		// The session it was to replace stays, with its timer.
		await Assert.That(IsCleared(state)).IsTrue();
		await Assert.That(found?.ExpiresAt).IsEqualTo(timerSet ? held.ExpiresAt : null);
		await Assert.That(cache.Count).IsEqualTo(timerSet ? 1 : 0);
		await Assert.That(time.IsArmedFor(Lifetime * 2)).IsEqualTo(timerSet);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task SessionOfAnotherClockThatTheCacheCannotKeep_AsThatClockFailsToCreateOrSetTheTimer_LeavesTheTimerOfTheSessionsHeld(bool timerSet)
	{
		// Engines sharing a configuration can supply different clocks, and the cache's timer moves to the clock of the latest session added.
		ManualTimeProvider first = new();
		FailingClock second = new();
		using SessionCache cache = new(2, Lifetime);
		SessionTicketState held = State(first, TimeSpan.FromMinutes(5));
		cache.Add(Id(0), held, first);
		SessionTicketState state = State(second, Lifetime);
		second.FailsToCreateTimers = !timerSet;
		second.FailsToSetTimers = timerSet;
		await Assert.That(() => cache.Add(Id(1), state, second)).Throws<ClockFailure>();
		second.FailsToCreateTimers = false;
		second.FailsToSetTimers = false;
		first.Advance(TimeSpan.FromHours(1));
		second.Advance(TimeSpan.FromHours(1));

		// Failed migration must clear the incoming secret and preserve expiry on the original clock.
		await Assert.That(IsCleared(state)).IsTrue();
		await Assert.That(IsCleared(held)).IsTrue();
		await Assert.That(cache.Count).IsEqualTo(0);
		await Assert.That(first.ArmedTimers).IsEqualTo(0);
	}

	/// <summary>Generates distinct session IDs of the same length as the server's.</summary>
	private static byte[] Id(int index)
	{
		byte[] id = new byte[SessionCache.SessionIdLength];
		BitConverter.TryWriteBytes(id, index);
		return id;
	}

	private static SessionTicketState State(TimeProvider time, TimeSpan lifetime, byte secret = 0x5a)
	{
		long now = time.GetUtcNow().ToUnixTimeMilliseconds();
		return new SessionTicketState
		{
			Protocol = Versions.V12,
			Suite = CipherSuiteInfo.All.First(static suite => suite.Protocol is Versions.V12),
			AuthenticatedAt = now,
			ExpiresAt = now + (long)lifetime.TotalMilliseconds,
			ResumableUntil = now + (long)lifetime.TotalMilliseconds,
			Secret = [.. Enumerable.Repeat(secret, 48)],
			ResumptionIdentity = new byte[SessionTicketState.ResumptionIdentityLength]
		};
	}

	private static bool IsCleared(SessionTicketState state)
	{
		return state.Secret.AsSpan().IndexOfAnyExcept((byte)0) < 0;
	}
}
