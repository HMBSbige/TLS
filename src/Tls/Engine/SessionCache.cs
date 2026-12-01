using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>The 1.2 sessions a server keeps for resumption by session ID rather than by ticket (RFC 5246, Section 7.4.1.2).</summary>
/// <remarks>
/// <para>
/// A full handshake that issues no ticket stores its session under a session ID; a later ClientHello that offers the ID and no ticket resumes it (RFC 5077, Section 3.4).
/// At capacity, insertion evicts the oldest session.
/// A fatal alert drops the session (RFC 5246, Section 7.2).
/// </para>
/// <para>
/// A session expires a fixed lifetime after its full handshake; resumption neither renews it nor changes its master secret.
/// A timer removes and clears expired sessions.
/// It uses the TimeProvider of the session that added the last one and holds the cache weakly, so an undisposed context can still be collected.
/// </para>
/// <para>
/// Calls take amortized logarithmic time in the session count, since all resumptions by ID share the lock.
/// Sessions are indexed by ID, by arrival (for eviction) and by expiry, which differs from arrival when lifetimes differ or the clock goes back.
/// </para>
/// </remarks>
//= 5246-7.4.1.2-1
internal sealed class SessionCache : IDisposable
{
	/// <summary>The maximum session ID length (RFC 5246, Section 7.4.1.2).</summary>
	public const int SessionIdLength = 32;

	private readonly Lock _sync = new();

	private readonly Dictionary<byte[], Entry> _sessions = new(ByteKeyComparer.Instance);

	private readonly Dictionary<byte[], Entry>.AlternateLookup<ReadOnlySpan<byte>> _sessionsById;

	/// <summary>Oldest first.</summary>
	private readonly LinkedList<Entry> _byAge = [];

	private readonly SortedSet<Entry> _byExpiry = new(Entry.ExpiryOrder);

	/// <summary>Breaks ties between sessions that expire at the same time.</summary>
	private long _sequence;
	private bool _disposed;

	public SessionCache(int capacity, TimeSpan lifetime)
	{
		Capacity = capacity;
		Lifetime = lifetime;
		_sessionsById = _sessions.GetAlternateLookup<ReadOnlySpan<byte>>();
	}

	private ExpiryTimer<SessionCache> Expiry => field ??= new ExpiryTimer<SessionCache>(this, _sync, static (cache, time, now) =>
	{
		cache.RemoveExpired(now);
		cache.ScheduleExpiry(time, now);
	});

	public int Capacity { get; }

	/// <summary>How long after its full handshake a session stays.</summary>
	public TimeSpan Lifetime { get; }

	public int Count
	{
		get
		{
			lock (_sync)
			{
				return _sessions.Count;
			}
		}
	}

	/// <summary>Keeps a session, replacing any under the same ID.
	/// The cache takes ownership of the secret and clears it if it cannot retain the session.</summary>
	/// <remarks>
	/// The clock and the timer run before any change, so the call either throws with the cache unchanged or keeps the session, unless the cache is disposed.
	/// The server relies on this to invalidate only kept sessions if a fatal alert ends the connection (RFC 5246, Section 7.2).
	/// The clock is application code, so it is read outside the shared lock.
	/// </remarks>
	//= 5246-7.2-1
	public void Add(ReadOnlySpan<byte> sessionId, SessionTicketState state, TimeProvider time)
	{
		DateTimeOffset now;
		try
		{
			now = time.GetUtcNow();
		}
		catch
		{
			CryptographicOperations.ZeroMemory(state.Secret);
			throw;
		}

		lock (_sync)
		{
			if (_disposed)
			{
				CryptographicOperations.ZeroMemory(state.Secret);
				return;
			}

			try
			{
				// Replacement and eviction below can only postpone the next expiry; the timer then fires early and reschedules.
				Expiry.Schedule(time, Delay(NextExpiry(now.ToUnixTimeMilliseconds(), state.ExpiresAt), now));
			}
			catch
			{
				CryptographicOperations.ZeroMemory(state.Secret);
				throw;
			}

			RemoveExpired(now);
			if (_sessionsById.TryGetValue(sessionId, out Entry? replaced))
			{
				Remove(replaced);
			}

			while (_sessions.Count >= Capacity && _byAge.First is { } oldest)
			{
				Remove(oldest.Value);
			}

			Entry entry = new(sessionId.ToArray(), state, ++_sequence);
			_sessions.Add(entry.Id, entry);
			_byAge.AddLast(entry.Node);
			_ = _byExpiry.Add(entry);
		}
	}

	/// <summary>A copy of the unexpired session, with its own secret.</summary>
	public SessionTicketState? Find(ReadOnlySpan<byte> sessionId, DateTimeOffset now)
	{
		lock (_sync)
		{
			return _sessionsById.TryGetValue(sessionId, out Entry? entry) && now.ToUnixTimeMilliseconds() < entry.State.ExpiresAt ? entry.State.Copy() : null;
		}
	}

	/// <summary>The cipher suite of the session, expired or not.</summary>
	public CipherSuiteInfo? FindSuite(ReadOnlySpan<byte> sessionId)
	{
		lock (_sync)
		{
			return _sessionsById.TryGetValue(sessionId, out Entry? entry) ? entry.State.Suite : null;
		}
	}

	//= 5246-7.2-1
	public void Remove(ReadOnlySpan<byte> sessionId)
	{
		lock (_sync)
		{
			if (_sessionsById.TryGetValue(sessionId, out Entry? entry))
			{
				Remove(entry);
			}
		}
	}

	private void RemoveExpired(DateTimeOffset now)
	{
		long current = now.ToUnixTimeMilliseconds();
		while (_byExpiry.Min is { } first && first.State.ExpiresAt <= current)
		{
			Remove(first);
		}
	}

	private void Remove(Entry entry)
	{
		CryptographicOperations.ZeroMemory(entry.State.Secret);
		_ = _sessions.Remove(entry.Id);
		_byAge.Remove(entry.Node);
		_ = _byExpiry.Remove(entry);
	}

	private void ScheduleExpiry(TimeProvider time, DateTimeOffset now)
	{
		Expiry.Schedule(time, _byExpiry.Min is { } next ? Delay(next.State.ExpiresAt, now) : null);
	}

	/// <summary>The earliest expiry, in Unix milliseconds, among unexpired sessions and <paramref name="adding" />.</summary>
	private long NextExpiry(long now, long adding)
	{
		foreach (Entry entry in _byExpiry)
		{
			if (entry.State.ExpiresAt > now)
			{
				return Math.Min(entry.State.ExpiresAt, adding);
			}
		}

		return adding;
	}

	private static TimeSpan Delay(long expiresAt, DateTimeOffset now)
	{
		// Clamped before conversion, which a far-off time would overflow.
		return TimeSpan.FromMilliseconds(Math.Clamp(expiresAt - now.ToUnixTimeMilliseconds(), 0, int.MaxValue));
	}

	/// <remarks>Secrets are cleared even if stopping the timer throws; the exception is rethrown afterwards.</remarks>
	public void Dispose()
	{
		lock (_sync)
		{
			_disposed = true;
			ExceptionDispatchInfo? failure = DisposingSteps.Run(Expiry.Dispose, null);
			foreach (Entry entry in _sessions.Values)
			{
				CryptographicOperations.ZeroMemory(entry.State.Secret);
			}

			_sessions.Clear();
			_byAge.Clear();
			_byExpiry.Clear();
			failure?.Throw();
		}
	}

	private sealed class Entry
	{
		public static readonly IComparer<Entry> ExpiryOrder = Comparer<Entry>.Create(static (x, y) => x.State.ExpiresAt != y.State.ExpiresAt ? x.State.ExpiresAt.CompareTo(y.State.ExpiresAt) : x.Sequence.CompareTo(y.Sequence));

		public Entry(byte[] id, SessionTicketState state, long sequence)
		{
			Id = id;
			State = state;
			Sequence = sequence;
			Node = new LinkedListNode<Entry>(this);
		}

		public byte[] Id { get; }

		public SessionTicketState State { get; }

		public long Sequence { get; }

		public LinkedListNode<Entry> Node { get; }
	}
}
