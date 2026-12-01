using Tls.Engine;

namespace Tls;

/// <summary>
/// An <see cref="ITlsSessionStore" /> in the memory of one process, for server configurations that share it, such as those of an IPv4 and an IPv6 listener.
/// It keeps nothing across a restart.
/// Thread-safe.
/// </summary>
/// <remarks>
/// <para>
/// It holds at most <see cref="Capacity" /> records, and once full drops the one that expires first.
/// It holds at most as many invalidations, each until its expiry, so that a session that ended in a fatal alert never comes back.
/// When invalidation slots are full, a further invalidation removes its record and blocks all new records until its expiry, rather than forget an invalidation.
/// So it never holds more than twice <see cref="Capacity" /> entries.
/// </para>
/// <para>
/// All operations complete synchronously.
/// Writes remove expired entries before updating the store, at logarithmic cost per removal.
/// Each call reads the clock outside the lock, so the clock may wait on a thread that uses the store.
/// </para>
/// </remarks>
//= 5246-7.2-1
public sealed class TlsMemorySessionStore : ITlsSessionStore
{
	private readonly Lock _sync = new();
	private readonly Dictionary<byte[], Entry> _entries = new(ByteKeyComparer.Instance);

	/// <summary>A lookup of <see cref="_entries" /> by span, which copies nothing.</summary>
	private readonly Dictionary<byte[], Entry>.AlternateLookup<ReadOnlySpan<byte>> _entriesByKey;

	/// <summary>The entries that hold a record, the first to expire first.</summary>
	private readonly SortedSet<Entry> _records = new(Entry.ExpiryOrder);

	/// <summary>The entries that hold an invalidation, the first to expire first.</summary>
	private readonly SortedSet<Entry> _invalidations = new(Entry.ExpiryOrder);

	private readonly TimeProvider _time;

	/// <summary>Orders the entries that expire at the same time by when they were made.</summary>
	private long _sequence;

	/// <summary>Until when the store takes no record: the latest expiry of the invalidations it had no room for.</summary>
	private DateTimeOffset _recordsRefusedUntil = DateTimeOffset.MinValue;

	/// <param name="capacity">The capacity for records and, separately, for invalidations, with a minimum of 1 and a default of 4096.</param>
	/// <param name="timeProvider">The clock of the expiry times; the system clock when null.</param>
	public TlsMemorySessionStore(int capacity = 4096, TimeProvider? timeProvider = null)
	{
		ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
		Capacity = capacity;
		_time = timeProvider ?? TimeProvider.System;
		_entriesByKey = _entries.GetAlternateLookup<ReadOnlySpan<byte>>();
	}

	/// <summary>The most records the store holds, and the most invalidations.</summary>
	public int Capacity { get; }

	/// <summary>The number of unexpired records.</summary>
	public int Count
	{
		get
		{
			DateTimeOffset now = _time.GetUtcNow();
			lock (_sync)
			{
				RemoveExpired(now);
				return _records.Count;
			}
		}
	}

	/// <summary>The total number of records and invalidations, including expired entries.</summary>
	internal int HeldEntries
	{
		get
		{
			lock (_sync)
			{
				return _entries.Count;
			}
		}
	}

	/// <inheritdoc />
	public ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
	{
		DateTimeOffset now = _time.GetUtcNow();
		lock (_sync)
		{
			// Typed so that "none" stays null rather than becoming an empty record.
			ReadOnlyMemory<byte>? found = _entriesByKey.TryGetValue(key.Span, out Entry? entry) && entry.Record is { } record && now < entry.ExpiresAt
				? record.ToArray()
				: (ReadOnlyMemory<byte>?)null;
			return ValueTask.FromResult(found);
		}
	}

	/// <inheritdoc />
	public ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken)
	{
		DateTimeOffset now = _time.GetUtcNow();
		lock (_sync)
		{
			RemoveExpired(now);
			if (expiresAt <= now || now < _recordsRefusedUntil || _entriesByKey.ContainsKey(key.Span))
			{
				return ValueTask.CompletedTask;
			}

			if (_records.Count >= Capacity && _records.Min is { } first)
			{
				Remove(first);
			}

			Add(key.Span, record.ToArray(), expiresAt);
		}

		return ValueTask.CompletedTask;
	}

	/// <inheritdoc />
	//= 5246-7.2-1
	public ValueTask InvalidateAsync(ReadOnlyMemory<byte> key, DateTimeOffset expiresAt, CancellationToken cancellationToken)
	{
		DateTimeOffset now = _time.GetUtcNow();
		lock (_sync)
		{
			RemoveExpired(now);
			_ = _entriesByKey.TryGetValue(key.Span, out Entry? held);
			// An expired invalidation only removes the record; an invalidation already under the key stays until its own expiry.
			if (expiresAt <= now)
			{
				if (held is { Record: not null })
				{
					Remove(held);
				}

				return ValueTask.CompletedTask;
			}

			DateTimeOffset until = held is not null && held.ExpiresAt > expiresAt ? held.ExpiresAt : expiresAt;
			if (held is { Record: null } && held.ExpiresAt == until)
			{
				return ValueTask.CompletedTask;
			}

			if (held is not null)
			{
				Remove(held);
			}

			if (_invalidations.Count < Capacity)
			{
				Add(key.Span, null, until);
			}
			else if (until > _recordsRefusedUntil)
			{
				// Every slot holds a live invalidation: rather than forget one or exceed the bound, refuse new records until this one expires.
				_recordsRefusedUntil = until;
			}
		}

		return ValueTask.CompletedTask;
	}

	private void Add(ReadOnlySpan<byte> key, byte[]? record, DateTimeOffset expiresAt)
	{
		Entry entry = new(key.ToArray(), record, expiresAt, ++_sequence);
		_entries.Add(entry.Key, entry);
		_ = (record is null ? _invalidations : _records).Add(entry);
	}

	private void Remove(Entry entry)
	{
		_ = _entries.Remove(entry.Key);
		_ = (entry.Record is null ? _invalidations : _records).Remove(entry);
	}

	private void RemoveExpired(DateTimeOffset now)
	{
		while (_records.Min is { } record && record.ExpiresAt <= now)
		{
			Remove(record);
		}

		while (_invalidations.Min is { } invalidation && invalidation.ExpiresAt <= now)
		{
			Remove(invalidation);
		}
	}

	/// <summary>A record under its key, or an invalidation when it holds no record, with its expiry and creation order.</summary>
	private sealed record Entry(byte[] Key, byte[]? Record, DateTimeOffset ExpiresAt, long Sequence)
	{
		public static readonly IComparer<Entry> ExpiryOrder = Comparer<Entry>.Create(static (x, y) => x.ExpiresAt != y.ExpiresAt ? x.ExpiresAt.CompareTo(y.ExpiresAt) : x.Sequence.CompareTo(y.Sequence));
	}
}
