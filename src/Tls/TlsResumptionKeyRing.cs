using System.Diagnostics.CodeAnalysis;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;

namespace Tls;

/// <summary>
/// The <see cref="TlsResumptionKey" />s that server configurations seal and open tickets and stored sessions with.
/// The application shares the keys among the configurations, processes and servers that resume each other's sessions, and rotates them; see <see cref="TlsServerOptionsBase.ResumptionKeys" />.
/// </summary>
/// <remarks>
/// <para>
/// Of the keys within their sealing period, the one with the latest EncryptFrom seals.
/// Without a sealing key, servers suspend ticket issuance and session storage and log one warning, rather than seal with a key the other servers lack.
/// Every key opens what it sealed until its DecryptUntil, when the ring destroys it.
/// </para>
/// <para>
/// The times are absolute, so each server's clock must be right.
/// The ring's clock never goes back for the ring: an expired key stays expired if the clock is set back.
/// The keys are as secret as the sessions: an attacker who holds one can resume them, and in TLS 1.2 and DTLS 1.2 decrypt them (RFC 9325, Section 3.4).
/// </para>
/// <para>
/// The keys are data and the library seals and opens with them itself: seal and open callbacks would block handshakes on the application's key service, and one long-term key would open every period once it leaked.
/// </para>
/// <para>Thread-safe.
/// Configurations hold the ring by reference and never dispose it; dispose it once they no longer use it.</para>
/// </remarks>
//= 9325-3.4-3 9325-3.4-4
public sealed class TlsResumptionKeyRing : IResumptionKeys, IDisposable
{
	private readonly Lock _sync = new();
	private readonly TimeProvider _time;
	private readonly List<Entry> _entries = [];
	[SuppressMessage("Usage", "CA2213", Justification = "Dispose disposes it through DisposingSteps.Run, which the analyzer does not follow.")]
	private readonly ExpiryTimer<TlsResumptionKeyRing> _expiry;

	/// <summary>The latest time the ring has seen, which it takes for now when its clock goes back.</summary>
	private DateTimeOffset _latest;

	/// <summary>Whether a missing sealing key has been reported since a key last sealed.</summary>
	private bool _missReported;

	private bool _disposed;

	/// <summary>A ring without keys, whose servers seal nothing until <see cref="Update" /> gives it one that seals.</summary>
	/// <param name="timeProvider">The clock of the keys' times and of their expiry; the system clock when null.</param>
	public TlsResumptionKeyRing(TimeProvider? timeProvider = null)
	{
		_time = timeProvider ?? TimeProvider.System;
		_latest = _time.GetUtcNow();
		_expiry = new ExpiryTimer<TlsResumptionKeyRing>(this, _sync, static (ring, _, read) =>
		{
			DateTimeOffset now = ring.Advance(read);
			ring.RemoveExpired(now);
			ring.ScheduleExpiry(now, ring._entries.Select(static entry => entry.Cipher.DecryptUntil));
		});
	}

	/// <param name="keys">The keys, as <see cref="Update" /> takes them.</param>
	/// <param name="timeProvider">The clock of the keys' times and of their expiry; the system clock when null.</param>
	public TlsResumptionKeyRing(IEnumerable<TlsResumptionKey> keys, TimeProvider? timeProvider = null) : this(timeProvider)
	{
		try
		{
			Update(keys);
		}
		catch
		{
			Dispose();
			throw;
		}
	}

	/// <summary>The number of installed keys, including expired keys awaiting removal.</summary>
	public int Count
	{
		get
		{
			lock (_sync)
			{
				return _entries.Count;
			}
		}
	}

	Lock IResumptionKeys.Sync => _sync;

	/// <summary>
	/// Replaces the keys with <paramref name="keys" />, the whole set that the servers use.
	/// Keys left out are destroyed at once, and keys whose DecryptUntil has passed are skipped.
	/// </summary>
	/// <remarks>
	/// A key that the ring already holds must keep its material, and its times may only shrink: a later EncryptFrom, an earlier EncryptUntil or DecryptUntil.
	/// A failed update, including one whose clock throws, preserves the installed key set.
	/// </remarks>
	/// <exception cref="ArgumentException">A key is null, two keys share a name, or a key of a name that the ring holds has other material or longer times.</exception>
	/// <exception cref="ObjectDisposedException">The ring has been disposed.</exception>
	//= 9325-3.4-3 9325-3.4-4
	public void Update(IEnumerable<TlsResumptionKey> keys)
	{
		ArgumentNullException.ThrowIfNull(keys);
		TlsResumptionKey[] given = [.. keys];
		ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);
		DateTimeOffset read = ReadClock();
		lock (_sync)
		{
			ObjectDisposedException.ThrowIf(_disposed, this);
			DateTimeOffset now = Advance(read);
			HashSet<byte[]>.AlternateLookup<ReadOnlySpan<byte>> names = new HashSet<byte[]>(given.Length, ByteKeyComparer.Instance).GetAlternateLookup<ReadOnlySpan<byte>>();
			foreach (TlsResumptionKey key in given)
			{
				if (key is null)
				{
					throw new ArgumentException("The keys must not be null.", nameof(keys));
				}

				if (!names.Add(key.Name.Span))
				{
					throw new ArgumentException($"Two keys are named {Convert.ToHexString(key.Name.Span)}.", nameof(keys));
				}

				if (Find(key.Name.Span) is { } held && !held.AllowsUpdate(key))
				{
					throw new ArgumentException($"The key named {Convert.ToHexString(key.Name.Span)} has other material or longer times than the ring holds for it.", nameof(keys));
				}
			}

			List<(Entry Entry, TlsResumptionKey Key)> kept = [];
			try
			{
				foreach (TlsResumptionKey key in given)
				{
					if (key.DecryptUntil > now)
					{
						kept.Add((Find(key.Name.Span) ?? new Entry(key), key));
					}
				}

				// Set the timer before committing, as the application's clock may throw here; a failure must leave the old keys and timer in place.
				ScheduleExpiry(now, kept.Select(static pair => pair.Key.DecryptUntil));
			}
			catch
			{
				foreach ((Entry entry, _) in kept)
				{
					if (!_entries.Contains(entry))
					{
						entry.Cipher.Dispose();
					}
				}

				throw;
			}

			foreach (Entry entry in _entries)
			{
				if (!kept.Exists(pair => pair.Entry == entry))
				{
					entry.Cipher.Dispose();
				}
			}

			_entries.Clear();
			foreach ((Entry entry, TlsResumptionKey key) in kept)
			{
				entry.Cipher.EncryptFrom = key.EncryptFrom;
				entry.Cipher.EncryptUntil = key.EncryptUntil;
				entry.Cipher.DecryptUntil = key.DecryptUntil;
				_entries.Add(entry);
			}
		}
	}

	DateTimeOffset IResumptionKeys.ReadClock()
	{
		return ReadClock();
	}

	ResumptionCipher? IResumptionKeys.GetSealingKey(DateTimeOffset now, out bool firstMiss)
	{
		firstMiss = false;
		ResumptionCipher? sealing = null;
		if (!_disposed)
		{
			DateTimeOffset latest = Advance(now);
			foreach (Entry entry in _entries)
			{
				if (entry.Cipher.SealsAt(latest) && (sealing is null || entry.Cipher.EncryptFrom > sealing.EncryptFrom))
				{
					sealing = entry.Cipher;
				}
			}
		}

		if (sealing is null)
		{
			firstMiss = !_missReported;
			_missReported = true;
			return null;
		}

		_missReported = false;
		return sealing;
	}

	ResumptionCipher? IResumptionKeys.FindKey(ReadOnlySpan<byte> name, DateTimeOffset now)
	{
		return !_disposed && Find(name) is { } entry && Advance(now) < entry.Cipher.DecryptUntil ? entry.Cipher : null;
	}

	/// <summary>Destroys every key.</summary>
	/// <remarks>The keys are destroyed even when the clock throws as the timer stops; that exception is rethrown afterwards.</remarks>
	public void Dispose()
	{
		lock (_sync)
		{
			if (_disposed)
			{
				return;
			}

			_disposed = true;
			ExceptionDispatchInfo? failure = DisposingSteps.Run(_expiry.Dispose, null);
			foreach (Entry entry in _entries)
			{
				entry.Cipher.Dispose();
			}

			_entries.Clear();
			failure?.Throw();
		}
	}

	/// <summary>Reads the ring's clock; the caller feeds the result to <see cref="Advance" /> under the lock.
	/// Call outside the lock.</summary>
	/// <remarks>
	/// The clock is application code (<see cref="EngineCall" />).
	/// Calling the clock under the lock risks deadlock or a reentrant update that destroys the selected key.
	/// </remarks>
	private DateTimeOffset ReadClock()
	{
		return EngineCall.CallApplication(_time, static time => time.GetUtcNow());
	}

	/// <summary>
	/// The later of <paramref name="read" /> and the latest time seen, so that time never goes back, whether the clock does or a reading taken earlier arrives later.
	/// Call under the lock.
	/// </summary>
	private DateTimeOffset Advance(DateTimeOffset read)
	{
		if (read > _latest)
		{
			_latest = read;
		}

		return _latest;
	}

	private Entry? Find(ReadOnlySpan<byte> name)
	{
		foreach (Entry entry in _entries)
		{
			if (name.SequenceEqual(entry.Cipher.Name))
			{
				return entry;
			}
		}

		return null;
	}

	/// <summary>Destroys the keys whose DecryptUntil has passed (RFC 9325, Section 3.4).</summary>
	//= 9325-3.4-4
	private void RemoveExpired(DateTimeOffset now)
	{
		for (int index = _entries.Count - 1; index >= 0; --index)
		{
			if (_entries[index].Cipher.DecryptUntil <= now)
			{
				_entries[index].Cipher.Dispose();
				_entries.RemoveAt(index);
			}
		}
	}

	/// <summary>
	/// Sets the timer for the earliest of <paramref name="expiries" />, or stops it for none.
	/// If the key outlives the timer interval, the timer checks again.
	/// </summary>
	private void ScheduleExpiry(DateTimeOffset now, IEnumerable<DateTimeOffset> expiries)
	{
		DateTimeOffset? next = null;
		foreach (DateTimeOffset expiry in expiries)
		{
			if (next is not { } earliest || expiry < earliest)
			{
				next = expiry;
			}
		}

		_expiry.Schedule(_time, next is { } due ? due - now : null);
	}

	private sealed class Entry(TlsResumptionKey key)
	{
		// Detect changed material under the same name without retaining a second copy of the secret.
		private readonly byte[] _fingerprint = HashFunctions.Hash(HashKind.Sha256, key.Key.Span);

		public ResumptionCipher Cipher { get; } = ResumptionCipher.Create(key.Name.Span, key.Key.Span);

		public bool AllowsUpdate(TlsResumptionKey replacement)
		{
			Span<byte> fingerprint = stackalloc byte[_fingerprint.Length];
			HashFunctions.Hash(HashKind.Sha256, replacement.Key.Span, fingerprint);
			return CryptographicOperations.FixedTimeEquals(_fingerprint, fingerprint)
				&& replacement.EncryptFrom >= Cipher.EncryptFrom && replacement.EncryptUntil <= Cipher.EncryptUntil && replacement.DecryptUntil <= Cipher.DecryptUntil;
		}
	}
}
