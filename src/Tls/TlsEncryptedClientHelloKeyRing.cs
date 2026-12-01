using System.Diagnostics.CodeAnalysis;
using System.Runtime.ExceptionServices;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

/// <summary>
/// The ECH keys (RFC 9849) that server configurations decrypt ClientHelloOuters with and send as retry configs.
/// The application rotates them while the servers keep serving; see <see cref="TlsServerOptionsBase.EncryptedClientHelloKeys" />.
/// </summary>
/// <remarks>
/// <para>
/// To rotate, give every server the new key with <c>isRetryConfig: false</c>, then publish it in DNS and make it a retry config, and keep the old key, no longer a retry config, while clients may still hold its config (RFC 9849, Sections 4.1 and 8.1).
/// An empty set offers no ECH, and a client that then receives no retry configs takes ECH to be disabled, so empty a ring only in an incident.
/// </para>
/// <para>
/// Thread-safe.
/// Configurations hold the ring by reference and never dispose it.
/// Disposal erases every key and causes subsequent handshakes with an outer encrypted_client_hello to fail with internal_error rather than proceed without ECH.
/// </para>
/// </remarks>
public sealed class TlsEncryptedClientHelloKeyRing : IDisposable
{
	/// <summary>The most keys in one set.
	/// Handshakes try every candidate of a config_id, so this bounds the decryptions that one ClientHello costs.</summary>
	public const int MaxKeys = 256;

	/// <summary>
	/// How long a key that an update leaves out still opens second ClientHellos: a cookie lives up to two 30-second periods after the period that pinned the key, and a handshake 40 seconds by default.
	/// </summary>
	internal static readonly TimeSpan RetiredKeyLifetime = TimeSpan.FromMinutes(2);

	private readonly Lock _sync = new();
	private readonly TimeProvider _time;
	[SuppressMessage("Usage", "CA2213", Justification = "Dispose disposes it through DisposingSteps.Run, which the analyzer does not follow.")]
	private readonly ExpiryTimer<TlsEncryptedClientHelloKeyRing> _expiry;
	private readonly List<(EchServerKey Key, DateTimeOffset DestroyAt)> _retired = [];
	private EchKeySnapshot _current = EchKeySnapshot.Empty;
	private bool _disposed;

	/// <param name="keys">The keys, as <see cref="Update" /> takes them.</param>
	/// <param name="timeProvider">The clock that destroys the keys that updates leave out; the system clock when null.</param>
	/// <exception cref="ArgumentException">A key cannot serve, or the set breaks a rule of <see cref="Update" />.</exception>
	public TlsEncryptedClientHelloKeyRing(IEnumerable<TlsEncryptedClientHelloKey> keys, TimeProvider? timeProvider = null)
	{
		_time = timeProvider ?? TimeProvider.System;
		_expiry = new ExpiryTimer<TlsEncryptedClientHelloKeyRing>(this, _sync, static (ring, _, now) => ring.ScheduleDestruction(now));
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

	/// <summary>The number of keys in the current set.</summary>
	public int Count
	{
		get
		{
			lock (_sync)
			{
				return _current.Keys.Length;
			}
		}
	}

	/// <summary>The total number of current keys and retired keys awaiting destruction.</summary>
	internal int HeldCount
	{
		get
		{
			lock (_sync)
			{
				return _current.Keys.Length + _retired.Count;
			}
		}
	}

	/// <summary>
	/// Replaces the set with <paramref name="keys" />, in the order that handshakes try them and retry_configs lists them; a failed update leaves the ring unchanged.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A first ClientHello uses the set pinned for the current 30-second cookie period, so a retransmitted ClientHello gets the same HelloRetryRequest (RFC 9147, Section 5.5), and an update reaches new handshakes within one period.
	/// A key left out still opens the second ClientHello after a HelloRetryRequest, and is destroyed two minutes after the update.
	/// The ring reuses a held key with the same config and private key, neither copying nor destroying it, so reapplying a set is harmless.
	/// </para>
	/// <para>
	/// A server that rejects ECH sends, in set order, the retry configs of the current set that fit (RFC 9849, Section 7.1), limited to those that the first ClientHellos of the period decrypt with while there are any, so that a client that reconnects at once is served.
	/// So a new key becomes a retry config only after a period, unless the pinned set holds none of the current retry configs.
	/// </para>
	/// <para>
	/// The ring copies each private key into pinned memory.
	/// A nonempty set needs at least one retry config.
	/// Each config must use a DHKEM of RFC 9180 and cipher suites that the library supports, have a valid public_name and no mandatory extension (RFC 9849, Sections 4.2 and 6.1.7), and come with the private key of its public key.
	/// A retry config takes at most 65209 bytes, so that the first always fits in EncryptedExtensions beside the other extensions at their longest.
	/// </para>
	/// </remarks>
	/// <exception cref="ArgumentException">A key cannot serve, a config comes twice, the set lacks a retry config, or a retry config is too long.</exception>
	/// <exception cref="ObjectDisposedException">The ring has been disposed.</exception>
	//= 9849-7.1-8
	public void Update(IEnumerable<TlsEncryptedClientHelloKey> keys)
	{
		ArgumentNullException.ThrowIfNull(keys);
		TlsEncryptedClientHelloKey[] given = [.. keys];
		byte[][] ids = Check(given);
		// Keys that this update loads; disposed unless the set takes them.
		EchServerKey?[] loaded = new EchServerKey?[given.Length];
		try
		{
			while (true)
			{
				List<int> missing = [];
				// Read the application's clock outside the lock, as the clock may wait on a thread that uses the ring.
				ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);
				DateTimeOffset now = _time.GetUtcNow();
				lock (_sync)
				{
					ObjectDisposedException.ThrowIf(_disposed, this);
					EchServerKey[] set = new EchServerKey[given.Length];
					for (int index = 0; index < given.Length; ++index)
					{
						if ((FindHeld(given[index], ids[index]) ?? loaded[index]) is { } key)
						{
							set[index] = key;
						}
						else
						{
							missing.Add(index);
						}
					}

					if (missing.Count is 0)
					{
						Replace(set, Array.ConvertAll(given, static key => key.IsRetryConfig), loaded, now);
						return;
					}
				}

				// Load outside the lock, which handshakes take.
				// A key destroyed meanwhile is missing on the next pass, which loads it too.
				foreach (int index in missing)
				{
					loaded[index] = LoadKey(given[index], nameof(keys));
				}
			}
		}
		finally
		{
			foreach (EchServerKey? key in loaded)
			{
				key?.Dispose();
			}
		}
	}

	/// <summary>The current set, or <see cref="EchKeySnapshot.Disposed" /> once the ring is disposed.</summary>
	internal EchKeySnapshot Snapshot
	{
		get
		{
			lock (_sync)
			{
				return _disposed ? EchKeySnapshot.Disposed : _current;
			}
		}
	}

	/// <summary>The key of an <see cref="EchServerKey.Id" /> in the current set, or among those an update left out that are not yet destroyed; null for none.</summary>
	internal EchServerKey? Find(ReadOnlySpan<byte> id)
	{
		lock (_sync)
		{
			if (_disposed)
			{
				return null;
			}

			foreach (EchServerKey key in _current.Keys)
			{
				if (id.SequenceEqual(key.Id))
				{
					return key;
				}
			}

			// Newest first: a config that came back with its private key encoded otherwise, as X25519 allows, is loaded anew.
			for (int index = _retired.Count - 1; index >= 0; --index)
			{
				if (id.SequenceEqual(_retired[index].Key.Id))
				{
					return _retired[index].Key;
				}
			}

			return null;
		}
	}

	/// <summary>Erases every key.</summary>
	/// <remarks>The keys are erased even when the clock throws as the timer stops; that exception is rethrown afterwards.</remarks>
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
			foreach (EchServerKey key in _current.Keys)
			{
				key.Dispose();
			}

			foreach ((EchServerKey key, _) in _retired)
			{
				key.Dispose();
			}

			_current = EchKeySnapshot.Empty;
			_retired.Clear();
			failure?.Throw();
		}
	}

	/// <summary>Checks the set as a whole before any key loads; <see cref="LoadKey" /> checks each key that the ring does not hold.</summary>
	/// <returns>The <see cref="EchServerKey.Id" /> of each config.</returns>
	//= 9849-7.1-8
	private static byte[][] Check(TlsEncryptedClientHelloKey[] keys)
	{
		const string name = nameof(keys);
		if (keys.Length is 0)
		{
			return [];
		}

		if (keys.Length > MaxKeys)
		{
			throw new ArgumentException($"A set holds at most {MaxKeys} ECH keys.", name);
		}

		if (Array.Exists(keys, static key => key is null))
		{
			throw new ArgumentException("The keys must not be null.", name);
		}

		if (!Array.Exists(keys, static key => key.IsRetryConfig))
		{
			throw new ArgumentException("At least one ECH key must be a retry config, which a server that rejects ECH sends (RFC 9849, Section 7.1).", name);
		}

		// The retry configs form one ECHConfigList in EncryptedExtensions, whose extensions take at most 65535 bytes (RFC 9849, Section 5 and RFC 9846, Section 4.4.1).
		// Each must fit beside the other extensions at their longest, so that the first always reaches the client.
		if (Array.Exists(keys, static key => key.IsRetryConfig && key.Config.Length > EchKeySnapshot.MaxRetryConfigLength))
		{
			throw new ArgumentException($"A retry config takes more than the {EchKeySnapshot.MaxRetryConfigLength} bytes that the encrypted_client_hello of EncryptedExtensions can carry beside the other extensions at their longest (RFC 9849, Section 5).", name);
		}

		byte[][] ids = new byte[keys.Length][];
		HashSet<byte[]> seen = new(ByteKeyComparer.Instance);
		for (int index = 0; index < keys.Length; ++index)
		{
			ids[index] = EchServerKey.IdOf(keys[index].Config.Span);
			if (!seen.Add(ids[index]))
			{
				throw new ArgumentException("An ECHConfig comes twice in the set.", name);
			}
		}

		return ids;
	}

	/// <summary>The held key with the same config and private key, current first, then retired newest first; null for none.
	/// Call under the lock.</summary>
	private EchServerKey? FindHeld(TlsEncryptedClientHelloKey key, byte[] id)
	{
		foreach (EchServerKey held in _current.Keys)
		{
			if (IsHeldFor(held, key, id))
			{
				return held;
			}
		}

		for (int index = _retired.Count - 1; index >= 0; --index)
		{
			if (IsHeldFor(_retired[index].Key, key, id))
			{
				return _retired[index].Key;
			}
		}

		return null;
	}

	private static bool IsHeldFor(EchServerKey held, TlsEncryptedClientHelloKey key, byte[] id)
	{
		return held.Id.AsSpan().SequenceEqual(id) && held.Config.Raw.AsSpan().SequenceEqual(key.Config.Span) && held.HoldsPrivateKey(key.PrivateKey.Span);
	}

	/// <summary>
	/// Makes <paramref name="keys" /> the current set, retires the keys it leaves out, and takes ownership of the keys of <paramref name="loaded" /> that it uses.
	/// <paramref name="now" /> is the clock reading taken before the lock.
	/// Call under the lock.
	/// </summary>
	/// <remarks>
	/// Everything that can fail, reading the clock and setting the timer, comes before any change, so a failed update leaves the ring and its timer as they were.
	/// </remarks>
	private void Replace(EchServerKey[] keys, bool[] isRetryConfig, EchServerKey?[] loaded, DateTimeOffset now)
	{
		HashSet<EchServerKey> kept = new(keys, ReferenceEqualityComparer.Instance);
		List<(EchServerKey Key, DateTimeOffset DestroyAt)> retired = [.. _retired.Where(retired => !kept.Contains(retired.Key))];
		foreach (EchServerKey key in _current.Keys)
		{
			if (!kept.Contains(key))
			{
				retired.Add((key, now + RetiredKeyLifetime));
			}
		}

		_expiry.Schedule(_time, NextDestruction(retired, now) is { } due ? due - now : null);
		_retired.Clear();
		_retired.AddRange(retired);
		_current = new EchKeySnapshot(keys, isRetryConfig);
		for (int index = 0; index < keys.Length; ++index)
		{
			if (ReferenceEquals(keys[index], loaded[index]))
			{
				loaded[index] = null;
			}
		}

		DestroyDue(now);
	}

	/// <summary>Validates and loads a key that the ring does not hold.</summary>
	/// <remarks>
	/// The server must support everything its configs say, so a cipher suite or a mandatory extension it lacks is refused; so is an invalid public_name, which clients ignore (RFC 9849, Section 6.1.7).
	/// </remarks>
	//= 9180-7.1.2-2 9849-4.2-2
	private static EchServerKey LoadKey(TlsEncryptedClientHelloKey key, string name)
	{
		EchConfig config;
		try
		{
			config = EchConfig.Parse(key.Config.Span);
		}
		catch (AlertException exception)
		{
			throw new ArgumentException($"An ECHConfig does not decode (RFC 9849, Section 4): {exception.Message}", name, exception);
		}

		if (config.Kem is not { } kem)
		{
			throw new ArgumentException($"An ECHConfig uses KEM {config.KemId:X4}; the DHKEMs of RFC 9180 with P-256, P-384, P-521, X25519 and X448 are the ones supported.", name);
		}

		if (config.PublicKey.Length != kem.PublicKeyLength)
		{
			throw new ArgumentException($"An ECHConfig of KEM {config.KemId:X4} must hold a public key of {kem.PublicKeyLength} bytes.", name);
		}

		if (!config.CipherSuites.TrueForAll(static suite => suite.IsSupported))
		{
			throw new ArgumentException("An ECHConfig lists a cipher suite the library does not support; HKDF-SHA256, HKDF-SHA384 and HKDF-SHA512 with AES-128-GCM, AES-256-GCM and ChaCha20Poly1305 are.", name);
		}

		if (!config.HasValidPublicName || config.HasMandatoryExtension || !config.HasUniqueExtensions)
		{
			throw new ArgumentException("An ECHConfig has a public_name that is not a valid host name, a mandatory extension, or an extension twice, for which clients ignore it (RFC 9849, Sections 4.2 and 6.1.7).", name);
		}

		if (key.PrivateKey.Length != kem.PrivateKeyLength)
		{
			throw new ArgumentException($"An ECH private key of KEM {config.KemId:X4} must have {kem.PrivateKeyLength} bytes.", name);
		}

		Span<byte> publicKey = stackalloc byte[HpkeKem.MaxPublicKeyLength];
		if (!kem.TryGetPublicKey(key.PrivateKey.Span, publicKey))
		{
			throw new ArgumentException($"An ECH private key is no private key of KEM {config.KemId:X4}, such as a scalar of a NIST curve outside [1, n - 1].", name);
		}

		if (!publicKey.Slice(0, kem.PublicKeyLength).SequenceEqual(config.PublicKey))
		{
			throw new ArgumentException("An ECH private key does not belong to the public key of its ECHConfig.", name);
		}

		return new EchServerKey(config, kem, key.PrivateKey.Span);
	}

	/// <summary>Runs as the timer fires: destroys the keys due by <paramref name="now" />, then sets the timer for the next.
	/// Call under the lock.</summary>
	/// <remarks>
	/// The keys go before the timer is set, so a failure to set it does not keep them; the timer then retries shortly (<see cref="ExpiryTimer{TCache}" />).
	/// </remarks>
	private void ScheduleDestruction(DateTimeOffset now)
	{
		DestroyDue(now);
		_expiry.Schedule(_time, NextDestruction(_retired, now) is { } due ? due - now : null);
	}

	/// <summary>Destroys the retired keys due at <paramref name="now" />.
	/// Call under the lock.</summary>
	private void DestroyDue(DateTimeOffset now)
	{
		for (int index = _retired.Count - 1; index >= 0; --index)
		{
			(EchServerKey key, DateTimeOffset destroyAt) = _retired[index];
			if (destroyAt <= now)
			{
				key.Dispose();
				_retired.RemoveAt(index);
			}
		}
	}

	/// <summary>When the next retired key is due after <paramref name="now" />; null for none.</summary>
	private static DateTimeOffset? NextDestruction(List<(EchServerKey Key, DateTimeOffset DestroyAt)> retired, DateTimeOffset now)
	{
		DateTimeOffset? next = null;
		foreach ((_, DateTimeOffset destroyAt) in retired)
		{
			if (destroyAt > now && (next is not { } earliest || destroyAt < earliest))
			{
				next = destroyAt;
			}
		}

		return next;
	}
}
