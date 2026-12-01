namespace Tls.Engine;

/// <summary>The keys that seal and open resumption state: the context's own rotating keys, or a <see cref="TlsResumptionKeyRing" />.</summary>
/// <remarks>
/// Callers hold <see cref="Sync" /> while they look up and use a key, so it is not destroyed in between.
/// They call <see cref="ReadClock" /> before taking the lock: a ring's clock is application code, which under the lock could deadlock with a thread using the ring, or update the ring and destroy the key just found.
/// </remarks>
internal interface IResumptionKeys
{
	Lock Sync { get; }

	/// <summary>Reads the clock of the keys; call outside <see cref="Sync" />.</summary>
	DateTimeOffset ReadClock();

	/// <summary>
	/// The key that seals at <paramref name="now" />; null when none does.
	/// <paramref name="firstMiss" /> receives true on the first miss since a key last sealed, so the caller reports it once.
	/// </summary>
	ResumptionCipher? GetSealingKey(DateTimeOffset now, out bool firstMiss);

	/// <summary>The key with this name that still opens at <paramref name="now" />; null when there is none.</summary>
	ResumptionCipher? FindKey(ReadOnlySpan<byte> name, DateTimeOffset now);
}
