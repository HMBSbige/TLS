namespace Tls;

/// <summary>
/// Where the servers of a resumption scope keep the TLS 1.2 and DTLS 1.2 sessions that clients resume by session ID, so that each server resumes the others' sessions, and its own after a restart; see <see cref="TlsServerOptionsBase.SessionStore" />.
/// Implement it over a shared store, such as a key-value service, or use <see cref="TlsMemorySessionStore" /> within one process.
/// </summary>
/// <remarks>
/// <para>
/// Keys and records are opaque bytes.
/// A record holds the session sealed with the resumption keys, so the store learns no secret.
/// A server opens a record only under its own key and scope, and checks its expiry itself.
/// </para>
/// <para>
/// RFC 5246, Section 7.2 requires that a session that ended in a fatal alert establish no new connection.
/// The servers ask for that with <see cref="InvalidateAsync" />, which holds only if a completed invalidation is durable and visible to every server.
/// Until the given expiry, a later <see cref="CreateAsync" /> must not store a record under the key, and <see cref="GetAsync" /> must not return the removed record.
/// An eventually consistent store, or one restored from an older backup, may let such a session resume.
/// </para>
/// <para>
/// DtlsTransport, DtlsListener, TlsStream and TlsPipe wait at most <see cref="TlsServerOptionsBase.SessionStoreTimeout" /> for each call.
/// A lookup that fails or times out gets a full handshake; a failed write is logged, and a failed invalidation is retried twice first.
/// Each call starts on the thread pool, so the timeout also bounds synchronous work before the call returns its task.
/// On timeout the call's token is canceled and its result dropped, though a blocking call keeps its thread until it returns, and a write may still take effect after the calls that follow it began, such as the retry of an invalidation.
/// Calls may come from several threads at once.
/// </para>
/// </remarks>
public interface ITlsSessionStore
{
	/// <summary>Returns the record stored under <paramref name="key" />, or null when there is none, it expired or it was invalidated.</summary>
	/// <remarks>A lookup does not extend the life of the record.</remarks>
	ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken);

	/// <summary>
	/// Stores <paramref name="record" /> under <paramref name="key" /> until <paramref name="expiresAt" />, unless the key already holds a record or an invalidation, which then stays.
	/// </summary>
	ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken);

	/// <summary>
	/// Removes the record under <paramref name="key" /> and keeps the key from holding one until <paramref name="expiresAt" />.
	/// Completes only once that is durable.
	/// </summary>
	ValueTask InvalidateAsync(ReadOnlyMemory<byte> key, DateTimeOffset expiresAt, CancellationToken cancellationToken);
}
