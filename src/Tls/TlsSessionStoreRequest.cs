namespace Tls;

/// <summary>What a <see cref="TlsSessionStoreRequest" /> asks of the session store.</summary>
public enum TlsSessionStoreOperation
{
	/// <summary><see cref="ITlsSessionStore.CreateAsync" />: keep the session that a full handshake gave a session ID.</summary>
	Create,

	/// <summary><see cref="ITlsSessionStore.InvalidateAsync" />: invalidate a session that ended in a fatal alert (RFC 5246, Section 7.2).</summary>
	Invalidate
}

/// <summary>
/// A write that a server engine asks of its session store.
/// TlsStream, TlsPipe, DtlsTransport and DtlsListener start these requests in order, each once the one before it ended or timed out (<see cref="ITlsSessionStore" />).
/// Direct engine callers drain and execute requests in order with <see cref="TlsEngineBase.TryTakeSessionStoreRequest" />, including after failure or disposal.
/// </summary>
public sealed class TlsSessionStoreRequest
{
	internal TlsSessionStoreRequest(TlsSessionStoreOperation operation, byte[] key, byte[] record, DateTimeOffset expiresAt)
	{
		Operation = operation;
		Key = key;
		Record = record;
		ExpiresAt = expiresAt;
	}

	/// <summary>What the request asks of the store.</summary>
	public TlsSessionStoreOperation Operation { get; }

	/// <summary>The key of the session in the store.</summary>
	public ReadOnlyMemory<byte> Key { get; }

	/// <summary>The record to create, sealed with the resumption keys; empty for an invalidation.</summary>
	public ReadOnlyMemory<byte> Record { get; }

	/// <summary>When the record expires, which an invalidation keeps the key until.</summary>
	public DateTimeOffset ExpiresAt { get; }

	/// <summary>Carries the request out on <paramref name="store" />.</summary>
	/// <exception cref="ArgumentNullException"><paramref name="store" /> is null.</exception>
	public ValueTask ExecuteAsync(ITlsSessionStore store, CancellationToken cancellationToken = default)
	{
		ArgumentNullException.ThrowIfNull(store);
		return Operation is TlsSessionStoreOperation.Create ? store.CreateAsync(Key, Record, ExpiresAt, cancellationToken) : store.InvalidateAsync(Key, ExpiresAt, cancellationToken);
	}
}
