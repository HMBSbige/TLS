namespace Tls;

/// <summary>Returns the key for an identity, or null when the identity is unknown.</summary>
/// <param name="identity">The external identity the client offered.</param>
/// <param name="cancellationToken">
/// Canceled when the handshake stops waiting, such as at the DTLS handshake deadline, or when a TLS handshake is canceled or its stream or pipe disposed.
/// The driver releases the token without canceling it once the engine took the result.
/// </param>
/// <remarks>
/// <para>
/// The engine copies the returned key when the driver resumes the handshake, some time after the task completes, and never reads the memory afterwards.
/// The memory must stay valid and unchanged until then; as the application cannot observe that moment, the end of the handshake bounds it.
/// Once the token is canceled, the result is dropped unread.
/// The resolver runs on the thread pool so cancellation or timeout can end the wait even if the resolver blocks.
/// An exception from the resolver fails the handshake with internal_error and is rethrown as is.
/// </para>
/// <para>
/// A (D)TLS 1.3 client may offer several identities, such as during PSK rotation.
/// The server calls the resolver for each external identity among the first eight, in the client's order, until one returns a key.
/// Resolver calls are sequential within a handshake.
/// A (D)TLS 1.2 client offers one identity.
/// </para>
/// </remarks>
public delegate ValueTask<ReadOnlyMemory<byte>?> TlsPskKeyResolver(ReadOnlyMemory<byte> identity, CancellationToken cancellationToken);
