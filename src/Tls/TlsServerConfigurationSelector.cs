namespace Tls;

/// <summary>
/// Returns the server configuration for a ClientHello.
/// Null refuses the handshake, as <see cref="TlsEngineBase.RejectConfiguration" /> does: unrecognized_name, or without a server name missing_extension in TLS 1.3 and handshake_failure in TLS 1.2.
/// </summary>
/// <param name="clientHello">The client's offer, taken from the ClientHelloInner when the server accepts Encrypted Client Hello.</param>
/// <param name="cancellationToken">
/// Canceled when the handshake stops waiting: it was canceled or the stream or pipe disposed.
/// The driver releases the token without canceling it when it accepts the result.
/// </param>
/// <remarks>
/// The returned configuration must be a TLS server configuration with a certificate or raw public key, which the caller keeps alive while the handshake runs.
/// Its credentials, signature algorithms, certificate types and client authentication hold for the handshake; the configuration with the selector has none of them.
/// The configuration with the selector negotiates the version, and in TLS 1.3 the cipher suite and the group too, all of which the returned one must enable.
/// TlsStream and TlsPipe call the selector on the thread pool, so cancellation applies even to a selector that blocks.
/// An exception from the selector fails the handshake with internal_error and is rethrown as is.
/// A disposed or unsuitable configuration also fails it with internal_error, and the handshake throws a <see cref="TlsException" /> with <see cref="TlsError.InternalError" /> whose inner exception says why.
/// </remarks>
public delegate ValueTask<TlsConfiguration?> TlsServerConfigurationSelector(TlsClientHelloInfo clientHello, CancellationToken cancellationToken);
