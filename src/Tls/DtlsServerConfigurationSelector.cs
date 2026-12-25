namespace Tls;

/// <summary>
/// Returns the server configuration for a ClientHello.
/// Null refuses the handshake, as <see cref="TlsEngineBase.RejectConfiguration" /> does: unrecognized_name, or without a server name missing_extension in DTLS 1.3 and handshake_failure in DTLS 1.2.
/// </summary>
/// <param name="clientHello">The client's offer, taken from the ClientHelloInner when the server accepts Encrypted Client Hello.</param>
/// <param name="cancellationToken">
/// Canceled when the handshake stops waiting, such as at its deadline, which includes the time spent here.
/// The driver releases the token without canceling it when it accepts the result.
/// </param>
/// <remarks>
/// The returned configuration must be a server configuration with a certificate or raw public key.
/// Its credentials, signature algorithms, certificate types and client authentication hold for the handshake; the configuration with the selector has none of them.
/// The configuration with the selector negotiates the version, and in DTLS 1.3 the cipher suite and the group too, all of which the returned one must enable.
/// The caller keeps ownership; the engine holds its own reference.
/// DtlsTransport and DtlsListener call the selector on the thread pool, so the handshake deadline applies even to a selector that blocks.
/// An exception from the selector fails the handshake with internal_error and is rethrown as is.
/// A disposed or unsuitable configuration also fails it with internal_error, and the handshake throws a <see cref="TlsException" /> with <see cref="TlsError.InternalError" /> whose inner exception says why.
/// </remarks>
public delegate ValueTask<DtlsConfiguration?> DtlsServerConfigurationSelector(TlsClientHelloInfo clientHello, CancellationToken cancellationToken);
