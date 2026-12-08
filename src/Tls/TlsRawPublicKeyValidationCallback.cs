using CryptoBase.X509;

namespace Tls;

/// <summary>Decides whether a peer's raw public key (RFC 7250) is the one the application expects, such as a key pinned for the peer.</summary>
/// <remarks>
/// No certificate binds the key to anyone, so this decision is the peer's whole authentication (RFC 7250, Section 6): return true only for a key bound to the peer out of band.
/// The handshake has already checked that the peer holds the private key.
/// Like the certificate validator, the callback gets no engine: a transport runs it on the thread pool, beside the engine that it drives.
/// </remarks>
/// <param name="publicKey">The peer's SubjectPublicKeyInfo, which is DER; Encoded gives the bytes to compare.</param>
/// <param name="hostName">
/// On a client, the name that the server authenticates for, such as for a key pinned per server: the engine's TargetHostName, which is TargetHost unless the engine's options name another; null without one, and on a server, as a client identifies no host.
/// A raw public key cannot authenticate the public name of a rejected ECH configuration, so the client refuses it before the callback.
/// </param>
/// <returns>True to accept the key; false refuses it with certificate_unknown.</returns>
public delegate bool TlsRawPublicKeyValidationCallback(SubjectPublicKeyInfo publicKey, string? hostName);
