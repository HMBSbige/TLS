using CryptoBase.X509;

namespace Tls;

/// <summary>Decides whether a peer's raw public key (RFC 7250) is the one the application expects, such as a key pinned for the peer.</summary>
/// <remarks>
/// No certificate binds the key to anyone, so this decision is the peer's whole authentication (RFC 7250, Section 6): return true only for a key bound to the peer out of band.
/// The handshake has already checked that the peer holds the private key.
/// </remarks>
/// <param name="sender">The engine.</param>
/// <param name="publicKey">The peer's SubjectPublicKeyInfo, which is DER; Encoded gives the bytes to compare.</param>
/// <returns>True to accept the key; false refuses it with certificate_unknown.</returns>
public delegate bool TlsRawPublicKeyValidationCallback(object sender, SubjectPublicKeyInfo publicKey);
