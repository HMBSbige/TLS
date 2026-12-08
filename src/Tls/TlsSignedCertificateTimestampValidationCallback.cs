namespace Tls;

/// <summary>Decides whether the signed certificate timestamps of the server's certificate (RFC 6962) meet the application's Certificate Transparency policy, such as two valid ones from logs of different operators.</summary>
/// <remarks>
/// <para>
/// Which logs to trust and how many timestamps to require are the application's to decide; it verifies each timestamp that it counts with the key of the log that its LogId names (RFC 6962, Section 5.2), as <see cref="TlsSignedCertificateTimestampContext" /> describes.
/// A client rejects a certificate without a valid timestamp (RFC 6962, Section 3): the library does not, as it verifies none, so a callback that requires them returns false when they do not meet its policy, also when no source has any.
/// </para>
/// <para>
/// The callback runs once the certificate validator and the library's own rules on the path accept the server's certificate, so it never sees one that either refuses.
/// It runs for every certificate that the server authenticates with, with or without timestamps, but not for a raw public key, nor in a resumption, which keeps what the original handshake accepted.
/// An exception from the callback fails the handshake with internal_error and reaches the caller, a <see cref="System.Security.Cryptography.CryptographicException" /> wrapped in a <see cref="TlsException" /> as one from the certificate validator.
/// </para>
/// <para>
/// Like the certificate validator, the callback gets no engine: a transport runs it on the thread pool, beside the engine that it drives, and the context holds what the callback decides on.
/// </para>
/// </remarks>
/// <param name="context">The server's certificate, its validation, and the timestamps that came with it.</param>
/// <returns>True to accept the certificate; false refuses it with certificate_unknown.</returns>
public delegate bool TlsSignedCertificateTimestampValidationCallback(TlsSignedCertificateTimestampContext context);
