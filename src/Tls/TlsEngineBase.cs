using CryptoBase.X509;
using System.Diagnostics.CodeAnalysis;
using System.Net.Security;

namespace Tls;

/// <summary>
/// Common TLS and DTLS engine operations for record processing, negotiated parameters, credentials, handshake decisions, alerts and keying material export.
/// </summary>
/// <remarks>
/// <para>
/// The caller serializes engine calls and supplies all I/O and the session's timers; only the caches of sessions to resume that a configuration keeps run a timer of their own, on an engine's clock, to erase what expired.
/// After any call, drain output while <see cref="HasPendingOutput" /> is true and send it in order.
/// Resolve a Needs* status with the matching method, then repeat the suspended call with any remaining input or an empty source.
/// The engine keeps the configuration's settings until it is disposed, and copies whatever it keeps from the spans passed to it.
/// </para>
/// <para>
/// For <see cref="Handshake" /> and <see cref="Read" />, retain the bytes after <c>bytesConsumed</c>.
/// In TLS, append new input to them when the engine needs more data.
/// In DTLS, pass one complete datagram at a time and process its remainder before starting the next.
/// </para>
/// <para>
/// Misuse, such as reading before the handshake completes or resolving a status the engine is not waiting for, throws an <see cref="InvalidOperationException" /> or an <see cref="ArgumentException" /> before anything changes.
/// Past those checks, a call that changes the session fails it on any error: a fatal protocol error throws a <see cref="TlsException" />, a failed authentication an <see cref="System.Security.Authentication.AuthenticationException" />, and anything else, such as what the application's clock, validator or connection ID generator throws, fails the session with internal_error and propagates unchanged.
/// A <see cref="System.Security.Cryptography.CryptographicException" /> of certificate validation, RawPublicKeyValidationCallback or SignedCertificateTimestampValidationCallback is wrapped in a <see cref="TlsException" />.
/// The session queues its fatal alert unless no alert may go out: a client sends none before its ClientHello, and nothing follows this side's close_notify.
/// Once failed, each such call throws the failure, while DrainPendingOutput still writes the alert and <see cref="TryDequeueAlert" /> and <see cref="Dispose" /> still work.
/// Queries change nothing; what they throw leaves the session as it was.
/// </para>
/// <para>
/// A reentrant state change from application code such as a clock, certificate validator or logger throws <see cref="InvalidOperationException" />.
/// An exception that propagates out of a session-changing callback can fail the outer operation.
/// This covers <see cref="Dispose" />, the setters and the exporter, which reads the session's secrets; queries remain allowed.
/// </para>
/// </remarks>
public closed class TlsEngineBase : IDisposable
{
	/// <summary>A Read destination of this size never returns DestinationTooSmall.</summary>
	public const int MaxPlaintextRecordSize = EngineCore.MaxPlaintextRecordSize;

	private protected TlsEngineBase(TlsConfigurationBase configuration, DtlsEngineOptions options)
	{
		Core = new EngineCore(options, configuration.AcquireSettings(), configuration.EngineLogger) { Owner = this };
	}

	internal EngineCore Core { get; }

	/// <summary>Whether the handshake completed, after which Read and Write take application data.</summary>
	public bool IsHandshakeComplete => Core.IsHandshakeComplete;

	/// <summary>Whether the engine has output queued for DrainPendingOutput.</summary>
	public bool HasPendingOutput => Core.HasPendingOutput;

	/// <summary>Client: the SNI and the name to validate, settable before the first Handshake.
	/// Server: the SNI received, in lowercase.</summary>
	/// <remarks>
	/// A client takes an IP address, for which it sends no SNI (RFC 6066, Section 3), or a DNS name, whose U-labels it converts to A-labels.
	/// Both sides normalize DNS names to lowercase for case-insensitive matching (RFC 4343).
	/// </remarks>
	/// <exception cref="ArgumentException">The name is neither an IP address nor a valid DNS name, such as one with an empty label, a port or a path.</exception>
	/// <exception cref="InvalidOperationException">The engine is a server's, or its handshake has started.</exception>
	public string? TargetHostName
	{
		get => Core.TargetHostName;
		set => Core.TargetHostName = value;
	}

	/// <summary>
	/// Whether the handshake uses the ClientHelloInner of Encrypted Client Hello (RFC 9849): on a client, once the ServerHello confirmed it; on a server, once one of its EncryptedClientHelloKeys decrypted it.
	/// </summary>
	/// <remarks>A client knows it at NeedsCertificateValidation.</remarks>
	public bool IsEncryptedClientHelloAccepted => Core.IsEncryptedClientHelloAccepted;

	/// <summary>Client: the public_name of the ECHConfig the engine offered (RFC 9849, Section 4), or null when it offered none.</summary>
	/// <remarks>
	/// When the server rejects ECH, the handshake authenticates the server for this name (Section 6.1.7), sends no client certificate, and fails with TlsError.EncryptedClientHelloRejected once complete.
	/// </remarks>
	public string? EncryptedClientHelloPublicName => Core.EncryptedClientHelloPublicName;

	/// <summary>The negotiated cipher suite, or TLS_NULL_WITH_NULL_NULL until the handshake completes.</summary>
	public TlsCipherSuite NegotiatedCipherSuite => Core.NegotiatedCipherSuite;

	/// <summary>
	/// The ECDHE, ML-KEM or hybrid group of the key exchange; null before the handshake completes and when it had none, as in a (D)TLS 1.2 resumption, a psk_ke handshake or a PSK suite without ECDHE.
	/// </summary>
	public TlsKeyExchangeGroup? NegotiatedKeyExchangeGroup => Core.NegotiatedKeyExchangeGroup;

	/// <summary>The negotiated ALPN protocol (RFC 7301), or the default value if none was negotiated.</summary>
	public SslApplicationProtocol NegotiatedApplicationProtocol => Core.NegotiatedApplicationProtocol;

	/// <summary>Whether the handshake resumed an earlier session, from a ticket or, in (D)TLS 1.2, a session ID.</summary>
	public bool IsResumed => Core.IsResumed;

	/// <summary>Whether the keys derive from a secret that covers the transcript of the full handshake the session began with (RFC 7627); false until the handshake completes.</summary>
	/// <remarks>
	/// (D)TLS 1.2 requires the extended_master_secret extension from every peer; only a client with <see cref="TlsClientOptionsBase.AllowLegacyMainSecret" /> takes a server without it, and then reports false.
	/// (D)TLS 1.3 always hashes in the transcript, so it reports true as well (RFC 9846, Appendix E).
	/// </remarks>
	public bool UsesExtendedMainSecret => Core.UsesExtendedMainSecret;

	/// <summary>
	/// The most application data one Write takes, given the cipher, the record size limit and, in DTLS, the datagram size; zero before the handshake completes.
	/// </summary>
	public int MaxApplicationDataSize => Core.MaxApplicationDataSize;

	/// <summary>The peer's record_size_limit (RFC 8449), once both sides advertised one; null otherwise.</summary>
	/// <remarks>
	/// In (D)TLS 1.3 and with a DTLS 1.2 connection ID the limit includes the content type byte.
	/// Records stay within the protocol maximum whatever the limit (RFC 8449, Section 4).
	/// </remarks>
	public int? RemoteRecordSizeLimit => Core.RemoteRecordSizeLimit;

	/// <summary>The leaf certificate this endpoint authenticated with, or null when it sent a raw public key or none.</summary>
	public Certificate? LocalCertificate => Core.LocalCertificate;

	/// <summary>The raw public key (RFC 7250) this endpoint authenticated with, or null when it sent a certificate or none.</summary>
	public SubjectPublicKeyInfo? LocalRawPublicKey => Core.LocalRawPublicKey;

	/// <summary>The signature scheme with which this endpoint proved its <see cref="LocalCertificate" /> or <see cref="LocalRawPublicKey" /> on this connection, or null when it sent neither.</summary>
	/// <remarks>
	/// It is the scheme of the CertificateVerify, or a (D)TLS 1.2 server's ServerKeyExchange, that this endpoint signed, after any fallback to RSASSA-PKCS1-v1_5; not that of a signature in its certificate chain.
	/// In a resumption this endpoint signs nothing, so it is null, unlike <see cref="RemoteSignatureScheme" />.
	/// A client's answer to a post-handshake request replaces it, an answer without a certificate with null.
	/// </remarks>
	public TlsSignatureScheme? LocalSignatureScheme => Core.LocalSignatureScheme;

	/// <summary>The signature scheme with which the peer proved its certificate or raw public key, or null when it sent neither, as with an external PSK.</summary>
	/// <remarks>
	/// Available at NeedsCertificateValidation, where the verified signature shows that the peer holds the private key, not that its credential is trusted.
	/// A resumed session gives the scheme of its original handshake, as it gives the credential, unlike <see cref="LocalSignatureScheme" />.
	/// A server's post-handshake request replaces both with the client's answer (see <see cref="GetRemoteCertificate" />).
	/// </remarks>
	public TlsSignatureScheme? RemoteSignatureScheme => Core.RemoteSignatureScheme;

	/// <summary>The signature schemes the peer advertised for this side's handshake signature (signature_algorithms), in wire order; null when the extension was absent.</summary>
	/// <remarks>
	/// Server: those of the ClientHello that the handshake uses, the ClientHelloInner when Encrypted Client Hello is accepted.
	/// Client: those of the server's latest CertificateRequest, one after the handshake included; null until one arrives.
	/// Unknown values and GREASE (RFC 8701) stay in place, so a value may be none that <see cref="TlsSignatureScheme" /> defines.
	/// <see cref="LocalSignatureScheme" /> is the scheme that was used.
	/// </remarks>
	public IReadOnlyList<TlsSignatureScheme>? PeerAdvertisedSignatureAlgorithms => Core.PeerAdvertisedSignatureAlgorithms;

	/// <summary>The signature schemes the peer advertised for this side's certificates (signature_algorithms_cert), preserving wire order and unknown values as in <see cref="PeerAdvertisedSignatureAlgorithms" />.</summary>
	/// <remarks>Null when the peer sent no such list, as in every (D)TLS 1.2 CertificateRequest; it then applies the other list to certificates too (RFC 9846, Section 4.3.3).</remarks>
	public IReadOnlyList<TlsSignatureScheme>? PeerAdvertisedCertificateSignatureAlgorithms => Core.PeerAdvertisedCertificateSignatureAlgorithms;

	/// <summary>Server: what the last ClientHello offers a server to select its configuration by, as a ServerConfigurationSelector gets it.</summary>
	/// <remarks>Available until the engine is disposed, after a failure too.</remarks>
	/// <exception cref="InvalidOperationException">No ClientHello has arrived, the last one was refused before its contents were read, or the engine is a client's.</exception>
	public TlsClientHelloInfo GetClientHelloInfo()
	{
		return Core.GetClientHelloInfo();
	}

	/// <summary>The identity of the external PSK that authenticated the session, on both sides; null until the handshake completes, and when a certificate or raw public key authenticated it instead.</summary>
	/// <remarks>
	/// With UsePskImporter it is the external identity, not the ImportedIdentity that carries it (RFC 9258, Section 5.1).
	/// A resumed (D)TLS 1.2 session gives the identity of its original handshake, which the server does not resolve again; it is never a ticket or a session ID.
	/// </remarks>
	public ReadOnlyMemory<byte>? PskIdentity => Core.PskIdentity;

	/// <summary>Server: at NeedsPreSharedKey, the external PSK identity that the client offered, to look its key up by; empty otherwise.</summary>
	/// <remarks>
	/// The client has not proven that it holds the key; <see cref="PskIdentity" /> gives the identity once it has.
	/// In (D)TLS 1.3 it changes between NeedsPreSharedKey statuses when the client offered several identities, and may be a ticket that the server's keys do not open.
	/// </remarks>
	public ReadOnlyMemory<byte> OfferedPskIdentity => Core.OfferedPskIdentity;

	/// <summary>Server: at NeedsStoredSession, the key under which the session store keeps the session offered for resumption; empty otherwise.</summary>
	public ReadOnlyMemory<byte> StoredSessionKey => Core.StoredSessionKey;

	/// <summary>Processes handshake records. Call with an empty source to start; a client queues its first flight.</summary>
	/// <returns>Complete, after which any remaining input belongs to <see cref="Read" />; NeedMoreData; or the status that suspends the handshake.</returns>
	public abstract TlsEngineStatus Handshake(ReadOnlySpan<byte> source, out int bytesConsumed);

	/// <summary>After the handshake, processes records and writes at most one TLS record's application data or one whole DTLS message.</summary>
	/// <returns>
	/// Complete when it delivered data, which may be empty; NeedMoreData; DestinationTooSmall, leaving the next record unconsumed; Closed once close_notify arrived; on a server, NeedsCertificateValidation when the answer to <see cref="RequestClientCertificate" /> arrives.
	/// </returns>
	public abstract TlsEngineStatus Read(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten);

	/// <summary>After the handshake, protects <paramref name="source" /> as one application record.</summary>
	/// <remarks>
	/// <para>
	/// Drain and send pending output before sending this record, then drain and send any output the write queues, including a (D)TLS 1.3 KeyUpdate at half the key's record limit (RFC 9846, Section 5.5; RFC 9147, Section 4.5.3).
	/// </para>
	/// <para>
	/// In TLS, pending output can include a partial record or the KeyUpdate that selected this record's keys, and implicit sequence numbers order the records within each key.
	/// In any other order the peer fails with bad_record_mac.
	/// </para>
	/// <para>
	/// In DTLS, pass one whole message per call. Several records may share a datagram.
	/// A record sent ahead of pending datagrams may overtake the final Finished, ahead of which the peer drops it (RFC 9147, Section 5.8.1).
	/// </para>
	/// </remarks>
	/// <returns>
	/// Complete; DestinationTooSmall when the record does not fit; Closed after <see cref="Shutdown" />, and in (D)TLS 1.2 also once the peer closed.
	/// DTLS 1.3 also returns NeedMoreData with <paramref name="bytesWritten" /> zero until the caller takes a pending KeyUpdate answer (RFC 9846, Section 4.7.3).
	/// Drain and send any output first, reporting oversized datagrams with <see cref="DtlsEngine.HandleDatagramTooBig" /> and draining again.
	/// Retry the same message after <see cref="DrainPendingOutput" />, or if nothing is queued, after <see cref="Read" /> or <see cref="DtlsEngine.HandleTimeout" />.
	/// </returns>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="source" /> exceeds <see cref="MaxApplicationDataSize" /> bytes.</exception>
	public TlsEngineStatus Write(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
	{
		return Core.Write(source, destination, out bytesWritten);
	}

	/// <summary>Writes close_notify and closes the write side.</summary>
	/// <remarks>
	/// <para>
	/// After close_notify the engine sends no further records, including KeyUpdate responses, alerts and, in DTLS, ACKs, path responses and retransmissions (RFC 9846, Section 6.1).
	/// The read side stays open. A subsequent read error fails the engine without sending an alert.
	/// </para>
	/// <para>
	/// During the handshake it writes user_canceled followed by close_notify and the engine fails with an <see cref="InvalidOperationException" />.
	/// It writes no alerts when the peer has not heard from this side yet (a server without a ClientHello, or a client before any of its ClientHello was drained; RFC 9846, Section 4.2.2), but the engine fails all the same.
	/// </para>
	/// <para>
	/// In TLS, pending output, including the rest of a partly drained record, goes into <paramref name="destination" /> ahead of the alerts (RFC 5246, Section 6.2.1); nothing is pending once the call returns Complete.
	/// In DTLS, the alerts form one datagram. This call does not copy queued datagrams into <paramref name="destination" />.
	/// </para>
	/// <para>
	/// In DTLS 1.3 the peer's close_notify likewise ends post-handshake messages, except the client's answers to CertificateRequests (RFC 9147, Section 5.10): those go out one at a time and stop at <see cref="DtlsEngineOptions.HandshakeTimeout" /> without failing the engine.
	/// </para>
	/// </remarks>
	/// <returns>
	/// Complete; DestinationTooSmall when the alerts and, in TLS, the pending output do not fit, leaving both as they were; Closed when close_notify was already written or the handshake already abandoned.
	/// </returns>
	public TlsEngineStatus Shutdown(Span<byte> destination, out int bytesWritten)
	{
		return Core.Shutdown(destination, out bytesWritten);
	}

	/// <summary>Drains as many queued TLS bytes as fit or one whole DTLS datagram for transmission in order.</summary>
	/// <returns>Complete, with <paramref name="bytesWritten" /> 0 when nothing is queued; DestinationTooSmall when the next DTLS datagram does not fit.</returns>
	public abstract TlsEngineStatus DrainPendingOutput(Span<byte> destination, out int bytesWritten);

	/// <summary>Returns the oldest alert the engine queued for the peer or received and has not returned yet, for logging (RFC 9846, Section 6.2).</summary>
	/// <remarks>Covers warnings and closure alerts too.
	/// The engine keeps the latest 16 alerts not yet returned.</remarks>
	public bool TryDequeueAlert(out TlsAlert alert)
	{
		return Core.TryDequeueAlert(out alert);
	}

	/// <summary>
	/// Resolves NeedsConfiguration when no configuration serves the server name: fails the handshake with unrecognized_name (RFC 6066, Section 3), or with missing_extension when the client sent no server name (handshake_failure in (D)TLS 1.2).
	/// </summary>
	public void RejectConfiguration()
	{
		Core.RejectConfiguration();
	}

	/// <summary>
	/// Resolves NeedsConfiguration when the server has no configuration with a certificate or raw public key at all, such as one with external PSKs only: fails the handshake with handshake_failure (RFC 9846, Section 4.2.1).
	/// </summary>
	public void RejectCertificateHandshake()
	{
		Core.RejectCertificateHandshake();
	}

	/// <summary>Resolves CertificateRequested; null sends no certificate.</summary>
	/// <remarks>The engine keeps <paramref name="context" />; keep its private key usable while the engine may sign (see <see cref="TlsCertificateContext" />).</remarks>
	public void SetClientCertificateContext(TlsCertificateContext? context)
	{
		Core.SetClientCertificateContext(context);
	}

	/// <summary>
	/// The distinguished names of the CAs the peer accepts.
	/// Client: those of the server's latest CertificateRequest.
	/// Server: those of the ClientHello's certificate_authorities (RFC 9846, Section 4.3.4).
	/// </summary>
	/// <remarks>
	/// Names contain the peer's unvalidated bytes, normally a DER-encoded Name.
	/// Treat the returned list as read-only because the engine shares it.
	/// It is available until the engine is disposed, after a failure too.
	/// For a post-handshake request, the client does not suspend: it rechecks the application-selected identity or its configured credentials and sends an empty Certificate if none suits.
	/// The peer may also name CAs by trust anchor ID (<see cref="GetPeerAdvertisedTrustAnchorIds" />).
	/// </remarks>
	/// <returns>Null when the peer listed none.</returns>
	public IReadOnlyList<ReadOnlyMemory<byte>>? GetAcceptableIssuers()
	{
		return Core.GetAcceptableIssuers();
	}

	/// <summary>
	/// The trust anchor IDs, of CAs or of groups of them, that the peer asks for certificates of in trust_anchors (draft-ietf-tls-trust-anchor-ids-08), such as to choose a certificate by at CertificateRequested with <see cref="TlsCertificateContext.MatchesTrustAnchorIds" />.
	/// Client: those of the server's latest CertificateRequest.
	/// Server: those of the ClientHello.
	/// </summary>
	/// <remarks>
	/// They are available until the engine is disposed, after a failure too.
	/// Each call decodes the list anew.
	/// The peer may also name CAs by distinguished name (<see cref="GetAcceptableIssuers" />).
	/// </remarks>
	/// <returns>Null when the peer sent no trust_anchors or the version is (D)TLS 1.2, and until the handshake has read them; an empty list for an empty one.</returns>
	/// <exception cref="ObjectDisposedException">The engine has been disposed.</exception>
	public IReadOnlyList<TrustAnchorId>? GetPeerAdvertisedTrustAnchorIds()
	{
		return Core.GetPeerAdvertisedTrustAnchorIds();
	}

	/// <summary>
	/// Resolves NeedsCertificateValidation with the configuration's CertificateValidator, then the library's own rules (see <see cref="SetRemoteCertificateValidationResult" />), and returns the deciding result.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A raw public key (RFC 7250) is decided by RawPublicKeyValidationCallback alone and refused with certificate_unknown if not confirmed.
	/// A client that answers a post-handshake request with no certificate is refused with certificate_required.
	/// A certificate that the validator and the library's rules accept then goes to SignedCertificateTimestampValidationCallback, if the client has one, as <see cref="SetRemoteCertificateValidationResult" /> describes.
	/// </para>
	/// <para>
	/// This call blocks until the validator, and then SignedCertificateTimestampValidationCallback, finish.
	/// The context supplies a network deadline for operations such as revocation downloads (<see cref="CreateCertificateValidationContext" />).
	/// To avoid blocking, validate elsewhere with that context and call <see cref="SetRemoteCertificateValidationResult" />, as on a thread whose SynchronizationContext runs one thing at a time, such as a UI thread, where a validator that resumes on that context never finishes.
	/// A CryptographicException from the validator, RawPublicKeyValidationCallback or SignedCertificateTimestampValidationCallback is thrown as a <see cref="TlsException" />; anything else they throw propagates unchanged.
	/// </para>
	/// </remarks>
	public CertificateValidationResult AcceptWithDefaultValidation()
	{
		return Core.AcceptWithDefaultValidation();
	}

	/// <summary>
	/// Creates the context in which a validator checks the peer's certificates at NeedsCertificateValidation: the certificates of <see cref="GetRemoteCertificates" />, the usage of the peer's role, on a client the expected server name and the OCSP response that the server stapled, and a network deadline.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The expected server name is <see cref="TargetHostName" />, or <see cref="EncryptedClientHelloPublicName" /> after ECH rejection.
	/// On the engine's clock, DTLS uses the existing handshake deadline during the handshake and a fresh <see cref="DtlsEngineOptions.HandshakeTimeout" /> interval afterwards.
	/// TLS allows 40 seconds from context creation.
	/// </para>
	/// <para>
	/// A client asks the server to staple an OCSP response (RFC 6066, Section 8) when the CertificateValidator of its configuration checks one (<see cref="ICertificateValidator.UsesStapledOcspResponse" />): the response of a (D)TLS 1.2 CertificateStatus, or of the status_request of the leaf's CertificateEntry in (D)TLS 1.3, is then the context's <see cref="CertificateValidationContext.StapledOcspResponse" />.
	/// It is empty when the server staples none, which it may do even after it answered status_request, and on a server, which asks for none.
	/// </para>
	/// </remarks>
	/// <exception cref="InvalidOperationException">The engine is not at NeedsCertificateValidation, or the peer sent a raw public key or nothing to validate.</exception>
	public CertificateValidationContext CreateCertificateValidationContext()
	{
		return Core.CreateCertificateValidationContext();
	}

	/// <summary>Resolves NeedsCertificateValidation with a validator's result: a valid result accepts unless one of the library's rules refuses.</summary>
	/// <remarks>
	/// <para>
	/// For reported paths, the engine rejects MD2, MD4, MD5, SHA-0, SHA-1, SHA-224 and DSA signatures and invalid RSASSA-PSS or ecdsa-with-Specified parameters (RFC 9846, Section 4.5.1.3 and Appendix C.2).
	/// It skips the final certificate's signature unless the validator rejected the path with a missing issuer, or a trust anchor without a certificate, a name and a key alone, made that signature.
	/// Key checks apply throughout the path, and to the key of such a trust anchor, and reject invalid RSA keys, RSA moduli shorter than 2048 bits or not a whole number of bytes, DSA keys, and EC curves other than P-256, P-384, P-521 and SM2.
	/// The 2048-bit minimum is the one that RFC 9325, Section 4.5 sets for servers' certificates; the library applies it to clients' certificates as well.
	/// Without a reported path, the validator is responsible for these checks.
	/// A client with a host name rejects an undecodable subjectAltName.
	/// Without a host name, a valid result must directly trust the certificate as an anchor because no name binds it to the server.
	/// Otherwise the client reports NameMismatch for a valid result or preserves the errors of an invalid result.
	/// </para>
	/// <para>
	/// With a list in <see cref="TlsOptionsBase.AcceptedCertificateSignatureAlgorithms" />, or an empty one beside a list in <see cref="TlsOptionsBase.AcceptedSignatureAlgorithms" />, a path accepted so far that relies on a signature of another scheme is then refused for UnsupportedAlgorithm, with unsupported_certificate.
	/// </para>
	/// <para>
	/// On a client with SignedCertificateTimestampValidationCallback, a result for a certificate that these rules accept then goes to the callback with the server's signed certificate timestamps (RFC 6962), which a client that asked for them checks (<see cref="TlsSignedCertificateTimestampContext" />).
	/// The callback runs within this call, on its thread, so a caller that must not block, such as a UI thread, makes this call elsewhere for a callback that may take long, one call on the engine at a time.
	/// A CryptographicException from the callback is thrown as a <see cref="TlsException" />; anything else it throws propagates unchanged.
	/// The result then refuses the certificate, with its path, for Unspecified when the callback refuses, for Malformed when the embedded timestamps do not decode, and for InvalidOcspResponse when those of the stapled OCSP response do not, in a SingleResponse that names the certificate with the key of its issuer that the validation established (<see cref="TlsSignedCertificateTimestampContext.IssuerKey" />).
	/// </para>
	/// <para>
	/// Any other refusal queues a fatal alert chosen from the errors, in this order: bad_certificate, unknown_ca, certificate_revoked, certificate_expired, unsupported_certificate, on a client whose server stapled an OCSP response bad_certificate_status_response for <see cref="CertificateValidationError.InvalidOcspResponse" /> (RFC 6066, Section 8), then certificate_unknown.
	/// The failure's message omits the result's message, which may hold the host name and subject.
	/// </para>
	/// </remarks>
	public void SetRemoteCertificateValidationResult(CertificateValidationResult result)
	{
		Core.SetRemoteCertificateValidationResult(result);
	}

	/// <summary>Resolves NeedsPreSharedKey with a key of at least 16 bytes, or shorter when the server options' AllowShortPskKey permits it.</summary>
	/// <remarks>
	/// (D)TLS 1.3 treats a key shorter than 16 bytes as an unknown identity (RFC 9257, Section 6).
	/// A (D)TLS 1.2 handshake with an AES-256 suite treats a key shorter than 24 bytes as an unknown identity too (RFC 8442, Section 5).
	/// </remarks>
	public void SetPreSharedKey(ReadOnlySpan<byte> key)
	{
		Core.SetPreSharedKey(key);
	}

	/// <summary>Resolves NeedsPreSharedKey for an unknown identity.</summary>
	/// <remarks>
	/// In (D)TLS 1.3 the handshake returns NeedsPreSharedKey again for the client's next identity, up to the first eight.
	/// When none is left it falls back to a certificate handshake if it can, and fails with decrypt_error otherwise.
	/// (D)TLS 1.2 goes on with a random key and fails where a wrong key fails, so that the client cannot tell the two apart (RFC 4279, Section 2).
	/// </remarks>
	public void RejectPreSharedKey()
	{
		Core.RejectPreSharedKey();
	}

	/// <summary>
	/// Resolves NeedsStoredSession with the record stored under <see cref="StoredSessionKey" />.
	/// The handshake resumes the session, or continues in full when the record does not open, has expired or does not fit the handshake.
	/// </summary>
	public void SetStoredSession(ReadOnlySpan<byte> record)
	{
		Core.SetStoredSession(record);
	}

	/// <summary>Resolves NeedsStoredSession when the store has no record under <see cref="StoredSessionKey" />: the handshake continues in full.</summary>
	public void RejectStoredSession()
	{
		Core.RejectStoredSession();
	}

	/// <summary>
	/// Server: takes the next write the engine asks of its session store, in order: storing a session that a full handshake gave a session ID, or invalidating one that ended in a fatal alert (RFC 5246, Section 7.2).
	/// Works after the engine failed or was disposed; carry out every request.
	/// </summary>
	/// <returns>False when none is left.</returns>
	public bool TryTakeSessionStoreRequest([NotNullWhen(true)] out TlsSessionStoreRequest? request)
	{
		return Core.TryTakeSessionStoreRequest(out request);
	}

	/// <summary>Server: the length of the last ClientHello received, as <see cref="TryGetClientHelloBytes" /> copies it; zero before one arrives, and on a client.</summary>
	public int GetClientHelloLength()
	{
		return Core.GetClientHelloLength();
	}

	/// <summary>
	/// Server: copies the last ClientHello received, from legacy_version through its extensions: the ClientHelloInner when Encrypted Client Hello is accepted (RFC 9849), otherwise the ClientHello as received.
	/// </summary>
	/// <remarks>Available until the engine is disposed.
	/// A ServerConfigurationSelector gets the same bytes in <see cref="TlsClientHelloInfo.ClientHelloBytes" />.</remarks>
	/// <returns>False when the destination is too small, no ClientHello has arrived, or the engine is a client's.</returns>
	public bool TryGetClientHelloBytes(Span<byte> destination, out int bytesWritten)
	{
		return Core.TryGetClientHelloBytes(destination, out bytesWritten);
	}

	/// <summary>
	/// Server: the length of the ClientHelloOuter of the last ClientHello, as <see cref="TryGetClientHelloOuterBytes" /> copies it; zero when ECH was not accepted for it, before one arrives, and on a client.
	/// </summary>
	public int GetClientHelloOuterLength()
	{
		return Core.GetClientHelloOuterLength();
	}

	/// <summary>
	/// Server: copies the ClientHelloOuter of the last ClientHello as the client sent it, when the server accepted Encrypted Client Hello (RFC 9849), for example to fingerprint the client as an observer would.
	/// </summary>
	/// <remarks>
	/// Without accepted ECH, including on a backend server (RFC 9849, Section 7.2), there is no separate outer ClientHello: <see cref="TryGetClientHelloBytes" /> gives the ClientHello as received.
	/// After a HelloRetryRequest it is the second ClientHelloOuter.
	/// Available until the engine is disposed.
	/// A ServerConfigurationSelector gets the same bytes in <see cref="TlsClientHelloInfo.ClientHelloOuterBytes" />.
	/// </remarks>
	/// <returns>False when the destination is too small, the server did not accept ECH for the last ClientHello, or the engine is a client's.</returns>
	public bool TryGetClientHelloOuterBytes(Span<byte> destination, out int bytesWritten)
	{
		return Core.TryGetClientHelloOuterBytes(destination, out bytesWritten);
	}

	/// <summary>The raw public key (RFC 7250) the peer authenticated with, or null when it sent a certificate or none.</summary>
	/// <remarks>
	/// Available at NeedsCertificateValidation.
	/// A resumed session gives the key of its original handshake.
	/// A server's post-handshake request replaces it with the client's answer (see <see cref="GetRemoteCertificate" />).
	/// </remarks>
	public SubjectPublicKeyInfo? GetRemoteRawPublicKey()
	{
		return Core.GetRemoteRawPublicKey();
	}

	/// <summary>The leaf certificate the peer authenticated with, or null when it sent a raw public key or none.</summary>
	/// <remarks>
	/// Available at NeedsCertificateValidation, once the peer's handshake signature verified.
	/// A resumed session gives the certificate of its original handshake.
	/// The client's answer to a server's post-handshake request replaces what this and <see cref="GetRemoteRawPublicKey" /> give, again at NeedsCertificateValidation: its credential has the type negotiated in client_certificate_type, or X.509 when none was, as in a resumption (RFC 9846, Section 4.5.1).
	/// </remarks>
	public Certificate? GetRemoteCertificate()
	{
		return Core.GetRemoteCertificate();
	}

	/// <summary>Every certificate the peer sent, leaf first, in message order; null when it sent a raw public key or none.</summary>
	/// <remarks>
	/// The leaf is always DER.
	/// Later certificates that are not DER or do not decode are omitted, and the validator does not see them (RFC 9846, Section 4.5.1).
	/// A resumed session gives what its ticket kept; a server's ticket keeps only the client's leaf.
	/// </remarks>
	public IReadOnlyList<Certificate>? GetRemoteCertificates()
	{
		return Core.GetRemoteCertificates();
	}

	/// <summary>Server, (D)TLS 1.3: asks the client for a certificate after the handshake.
	/// Read returns NeedsCertificateValidation once the answer arrives.</summary>
	/// <remarks>
	/// A client without a certificate answers with none, which <see cref="AcceptWithDefaultValidation" /> refuses with certificate_required.
	/// </remarks>
	/// <exception cref="InvalidOperationException">
	/// The connection is not an established (D)TLS 1.3 server, an external PSK authenticated it, the client did not offer post-handshake authentication, a request or validation is pending, or either endpoint closed the connection.
	/// Or the configuration accepts raw public keys alone and the handshake asked for none, which alone could negotiate them (RFC 7250, Section 4.2).
	/// </exception>
	public void RequestClientCertificate()
	{
		Core.RequestClientCertificate();
	}

	/// <summary>(D)TLS 1.3: sends a KeyUpdate, which replaces the keys this side writes with (RFC 9846, Section 4.7.3).</summary>
	/// <param name="requestPeerUpdate">Asks the peer to replace its keys too; left out while the peer has sent no KeyUpdate since the last request, and in TLS once the peer closed.</param>
	/// <remarks>
	/// <para>
	/// The engine updates its keys at half their record limit and when the peer asks, so most applications never call this.
	/// The new keys derive from the old ones, so an update does not shut out whoever has those.
	/// </para>
	/// <para>
	/// TLS: the new keys apply at once, and the KeyUpdate is pending output to send ahead of what <see cref="Write" /> returns next.
	/// DTLS: they apply once the peer acknowledged the KeyUpdate and everything before it, which it may put off by a quarter of its retransmission timer (RFC 9147, Section 7.1).
	/// Until then other post-handshake messages wait. Application data can still use the old keys unless a KeyUpdate answer is waiting to go out (see <see cref="Write" />).
	/// The session fails without an acknowledgement within <see cref="DtlsEngineOptions.HandshakeTimeout" />.
	/// </para>
	/// <para>
	/// Call it ahead of a write rather than on an idle connection: a peer may close the connection over many KeyUpdates with no application data between them, as this library does over TLS after 32 beyond those that it asked for.
	/// A DTLS connection numbers 65536 handshake messages in all, and fails when it needs one more.
	/// </para>
	/// </remarks>
	/// <returns>True when the KeyUpdate is queued; false, with nothing sent, while the last one is on its way: not drained yet in TLS, or its keys not in use yet in DTLS.</returns>
	/// <exception cref="InvalidOperationException">The handshake is not complete, the version is (D)TLS 1.2, this side closed the connection, or over DTLS the peer did.
	/// The session is unaffected.</exception>
	public bool UpdateKeys(bool requestPeerUpdate = false)
	{
		return Core.UpdateKeys(requestPeerUpdate);
	}

	/// <summary>Whether <see cref="CompleteKeyingMaterialExport" /> erased the exporter's secrets.</summary>
	public bool IsKeyingMaterialExportComplete => Core.IsKeyingMaterialExportComplete;

	/// <summary>RFC 5705 / RFC 9846 exporter without a context.
	/// DTLS-SRTP uses the label "EXTRACTOR-dtls_srtp".</summary>
	/// <inheritdoc cref="ExportKeyingMaterial(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte})" />
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
	{
		Core.ExportKeyingMaterial(label, destination);
	}

	/// <summary>RFC 5705 / RFC 9846 exporter with a context of at most 65535 bytes.</summary>
	/// <param name="label">
	/// Up to 249 ASCII bytes, and in (D)TLS 1.3 at least one.
	/// The PRF labels of TLS itself are refused: "client finished", "server finished", "master secret", "key expansion" (RFC 5705, Section 6) and "extended master secret" (RFC 7627).
	/// </param>
	/// <param name="context">The context, which may be empty; in (D)TLS 1.2 an empty context differs from none (RFC 5705, Section 4).</param>
	/// <param name="destination">The buffer that the keying material fills.</param>
	/// <exception cref="ArgumentException">The label is too long, empty in (D)TLS 1.3, contains non-ASCII bytes, or is reserved.</exception>
	/// <exception cref="ArgumentOutOfRangeException">The context exceeds 65535 bytes, or in (D)TLS 1.3 the destination exceeds 255 times the negotiated hash length.</exception>
	/// <exception cref="InvalidOperationException">
	/// The handshake is not complete, the session lacks the extended master secret (<see cref="TlsClientOptionsBase.AllowLegacyMainSecret" />), <see cref="CompleteKeyingMaterialExport" /> was called, or the call is reentrant (see <see cref="TlsEngineBase" />).
	/// </exception>
	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
	{
		Core.ExportKeyingMaterial(label, context, destination);
	}

	/// <summary>
	/// Declares that no more keying material will be exported and erases the exporter's secrets at once; <see cref="ExportKeyingMaterial(ReadOnlySpan{byte}, Span{byte})" /> throws from then on.
	/// </summary>
	/// <remarks>
	/// The exporter secrets "SHOULD be erased as soon as possible" (RFC 9846, Appendix F.1.4), but only the application knows when it has finished exporting.
	/// An application such as DTLS-SRTP, which exports once after the handshake (RFC 5764, Section 4.2), calls this afterwards.
	/// In (D)TLS 1.2 this erases the master secret.
	/// Existing tickets retain their own copies for resumption, and the connection remains usable.
	/// Repeated calls have no effect.
	/// </remarks>
	/// <exception cref="InvalidOperationException">The handshake is not complete.</exception>
	public void CompleteKeyingMaterialExport()
	{
		Core.CompleteKeyingMaterialExport();
	}

	/// <summary>Resolves NeedsPreSharedKey with what PskKeyResolver returned; null or empty rejects the identity.</summary>
	/// <remarks>The key's memory belongs to the application; see <see cref="EngineCore.ResolvePreSharedKey" /> for how failures are handled.</remarks>
	internal void ResolvePreSharedKey(ReadOnlyMemory<byte>? key)
	{
		if (key is { IsEmpty: false } value)
		{
			Core.ResolvePreSharedKey(value);
		}
		else
		{
			RejectPreSharedKey();
		}
	}

	/// <summary>Resolves NeedsStoredSession with the record the session store returned (<see cref="Engine.SessionStoreCalls.LookUpAsync" />); null or empty continues in full.</summary>
	internal void ResolveStoredSession(ReadOnlyMemory<byte>? record)
	{
		if (record is { IsEmpty: false } found)
		{
			SetStoredSession(found.Span);
		}
		else
		{
			RejectStoredSession();
		}
	}

	/// <summary>Erases the engine's secrets and releases its reference to the configuration's settings.</summary>
	/// <remarks>
	/// When this releases the last reference to a configuration's settings, they are erased too; an exception from the application's clock while their cache timers stop is thrown only after everything is released (see <see cref="TlsConfigurationBase.Dispose" />).
	/// </remarks>
	public void Dispose()
	{
		Core.Dispose();
	}
}
