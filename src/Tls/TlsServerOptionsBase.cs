using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;

namespace Tls;

/// <summary>Server credentials and policy shared by <see cref="TlsServerOptions" /> and <see cref="DtlsServerOptions" />.</summary>
/// <remarks>
/// <para>
/// "(D)TLS 1.3" means TLS 1.3 in TLS options and DTLS 1.3 in DTLS options; "(D)TLS 1.2" likewise.
/// An engine is the <see cref="TlsEngine" /> or <see cref="DtlsEngine" /> of one connection.
/// The drivers, <see cref="TlsStream" />, <see cref="TlsPipe" />, <see cref="DtlsTransport" /> and <see cref="DtlsListener" />, invoke the callbacks of these options, and validate on the thread pool; an engine used directly returns a status instead.
/// </para>
/// <para>
/// Creating a configuration validates the options, throws <see cref="ArgumentException" /> for invalid ones, and copies them.
/// Certificate contexts, raw public keys, the validator, the key rings, the session store and the loggers that the logger factory creates are kept by reference, used concurrently by all engines, and never disposed; the caller keeps them alive while the configuration and its engines may use them.
/// </para>
/// </remarks>
public closed class TlsServerOptionsBase : TlsOptionsBase
{
	/// <summary>The certificates the server authenticates with, in preference order.</summary>
	/// <remarks>
	/// <para>
	/// Each handshake takes the first certificate whose key and chain suit the client's signature schemes, <see cref="TlsOptionsBase.LocalSignatureAlgorithms" /> and, in (D)TLS 1.2, an allowed cipher suite (RFC 8422, Section 5.3).
	/// In (D)TLS 1.3 those go first whose chain is signed as the client lists (RFC 9846, Section 4.5.1.2), of these the ones whose trust anchor it asks for in trust_anchors (draft-ietf-tls-trust-anchor-ids-08), then the ones of a CA that it names, and of each, with <see cref="AllowUnrecognizedServerName" />, the ones that name its server name.
	/// Among equals, a certificate that has expired although the client asks for its trust anchor, and one of a Merkle Tree CA that the client does not ask for, go behind the others.
	/// So list the landmark-relative certificate of a Merkle Tree CA ahead of its standalone one, and last a certificate that every client trusts.
	/// </para>
	/// <para>
	/// A client gets certificates by trust anchor, and learns which trust anchors there are, only of the service that it asks for (Section 10.2 of that draft): the certificates that name its server name.
	/// Without a server name, or with one that no certificate names, those are the default certificate, the ones that share a DNS name with it, and the ones without a DNS name.
	/// The default certificate is the first that requires no acceptable issuer, or the first of all when each requires one, an ordinary one ahead of those of Merkle Tree CAs.
	/// </para>
	/// <para>
	/// When none fits, the handshake fails with unrecognized_name if none names the client's server name, and with handshake_failure otherwise.
	/// With no certificates and no <see cref="ServerRawPublicKeys" />, certificate handshakes suspend with NeedsConfiguration so the caller can select a configuration by server name, or refuse with RejectCertificateHandshake.
	/// The options of client authentication, the validators included, and the lists of signature algorithms and certificate types belong in that configuration then, and are refused in this one.
	/// </para>
	/// </remarks>
	public List<TlsCertificateContext>? ServerCertificateContexts { get; set; }

	/// <summary>Allows a certificate handshake to continue when no certificate matches the server name, suppressing unrecognized_name (RFC 9325, Section 3.7).</summary>
	//= 6066-3-4 9325-3.7-2
	public bool AllowUnrecognizedServerName { get; set; }

	/// <summary>
	/// Requires a client certificate in certificate handshakes: a client that sends none fails with certificate_required in (D)TLS 1.3 and handshake_failure in (D)TLS 1.2, before any validator runs.
	/// </summary>
	public bool ClientCertificateRequired { get; set; }

	/// <summary>Requests a client certificate without requiring one; a certificate that is sent must pass validation.</summary>
	public bool ClientCertificateRequested { get; set; }

	/// <summary>
	/// The DER-encoded names of the CAs that CertificateRequests list in certificate_authorities, to guide the client's choice, such as the <see cref="ICertificateValidator.TrustAnchorSubjects" /> of <see cref="TlsOptionsBase.CertificateValidator" />; null or empty lists none.
	/// The encoded list must fit in 65535 bytes, less about a hundred for the other extensions of a (D)TLS 1.3 CertificateRequest and what <see cref="TlsOptionsBase.RequestedTrustAnchorIds" /> takes.
	/// </summary>
	/// <remarks>
	/// Leave out Merkle Tree CAs, as the name of one does not tell a client which of its certificates the validator accepts (draft-ietf-plants-merkle-tree-certs-09, Section 8): ask for their trust anchor IDs.
	/// </remarks>
	//= 9846-4.3.4-3
	public List<ReadOnlyMemory<byte>>? ClientCertificateIssuers { get; set; }

	/// <summary>The key pairs of the raw public keys (RFC 7250) the server authenticates with, in preference order.</summary>
	/// <remarks>
	/// Each is an ECDSA key on P-256, P-384 or P-521, an SM2 key (TLS only), an Ed25519, Ed448 or ML-DSA key, or an RSA key of at least 2048 bits.
	/// An SM2 or ML-DSA key signs in (D)TLS 1.3 only.
	/// The server answers server_certificate_type with the first type of <see cref="TlsOptionsBase.LocalCertificateTypes" />, or without it of the client's list, that both sides take and that it has a usable credential of; a client whose list has none of the server's types fails with unsupported_certificate.
	/// </remarks>
	public List<ISignatureKey>? ServerRawPublicKeys { get; set; }

	/// <summary>Resolves external PSKs by identity; null disables external PSK.</summary>
	/// <remarks>
	/// In (D)TLS 1.3 an unknown identity fails with decrypt_error, as a wrong key does, unless the client sent a key share and a certificate handshake is possible (RFC 9846, Section 4.3.11).
	/// In (D)TLS 1.3 the resolver is called for each external identity among the first eight offered, in the client's order, until it returns a key.
	/// In (D)TLS 1.3 a key it returns wins over the server's certificates, as a PSK authenticates both sides without a signature; in (D)TLS 1.2 the order of the cipher suites decides, as the identity comes only in the ClientKeyExchange.
	/// (D)TLS 1.2 goes on with a random key for an unknown identity, so that the handshake fails where a wrong key fails (RFC 4279, Section 2).
	/// It picks the cipher suite before the identity is known, and treats a key shorter than 24 bytes under an AES-256 suite as unknown (RFC 8442, Section 5).
	/// </remarks>
	public TlsPskKeyResolver? PskKeyResolver { get; set; }

	/// <summary>Sent in (D)TLS 1.2 only.</summary>
	//= 4279-5.2-1
	public ReadOnlyMemory<byte> PskIdentityHint { get; set; }

	/// <summary>(D)TLS 1.3: accepts the external PSK alone (psk_ke), without forward secrecy, from clients that offer nothing else.</summary>
	public bool AllowPskWithoutForwardSecrecy { get; set; }

	/// <summary>
	/// The ECH keys (RFC 9849) with which the server, as a client-facing server in shared mode, decrypts ClientHelloInners; null decrypts none.
	/// Needs (D)TLS 1.3.
	/// </summary>
	/// <remarks>
	/// Each decryption costs a key agreement, which in DTLS precedes the cookie exchange (Section 10.10.3).
	/// Ring updates reach new handshakes within 30 seconds; see <see cref="TlsEncryptedClientHelloKeyRing" />.
	/// </remarks>
	//= 9849-4.1-1
	public TlsEncryptedClientHelloKeyRing? EncryptedClientHelloKeys { get; set; }

	/// <summary>
	/// Marks the server as a split-mode backend (RFC 9849, Section 3.1), which fails a ClientHello with an outer encrypted_client_hello with illegal_parameter; off by default, so that GREASE ECH clients connect.
	/// Conflicts with <see cref="EncryptedClientHelloKeys" />.
	/// </summary>
	//= 9849-7-3
	public bool IsEncryptedClientHelloBackend { get; set; }

	/// <summary>
	/// The keys that seal tickets, shared by servers that resume each other's sessions; null uses an in-memory key.
	/// Needs <see cref="ResumptionScope" />.
	/// A key holder can resume, and in (D)TLS 1.2 decrypt, the sessions it sealed (RFC 9325, Section 3.4).
	/// </summary>
	public TlsResumptionKeyRing? ResumptionKeys { get; set; }

	/// <summary>
	/// Up to 255 bytes that name the servers that may resume each other's sessions under one client authentication policy, such as "telemetry-v3"u8.
	/// Change it whenever client authentication changes, since resumed sessions are not authenticated again.
	/// </summary>
	/// <remarks>
	/// A session resumes only under the configuration that issued it or another with the same scope, also behind a ServerConfigurationSelector.
	/// A configuration without a scope resumes only its own sessions.
	/// </remarks>
	public ReadOnlyMemory<byte> ResumptionScope { get; set; }

	/// <summary>How long a ticket, and a cached (D)TLS 1.2 session, stays valid; 2 hours by default, from 1 second to 7 days (RFC 9325, Section 3.4).</summary>
	public TimeSpan TicketLifetime { get; set; } = TimeSpan.FromHours(2);

	/// <summary>(D)TLS 1.3: tickets sent after each certificate or resumed handshake, from 0 to 16; 2 by default.
	/// 0 issues no tickets in either version.</summary>
	//= 9147-5.8.4-1 9846-4.7.1-5 9846-C.4-2
	public int TicketsPerHandshake { get; set; } = 2;

	/// <summary>The most (D)TLS 1.2 sessions kept for resumption by session ID; 256 by default, 0 keeps none.
	/// Unused with a <see cref="SessionStore" />.</summary>
	/// <remarks>A fatal alert that ends a connection drops its session (RFC 5246, Section 7.2); when the cache is full, the oldest session goes.</remarks>
	public int SessionCacheSize { get; set; } = 256;

	/// <summary>
	/// A store that keeps (D)TLS 1.2 sessions resumed by session ID for all servers of a <see cref="ResumptionScope" />, in place of the session cache.
	/// Needs <see cref="ResumptionKeys" />, which seal what it keeps; see <see cref="ITlsSessionStore" />.
	/// </summary>
	/// <remarks>
	/// An engine suspends with NeedsStoredSession for a lookup; one that fails or exceeds <see cref="SessionStoreTimeout" /> gets a full handshake.
	/// No local cache stands in front of the store, so that a session invalidated on one server cannot resume from another's cache.
	/// </remarks>
	public ITlsSessionStore? SessionStore { get; set; }

	/// <summary>
	/// How long the drivers wait for each call of the <see cref="SessionStore" />, positive and at most a minute; 1 second by default.
	/// A slower write counts as failed.
	/// </summary>
	public TimeSpan SessionStoreTimeout { get; set; } = TimeSpan.FromSeconds(1);
}
