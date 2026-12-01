using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Net.Security;

namespace Tls;

/// <summary>Server credentials and policy shared by <see cref="TlsServerOptions" /> and <see cref="DtlsServerOptions" />.</summary>
/// <remarks>
/// <para>
/// "(D)TLS 1.3" means TLS 1.3 in TLS options and DTLS 1.3 in DTLS options; "(D)TLS 1.2" likewise.
/// An engine is the <see cref="TlsEngine" /> or <see cref="DtlsEngine" /> of one connection.
/// The drivers, <see cref="TlsStream" />, <see cref="TlsPipe" />, <see cref="DtlsTransport" /> and <see cref="DtlsListener" />, invoke the callbacks of these options, the validators on the thread pool; an engine used directly returns a status instead.
/// </para>
/// <para>
/// Creating a configuration validates the options, throws <see cref="ArgumentException" /> for invalid ones, and copies them.
/// Certificate contexts, raw public keys, the validator, the key rings, the session store and the loggers that the logger factory creates are kept by reference, used concurrently by all engines, and never disposed; the caller keeps them alive while the configuration and its engines may use them.
/// </para>
/// </remarks>
public abstract class TlsServerOptionsBase
{
	private protected TlsServerOptionsBase()
	{
	}

	internal abstract Versions Protocols { get; }

	/// <summary>The certificates the server authenticates with, in preference order.</summary>
	/// <remarks>
	/// Each handshake takes the first certificate whose key and chain suit the client's signature schemes and, in (D)TLS 1.2, an allowed cipher suite (RFC 8422, Section 5.3); in (D)TLS 1.3 matching chains and CAs go first (RFC 9846, Section 4.5.1.2).
	/// When none fits, the handshake fails with unrecognized_name if only the server name rules them out, and with handshake_failure otherwise.
	/// With no certificates and no <see cref="ServerRawPublicKeys" />, certificate handshakes suspend with NeedsConfiguration so the caller can select a configuration by server name, or refuse with RejectCertificateHandshake.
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
	/// The DER-encoded names of the CAs that CertificateRequests list in certificate_authorities, to guide the client's choice, such as the <see cref="ICertificateValidator.TrustAnchorSubjects" /> of <see cref="CertificateValidator" />; null or empty lists none.
	/// The encoded list must fit in 65535 bytes, less about a hundred for the other extensions of a (D)TLS 1.3 CertificateRequest.
	/// </summary>
	//= 9846-4.3.4-3
	public List<ReadOnlyMemory<byte>>? ClientCertificateIssuers { get; set; }

	/// <summary>
	/// (D)TLS 1.3: offers and accepts the legacy RSASSA-PKCS1-v1_5 code points of RFC 9963 for the client's CertificateVerify, for RSA keys that cannot make RSASSA-PSS signatures; off by default, as Section 3 recommends.
	/// </summary>
	//= 9963-3-3 9963-3-7
	public bool AllowLegacyRsaPkcs1ClientSignatures { get; set; }

	/// <summary>The key pairs of the raw public keys (RFC 7250) the server authenticates with, in preference order.</summary>
	/// <remarks>
	/// Each is an ECDSA key on P-256, P-384 or P-521, an SM2 key (TLS only), an Ed25519 or Ed448 key, or an RSA key of at least 2048 bits.
	/// The server answers the first type in the client's server_certificate_type list that it has a usable credential of; a client that lists neither type fails with unsupported_certificate.
	/// </remarks>
	public List<ISignatureKey>? ServerRawPublicKeys { get; set; }

	/// <summary>The certificate types the server takes from clients; null takes X.509 alone.
	/// RawPublicKey needs <see cref="RawPublicKeyValidationCallback" />.</summary>
	public List<TlsCertificateType>? ClientCertificateTypes { get; set; }

	/// <summary>Confirms a client's raw public key, in place of chain validation; AcceptWithDefaultValidation invokes it with the engine as sender.</summary>
	public TlsRawPublicKeyValidationCallback? RawPublicKeyValidationCallback { get; set; }

	/// <summary>Validates client certificates; null selects a PlatformCertificateValidator with the system's roots, without revocation checks.</summary>
	/// <remarks>
	/// The engine also rejects paths that rely on MD5, SHA-1, SHA-224, DSA or a weak key.
	/// An exception from the validator fails the handshake with internal_error and reaches the caller.
	/// </remarks>
	//= 9325-7.5-1
	public ICertificateValidator? CertificateValidator { get; set; }

	/// <summary>The cipher suites in preference order; null selects the defaults.</summary>
	/// <remarks>
	/// CCM_8 suites, PSK suites without ECDHE and the RFC 8998 suites of <see cref="TlsCipherSuites" /> are used only when listed; suites without forward secrecy always rank last.
	/// The RFC 8998 suites are TLS 1.3 only and need CurveSM2 and, when the configuration has credentials, an SM2 one.
	/// </remarks>
	public List<TlsCipherSuite>? CipherSuites { get; set; }

	/// <summary>
	/// Key exchange groups in preference order; null selects X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, X448, secp384r1 and secp521r1.
	/// Enabling RFC 8998 suites adds curveSM2 first if the preferred TLS 1.3 suite uses it, or last otherwise.
	/// To require hybrid key exchange, enable only (D)TLS 1.3, list only hybrid groups and leave <see cref="AllowPskWithoutForwardSecrecy" /> disabled.
	/// </summary>
	public List<TlsKeyExchangeGroup>? KeyExchangeGroups { get; set; }

	/// <summary>The ALPN protocols (RFC 7301) the server selects from, in preference order; null or empty ignores the client's offer.</summary>
	public List<SslApplicationProtocol>? ApplicationProtocols { get; set; }

	/// <summary>The algorithms (RFC 8879) the server compresses its certificate with; null selects Brotli, then zlib, and empty disables compression.</summary>
	public List<TlsCertificateCompressionAlgorithm>? CertificateCompressionAlgorithms { get; set; }

	/// <summary>The algorithms (RFC 8879) of compressed client certificates the server accepts; null selects Brotli, then zlib, and empty accepts none.</summary>
	public List<TlsCertificateCompressionAlgorithm>? CertificateDecompressionAlgorithms { get; set; }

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

	/// <summary>
	/// Accepts PSKs of 1 to 15 bytes in (D)TLS 1.2, which are open to offline dictionary attacks (RFC 4279, Section 7.2).
	/// Without it, SetPreSharedKey throws for a short key, and the drivers fail the handshake with internal_error.
	/// </summary>
	public bool AllowShortPskKey { get; set; }

	/// <summary>
	/// (D)TLS 1.3: takes external PSKs only as identities imported by RFC 9258 with <see cref="PskImporterContext" />, and passes the external identity to <see cref="PskKeyResolver" />, which it needs.
	/// </summary>
	public bool UsePskImporter { get; set; }

	/// <summary>The context imported identities must carry, byte for byte (RFC 9258, Section 5.1); nodes that share a PSK put their identifiers in it.</summary>
	//= 9257-8-2
	public ReadOnlyMemory<byte> PskImporterContext { get; set; }

	/// <summary>(D)TLS 1.3: accepts the external PSK alone (psk_ke), without forward secrecy, from clients that offer nothing else.</summary>
	public bool AllowPskWithoutForwardSecrecy { get; set; }

	/// <summary>Adds GREASE values (RFC 8701) to the server's (D)TLS 1.3 CertificateRequests and NewSessionTickets.</summary>
	public bool UseGrease { get; set; }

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
	/// Pads the server's encrypted (D)TLS 1.3 handshake flight, post-handshake CertificateRequests and NewSessionTickets after an ECH ClientHello so that their lengths do not reveal the server behind the public name (RFC 9849, Section 6.1.3); on by default.
	/// </summary>
	/// <remarks>
	/// The configuration that holds the ECH keys decides.
	/// DTLS pads to datagram boundaries and TLS pads to multiples of 1024 bytes.
	/// The datagram count or the length in steps stays visible unless the protocol's own option fixes it.
	/// </remarks>
	public bool UseEncryptedClientHelloPadding { get; set; } = true;

	/// <summary>Issues session tickets and resumes sessions from them, and in (D)TLS 1.2 also by session ID; on by default.</summary>
	/// <remarks>
	/// A resumed session reuses the client authentication of its original handshake.
	/// (D)TLS 1.3 sessions of an external PSK get no tickets.
	/// The configuration the engine was created with holds the ticket keys and the session cache, while the configuration that a ServerConfigurationSelector returns decides, by its <see cref="ResumptionScope" />, which sessions resume.
	/// </remarks>
	public bool AllowResumption { get; set; } = true;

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

	/// <summary>
	/// The most plaintext this server takes in a protected record, from 64 to 16385 bytes, advertised in record_size_limit (RFC 8449); null advertises the protocol maximum.
	/// </summary>
	/// <remarks>RFC 8449 associates the limit with the endpoint, so it applies to every engine using the configuration.</remarks>
	//= 8449-4-11
	public int? RecordSizeLimit { get; set; }

	/// <summary>Creates the loggers of the engines and drivers, in categories named after their types; <see cref="NullLoggerFactory.Instance" /> by default.
	/// TLS pipes share the Tls.TlsStream category of streams.</summary>
	/// <remarks>Failed handshakes log at Information, since any client can fail one.
	/// Library event fields omit keys, PSKs, tickets, PSK identities and certificates.
	/// Exceptions from application callbacks are logged as supplied.</remarks>
	public ILoggerFactory LoggerFactory { get; set; } = NullLoggerFactory.Instance;
}
