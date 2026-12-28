using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Net.Security;

namespace Tls;

/// <summary>Policy shared by TLS and DTLS clients and servers.</summary>
/// <remarks>
/// Creating a configuration validates and snapshots the options. Keep the validator, callbacks and loggers
/// alive for the lifetime of the configuration and its engines, which may use them concurrently.
/// </remarks>
public closed class TlsOptionsBase
{
	internal (bool Stream, Versions Enabled) Protocols => this switch
	{
		TlsClientOptions client => (true, (Versions)client.EnabledProtocols),
		TlsServerOptions server => (true, (Versions)server.EnabledProtocols),
		DtlsClientOptions client => (false, (Versions)client.EnabledProtocols),
		DtlsServerOptions server => (false, (Versions)server.EnabledProtocols)
	};

	internal string ProtocolName => Protocols.Stream ? "TLS" : "DTLS";

	/// <summary>The cipher suites in preference order; null selects the defaults.</summary>
	/// <remarks>
	/// CCM_8 suites, PSK suites without ECDHE and the RFC 8998 suites of <see cref="TlsCipherSuites" /> are used only when listed.
	/// Servers rank suites without forward secrecy last.
	/// The RFC 8998 suites are TLS 1.3 only and need curveSM2 and sm2sig_sm3 (Section 3.3.1.1), which the other lists add by default.
	/// A server with credentials needs an SM2 one. The default validator verifies no SM2 chain.
	/// </remarks>
	public List<TlsCipherSuite>? CipherSuites { get; set; }

	/// <summary>
	/// Key exchange groups in preference order; null selects X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, X448, secp384r1 and secp521r1.
	/// Enabling RFC 8998 suites adds curveSM2 first if the preferred TLS 1.3 suite uses it, or last otherwise.
	/// </summary>
	/// <remarks>
	/// In (D)TLS 1.2 the client's groups also limit the curves of the server's ECDSA key (RFC 8422, Section 5.3).
	/// MLKEM512, MLKEM768 and MLKEM1024 have no ECDHE part, need (D)TLS 1.3 and are used only when listed.
	/// To require post-quantum key exchange on a server, enable only (D)TLS 1.3, list only groups with ML-KEM and leave <see cref="TlsServerOptionsBase.AllowPskWithoutForwardSecrecy" /> disabled.
	/// </remarks>
	public List<TlsKeyExchangeGroup>? KeyExchangeGroups { get; set; }

	/// <summary>The ALPN protocols (RFC 7301) to offer or select from, in preference order; null or empty disables ALPN.</summary>
	/// <remarks>
	/// Each name has 1 to 255 bytes and is no GREASE identifier. With their length bytes the names a client offers take at most 65529 bytes, 65526 when GREASE adds an ALPN identifier.
	/// </remarks>
	public List<SslApplicationProtocol>? ApplicationProtocols { get; set; }

	/// <summary>Validates the peer's certificates; null selects a PlatformCertificateValidator with the system's roots, without revocation checks.</summary>
	/// <remarks>
	/// <para>
	/// The engine also refuses paths that rely on MD5, SHA-1, SHA-224, DSA or a weak key.
	/// When a client has no DNS name or IP address for validation, the validator must trust the server's certificate directly.
	/// An exception from the validator fails the handshake with internal_error and reaches the caller.
	/// </para>
	/// <para>
	/// A validator whose <see cref="ICertificateValidator.UsesStapledOcspResponse" /> is true, such as a TrustAnchorCertificateValidator that checks revocation, makes the client ask for a stapled OCSP response (status_request, RFC 6066, Section 8) whenever a server may authenticate with an X.509 certificate, and gets the response in <see cref="CertificateValidationContext.StapledOcspResponse" />.
	/// A PlatformCertificateValidator takes no response, so with one the client asks for none, and so does a validator with IgnoreStapledOcspResponse, which checks revocation without one.
	/// </para>
	/// <para>
	/// A validator that reports the certificate revoked by the response fails the handshake with certificate_revoked; one that trusts the server's certificate itself as an anchor checks no response for it.
	/// One that the validator refuses otherwise, such as an expired one, one of unknown status or a tryLater, fails it with bad_certificate_status_response, even when the validator takes an unknown status without a response, as one with IgnoreRevocationUnknown does: the client must abort on an unsatisfactory response (RFC 6066, Section 8).
	/// </para>
	/// </remarks>
	//= 9325-7.5-1
	public ICertificateValidator? CertificateValidator { get; set; }

	/// <summary>Confirms the peer's raw public key in place of chain and name validation, for AcceptWithDefaultValidation and the transports.</summary>
	public TlsRawPublicKeyValidationCallback? RawPublicKeyValidationCallback { get; set; }

	/// <summary>
	/// The signature schemes this side signs the handshake with, in preference order, after the handshake too.
	/// Null takes every scheme that the key makes: that of an ECDSA key's own curve first, and RSASSA-PSS ahead of RSASSA-PKCS1-v1_5.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A handshake takes the first listed scheme that its credential's key makes in the negotiated version and the peer accepts.
	/// The order of the credentials decides which key signs; this list decides only how it signs.
	/// Nothing outside the list is used, so a key that fails to make RSASSA-PSS turns to RSASSA-PKCS1-v1_5 only when the list has it.
	/// Where nothing fits, a server fails with handshake_failure and a client sends no certificate.
	/// A list that no credential of the configuration signs with is refused, as is one that leaves a server of (D)TLS 1.3 without a scheme to sign there, unless it resolves external PSKs.
	/// A server with RFC 8998 suites needs Sm2SigSm3 in it.
	/// </para>
	/// <para>
	/// In (D)TLS 1.2 an ECDSA scheme names the hash alone, whatever the curve of the key.
	/// A client may list RFC 9963's legacy schemes; one is used in (D)TLS 1.3 alone, by a key that makes no RSASSA-PSS scheme of the list.
	/// The signatures in the certificates that this side sends are their CA's, and the list does not limit them.
	/// </para>
	/// </remarks>
	public List<TlsSignatureScheme>? LocalSignatureAlgorithms { get; set; }

	/// <summary>Handshake schemes in preference order for individual signing key instances. An explicit <see cref="LocalSignatureAlgorithms" /> further limits them and takes precedence in ordering.</summary>
	internal Dictionary<ISignatureKey, List<TlsSignatureScheme>>? LocalSignatureAlgorithmsByKey { get; set; }

	/// <summary>
	/// The signature schemes this side accepts in the peer's handshake signature, in preference order: a client lists them in signature_algorithms, and a server in its CertificateRequests.
	/// Null accepts ECDSA, Ed25519, Ed448 and RSASSA-PSS, RSASSA-PKCS1-v1_5 in (D)TLS 1.2, ML-DSA in (D)TLS 1.3, and sm2sig_sm3 with RFC 8998 suites.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A peer that signs with another scheme fails with illegal_parameter, and a server does not resume a session whose client signed with one.
	/// (D)TLS 1.3 needs a scheme other than RSASSA-PKCS1-v1_5; a (D)TLS 1.2 client needs one with SHA-256 (RFC 9325, Section 4.5), and RFC 8998 suites need Sm2SigSm3, the only scheme of their handshakes.
	/// Schemes that sign (D)TLS 1.3 handshakes alone are left out where only (D)TLS 1.2 is offered or negotiated.
	/// Only a server may list RFC 9963's legacy schemes, as no ClientHello carries them.
	/// </para>
	/// <para>
	/// A (D)TLS 1.2 CertificateRequest has this list alone, by which the client also chooses its chain (RFC 5246, Section 7.4.4): list RsaPkcs1Sha256 to get leaves that a CA signed with it.
	/// </para>
	/// </remarks>
	public List<TlsSignatureScheme>? AcceptedSignatureAlgorithms { get; set; }

	/// <summary>
	/// The signature schemes this side accepts in the peer's certificates, in preference order, sent in signature_algorithms_cert.
	/// Null sends the library's defaults to guide the peer, and leaves the decision to <see cref="CertificateValidator" />.
	/// Empty sends no such list, so that <see cref="AcceptedSignatureAlgorithms" /> covers certificates too.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A list is enforced after the validator: a path that relies on another signature fails with unsupported_certificate, as a peer that has no listed chain may send one of its choice (RFC 9846, Section 4.5.1.2).
	/// The signature of a trust anchor is not relied on, and a validator that reports no path answers for its result itself.
	/// RFC 8998 suites need Sm2SigSm3 in a list.
	/// The defaults do not depend on the validator, though <see cref="PlatformCertificateValidator" /> verifies Ed25519, Ed448 and ML-DSA only where the operating system does.
	/// </para>
	/// <para>
	/// In (D)TLS 1.3 an ECDSA scheme names the issuer's curve as well, so a list refuses what a P-384 CA signed with SHA-256; in (D)TLS 1.2 no scheme names an ML-DSA signature, so any list refuses one.
	/// A Merkle Tree certificate (draft-ietf-plants-merkle-tree-certs-09) counts as signed with the algorithm of its CA, which a list therefore needs when this side asks for the trust anchor ID of the CA.
	/// A (D)TLS 1.2 CertificateRequest cannot carry the list, which the client then learns from the refusal alone.
	/// Resumption does not check it again, so change <see cref="TlsServerOptionsBase.ResumptionScope" /> with it.
	/// </para>
	/// </remarks>
	public List<TlsSignatureScheme>? AcceptedCertificateSignatureAlgorithms { get; set; }

	/// <summary>
	/// (D)TLS 1.3: the trust anchor IDs, of CAs or of groups of them, that this side asks the peer for certificates of in trust_anchors (draft-ietf-tls-trust-anchor-ids-08): a client in its ClientHello, a server in each CertificateRequest.
	/// Null, the default, sends no trust_anchors, and an empty list an empty one.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The IDs only guide the peer's choice: <see cref="CertificateValidator" /> alone decides what this side trusts, and the peer may send a certificate of another CA.
	/// </para>
	/// <para>
	/// The network reads the list of a ClientHello, except with Encrypted Client Hello, whose ClientHelloInner alone has it, and any client that completes a key exchange reads that of a CertificateRequest.
	/// So list no CA that only few trust (Section 10.1).
	/// An empty list names none and still learns what the server has: when the handshake fails, <see cref="TlsException.SelectRetryTrustAnchorId" /> may give the ID to retry with.
	/// </para>
	/// <para>
	/// A client may list less or more than it trusts, but a server should list every CA whose certificates it takes, as a client cannot recover from a wrong choice (Section 5.2).
	/// The library sends each ID once and in an order of its own, which tells nothing.
	/// Over DTLS keep the list short: a server that asks for a cookie may take a first ClientHello only if it fits one record.
	/// </para>
	/// </remarks>
	//= draft-ietf-tls-trust-anchor-ids-08-5.1-1 draft-ietf-tls-trust-anchor-ids-08-5.2-7 draft-ietf-tls-trust-anchor-ids-08-5.2-10
	//= draft-ietf-tls-trust-anchor-ids-08-10.1-1 draft-ietf-tls-trust-anchor-ids-08-10.1-2 draft-ietf-tls-trust-anchor-ids-08-10.1-3
	public List<TrustAnchorId>? RequestedTrustAnchorIds { get; set; }

	/// <summary>
	/// (D)TLS 1.3: asks for certificates of the trust anchors that <see cref="ICertificateValidator.GetTrustAnchorIds" /> of <see cref="CertificateValidator" /> names, once for each connection of a client and for each CertificateRequest of a server; off by default.
	/// <see cref="RequestedTrustAnchorIds" /> must then be null.
	/// </summary>
	/// <remarks>
	/// <para>
	/// This suits a validator whose answer changes, such as a TrustAnchorCertificateValidator that learns the landmarks of a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09, Section 8.2.1).
	/// Whoever reads the list, as <see cref="RequestedTrustAnchorIds" /> describes, then sees what the validator trusts and how recent its landmarks are.
	/// </para>
	/// <para>
	/// A trust anchor without an ID stays unnamed, so a server names it in <see cref="TlsServerOptionsBase.ClientCertificateIssuers" /> instead.
	/// A validator that names no ID, such as the default <see cref="PlatformCertificateValidator" /> or one that wraps another without forwarding GetTrustAnchorIds, sends an empty list.
	/// The engine asks on the thread that sends the message, so the validator answers without waiting; what it throws ends the connection with internal_error and reaches the caller as it is.
	/// </para>
	/// </remarks>
	public bool RequestValidatorTrustAnchorIds { get; set; }

	/// <summary>
	/// The certificate types this side may authenticate with, in preference order.
	/// Null takes those of its credentials: a client offers its raw public keys ahead of its certificates, and a server follows the client's order.
	/// </summary>
	/// <remarks>
	/// A client offers those types of the list that its credentials can sign for in client_certificate_type; a server answers server_certificate_type with the first type of the list that the client accepts and that it has a usable credential of (RFC 7250).
	/// Credentials of a type left out are never sent, not even to a peer that falls back to X.509.
	/// Each listed type needs a credential in this configuration (RFC 7250, Section 4.1), so leave this null to give a client's certificate at CertificateRequested.
	/// </remarks>
	public List<TlsCertificateType>? LocalCertificateTypes { get; set; }

	/// <summary>
	/// The certificate types this side accepts from the peer, in preference order; null accepts X.509 alone.
	/// RawPublicKey needs <see cref="RawPublicKeyValidationCallback" /> (RFC 7250, Section 6).
	/// </summary>
	/// <remarks>
	/// A client offers the list in server_certificate_type, and a server that authenticates with another type fails with unsupported_certificate.
	/// A server that accepts raw public keys asks for the first type of the list that the client offers, and a client that offers none of them fails with unsupported_certificate.
	/// One that accepts X.509 alone asks for a certificate whatever the client offers.
	/// A client that offers no list has X.509 alone: a server that does not accept it refuses the client when it requires a certificate, and otherwise asks for none.
	/// </remarks>
	public List<TlsCertificateType>? AcceptedCertificateTypes { get; set; }

	/// <summary>Enables the legacy RSASSA-PKCS1-v1_5 code points of RFC 9963 for the client's (D)TLS 1.3 CertificateVerify; off by default, as Section 3 recommends.</summary>
	/// <remarks>
	/// A server offers and accepts these signatures. A client uses them only if offered and its RSA key cannot make RSASSA-PSS signatures.
	/// The client tries RSASSA-PSS first, so a key that prompts the user, as a smart card may, can prompt twice.
	/// It extends the defaults alone: with a list for the client's signatures, a client's LocalSignatureAlgorithms or a server's AcceptedSignatureAlgorithms, name the legacy schemes there instead.
	/// </remarks>
	//= 9963-3-3 9963-3-5 9963-3-7
	public bool AllowLegacyRsaPkcs1ClientSignatures { get; set; }

	/// <summary>The algorithms (RFC 8879) for compressing the local certificate; null selects Brotli, then zlib, and empty disables compression.</summary>
	public List<TlsCertificateCompressionAlgorithm>? CertificateCompressionAlgorithms { get; set; }

	/// <summary>The algorithms (RFC 8879) accepted for the peer's compressed certificate; null selects Brotli, then zlib, and empty accepts none.</summary>
	public List<TlsCertificateCompressionAlgorithm>? CertificateDecompressionAlgorithms { get; set; }

	/// <summary>Accepts PSKs of 1 to 15 bytes in (D)TLS 1.2 only. Such keys are open to offline dictionary attacks (RFC 4279, Section 7.2).</summary>
	/// <remarks>Without it, a short key makes client configuration or the server's SetPreSharedKey throw, and server drivers fail the handshake with internal_error.</remarks>
	public bool AllowShortPskKey { get; set; }

	/// <summary>Imports external PSKs for (D)TLS 1.3 under RFC 9258. Both ends need the importer and the same <see cref="PskImporterContext" />.</summary>
	/// <remarks>
	/// The client offers one imported identity per enabled (D)TLS 1.3 hash with a registered target KDF (SHA-256 or SHA-384).
	/// Its (D)TLS 1.2 suites use <see cref="TlsClientOptionsBase.PskKey" /> as it is; without them the configuration keeps no copy of it (RFC 9257, Section 6).
	/// The server accepts only imported external PSKs in (D)TLS 1.3 and passes the external identity to its required <see cref="TlsServerOptionsBase.PskKeyResolver" />.
	/// </remarks>
	public bool UsePskImporter { get; set; }

	/// <summary>
	/// The context of imported identities (RFC 9258, Section 5.1), sent in the clear and matched byte for byte; empty by default.
	/// Nodes that share a PSK put the identifiers of both ends in it (RFC 9257, Section 8).
	/// </summary>
	//= 9257-8-2
	public ReadOnlyMemory<byte> PskImporterContext { get; set; }

	/// <summary>Adds GREASE values (RFC 8701) to the ClientHello or the server's (D)TLS 1.3 CertificateRequests and NewSessionTickets.</summary>
	/// <remarks><see cref="TlsClientHelloLayout.GreaseFields" /> limits the ClientHello fields that carry them. A server that fails on them is not retried without GREASE.</remarks>
	public bool UseGrease { get; set; }

	/// <summary>Pads (D)TLS 1.3 records after real or GREASE ECH to hide the certificate or server (RFC 9849, Section 6.1.3); on by default.</summary>
	/// <remarks>
	/// A client pads records that carry a Certificate. A server pads its encrypted handshake flight, post-handshake CertificateRequests and NewSessionTickets.
	/// The server configuration that holds the ECH keys decides. DTLS pads to datagram boundaries and TLS to multiples of 1024 bytes.
	/// The datagram count or the length in steps stays visible unless the protocol's own option fixes it.
	/// </remarks>
	//= 9849-10.11-1
	public bool UseEncryptedClientHelloPadding { get; set; } = true;

	/// <summary>Resumes sessions with tickets or (in (D)TLS 1.2) session IDs; on by default.</summary>
	/// <remarks>
	/// <para>
	/// A client reports the server certificate validated by the original session. It keeps the eight newest tickets per TargetHostName and 256 in all, offering each ticket once.
	/// A ticket may hold the client's certificate; a DTLS client drops one that would take its ClientHello past one record, and does a full handshake.
	/// A fatal alert that ends a connection drops its tickets and session (RFC 5246, Section 7.2.2).
	/// </para>
	/// <para>
	/// A server reuses the original client authentication. (D)TLS 1.3 sessions of an external PSK get no tickets.
	/// The initial configuration holds ticket keys and the session cache. A configuration returned by a ServerConfigurationSelector controls resumption through <see cref="TlsServerOptionsBase.ResumptionScope" />.
	/// </para>
	/// </remarks>
	public bool AllowResumption { get; set; } = true;

	/// <summary>
	/// The most plaintext to receive in a protected record, from 64 to 16385 bytes, advertised in record_size_limit (RFC 8449).
	/// Null advertises the protocol maximum.
	/// </summary>
	/// <remarks>RFC 8449 associates the limit with the endpoint, so it applies to every engine using the configuration.</remarks>
	//= 8449-4-11
	public int? RecordSizeLimit { get; set; }

	/// <summary>Creates the loggers of the engines and drivers, in categories named after their types; <see cref="NullLoggerFactory.Instance" /> by default.
	/// TLS pipes share the Tls.TlsStream category of streams.</summary>
	/// <remarks>Failed handshakes log at Warning on clients and Information on servers.
	/// Library event fields omit keys, PSKs, tickets, PSK identities and certificates.
	/// Exceptions from application callbacks are logged as supplied.</remarks>
	public ILoggerFactory LoggerFactory { get; set; } = NullLoggerFactory.Instance;
}
