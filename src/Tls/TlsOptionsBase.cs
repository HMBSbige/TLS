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
	/// A server with credentials needs an SM2 one. The default validator verifies no SM2 certificate on Windows.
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

	/// <summary>Enables the legacy RSASSA-PKCS1-v1_5 code points of RFC 9963 for the client's (D)TLS 1.3 CertificateVerify; off by default, as Section 3 recommends.</summary>
	/// <remarks>
	/// A server offers and accepts these signatures. A client uses them only if offered and its RSA key cannot make RSASSA-PSS signatures.
	/// The client tries RSASSA-PSS first, so a key that prompts the user, as a smart card may, can prompt twice.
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
	/// Null advertises the protocol maximum, or the client's <see cref="TlsClientOptionsBase.MaxFragmentLength" /> when set.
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
