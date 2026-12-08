using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Net.Security;

namespace Tls;

/// <summary>Client credentials and policy shared by <see cref="TlsClientOptions" /> and <see cref="DtlsClientOptions" />.</summary>
/// <remarks>
/// "(D)TLS 1.3" means TLS 1.3 in TLS options and DTLS 1.3 in DTLS options; "(D)TLS 1.2" likewise.
/// An engine is the <see cref="TlsEngine" /> or <see cref="DtlsEngine" /> of one connection.
/// The drivers, <see cref="TlsStream" />, <see cref="TlsPipe" /> and <see cref="DtlsTransport" />, invoke the callbacks of these options, the validators on the thread pool; an engine used directly returns a status instead.
/// Creating a configuration validates the options, throws <see cref="ArgumentException" /> for invalid ones, and copies them.
/// Certificate contexts, raw public keys, the validator and the loggers that the logger factory creates are kept by reference, used concurrently by all engines, and never disposed; the caller keeps them alive while the configuration and its engines may use them.
/// </remarks>
public abstract class TlsClientOptionsBase
{
	private protected TlsClientOptionsBase()
	{
	}

	internal abstract Versions Protocols { get; }

	/// <summary>
	/// The default server DNS name or IP address for certificate validation, overridable per connection through TargetHostName.
	/// Only DNS names are sent in SNI.
	/// </summary>
	/// <remarks>
	/// When no DNS name or IP address is available for validation, the validator must trust the server's certificate directly, for example through a pinned fingerprint.
	/// A certificate that the validator accepts otherwise fails with NameMismatch; one that it refuses fails with the validator's errors alone.
	/// </remarks>
	public string? TargetHost { get; set; }

	/// <summary>The certificates the client answers a CertificateRequest with, in preference order.</summary>
	/// <remarks>
	/// The client selects a compatible certificate in list order, subject to the requested certificate types in (D)TLS 1.2 and any acceptable issuers the server names (RFC 5246, Section 7.4.6).
	/// In (D)TLS 1.3 it prefers a chain signed with the requested algorithms and can use another compatible chain as a fallback (RFC 9846, Section 4.5.1.2).
	/// If none suits, the client sends an empty Certificate.
	/// When null or empty, the handshake returns CertificateRequested so the caller can choose a certificate per server.
	/// </remarks>
	public List<TlsCertificateContext>? ClientCertificateContexts { get; set; }

	/// <summary>
	/// (D)TLS 1.3: signs the CertificateVerify with the legacy RSASSA-PKCS1-v1_5 code points of RFC 9963 when the server offers them and the RSA key cannot make RSASSA-PSS signatures; off by default, as Section 3 recommends.
	/// </summary>
	/// <remarks>The client tries RSASSA-PSS first, so a key that prompts the user, as a smart card may, can prompt twice.</remarks>
	//= 9963-3-5 9963-3-7
	public bool AllowLegacyRsaPkcs1ClientSignatures { get; set; }

	/// <summary>
	/// (D)TLS 1.2: completes a full handshake with a server that lacks extended_master_secret (RFC 7627), on the master secret of RFC 5246, Section 8.1; off by default, as RFC 7627, Section 5.2 recommends.
	/// </summary>
	/// <remarks>
	/// Such a session is not bound to its handshake: it exports no keying material, so the handshake fails when the server selects an SRTP profile, and it is never resumed (RFC 7627, Sections 5.3 and 5.4).
	/// <see cref="TlsEngineBase.UsesExtendedMainSecret" /> is false for it.
	/// </remarks>
	public bool AllowLegacyMainSecret { get; set; }

	/// <summary>Validates server certificates; null selects a PlatformCertificateValidator with the system's roots, without revocation checks.</summary>
	/// <remarks>
	/// <para>
	/// The engine also refuses paths that rely on MD5, SHA-1, SHA-224, DSA or a weak key.
	/// When no DNS name or IP address is available for validation, the validator must trust the server's certificate directly.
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

	/// <summary>The key pairs of the raw public keys (RFC 7250) the client authenticates with, in preference order.</summary>
	/// <remarks>Each is an ECDSA key on P-256, P-384 or P-521, an SM2 key (TLS only), an Ed25519 or Ed448 key, or an RSA key of at least 2048 bits.</remarks>
	public List<ISignatureKey>? ClientRawPublicKeys { get; set; }

	/// <summary>
	/// The certificate types the client takes from the server, in preference order; null takes X.509 alone.
	/// RawPublicKey needs <see cref="RawPublicKeyValidationCallback" /> (RFC 7250, Section 6).
	/// Any other type fails with unsupported_certificate.
	/// </summary>
	public List<TlsCertificateType>? ServerCertificateTypes { get; set; }

	/// <summary>Confirms the server's raw public key in place of chain and name validation, for AcceptWithDefaultValidation and the transports.</summary>
	public TlsRawPublicKeyValidationCallback? RawPublicKeyValidationCallback { get; set; }

	/// <summary>
	/// Checks the signed certificate timestamps of the server's certificate (RFC 6962) against the application's Certificate Transparency policy; null checks none, and asks for none.
	/// </summary>
	/// <remarks>
	/// <para>
	/// With a callback, the client asks for timestamps with signed_certificate_timestamp (RFC 6962, Section 3.3.1) whenever a server may authenticate with an X.509 certificate, and the callback gets those of the extension, of the certificate itself and of the stapled OCSP response, which comes only for a <see cref="CertificateValidator" /> that checks one (<see cref="ICertificateValidator.UsesStapledOcspResponse" />).
	/// Without one, the client asks for none, as a client that receives timestamps must check them; the library has no Certificate Transparency policy of its own.
	/// </para>
	/// <para>
	/// The callback runs after the validator and the library's rules accept the certificate, for AcceptWithDefaultValidation and SetRemoteCertificateValidationResult alike.
	/// A refusal fails the handshake with certificate_unknown; a certificate whose embedded timestamps do not decode fails it with bad_certificate, and a stapled response whose timestamps do not decode, in a SingleResponse that names the certificate with the key of its issuer that the validation established, with bad_certificate_status_response.
	/// Without that key, a SingleResponse of the certificate's serial number and issuer name may be that of another certificate, and its timestamps that do not decode refuse nothing.
	/// A server's list that does not decode fails the handshake with decode_error before.
	/// </para>
	/// </remarks>
	//= 6962-3.3-4 6962-3.3.1-1
	public TlsSignedCertificateTimestampValidationCallback? SignedCertificateTimestampValidationCallback { get; set; }

	/// <summary>The cipher suites in preference order; null selects the defaults.</summary>
	/// <remarks>
	/// CCM_8 suites, PSK suites without ECDHE and the RFC 8998 suites of <see cref="TlsCipherSuites" /> are offered only when listed.
	/// The RFC 8998 suites are TLS 1.3 only and need curveSM2 and sm2sig_sm3 (Section 3.3.1.1), which the defaults of the other lists add.
	/// The default validator verifies no SM2 certificate on Windows.
	/// </remarks>
	public List<TlsCipherSuite>? CipherSuites { get; set; }

	/// <summary>
	/// Key exchange groups in preference order; null selects X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, X448, secp384r1 and secp521r1.
	/// Enabling RFC 8998 suites adds curveSM2 first if the preferred TLS 1.3 suite uses it, or last otherwise.
	/// In (D)TLS 1.2 they also limit the curves of the server's ECDSA key (RFC 8422, Section 5.3).
	/// </summary>
	public List<TlsKeyExchangeGroup>? KeyExchangeGroups { get; set; }

	/// <summary>
	/// The groups whose key shares the first (D)TLS 1.3 ClientHello carries, in the order of <see cref="KeyExchangeGroups" />; empty sends none.
	/// </summary>
	/// <remarks>
	/// Null selects the remembered group when available.
	/// Otherwise, the client selects the first non-hybrid group, or the first group if all are hybrid, plus the first hybrid group in TLS.
	/// RFC 8998 suites also require a curveSM2 share.
	/// A server that prefers another group asks for it with a HelloRetryRequest.
	/// A list turns <see cref="RememberKeyExchangeGroups" /> off.
	/// </remarks>
	public List<TlsKeyExchangeGroup>? InitialKeyShareGroups { get; set; }

	/// <summary>
	/// Remembers per TargetHostName the group a (D)TLS 1.3 server chose or prefers, and sends its key share first next time to save a HelloRetryRequest (RFC 9846, Section 4.3.7); on by default.
	/// </summary>
	/// <remarks>
	/// Engines that offer Encrypted Client Hello neither use nor update it, since a remembered group would reveal earlier connections to the true server name (RFC 9849, Section 10.5).
	/// </remarks>
	public bool RememberKeyExchangeGroups { get; set; } = true;

	/// <summary>
	/// The signature schemes offered in signature_algorithms, in preference order; null offers ECDSA, Ed25519, Ed448 and RSASSA-PSS, plus sm2sig_sm3 for RFC 8998 suites.
	/// The defaults include RSASSA-PKCS1-v1_5 when offering (D)TLS 1.2.
	/// </summary>
	/// <remarks>
	/// A server that signs with an unlisted scheme fails with illegal_parameter.
	/// (D)TLS 1.3 needs a scheme other than RSASSA-PKCS1-v1_5, and (D)TLS 1.2 a SHA-256 scheme (RFC 9325, Section 4.5).
	/// </remarks>
	public List<TlsSignatureScheme>? SignatureAlgorithms { get; set; }

	/// <summary>
	/// The signature schemes offered in signature_algorithms_cert for the server's certificates, in preference order; null offers ECDSA, Ed25519, Ed448, RSASSA-PSS and RSASSA-PKCS1-v1_5, plus sm2sig_sm3 for RFC 8998 suites, and empty sends no extension (RFC 9846, Section 4.3.3).
	/// </summary>
	/// <remarks>
	/// The list guides the server's choice of chain; <see cref="CertificateValidator" /> decides what is accepted.
	/// </remarks>
	public List<TlsSignatureScheme>? CertificateSignatureAlgorithms { get; set; }

	/// <summary>The ALPN protocols (RFC 7301) to offer, in preference order; null or empty offers none.</summary>
	/// <remarks>
	/// Each name has 1 to 255 bytes and is no GREASE identifier; with their length bytes the names take at most 65529 bytes, 65526 when GREASE adds an ALPN identifier.
	/// </remarks>
	public List<SslApplicationProtocol>? ApplicationProtocols { get; set; }

	/// <summary>The algorithms (RFC 8879) the client compresses its certificate with; null selects Brotli, then zlib, and empty disables compression.</summary>
	public List<TlsCertificateCompressionAlgorithm>? CertificateCompressionAlgorithms { get; set; }

	/// <summary>The algorithms (RFC 8879) of compressed server certificates the client accepts; null selects Brotli, then zlib, and empty accepts none.</summary>
	public List<TlsCertificateCompressionAlgorithm>? CertificateDecompressionAlgorithms { get; set; }

	/// <summary>The external PSK identity, configured together with <see cref="PskKey" />.
	/// It can be sent in the clear, so it should reveal nothing about the device or user.</summary>
	public ReadOnlyMemory<byte> PskIdentity { get; set; }

	/// <summary>
	/// The external PSK, of at least 16 bytes unless <see cref="AllowShortPskKey" /> is set; the configuration copies it and clears its copy when released.
	/// </summary>
	/// <remarks>
	/// In (D)TLS 1.2, a key shorter than 24 bytes excludes AES-256 PSK suites (RFC 8442, Section 5).
	/// (D)TLS 1.3 uses it with SHA-256 unless <see cref="UsePskImporter" /> is set.
	/// (D)TLS 1.2 then offers only PSK suites, since the server picks the suite before it learns the identity.
	/// A (D)TLS 1.3 server that does not take the PSK may continue with a certificate handshake.
	/// </remarks>
	public ReadOnlyMemory<byte> PskKey { get; set; }

	/// <summary>
	/// Accepts a <see cref="PskKey" /> of 1 to 15 bytes, offered with (D)TLS 1.2 PSK suites only; such keys are open to offline dictionary attacks (RFC 4279, Section 7.2).
	/// </summary>
	public bool AllowShortPskKey { get; set; }

	/// <summary>
	/// (D)TLS 1.3: authenticates with the external PSK alone (psk_ke), without ECDHE and so without forward secrecy.
	/// Such a client keeps no tickets.
	/// </summary>
	public bool UsePskWithoutForwardSecrecy { get; set; }

	/// <summary>
	/// (D)TLS 1.3: offers the external PSK through the importer of RFC 9258, as one imported identity per enabled (D)TLS 1.3 hash with a registered target KDF (SHA-256 or SHA-384).
	/// The server needs the importer and the same <see cref="PskImporterContext" />.
	/// </summary>
	/// <remarks>(D)TLS 1.2 suites use <see cref="PskKey" /> as it is; without them the configuration keeps no copy of it (RFC 9257, Section 6).</remarks>
	public bool UsePskImporter { get; set; }

	/// <summary>
	/// The context of the imported identities (RFC 9258, Section 5.1), sent in the clear; empty by default.
	/// Nodes that share a PSK put the identifiers of both ends in it (RFC 9257, Section 8).
	/// </summary>
	//= 9257-8-2
	public ReadOnlyMemory<byte> PskImporterContext { get; set; }

	/// <summary>Adds GREASE values (RFC 8701) to the ClientHello; a server that fails on them is not retried without GREASE.</summary>
	/// <remarks><see cref="TlsClientHelloLayout.GreaseFields" /> limits the fields that carry them.</remarks>
	public bool UseGrease { get; set; }

	/// <summary>The extension order, padding and GREASE fields of the ClientHello (<see cref="TlsClientHelloLayout" />); null keeps the library's layout.</summary>
	public TlsClientHelloLayout? ClientHelloLayout { get; set; }

	/// <summary>
	/// The server's ECHConfigList (RFC 9849, Section 4), as its HTTPS or SVCB record carries it, with which (D)TLS 1.3 ClientHellos encrypt the server name; empty offers none.
	/// The library looks up no DNS records.
	/// </summary>
	/// <remarks>
	/// A server that rejects ECH is authenticated for the public name, and the handshake fails with TlsError.EncryptedClientHelloRejected, whose TlsException.EncryptedClientHelloRetryConfigList holds the configs to retry with.
	/// A list without a usable config falls back to <see cref="UseEncryptedClientHelloGrease" /> unless <see cref="EncryptedClientHelloRequired" /> is set.
	/// </remarks>
	public ReadOnlyMemory<byte> EncryptedClientHelloConfigList { get; set; }

	/// <summary>Throws when <see cref="EncryptedClientHelloConfigList" /> has no usable config, rather than sending the server name in the clear.</summary>
	public bool EncryptedClientHelloRequired { get; set; }

	/// <summary>
	/// Sends a GREASE encrypted_client_hello (RFC 9849, Section 6.2.1) in (D)TLS 1.3 ClientHellos that encrypt nothing, so that real ECH does not stand out; on by default.
	/// </summary>
	//= 9849-6.1-2 9849-6.2.1-1
	public bool UseEncryptedClientHelloGrease { get; set; } = true;

	/// <summary>
	/// Pads the client's (D)TLS 1.3 records that carry a Certificate after offering real or GREASE ECH, so that their lengths do not reveal the certificate or the server (RFC 9849, Section 6.1.3); on by default.
	/// </summary>
	//= 9849-10.11-1
	public bool UseEncryptedClientHelloPadding { get; set; } = true;

	/// <summary>
	/// The ALPN protocols of the ClientHelloOuter when the client offers ECH; null offers <see cref="ApplicationProtocols" />, and the ClientHelloInner always keeps ApplicationProtocols.
	/// Rules for names as for ApplicationProtocols.
	/// </summary>
	/// <remarks>Observers see the outer list (RFC 9849, Section 10.5); a server that rejects ECH selects from it.</remarks>
	//= 9849-10.5-5
	public List<SslApplicationProtocol>? EncryptedClientHelloOuterApplicationProtocols { get; set; }

	/// <summary>
	/// The longest ALPN list among the application's profiles, to whose size the ClientHelloInner pads its ALPN extension (RFC 9849, Section 6.1.3); null or empty pads none.
	/// Rules for names as for <see cref="ApplicationProtocols" />.
	/// </summary>
	//= 9849-6.1.3-1
	public List<SslApplicationProtocol>? EncryptedClientHelloLongestApplicationProtocols { get; set; }

	/// <summary>Keeps tickets and (D)TLS 1.2 session IDs per TargetHostName to resume sessions, offering each ticket once; on by default.</summary>
	/// <remarks>
	/// A resumed session reports the server certificate validated by the original session.
	/// The configuration keeps the eight newest tickets per name and 256 in all.
	/// A fatal alert that ends a connection drops its tickets and session (RFC 5246, Section 7.2.2).
	/// </remarks>
	public bool AllowResumption { get; set; } = true;

	/// <summary>
	/// The most plaintext this client takes in a protected record, from 64 to 16385 bytes, advertised in record_size_limit (RFC 8449); null advertises the protocol maximum, or <see cref="MaxFragmentLength" /> when set.
	/// </summary>
	/// <remarks>RFC 8449 associates the limit with the endpoint, so it applies to every engine using the configuration.</remarks>
	//= 8449-4-11
	public int? RecordSizeLimit { get; set; }

	/// <summary>Asks the server for max_fragment_length (RFC 6066, Section 4): 512, 1024, 2048 or 4096 bytes per record; null asks for none.</summary>
	/// <remarks>
	/// RFC 8449 deprecates it; set it only for a constrained client (RFC 7925, Section 15) whose servers lack record_size_limit.
	/// A server that receives both answers record_size_limit alone (RFC 8449, Section 5).
	/// </remarks>
	//= 6066-4-1 7925-15-1 8449-5-4
	public int? MaxFragmentLength { get; set; }

	/// <summary>Creates the loggers of the engines and drivers, in categories named after their types; <see cref="NullLoggerFactory.Instance" /> by default.
	/// TLS pipes share the Tls.TlsStream category of streams.</summary>
	/// <remarks>Failed handshakes log at Warning.
	/// Library event fields omit keys, PSKs, tickets, PSK identities and certificates.
	/// Exceptions from application callbacks are logged as supplied.</remarks>
	public ILoggerFactory LoggerFactory { get; set; } = NullLoggerFactory.Instance;
}
