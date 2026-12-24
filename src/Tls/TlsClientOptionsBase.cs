using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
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
public closed class TlsClientOptionsBase : TlsOptionsBase
{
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
	/// (D)TLS 1.2: completes a full handshake with a server that lacks extended_master_secret (RFC 7627), on the master secret of RFC 5246, Section 8.1; off by default, as RFC 7627, Section 5.2 recommends.
	/// </summary>
	/// <remarks>
	/// Such a session is not bound to its handshake: it exports no keying material, so the handshake fails when the server selects an SRTP profile, and it is never resumed (RFC 7627, Sections 5.3 and 5.4).
	/// <see cref="TlsEngineBase.UsesExtendedMainSecret" /> is false for it.
	/// </remarks>
	public bool AllowLegacyMainSecret { get; set; }

	/// <summary>The key pairs of the raw public keys (RFC 7250) the client authenticates with, in preference order.</summary>
	/// <remarks>
	/// Each is an ECDSA key on P-256, P-384 or P-521, an SM2 key (TLS only), an Ed25519, Ed448 or ML-DSA key, or an RSA key of at least 2048 bits.
	/// An SM2 or ML-DSA key signs in (D)TLS 1.3 only.
	/// </remarks>
	public List<ISignatureKey>? ClientRawPublicKeys { get; set; }

	/// <summary>
	/// The certificate types the client takes from the server, in preference order; null takes X.509 alone.
	/// RawPublicKey needs <see cref="TlsOptionsBase.RawPublicKeyValidationCallback" /> (RFC 7250, Section 6).
	/// Any other type fails with unsupported_certificate.
	/// </summary>
	public List<TlsCertificateType>? ServerCertificateTypes { get; set; }

	/// <summary>
	/// Checks the signed certificate timestamps of the server's certificate (RFC 6962) against the application's Certificate Transparency policy; null checks none, and asks for none.
	/// </summary>
	/// <remarks>
	/// <para>
	/// With a callback, the client asks for timestamps with signed_certificate_timestamp (RFC 6962, Section 3.3.1) whenever a server may authenticate with an X.509 certificate, and the callback gets those of the extension, of the certificate itself and of the stapled OCSP response, which comes only for a <see cref="TlsOptionsBase.CertificateValidator" /> that checks one (<see cref="ICertificateValidator.UsesStapledOcspResponse" />).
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

	/// <summary>
	/// The groups whose key shares the first (D)TLS 1.3 ClientHello carries, in the order of <see cref="TlsOptionsBase.KeyExchangeGroups" />; empty sends none.
	/// </summary>
	/// <remarks>
	/// Null selects the remembered group when available.
	/// Otherwise, the client selects the first group without ML-KEM, or the first group if all use it, plus the first group with ML-KEM in TLS.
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
	/// The defaults include RSASSA-PKCS1-v1_5 when offering (D)TLS 1.2, and ML-DSA when offering (D)TLS 1.3.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A server that signs with an unlisted scheme fails with illegal_parameter.
	/// (D)TLS 1.3 needs a scheme other than RSASSA-PKCS1-v1_5, and (D)TLS 1.2 a SHA-256 scheme (RFC 9325, Section 4.5).
	/// </para>
	/// <para>
	/// A client of (D)TLS 1.2 alone leaves out the listed schemes that sign (D)TLS 1.3 handshakes only, ML-DSA and sm2sig_sm3, and refuses a list of nothing else.
	/// RFC 9963's legacy schemes, which go in no ClientHello, are refused in any list.
	/// </para>
	/// </remarks>
	public List<TlsSignatureScheme>? SignatureAlgorithms { get; set; }

	/// <summary>
	/// The signature schemes offered in signature_algorithms_cert for the server's certificates, in preference order; null offers ECDSA, Ed25519, Ed448, RSASSA-PSS and RSASSA-PKCS1-v1_5, plus ML-DSA when offering (D)TLS 1.3 and sm2sig_sm3 for RFC 8998 suites, and empty sends no extension (RFC 9846, Section 4.3.3).
	/// </summary>
	/// <remarks>
	/// The list guides the server's choice of chain; <see cref="TlsOptionsBase.CertificateValidator" /> decides what is accepted.
	/// The defaults do not depend on the validator, though <see cref="PlatformCertificateValidator" /> verifies Ed25519, Ed448 and ML-DSA only where the operating system does.
	/// Listed schemes are left out and refused as in <see cref="SignatureAlgorithms" />.
	/// </remarks>
	public List<TlsSignatureScheme>? CertificateSignatureAlgorithms { get; set; }

	/// <summary>The external PSK identity, configured together with <see cref="PskKey" />.
	/// It can be sent in the clear, so it should reveal nothing about the device or user.</summary>
	public ReadOnlyMemory<byte> PskIdentity { get; set; }

	/// <summary>
	/// The external PSK, of at least 16 bytes unless <see cref="TlsOptionsBase.AllowShortPskKey" /> is set; the configuration copies it and clears its copy when released.
	/// </summary>
	/// <remarks>
	/// In (D)TLS 1.2, a key shorter than 24 bytes excludes AES-256 PSK suites (RFC 8442, Section 5).
	/// (D)TLS 1.3 uses it with SHA-256 unless <see cref="TlsOptionsBase.UsePskImporter" /> is set.
	/// (D)TLS 1.2 then offers only PSK suites, since the server picks the suite before it learns the identity.
	/// A (D)TLS 1.3 server that does not take the PSK may continue with a certificate handshake.
	/// </remarks>
	public ReadOnlyMemory<byte> PskKey { get; set; }

	/// <summary>
	/// (D)TLS 1.3: authenticates with the external PSK alone (psk_ke), without ECDHE and so without forward secrecy.
	/// Such a client keeps no tickets.
	/// </summary>
	public bool UsePskWithoutForwardSecrecy { get; set; }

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
	/// The ALPN protocols of the ClientHelloOuter when the client offers ECH; null offers <see cref="TlsOptionsBase.ApplicationProtocols" />, and the ClientHelloInner always keeps ApplicationProtocols.
	/// Rules for names as for ApplicationProtocols.
	/// </summary>
	/// <remarks>Observers see the outer list (RFC 9849, Section 10.5); a server that rejects ECH selects from it.</remarks>
	//= 9849-10.5-5
	public List<SslApplicationProtocol>? EncryptedClientHelloOuterApplicationProtocols { get; set; }

	/// <summary>
	/// The longest ALPN list among the application's profiles, to whose size the ClientHelloInner pads its ALPN extension (RFC 9849, Section 6.1.3); null or empty pads none.
	/// Rules for names as for <see cref="TlsOptionsBase.ApplicationProtocols" />.
	/// </summary>
	//= 9849-6.1.3-1
	public List<SslApplicationProtocol>? EncryptedClientHelloLongestApplicationProtocols { get; set; }

	/// <summary>Asks the server for max_fragment_length (RFC 6066, Section 4): 512, 1024, 2048 or 4096 bytes per record; null asks for none.</summary>
	/// <remarks>
	/// RFC 8449 deprecates it; set it only for a constrained client (RFC 7925, Section 15) whose servers lack record_size_limit.
	/// A server that receives both answers record_size_limit alone (RFC 8449, Section 5).
	/// </remarks>
	//= 6066-4-1 7925-15-1 8449-5-4
	public int? MaxFragmentLength { get; set; }
}
