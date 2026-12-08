using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.Engine;

/// <summary>The validated, immutable copy of context options shared by sessions through reference counting.</summary>
internal sealed class ContextSettings
{
	/// <summary>The shortest PSK in bytes that TLS 1.3 uses: RFC 9257, Section 6 requires at least 128 bits.</summary>
	//= 8442-5-1 9257-6-2
	public const int MinPskKeyLength = 16;

	/// <summary>RFC 8442, Section 5: an AES-256 PSK suite needs at least 192-bit security, so at least 24 bytes.</summary>
	//= 8442-5-1
	public const int MinAes256PskKeyLength = 24;

	/// <summary>The most TLS 1.3 tickets a server sends after one handshake; more would only fill the client's cache.</summary>
	public const int MaxTicketsPerHandshake = 16;

	private int _references = 1;

	private readonly Lock _echSync = new();

	/// <summary>The ECH keys pinned for the current cookie key period (<see cref="EchKeysForFirstHello()" />).</summary>
	private (uint Period, EchKeySnapshot Keys)? _echPeriodKeys;

	public required bool IsServer { get; init; }

	public required Versions EnabledProtocols { get; init; }

	public required CipherSuiteInfo[] CipherSuites { get; init; }

	/// <summary>Key exchange groups in preference order.</summary>
	public required TlsKeyExchangeGroup[] KeyExchangeGroups { get; init; }

	/// <summary>Client: the groups of the first 1.3 ClientHello's key shares, unless a group remembered for the server replaces them.</summary>
	public TlsKeyExchangeGroup[] InitialKeyShareGroups { get; init; } = [];

	public string? TargetHost { get; init; }

	/// <summary>Client: the signature_algorithms code points of every ClientHello; null for the defaults that fit the offered versions.</summary>
	public ushort[]? SignatureAlgorithms { get; init; }

	/// <summary>Client: the signature_algorithms_cert code points; empty sends no such extension.</summary>
	public ushort[] CertificateSignatureAlgorithms { get; init; } = SignatureSchemes.CertificateCodes;

	/// <summary>Whether an RFC 8998 suite is enabled, which adds curveSM2 and sm2sig_sm3 to the defaults (RFC 8998, Section 3.3.1.1).</summary>
	public bool OffersShangMi { get; init; }

	/// <summary>Whether an RFC 8998 suite leads the 1.3 suites, which puts curveSM2 and sm2sig_sm3 first in the defaults.</summary>
	public bool PrefersShangMi { get; init; }

	/// <summary>Local certificates in preference order; a handshake takes the first the peer accepts.</summary>
	public LocalIdentity[] Identities { get; init; } = [];

	/// <summary>Local raw public keys (RFC 7250) in preference order.</summary>
	public LocalRawPublicKey[] RawPublicKeys { get; init; } = [];

	/// <summary>The certificate types accepted from the peer, in preference order for a client.</summary>
	public TlsCertificateType[] PeerCertificateTypes { get; init; } = [TlsCertificateType.X509];

	/// <summary>Set whenever <see cref="PeerCertificateTypes" /> lists RawPublicKey.</summary>
	public TlsRawPublicKeyValidationCallback? RawPublicKeyValidationCallback { get; init; }

	//= 9325-7.5-1 9846-4.5.1.3-3
	public required ICertificateValidator CertificateValidator { get; init; }

	/// <summary>
	/// Client: whether ClientHellos may ask for a stapled OCSP response (RFC 6066, Section 8), as the validator checks one and X.509 server certificates are accepted.
	/// A TLS or DTLS 1.2-only PSK offer omits the request because its suites use no certificate.
	/// </summary>
	public bool RequestsStapledOcspResponse { get; init; }

	/// <summary>Client: checks the signed certificate timestamps of the server's certificate (RFC 6962); null when the client checks none.</summary>
	public TlsSignedCertificateTimestampValidationCallback? SignedCertificateTimestampValidationCallback { get; init; }

	/// <summary>
	/// Client: whether ClientHellos may ask for signed certificate timestamps (RFC 6962, Section 3.3.1), as the callback checks them and X.509 server certificates are accepted.
	/// A TLS or DTLS 1.2-only PSK offer omits the request because its suites use no certificate.
	/// </summary>
	public bool RequestsSignedCertificateTimestamps { get; init; }

	public bool ClientCertificateRequired { get; init; }

	/// <summary>Whether certificate handshakes send a CertificateRequest; true also when the certificate is required.</summary>
	public bool ClientCertificateRequested { get; init; }

	/// <summary>Server: the DER names listed in certificate_authorities; empty lists none.</summary>
	public byte[][] ClientCertificateIssuers { get; init; } = [];

	/// <summary>1.3 client authentication with the legacy RSASSA-PKCS1-v1_5 code points (RFC 9963).</summary>
	public bool AllowLegacyRsaPkcs1ClientSignatures { get; init; }

	/// <summary>Client: full 1.2 handshakes with a server that lacks extended_master_secret (RFC 7627, Section 5.2).</summary>
	public bool AllowLegacyMainSecret { get; init; }

	public bool CookieRequired { get; init; }

	public bool IsStream { get; init; }

	public SslApplicationProtocol[] ApplicationProtocols { get; init; } = [];

	public DtlsSrtpProfile[] SrtpProfiles { get; init; } = [];

	/// <summary>Fails a handshake that negotiates none of <see cref="SrtpProfiles" /> (RFC 5764, Section 4.1.1).</summary>
	public bool SrtpRequired { get; init; }

	/// <summary>Algorithms for compressing the local Certificate (RFC 8879), in preference order; empty turns compression off.</summary>
	public TlsCertificateCompressionAlgorithm[] CertificateCompressionAlgorithms { get; init; } = [];

	/// <summary>Algorithms offered in compress_certificate for the peer's Certificate; empty accepts none.</summary>
	public TlsCertificateCompressionAlgorithm[] CertificateDecompressionAlgorithms { get; init; } = [];

	public CertificateCompression.Cache CompressedCertificates { get; } = new();

	public byte[] PskIdentity { get; init; } = [];

	public byte[]? PskKey { get; init; }

	public TlsPskKeyResolver? PskResolver { get; init; }

	/// <summary>Accepts PSKs shorter than <see cref="MinPskKeyLength" />, in (D)TLS 1.2 only (RFC 4279, Section 5.3).</summary>
	public bool AllowShortPskKey { get; init; }

	/// <summary>TLS 1.3 uses external PSKs only as RFC 9258 imports them; TLS 1.2 uses them directly.</summary>
	public bool UsesPskImporter { get; init; }

	/// <summary>The context of imported identities (RFC 9258, Section 5.1).</summary>
	public byte[] PskImporterContext { get; init; } = [];

	/// <summary>The client's external PSK imported for each eligible 1.3 suite hash in suite order, or an empty array without the importer.</summary>
	public ImportedPsk[] ImportedPsks { get; init; } = [];

	public DtlsServerConfigurationSelector? ConfigurationSelector { get; init; }

	/// <summary>Server: whether a per-server-name selector is set, for DTLS here or for TLS in its own configuration.</summary>
	public bool HasConfigurationSelector { get; init; }

	/// <summary>Server: continues when the certificate does not name the client's server name (RFC 9325, Section 3.7).</summary>
	public bool AllowUnrecognizedServerName { get; init; }

	/// <summary>1.3 psk_ke: the client offers only it; the server accepts it only from clients that offer nothing else.</summary>
	public bool PskWithoutForwardSecrecy { get; init; }

	/// <summary>Client: GREASE in the ClientHello (RFC 8701, Section 3.1).
	/// Server: GREASE in CertificateRequest and NewSessionTicket (Section 4.1).</summary>
	public bool UseGrease { get; init; }

	/// <summary>Client: the ClientHello layout; null for the library's order without padding.</summary>
	public ClientHelloLayout? ClientHelloLayout { get; init; }

	/// <summary>Tests: the layout for contexts whose options set none, set to permute every ClientHello.</summary>
	internal static TlsClientHelloLayout? FallbackClientHelloLayout { get; set; }

	/// <summary>Client: the ECHConfig that 1.3 ClientHellos encrypt to (RFC 9849, Section 6.1); null offers no ECH.</summary>
	public EchConfig? EchConfig { get; init; }

	public EchCipherSuite EchCipherSuite { get; init; }

	/// <summary>Client: sends GREASE ECH in 1.3 ClientHellos without <see cref="EchConfig" /> (RFC 9849, Section 6.2.1).</summary>
	//= 9849-6.1-2
	public bool EchGrease { get; init; }

	/// <summary>Pads the flights with sensitive-length fields that follow Encrypted Client Hello (RFC 9849, Section 6.1.3).</summary>
	public bool EchPadding { get; init; }

	/// <summary>Server: the minimum datagram count of its padded certificate flight; null pads each datagram only.</summary>
	public int? EchPaddedDatagrams { get; init; }

	/// <summary>TLS server: the minimum wire length of its padded certificate flight; null pads to the steps only.</summary>
	public int? EchPaddedFlightLength { get; init; }

	/// <summary>Four records of the largest size.</summary>
	public const int MaxEchPaddedFlightLength = 65536;

	/// <summary>
	/// One transmission sends at most <see cref="EngineCore.MaxRecordsPerTransmission" /> records (RFC 9147, Section 5.8.3), and the ServerHello takes one, so a flight of this many datagrams still goes out at once.
	/// </summary>
	public const int MaxEchPaddedDatagrams = EngineCore.MaxRecordsPerTransmission - 2;

	/// <summary>Client: the ALPN protocols of the ClientHelloOuter; null offers <see cref="ApplicationProtocols" /> there too (RFC 9849, Section 10.5).</summary>
	public SslApplicationProtocol[]? EchOuterApplicationProtocols { get; init; }

	/// <summary>Client: the ALPN extension size a ClientHelloInner pads to (RFC 9849, Section 6.1.3); 0 pads none.</summary>
	public int EchApplicationProtocolsPaddedSize { get; init; }

	/// <summary>
	/// Server: the ECH keys of a client-facing server in shared mode (RFC 9849, Section 7.1); null for a server that is only a backend (Section 7.2).
	/// </summary>
	public TlsEncryptedClientHelloKeyRing? EchKeys { get; init; }

	/// <summary>Server: whether the context is client-facing for ECH, even while its ring is empty.</summary>
	public bool IsEchClientFacing => EchKeys is not null;

	/// <summary>Server: a split-mode backend, which refuses the outer encrypted_client_hello (RFC 9849, Section 7).</summary>
	public bool EchBackend { get; init; }

	public byte[] PskIdentityHint { get; init; } = [];

	public CookieProtector? Cookies { get; init; }

	/// <summary>Server: seals session tickets; null when resumption is disabled or no tickets are issued.</summary>
	public TicketProtector? Tickets { get; init; }

	/// <summary>Server: whether this context resumes sessions and issues tickets and session IDs.</summary>
	/// <remarks>A context selected by server name decides this for its name; the session's original context still holds the keys and the cache.</remarks>
	public bool AllowsResumption { get; init; }

	/// <summary>Server: the 1.3 tickets sent after each certificate or resumed handshake.</summary>
	public int TicketsPerHandshake { get; init; }

	/// <summary>Server: the in-memory 1.2 session ID cache; null when resumption is disabled, the cache size is 0 or a store is used.</summary>
	public SessionCache? Sessions { get; init; }

	/// <summary>Server: the external store for 1.2 sessions, in place of <see cref="Sessions" />.</summary>
	public ITlsSessionStore? SessionStore { get; init; }

	/// <summary>Server: how long each call of <see cref="SessionStore" /> may take.</summary>
	public TimeSpan SessionStoreTimeout { get; init; }

	/// <summary>Server: seals the records of <see cref="SessionStore" /> with the ticket keys; null without a store.</summary>
	public TicketProtector? StoredSessions { get; init; }

	/// <summary>Server: the prefix of the <see cref="SessionStore" /> keys.</summary>
	public byte[] ResumptionScope { get; init; } = [];

	/// <summary>
	/// Server: what each session records of the configuration that authenticated it: the SHA-256 of the <see cref="ResumptionScope" />, or random bytes of this configuration when it names none.
	/// The session resumes only under a configuration with the same identity.
	/// </summary>
	/// <remarks>
	/// A routing context seals and keeps the sessions of every configuration it selects.
	/// The sealing keys alone would then let a client certificate that one configuration accepted resume under another, which never validated it.
	/// </remarks>
	public byte[] ResumptionIdentity { get; init; } = [];

	/// <summary>Client: tickets received from servers; null when resumption is disabled.</summary>
	public ResumptionCache? ClientTickets { get; init; }

	/// <summary>Client: the 1.3 group remembered per server (RFC 9846, Section 4.3.7); null when disabled.</summary>
	public ServerGroupCache? ServerGroups { get; init; }

	/// <summary>Offers or accepts the return routability check (RFC 9853).</summary>
	public bool ReturnRoutabilityCheck { get; init; }

	/// <summary>The record_size_limit to advertise (RFC 8449), capped by the protocol maximum; null for that maximum.</summary>
	public int? RecordSizeLimit { get; init; }

	/// <summary>Client: the max_fragment_length to ask for in bytes (RFC 6066, Section 4), or null.</summary>
	public int? MaxFragmentLength { get; init; }

	/// <summary>Server: a PSK resolver is set.
	/// Client: an external PSK is configured, possibly only in imported form.</summary>
	public bool HasPsk => IsServer ? PskResolver is not null : PskKey is not null || ImportedPsks.Length is not 0;

	/// <summary>
	/// Client: the external PSK that 1.3 may offer directly.
	/// A key shorter than <see cref="MinPskKeyLength" /> is excluded (RFC 9257, Section 6), and so is every key under the importer, which offers <see cref="ImportedPsks" /> instead.
	/// </summary>
	//= 9257-6-2
	public byte[]? PskKey13 => !UsesPskImporter && PskKey is { Length: >= MinPskKeyLength } key ? key : null;

	public bool HasCertificate => Identities.Length is not 0;

	public bool HasRawPublicKey => RawPublicKeys.Length is not 0;

	/// <summary>Server: a context without its own credentials waits at NeedsConfiguration for a context selected by server name.</summary>
	public bool RoutesByServerName => !HasCertificate && !HasRawPublicKey;

	/// <summary>Whether the peer may use a raw public key; only then is its certificate type negotiated.</summary>
	public bool AcceptsPeerRawPublicKey => Array.IndexOf(PeerCertificateTypes, TlsCertificateType.RawPublicKey) >= 0;

	public bool AcceptsPeerCertificate => Array.IndexOf(PeerCertificateTypes, TlsCertificateType.X509) >= 0;

	//= 5077-3.2-2 8442-5-1 8449-4-9 8449-5-4 9257-6-9 9325-3.4-7 9846-2.2-1 9846-2.2-2 9846-4.2.2-14 9846-4.3.7-4 9846-4.3.11-3
	/// <param name="options">DTLS options add datagram-only settings; any other options make TLS settings.</param>
	/// <param name="secretMade">Tests: sees each secret the settings make, to check that it is erased.</param>
	public static ContextSettings ForClient(TlsClientOptionsBase options, Action<byte[]>? secretMade = null)
	{
		ArgumentNullException.ThrowIfNull(options);
		DtlsClientOptions? datagram = options as DtlsClientOptions;
		bool stream = datagram is null;
		Versions protocols = ValidateProtocols(options.Protocols, stream);
		bool psk = !options.PskKey.IsEmpty || !options.PskIdentity.IsEmpty;
		int pskLength = options.PskKey.Length;
		if (psk)
		{
			ValidatePsk(options.PskIdentity, nameof(TlsClientOptionsBase.PskIdentity));
			ValidatePsk(options.PskKey, nameof(TlsClientOptionsBase.PskKey));
			ValidatePskKeyLength(pskLength, options.AllowShortPskKey, nameof(TlsClientOptionsBase.PskKey));
		}

		if (options.UsePskWithoutForwardSecrecy && !psk)
		{
			throw new ArgumentException("UsePskWithoutForwardSecrecy needs PskIdentity and PskKey.", nameof(TlsClientOptionsBase.UsePskWithoutForwardSecrecy));
		}

		ValidatePskImporter(options.UsePskImporter, options.PskImporterContext, nameof(TlsClientOptionsBase.PskImporterContext));
		if (options.UsePskImporter && !psk)
		{
			throw new ArgumentException("UsePskImporter needs PskIdentity and PskKey.", nameof(TlsClientOptionsBase.UsePskImporter));
		}

		// RFC 9258, Section 5.1: the importer SHOULD reject an ImportedIdentity that a PskIdentity cannot carry.
		if (options.UsePskImporter && PskImporter.GetIdentityLength(options.PskIdentity.Length, options.PskImporterContext.Length) > ushort.MaxValue)
		{
			throw new ArgumentException("PskIdentity and PskImporterContext together make an imported identity longer than 65535 bytes (RFC 9258, Section 5.1).", nameof(TlsClientOptionsBase.PskImporterContext));
		}

		// psk_ke is 1.3 only, and 1.3 never uses a key shorter than 128 bits (RFC 9257, Section 6).
		bool shortKey = psk && pskLength < MinPskKeyLength;
		if (options.UsePskWithoutForwardSecrecy && shortKey)
		{
			throw new ArgumentException($"UsePskWithoutForwardSecrecy needs a PskKey of at least {MinPskKeyLength} bytes, as {ProtocolName(options)} 1.3 uses no shorter one (RFC 9257, Section 6).", nameof(TlsClientOptionsBase.UsePskWithoutForwardSecrecy));
		}

		// The importer serves 1.3 alone (RFC 9258, Section 5.1).
		if (options.UsePskImporter && shortKey)
		{
			throw new ArgumentException($"UsePskImporter needs a PskKey of at least {MinPskKeyLength} bytes, as it imports the key for {ProtocolName(options)} 1.3, which uses no shorter one (RFC 9257, Section 6).", nameof(TlsClientOptionsBase.UsePskImporter));
		}

		CipherSuiteInfo[] suites = SelectSuites(options.CipherSuites, protocols, client: true, stream);
		protocols = SupportedBy(protocols, suites);
		bool shangMi = Array.Exists(suites, static suite => suite.IsShangMi);
		bool prefersShangMi = PrefersShangMiSuites(suites);
		// RFC 8998, Section 3.3.1.1: these suites need a curveSM2 key share, and psk_ke sends none.
		//= 8998-3.3.1.1-4
		if (shangMi && options.UsePskWithoutForwardSecrecy)
		{
			throw new ArgumentException("UsePskWithoutForwardSecrecy sends no key share, and TLS_SM4_GCM_SM3 and TLS_SM4_CCM_SM3 need one for curveSM2 (RFC 8998, Section 3.3.1.1).", nameof(TlsClientOptionsBase.CipherSuites));
		}

		TlsKeyExchangeGroup[] groups = SelectGroups(options.KeyExchangeGroups, protocols, suites, stream);
		TlsKeyExchangeGroup[] initialKeyShareGroups = SelectInitialKeyShareGroups(options.InitialKeyShareGroups, groups, options.UsePskWithoutForwardSecrecy, stream, shangMi);
		(EchConfig? echConfig, EchCipherSuite echSuite) = SelectEchConfig(options, protocols);
		if (!suites.Any(suite => suite.KeyExchange is KeyExchangeKind.Tls13 || suite.UsesPsk == psk))
		{
			throw new ArgumentException("No enabled cipher suite fits the client's credentials.", nameof(TlsClientOptionsBase.CipherSuites));
		}

		// Only 1.2 PSK suites take a short key (RFC 4279, Section 5.3); without one the key is never offered.
		if (shortKey && !suites.Any(static suite => suite.UsesPsk))
		{
			throw new ArgumentException($"A PskKey shorter than {MinPskKeyLength} bytes needs a {ProtocolName(options)} 1.2 PSK cipher suite, as {ProtocolName(options)} 1.3 uses no shorter one (RFC 9257, Section 6).", nameof(TlsClientOptionsBase.CipherSuites));
		}

		// A key under 192 bits cannot use the AES-256 PSK suites (RFC 8442, Section 5); with no other suite it is never offered.
		if (psk && pskLength < MinAes256PskKeyLength && !suites.Any(suite => (suite.KeyExchange is KeyExchangeKind.Tls13 && !shortKey) || (suite.UsesPsk && PskKeyFits(suite, pskLength))))
		{
			throw new ArgumentException($"A PskKey shorter than {MinAes256PskKeyLength} bytes cannot use the AES-256 PSK cipher suites (RFC 8442, Section 5), and no other suite is enabled for it.", nameof(TlsClientOptionsBase.CipherSuites));
		}

		// RFC 9846, Section 4.3.11: an external PSK hashes with SHA-256, so 1.3 needs a SHA-256 suite.
		// This does not apply to a short key, which 1.3 never offers, or to the importer, which imports the key per suite hash.
		if (psk && !shortKey && !options.UsePskImporter && suites.Any(static suite => suite.Protocol is Versions.V13) && !suites.Any(static suite => suite is { Protocol: Versions.V13, Hash: HashKind.Sha256 }))
		{
			throw new ArgumentException($"An external PSK needs a SHA-256 cipher suite for {ProtocolName(options)} 1.3.", nameof(TlsClientOptionsBase.CipherSuites));
		}

		// RFC 9258, Section 10 registers target KDFs for SHA-256 and SHA-384 only, so the SM3 suites of RFC 8998 get no imported PSK.
		if (psk && options.UsePskImporter && suites.Any(static suite => suite.Protocol is Versions.V13) && !suites.Any(static suite => suite.Protocol is Versions.V13 && PskImporter.HasTargetKdf(suite.Hash)))
		{
			throw new ArgumentException($"An imported PSK needs a SHA-256 or SHA-384 cipher suite for {ProtocolName(options)} 1.3: RFC 9258 has no KDF identifier for SM3.", nameof(TlsClientOptionsBase.CipherSuites));
		}

		TlsCertificateType[] peerCertificateTypes = ValidateCertificateTypes(options.ServerCertificateTypes, options.RawPublicKeyValidationCallback, nameof(TlsClientOptionsBase.ServerCertificateTypes));
		LocalIdentity[] identities = LoadIdentities(options.ClientCertificateContexts, nameof(TlsClientOptionsBase.ClientCertificateContexts), stream);
		ClientHelloLayout? layout = ClientHelloLayout.Create(options.ClientHelloLayout ?? FallbackClientHelloLayout, options.UseGrease, ClientHelloLayout.MaxPaddedLength(stream, protocols));
		// Matches GreaseOf in the handshake, so the ALPN size check counts the GREASE identifier placed ahead of the list.
		bool greasesProtocols = options.UseGrease && (layout?.GreaseFields ?? TlsGreaseFields.All).HasFlag(TlsGreaseFields.ApplicationProtocols);
		// Until the settings own the PSK copy and its imported keys, a failure erases them here: no settings exist yet whose Release would.
		byte[]? pskKey = null;
		ImportedPsk[] importedPsks = [];
		try
		{
			if (psk)
			{
				pskKey = GC.AllocateArray<byte>(pskLength, pinned: true);
				options.PskKey.Span.CopyTo(pskKey);
				secretMade?.Invoke(pskKey);
			}

			if (options.UsePskImporter && pskKey is not null)
			{
				importedPsks = ImportPsk(options.PskIdentity.Span, options.PskImporterContext.Span, pskKey, suites, stream);
				foreach (ImportedPsk imported in importedPsks)
				{
					secretMade?.Invoke(imported.Key);
				}

				if (!suites.Any(static suite => suite.UsesPsk))
				{
					// RFC 9257, Section 6: delete the main PSK once the imported keys exist.
					// Only 1.2 PSK suites still use it (RFC 9258, Section 7).
					CryptographicOperations.ZeroMemory(pskKey);
					pskKey = null;
				}
			}

			LocalRawPublicKey[] rawPublicKeys = LoadRawPublicKeys(options.ClientRawPublicKeys, nameof(TlsClientOptionsBase.ClientRawPublicKeys), stream);
			ICertificateValidator validator = options.CertificateValidator ?? CertificateValidation.DefaultValidator;
			// RFC 6066, Section 8: a stapled response is of an X.509 server certificate and serves a validator that checks it.
			// The validator gives the same answer for its whole life, so it is asked once.
			//= 6066-8-1
			bool acceptsCertificate = Array.IndexOf(peerCertificateTypes, TlsCertificateType.X509) >= 0;
			bool requestsStapledOcspResponse = validator.UsesStapledOcspResponse && acceptsCertificate;
			return new ContextSettings
			{
				IsServer = false,
				IsStream = stream,
				EnabledProtocols = protocols,
				CipherSuites = suites,
				KeyExchangeGroups = groups,
				InitialKeyShareGroups = initialKeyShareGroups,
				OffersShangMi = shangMi,
				PrefersShangMi = prefersShangMi,
				TargetHost = options.TargetHost is { } host ? NormalizeHostName(host, nameof(TlsClientOptionsBase.TargetHost)) : null,
				SignatureAlgorithms = ValidateSignatureAlgorithms(options.SignatureAlgorithms, protocols, stream, shangMi),
				CertificateSignatureAlgorithms = ValidateCertificateSignatureAlgorithms(options.CertificateSignatureAlgorithms, stream, shangMi, prefersShangMi),
				Identities = identities,
				RawPublicKeys = rawPublicKeys,
				PeerCertificateTypes = peerCertificateTypes,
				RawPublicKeyValidationCallback = options.RawPublicKeyValidationCallback,
				CertificateValidator = validator,
				RequestsStapledOcspResponse = requestsStapledOcspResponse,
				SignedCertificateTimestampValidationCallback = options.SignedCertificateTimestampValidationCallback,
				// RFC 6962, Section 3.3.1: a client that checks timestamps asks for them, which only an X.509 certificate has.
				RequestsSignedCertificateTimestamps = options.SignedCertificateTimestampValidationCallback is not null && acceptsCertificate,
				ApplicationProtocols = ValidateOfferedApplicationProtocols(options.ApplicationProtocols, greasesProtocols, nameof(TlsClientOptionsBase.ApplicationProtocols)),
				SrtpProfiles = ValidateSrtpProfiles(datagram?.SrtpProfiles, datagram is { SrtpRequired: true }),
				SrtpRequired = datagram is { SrtpRequired: true },
				CertificateCompressionAlgorithms = CertificateCompression.Validate(options.CertificateCompressionAlgorithms, nameof(options.CertificateCompressionAlgorithms)),
				CertificateDecompressionAlgorithms = CertificateCompression.Validate(options.CertificateDecompressionAlgorithms, nameof(options.CertificateDecompressionAlgorithms)),
				PskIdentity = options.PskIdentity.ToArray(),
				PskKey = pskKey,
				UsesPskImporter = options.UsePskImporter,
				PskImporterContext = options.PskImporterContext.ToArray(),
				ImportedPsks = importedPsks,
				PskWithoutForwardSecrecy = options.UsePskWithoutForwardSecrecy,
				AllowLegacyRsaPkcs1ClientSignatures = options.AllowLegacyRsaPkcs1ClientSignatures,
				AllowLegacyMainSecret = options.AllowLegacyMainSecret,
				UseGrease = options.UseGrease,
				ClientHelloLayout = layout,
				EchConfig = echConfig,
				EchCipherSuite = echSuite,
				EchGrease = options.UseEncryptedClientHelloGrease && protocols.HasFlag(Versions.V13),
				EchPadding = options.UseEncryptedClientHelloPadding,
				EchOuterApplicationProtocols = options.EncryptedClientHelloOuterApplicationProtocols is { } outer ? ValidateOfferedApplicationProtocols(outer, greasesProtocols, nameof(TlsClientOptionsBase.EncryptedClientHelloOuterApplicationProtocols)) : null,
				EchApplicationProtocolsPaddedSize = ValidateOfferedApplicationProtocols(options.EncryptedClientHelloLongestApplicationProtocols, greasesProtocols, nameof(TlsClientOptionsBase.EncryptedClientHelloLongestApplicationProtocols)) is { Length: not 0 } longest
					? Extension.HeaderSize + ExtensionCodec.WriteApplicationProtocols(longest).Length
					: 0,
				// Tickets resume with psk_dhe_ke only (RFC 9325, Section 3.4), which a client using psk_ke does not offer.
				ClientTickets = options.AllowResumption && !options.UsePskWithoutForwardSecrecy ? new ResumptionCache() : null,
				// Nothing to learn otherwise: psk_ke and 1.2 send no key share, and fixed InitialKeyShareGroups never change.
				ServerGroups = options.RememberKeyExchangeGroups && options.InitialKeyShareGroups is null && !options.UsePskWithoutForwardSecrecy && protocols.HasFlag(Versions.V13) ? new ServerGroupCache() : null,
				ReturnRoutabilityCheck = datagram is { AllowReturnRoutabilityCheck: true },
				RecordSizeLimit = RecordSizeExtensions.ValidateRecordSizeLimit(options.RecordSizeLimit, nameof(TlsClientOptionsBase.RecordSizeLimit))
					?? RecordSizeExtensions.ValidateMaxFragmentLength(options.MaxFragmentLength, nameof(TlsClientOptionsBase.MaxFragmentLength)),
				MaxFragmentLength = RecordSizeExtensions.ValidateMaxFragmentLength(options.MaxFragmentLength, nameof(TlsClientOptionsBase.MaxFragmentLength))
			};
		}
		catch
		{
			if (pskKey is not null)
			{
				CryptographicOperations.ZeroMemory(pskKey);
			}

			ClearImportedPsks(importedPsks);
			throw;
		}
	}

	//= 8449-4-9 9325-3.4-3 9846-4.3.4-3 9846-4.7.1-5 9846-4.7.1-12
	/// <summary>Tests: <paramref name="cookieTime" /> is the clock of the cookie keys.</summary>
	public static ContextSettings ForServer(TlsServerOptionsBase options, TimeProvider? cookieTime = null)
	{
		ArgumentNullException.ThrowIfNull(options);
		DtlsServerOptions? datagram = options as DtlsServerOptions;
		TlsServerOptions? stream = options as TlsServerOptions;
		Versions protocols = ValidateProtocols(options.Protocols, stream is not null);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.PskIdentityHint.Length, ushort.MaxValue, nameof(TlsServerOptionsBase.PskIdentityHint));
		ArgumentOutOfRangeException.ThrowIfLessThan(options.TicketLifetime, TimeSpan.FromSeconds(1), nameof(TlsServerOptionsBase.TicketLifetime));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.TicketLifetime, TimeSpan.FromSeconds(NewSessionTicketMessage.MaxLifetimeSeconds), nameof(TlsServerOptionsBase.TicketLifetime));
		ArgumentOutOfRangeException.ThrowIfNegative(options.TicketsPerHandshake, nameof(TlsServerOptionsBase.TicketsPerHandshake));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.TicketsPerHandshake, MaxTicketsPerHandshake, nameof(TlsServerOptionsBase.TicketsPerHandshake));
		ArgumentOutOfRangeException.ThrowIfNegative(options.SessionCacheSize, nameof(TlsServerOptionsBase.SessionCacheSize));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.ResumptionScope.Length, TicketProtector.MaxScopeLength, nameof(TlsServerOptionsBase.ResumptionScope));
		if (options.ResumptionKeys is not null && options.ResumptionScope.IsEmpty)
		{
			throw new ArgumentException("ResumptionKeys needs a ResumptionScope, which names the servers that may resume each other's sessions.", nameof(TlsServerOptionsBase.ResumptionScope));
		}

		if (options.SessionStore is not null && options.ResumptionKeys is null)
		{
			throw new ArgumentException("SessionStore needs ResumptionKeys, which seal what it keeps for the servers that share it.", nameof(TlsServerOptionsBase.SessionStore));
		}

		ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.SessionStoreTimeout, TimeSpan.Zero, nameof(TlsServerOptionsBase.SessionStoreTimeout));
		ArgumentOutOfRangeException.ThrowIfGreaterThan(options.SessionStoreTimeout, TimeSpan.FromMinutes(1), nameof(TlsServerOptionsBase.SessionStoreTimeout));
		ITlsSessionStore? store = options.AllowResumption ? options.SessionStore : null;

		ValidatePskImporter(options.UsePskImporter, options.PskImporterContext, nameof(TlsServerOptionsBase.PskImporterContext));
		if (options.UsePskImporter && options.PskKeyResolver is null)
		{
			throw new ArgumentException("UsePskImporter needs PskKeyResolver.", nameof(TlsServerOptionsBase.UsePskImporter));
		}

		CipherSuiteInfo[] suites = SelectSuites(options.CipherSuites, protocols, client: false, stream is not null);
		protocols = SupportedBy(protocols, suites);
		TlsKeyExchangeGroup[] groups = SelectGroups(options.KeyExchangeGroups, protocols, suites, stream is not null);
		TlsCertificateType[] peerCertificateTypes = ValidateCertificateTypes(options.ClientCertificateTypes, options.RawPublicKeyValidationCallback, nameof(TlsServerOptionsBase.ClientCertificateTypes));
		ValidateEchBackend(options, protocols);
		ValidateEchKeys(options, protocols);
		LocalIdentity[] identities = LoadIdentities(options.ServerCertificateContexts, nameof(TlsServerOptionsBase.ServerCertificateContexts), stream is not null);
		LocalRawPublicKey[] rawPublicKeys = LoadRawPublicKeys(options.ServerRawPublicKeys, nameof(TlsServerOptionsBase.ServerRawPublicKeys), stream is not null);
		// RFC 8998, Section 3.3.3: these suites need an SM2 certificate signed with SM2 and SM3.
		// An SM2 raw public key serves them too.
		// Without either they would only fail handshakes that another suite could serve.
		// A server without credentials leaves this to the configurations it selects by server name.
		//= 8998-3.3.3-1 8998-3.3.3-2
		if (Array.Exists(suites, static suite => suite.IsShangMi) && (identities.Length is not 0 || rawPublicKeys.Length is not 0)
			&& !Array.Exists(identities, static identity => identity.FitsShangMi) && !Array.Exists(rawPublicKeys, static key => key.Key.Type is CertificateKeyType.Sm2))
		{
			throw new ArgumentException("TLS_SM4_GCM_SM3 and TLS_SM4_CCM_SM3 need an SM2 certificate that its CA signed with SM2 and SM3 (RFC 8998, Section 3.3.3), and the server has none.", nameof(TlsServerOptionsBase.ServerCertificateContexts));
		}

		// One protector seals both tickets and store records.
		TicketProtector? sealer = options.AllowResumption && (options.TicketsPerHandshake is not 0 || store is not null) ? new TicketProtector(options.TicketLifetime, options.ResumptionKeys, options.ResumptionScope.Span) : null;
		// The cookie keys belong to the settings and are erased if a later check fails.
		CookieProtector? cookies = null;
		try
		{
			cookies = new CookieProtector(cookieTime);
			ContextSettings settings = new()
			{
				IsServer = true,
				IsStream = stream is not null,
				EnabledProtocols = protocols,
				CipherSuites = suites,
				KeyExchangeGroups = groups,
				OffersShangMi = Array.Exists(suites, static suite => suite.IsShangMi),
				PrefersShangMi = PrefersShangMiSuites(suites),
				Identities = identities,
				RawPublicKeys = rawPublicKeys,
				PeerCertificateTypes = peerCertificateTypes,
				RawPublicKeyValidationCallback = options.RawPublicKeyValidationCallback,
				CertificateValidator = options.CertificateValidator ?? CertificateValidation.DefaultValidator,
				ClientCertificateRequired = options.ClientCertificateRequired,
				ClientCertificateRequested = options.ClientCertificateRequested || options.ClientCertificateRequired,
				ClientCertificateIssuers = ValidateCertificateAuthorities(options.ClientCertificateIssuers),
				AllowLegacyRsaPkcs1ClientSignatures = options.AllowLegacyRsaPkcs1ClientSignatures,
				// A stream has proven the client's address; a HelloRetryRequest for a missing key share still carries a cookie.
				CookieRequired = datagram is { CookieRequired: true },
				ApplicationProtocols = ValidateApplicationProtocols(options.ApplicationProtocols),
				SrtpProfiles = ValidateSrtpProfiles(datagram?.SrtpProfiles, datagram is { SrtpRequired: true }),
				SrtpRequired = datagram is { SrtpRequired: true },
				CertificateCompressionAlgorithms = CertificateCompression.Validate(options.CertificateCompressionAlgorithms, nameof(options.CertificateCompressionAlgorithms)),
				CertificateDecompressionAlgorithms = CertificateCompression.Validate(options.CertificateDecompressionAlgorithms, nameof(options.CertificateDecompressionAlgorithms)),
				PskResolver = options.PskKeyResolver,
				AllowShortPskKey = options.AllowShortPskKey,
				UsesPskImporter = options.UsePskImporter,
				PskImporterContext = options.PskImporterContext.ToArray(),
				ConfigurationSelector = datagram?.ServerConfigurationSelector,
				HasConfigurationSelector = datagram?.ServerConfigurationSelector is not null || stream?.ServerConfigurationSelector is not null,
				AllowUnrecognizedServerName = options.AllowUnrecognizedServerName,
				PskWithoutForwardSecrecy = options.AllowPskWithoutForwardSecrecy,
				UseGrease = options.UseGrease,
				PskIdentityHint = options.PskIdentityHint.ToArray(),
				Cookies = cookies,
				Tickets = options.TicketsPerHandshake is not 0 ? sealer : null,
				AllowsResumption = options.AllowResumption,
				TicketsPerHandshake = options.TicketsPerHandshake,
				Sessions = options.AllowResumption && store is null && options.SessionCacheSize is not 0 ? new SessionCache(options.SessionCacheSize, options.TicketLifetime) : null,
				SessionStore = store,
				SessionStoreTimeout = options.SessionStoreTimeout,
				StoredSessions = store is not null ? sealer : null,
				ResumptionScope = options.ResumptionScope.ToArray(),
				ResumptionIdentity = options.ResumptionScope.IsEmpty ? RandomNumberGenerator.GetBytes(SessionTicketState.ResumptionIdentityLength) : SHA256.HashData(options.ResumptionScope.Span),
				ReturnRoutabilityCheck = datagram is { AllowReturnRoutabilityCheck: true },
				RecordSizeLimit = RecordSizeExtensions.ValidateRecordSizeLimit(options.RecordSizeLimit, nameof(TlsServerOptionsBase.RecordSizeLimit)),
				EchKeys = options.EncryptedClientHelloKeys,
				EchBackend = options.IsEncryptedClientHelloBackend,
				EchPadding = options.UseEncryptedClientHelloPadding,
				EchPaddedDatagrams = ValidateEchPaddedDatagrams(datagram),
				EchPaddedFlightLength = ValidateEchPaddedFlightLength(stream?.EncryptedClientHelloPaddedFlightLength, options.UseEncryptedClientHelloPadding)
			};
			settings.CheckCertificateAuthoritiesFit13();
			return settings;
		}
		catch
		{
			cookies?.Dispose();
			sealer?.Dispose();
			throw;
		}
	}

	/// <summary>Server: a 1.3 CertificateRequest, in the handshake (empty <paramref name="context" />) or after it.</summary>
	/// <remarks>
	/// With an RFC 8998 suite it lists sm2sig_sm3 alone and no signature_algorithms_cert, so the list also covers the client's certificates (RFC 8998, Section 3.3.2; RFC 9846, Section 4.3.3).
	/// Otherwise a context that enables those suites adds sm2sig_sm3 beside the other schemes, first when it prefers them; the legacy code points stay last.
	/// </remarks>
	//= 8998-3.3.2-2 8998-3.3.2-3 8998-3.3.4-1
	public CertificateRequestMessage CertificateRequest13(byte[] context, bool shangMiSuite, Grease? grease)
	{
		ushort[] schemes;
		ushort[]? certificateSchemes;
		if (shangMiSuite)
		{
			(schemes, certificateSchemes) = (SignatureSchemes.ShangMiCodes, null);
		}
		else if (!OffersShangMi)
		{
			(schemes, certificateSchemes) = (SignatureSchemes.CertificateRequestCodes13(AllowLegacyRsaPkcs1ClientSignatures), SignatureSchemes.CertificateCodes);
		}
		else
		{
			ushort[] handshakeSchemes = SignatureSchemes.WithShangMi(SignatureSchemes.Codes13, PrefersShangMi);
			schemes = [.. handshakeSchemes, .. SignatureSchemes.CertificateRequestCodes13(AllowLegacyRsaPkcs1ClientSignatures).AsSpan(SignatureSchemes.Codes13.Length)];
			certificateSchemes = SignatureSchemes.WithShangMi(SignatureSchemes.CertificateCodes, PrefersShangMi);
		}

		return new CertificateRequestMessage
		{
			Context = context,
			SignatureSchemes = [.. schemes],
			CertificateSignatureSchemes = certificateSchemes?.ToList(),
			CertificateAuthorities = [.. ClientCertificateIssuers],
			CompressionAlgorithms = CertificateCompression.Offer(CertificateDecompressionAlgorithms),
			Grease = grease
		};
	}

	/// <summary>Server: checks that <see cref="ClientCertificateIssuers" /> fits every 1.3 CertificateRequest this configuration can send.</summary>
	/// <remarks>
	/// A 1.3 CertificateRequest's extensions share 2^16-1 bytes (RFC 9846, Section 4.4.2).
	/// The other extensions' lengths are fixed by the configuration, and RFC 8998 and other suites list different schemes, so both requests count.
	/// A 1.2 request carries the names outside any extension (<see cref="ValidateCertificateAuthorities" />).
	/// </remarks>
	//= 9846-4.3.4-3
	private void CheckCertificateAuthoritiesFit13()
	{
		if ((EnabledProtocols & Versions.V13) is 0 || ClientCertificateIssuers.Length is 0)
		{
			return;
		}

		int length = 0;
		foreach (byte[] name in ClientCertificateIssuers)
		{
			length += 2 + name.Length;
		}

		foreach (bool shangMiSuite in (ReadOnlySpan<bool>)[false, true])
		{
			if (!Array.Exists(CipherSuites, suite => suite.Protocol is Versions.V13 && suite.IsShangMi == shangMiSuite))
			{
				continue;
			}

			int room = CertificateRequest13([], shangMiSuite, UseGrease ? new Grease() : null).RoomForCertificateAuthorities13();
			if (length > room)
			{
				throw new ArgumentException($"The names take {length} bytes of certificate_authorities, more than the {room} that a 1.3 CertificateRequest of this configuration leaves them beside its other extensions, which take {ushort.MaxValue} bytes together (RFC 9846, Sections 4.3.4 and 4.4.2).", nameof(TlsServerOptionsBase.ClientCertificateIssuers));
			}
		}
	}

	/// <summary>
	/// Server: the ECH keys for a first ClientHello, pinned per cookie key period.
	/// A retransmitted ClientHello then gets the same stateless HelloRetryRequest within the period (RFC 9147, Section 5.5), and a ring update reaches new handshakes within one period.
	/// </summary>
	/// <remarks>
	/// The period is read under the lock, so a late caller from the previous period cannot re-pin that period's set after the new period started and leave two sets in one period.
	/// </remarks>
	//= 9147-5.5-5
	public EchKeySnapshot EchKeysForFirstHello()
	{
		return EchKeysForFirstHello(out _);
	}

	/// <summary>
	/// <see cref="EchKeysForFirstHello()" /> plus its period.
	/// A stateless answer makes its cookie and rejection in that period, so it matches the set it decrypted with even if the period ends meanwhile.
	/// </summary>
	/// <param name="period">Null without a ring or once it is disposed.</param>
	//= 9147-5.5-5
	public EchKeySnapshot EchKeysForFirstHello(out uint? period)
	{
		period = null;
		if (EchKeys is not { } ring)
		{
			return EchKeySnapshot.Empty;
		}

		CookieProtector cookies = Cookies ?? throw new InvalidOperationException("Only server configurations hold ECH keys.");
		lock (_echSync)
		{
			EchKeySnapshot current = ring.Snapshot;
			if (current.IsDisposed)
			{
				return current;
			}

			uint currentPeriod = cookies.CurrentPeriod;
			if (_echPeriodKeys is not { } pinned || pinned.Period != currentPeriod)
			{
				pinned = (currentPeriod, current);
				_echPeriodKeys = pinned;
			}

			period = pinned.Period;
			return pinned.Keys;
		}
	}

	/// <summary>Server: the ring's current set, whose retry configs an ECH rejection sends (RFC 9849, Section 7.1); not pinned per period.</summary>
	public EchKeySnapshot CurrentEchKeys => EchKeys?.Snapshot ?? EchKeySnapshot.Empty;

	/// <summary>Server: the ECH key a HelloRetryRequest cookie names; the ring keeps it for a while after an update drops it.</summary>
	public EchServerKey? FindEchKey(ReadOnlySpan<byte> id)
	{
		return EchKeys?.Find(id);
	}

	public void AddReference()
	{
		Interlocked.Increment(ref _references);
	}

	/// <summary>Releases a reference; the last one disposes the keys and caches and erases the secrets.</summary>
	/// <remarks>
	/// Every step runs even if an earlier one throws (the application's clock can throw while a cache stops its timer).
	/// The last release happens once, so a skipped secret would never be erased.
	/// </remarks>
	//= 9257-6-9
	public void Release()
	{
		if (Interlocked.Decrement(ref _references) is not 0)
		{
			return;
		}

		ExceptionDispatchInfo? failure = DisposingSteps.Run(() => Cookies?.Dispose(), null);
		// Tickets and store records share one protector.
		failure = DisposingSteps.Run(() => (Tickets ?? StoredSessions)?.Dispose(), failure);
		failure = DisposingSteps.Run(() => Sessions?.Dispose(), failure);
		failure = DisposingSteps.Run(() => ClientTickets?.Dispose(), failure);
		if (PskKey is { } key)
		{
			CryptographicOperations.ZeroMemory(key);
		}

		ClearImportedPsks(ImportedPsks);
		failure?.Throw();
	}

	/// <summary>
	/// Picks the first usable ECHConfig (RFC 9849, Section 6.1) and its first supported cipher suite whose KDF is as strong as the KEM, or else its first supported one (RFC 9180, Section 9.3).
	/// </summary>
	//= 9180-7.1.4-1 9180-7.1.4-2 9180-9.3-1 9849-4-1 9849-4-2 9849-4.2-4 9849-5-2 9849-6.1-1 9849-6.1-2
	private static (EchConfig? Config, EchCipherSuite Suite) SelectEchConfig(TlsClientOptionsBase options, Versions protocols)
	{
		const string name = nameof(TlsClientOptionsBase.EncryptedClientHelloConfigList);
		EchConfig? selected = null;
		if (!options.EncryptedClientHelloConfigList.IsEmpty)
		{
			List<EchConfig> configs;
			try
			{
				configs = EchConfig.ParseList(options.EncryptedClientHelloConfigList.Span, out _);
			}
			catch (AlertException exception)
			{
				throw new ArgumentException($"The ECHConfigList does not decode (RFC 9849, Section 4): {exception.Message}", name, exception);
			}

			if (!protocols.HasFlag(Versions.V13))
			{
				throw new ArgumentException($"Encrypted Client Hello needs {ProtocolName(options)} 1.3 and one of its cipher suites (RFC 9849, Section 6.1).", name);
			}

			// HPKE cannot encapsulate to a key that fails KEM validation, such as a small-order X25519 key (RFC 9180, Section 7.1.4).
			selected = configs.Find(static config => config.IsUsable && config.Kem is { } kem && kem.IsValidPublicKey(config.PublicKey));
		}

		if (selected is null && options.EncryptedClientHelloRequired)
		{
			throw new ArgumentException("EncryptedClientHelloRequired needs an EncryptedClientHelloConfigList with an ECHConfig this client can use: version 0xfe0d, a DHKEM of RFC 9180 with a valid public key, a supported cipher suite, a valid public_name and no mandatory extension.", name);
		}

		return selected is { PreferredCipherSuite: { } suite } ? (selected, suite) : (null, default);
	}

	private static int? ValidateEchPaddedDatagrams(DtlsServerOptions? options)
	{
		const string name = nameof(DtlsServerOptions.EncryptedClientHelloPaddedDatagramCount);
		if (options?.EncryptedClientHelloPaddedDatagramCount is not { } count)
		{
			return null;
		}

		if (count is < 1 or > MaxEchPaddedDatagrams)
		{
			throw new ArgumentOutOfRangeException(name, count, $"A padded flight takes 1 to {MaxEchPaddedDatagrams} datagrams, so that it goes out in one transmission.");
		}

		return options.UseEncryptedClientHelloPadding ? count : throw new ArgumentException("EncryptedClientHelloPaddedDatagramCount takes effect only with UseEncryptedClientHelloPadding.", name);
	}

	private static int? ValidateEchPaddedFlightLength(int? length, bool padding)
	{
		const string name = nameof(TlsServerOptions.EncryptedClientHelloPaddedFlightLength);
		if (length is not { } value)
		{
			return null;
		}

		if (value is < 1 or > MaxEchPaddedFlightLength)
		{
			throw new ArgumentOutOfRangeException(name, value, $"A padded flight takes 1 to {MaxEchPaddedFlightLength} bytes.");
		}

		return padding ? value : throw new ArgumentException("EncryptedClientHelloPaddedFlightLength takes effect only with UseEncryptedClientHelloPadding.", name);
	}

	/// <summary>A client-facing ECH server needs (D)TLS 1.3 (RFC 9849, Section 7); the ring already validated each key.</summary>
	private static void ValidateEchKeys(TlsServerOptionsBase options, Versions protocols)
	{
		if (options.EncryptedClientHelloKeys is not null && !protocols.HasFlag(Versions.V13))
		{
			throw new ArgumentException($"Encrypted Client Hello needs {ProtocolName(options)} 1.3 and one of its cipher suites (RFC 9849, Section 7).", nameof(TlsServerOptionsBase.EncryptedClientHelloKeys));
		}
	}

	/// <summary>A split-mode backend needs (D)TLS 1.3 and holds no ECH keys, which would make it client-facing.</summary>
	//= 9849-7-3
	private static void ValidateEchBackend(TlsServerOptionsBase options, Versions protocols)
	{
		const string name = nameof(TlsServerOptionsBase.IsEncryptedClientHelloBackend);
		if (!options.IsEncryptedClientHelloBackend)
		{
			return;
		}

		if (options.EncryptedClientHelloKeys is not null)
		{
			throw new ArgumentException("A server with EncryptedClientHelloKeys is the client-facing server of Encrypted Client Hello, not a backend of split mode (RFC 9849, Section 3.1).", name);
		}

		if (!protocols.HasFlag(Versions.V13))
		{
			throw new ArgumentException($"Encrypted Client Hello needs {ProtocolName(options)} 1.3 and one of its cipher suites (RFC 9849, Section 7.2).", name);
		}
	}

	/// <summary>The protocol name for exception messages, matching how the application names the versions.</summary>
	private static string ProtocolName(object options)
	{
		return options is DtlsClientOptions or DtlsServerOptions ? "DTLS" : "TLS";
	}

	//= 5246-7.4.1.4.1-5 5246-E.1-6 8996-5-1
	private static Versions ValidateProtocols(Versions protocols, bool stream)
	{
		bool unknown = (protocols & ~(Versions.V12 | Versions.V13)) is not Versions.None;
		if (stream && unknown)
		{
			throw new ArgumentException("Only TLS 1.2 and TLS 1.3 can be enabled.", nameof(TlsClientOptions.EnabledProtocols));
		}

		if (protocols is Versions.None || unknown)
		{
			throw stream
				? new ArgumentOutOfRangeException(nameof(TlsClientOptions.EnabledProtocols), (TlsProtocols)protocols, "Enable TLS 1.2, TLS 1.3 or both.")
				: new ArgumentOutOfRangeException(nameof(DtlsClientOptions.EnabledProtocols), (DtlsProtocols)protocols, "Enable DTLS 1.2, DTLS 1.3 or both.");
		}

		return protocols;
	}

	/// <summary>The enabled versions that some enabled suite can negotiate.</summary>
	/// <remarks>
	/// A version without a suite counts as unsupported (RFC 7507, Section 3).
	/// Otherwise a server would pick it and fail, refuse a fallback, and mark its ServerHello as a downgrade (RFC 9846, Section 4.2.3).
	/// </remarks>
	//= 7507-3-1
	private static Versions SupportedBy(Versions protocols, CipherSuiteInfo[] suites)
	{
		Versions negotiable = Versions.None;
		foreach (CipherSuiteInfo suite in suites)
		{
			negotiable |= suite.Protocol;
		}

		return protocols & negotiable;
	}

	//= 4279-5.3-1 4279-5.3-3 7925-4.2-3 9257-6.1.1-1
	private static void ValidatePsk(ReadOnlyMemory<byte> value, string name)
	{
		if (value.IsEmpty)
		{
			throw new ArgumentException("PskIdentity and PskKey must be set together.", name);
		}

		ArgumentOutOfRangeException.ThrowIfGreaterThan(value.Length, ushort.MaxValue, name);
	}

	/// <summary>Checks the importer context, which an ImportedIdentity of at most 2^16-1 bytes carries (RFC 9258, Section 5.1).</summary>
	//= 9257-6-8 9257-8-2
	private static void ValidatePskImporter(bool usePskImporter, ReadOnlyMemory<byte> context, string name)
	{
		if (!usePskImporter && !context.IsEmpty)
		{
			throw new ArgumentException("PskImporterContext needs UsePskImporter.", name);
		}

		ArgumentOutOfRangeException.ThrowIfGreaterThan(context.Length, ushort.MaxValue - PskImporter.GetIdentityLength(1, 0), name);
	}

	/// <summary>Imports the external PSK once per 1.3 suite hash with a registered target KDF, in suite order (RFC 9258, Sections 5.1 and 10).</summary>
	//= 9257-6-8 9846-4.3.11-3
	private static ImportedPsk[] ImportPsk(ReadOnlySpan<byte> externalIdentity, ReadOnlySpan<byte> context, byte[] key, CipherSuiteInfo[] suites, bool stream)
	{
		List<ImportedPsk> imported = [];
		try
		{
			foreach (CipherSuiteInfo suite in suites)
			{
				// RFC 9258, Section 10 has target KDFs for SHA-256 and SHA-384 only; the SM3 suites get no imported PSK.
				HashKind hash = suite.Hash;
				if (suite.Protocol is Versions.V13 && PskImporter.HasTargetKdf(hash) && !imported.Exists(psk => psk.Hash == hash))
				{
					byte[] identity = PskImporter.EncodeIdentity(externalIdentity, context, hash, stream);
					imported.Add(new ImportedPsk(identity, PskImporter.Import(key, identity, hash, stream), hash));
				}
			}
		}
		catch
		{
			ClearImportedPsks([.. imported]);
			throw;
		}

		return [.. imported];
	}

	private static void ClearImportedPsks(ImportedPsk[] psks)
	{
		foreach (ImportedPsk psk in psks)
		{
			CryptographicOperations.ZeroMemory(psk.Key);
		}
	}

	/// <summary>Whether a 1.2 PSK suite may use a key of this length; AES-256 needs at least 192 bits (RFC 8442, Section 5).</summary>
	//= 7925-4.2-3 8442-5-1
	public static bool PskKeyFits(CipherSuiteInfo suite, int length)
	{
		return !suite.UsesAes256 || length >= MinAes256PskKeyLength;
	}

	/// <summary>Checks the minimum PSK length (RFC 9257, Section 6); <paramref name="allowShort" /> lifts it for (D)TLS 1.2 (RFC 4279, Section 5.3).</summary>
	//= 4279-5.3-2 7925-4.2-3 9257-6-2
	public static void ValidatePskKeyLength(int length, bool allowShort, string name)
	{
		if (length < MinPskKeyLength && !allowShort)
		{
			throw new ArgumentException($"A PSK must be at least {MinPskKeyLength} bytes (RFC 9257, Section 6); AllowShortPskKey permits shorter ones in (D)TLS 1.2 only.", name);
		}
	}

	/// <summary>The enabled suites in preference order: <paramref name="requested" /> as given, or the defaults, with PSK-only suites moved last in their relative order.</summary>
	/// <remarks>
	/// <para>
	/// RFC 9325, Section 4.2.1: clients SHOULD propose TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 first among 1.2 suites, and servers SHOULD prefer a stronger suite, so a server keeps AES-256-GCM first (except among PSK suites, whose key it learns only after choosing).
	/// </para>
	/// <para>
	/// The SM4 suites are TLS 1.3 only (RFC 8998, Sections 3.1 and 4): they define no record number encryption for DTLS 1.3 (RFC 9147, Section 4.2.3).
	/// </para>
	/// </remarks>
	//= 5246-9-1 6347-4.1.2.2-1 7507-4-3 7507-4-4 8701-3.2-2 9257-6-3 9325-4.1-1 9325-4.1-8 9325-4.2.1-1 9325-4.2.1-2 9846-9.3-4 9846-E.5-1
	//= 9846-E.5-2 9847-D4 9847-5-1 10015-2-1 10015-2-3 10015-3-1 10015-4-1
	private static CipherSuiteInfo[] SelectSuites(List<TlsCipherSuite>? requested, Versions protocols, bool client, bool stream)
	{
		List<CipherSuiteInfo> suites = [];
		if (requested is null)
		{
			suites.AddRange(CipherSuiteInfo.All.Where(static suite => suite.IsDefault));
			if (client && suites.Find(static suite => suite.Id is TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) is { } first)
			{
				suites.Remove(first);
				suites.Insert(suites.FindIndex(static suite => suite.Protocol is Versions.V12), first);
			}
		}
		else
		{
			foreach (TlsCipherSuite id in requested)
			{
				CipherSuiteInfo suite = CipherSuiteInfo.Find((ushort)id) ?? throw new NotSupportedException($"Cipher suite {id} is not supported.");
				//= 8998-4-C1 9147-5.3-C3
				if (!stream && !suite.IsDtlsOk)
				{
					throw new NotSupportedException($"Cipher suite {suite.Name} is for TLS 1.3 alone: the IANA registry marks it not DTLS-OK, and RFC 8998 defines no record number encryption for it (RFC 9147, Section 4.2.3).");
				}

				if (!suites.Contains(suite))
				{
					suites.Add(suite);
				}
			}
		}

		suites.RemoveAll(suite => (suite.Protocol & protocols) is Versions.None);
		if (suites.Count is 0)
		{
			throw new ArgumentException("No cipher suite is enabled for the selected protocols.", nameof(TlsClientOptionsBase.CipherSuites));
		}

		// RFC 9325, Section 4.1: suites without forward secrecy go last, whatever the given order.
		return [.. suites.Where(static suite => suite.KeyExchange is not KeyExchangeKind.Psk), .. suites.Where(static suite => suite.KeyExchange is KeyExchangeKind.Psk)];
	}

	/// <summary>Post-quantum hybrids, then ECDHE alone, each led by X25519 (X25519MLKEM768 is marked Recommended, RFC 10024, Section 7.1).</summary>
	//= 8422-5.9-3 9325-4.2.1-7 9846-4.3.7-1 9846-9.1-7
	private static readonly TlsKeyExchangeGroup[] DefaultGroups =
	[
		TlsKeyExchangeGroup.X25519MLKEM768,
		TlsKeyExchangeGroup.SecP256r1MLKEM768,
		TlsKeyExchangeGroup.SecP384r1MLKEM1024,
		TlsKeyExchangeGroup.X25519,
		TlsKeyExchangeGroup.Secp256r1,
		TlsKeyExchangeGroup.X448,
		TlsKeyExchangeGroup.Secp384r1,
		TlsKeyExchangeGroup.Secp521r1
	];

	private static readonly TlsKeyExchangeGroup[] DefaultGroupsAfterCurveSM2 = [TlsKeyExchangeGroup.CurveSM2, .. DefaultGroups];

	private static readonly TlsKeyExchangeGroup[] DefaultGroupsBeforeCurveSM2 = [.. DefaultGroups, TlsKeyExchangeGroup.CurveSM2];

	private static bool PrefersShangMiSuites(CipherSuiteInfo[] suites)
	{
		return Array.Find(suites, static suite => suite.Protocol is Versions.V13) is { IsShangMi: true };
	}

	/// <summary>The groups in preference order: <paramref name="requested" /> as given, or the defaults, with curveSM2 when an RFC 8998 suite is enabled.</summary>
	/// <remarks>
	/// RFC 8998, Sections 3.3.1.1 and 3.3.1.2: these suites need curveSM2, so a requested list without it contradicts them.
	/// RFC 8998, Section 4 registers curveSM2 as not DTLS-OK.
	/// </remarks>
	//= 8998-3.3.1.1-1 9325-4.5-2 9846-4.3.7-1 9846-9.3-4 9846-B.3.1.4-1 9847-D6 10015-3-3 10015-3-4
	private static TlsKeyExchangeGroup[] SelectGroups(List<TlsKeyExchangeGroup>? requested, Versions protocols, CipherSuiteInfo[] suites, bool stream)
	{
		bool shangMi = Array.Exists(suites, static suite => suite.IsShangMi);
		if (requested is null)
		{
			return !shangMi ? DefaultGroups : PrefersShangMiSuites(suites) ? DefaultGroupsAfterCurveSM2 : DefaultGroupsBeforeCurveSM2;
		}

		List<TlsKeyExchangeGroup> groups = [];
		foreach (TlsKeyExchangeGroup group in requested)
		{
			if (!Enum.IsDefined(group))
			{
				throw new ArgumentOutOfRangeException(nameof(TlsClientOptionsBase.KeyExchangeGroups), group, "Unsupported key exchange group.");
			}

			//= 8998-4-C1
			if (!stream && group is TlsKeyExchangeGroup.CurveSM2)
			{
				throw new ArgumentException("CurveSM2 is for TLS 1.3 alone: the IANA registry marks it not DTLS-OK (RFC 8998, Section 4).", nameof(TlsClientOptionsBase.KeyExchangeGroups));
			}

			if (!groups.Contains(group))
			{
				groups.Add(group);
			}
		}

		if (groups.Count is 0)
		{
			throw new ArgumentException("List at least one key exchange group.", nameof(TlsClientOptionsBase.KeyExchangeGroups));
		}

		//= 8998-3.3.1.1-1 8998-3.3.1.2-5
		if (shangMi && !groups.Contains(TlsKeyExchangeGroup.CurveSM2))
		{
			throw new ArgumentException("TLS_SM4_GCM_SM3 and TLS_SM4_CCM_SM3 take the key exchange on curveSM2 alone, so KeyExchangeGroups must list CurveSM2 with them (RFC 8998, Section 3.3.1).", nameof(TlsClientOptionsBase.KeyExchangeGroups));
		}

		// RFC 10024 defines the hybrid groups for 1.3 only.
		bool dtls12Ecdhe = protocols.HasFlag(Versions.V12) && suites.Any(static suite => suite.KeyExchange is KeyExchangeKind.EcdheEcdsa or KeyExchangeKind.EcdheRsa or KeyExchangeKind.EcdhePsk);
		if (dtls12Ecdhe && !groups.Any(static group => KeyShare.IsEcdhe((ushort)group)))
		{
			throw new ArgumentException("(D)TLS 1.2 ECDHE suites need an x25519, x448, secp256r1, secp384r1 or secp521r1 group; disable (D)TLS 1.2 to use only hybrid groups.", nameof(TlsClientOptionsBase.KeyExchangeGroups));
		}

		return [.. groups];
	}

	/// <summary>
	/// The key share groups of the first 1.3 ClientHello.
	/// By default DTLS sends the first non-hybrid group (the first group when all are hybrid) to keep the datagram small.
	/// TLS also sends the first hybrid group, so a server preferring either needs no HelloRetryRequest.
	/// </summary>
	/// <remarks>
	/// key_share lists each group once, in supported_groups order (RFC 9846, Section 4.3.8).
	/// RFC 8998 suites need a curveSM2 share (RFC 8998, Section 3.3.1.1).
	/// </remarks>
	//= 8998-3.3.1.1-4 9846-4.3.8-3 9846-4.3.8-4 9846-4.3.8-6 9846-4.3.8-9 9846-4.3.8-10
	private static TlsKeyExchangeGroup[] SelectInitialKeyShareGroups(List<TlsKeyExchangeGroup>? requested, TlsKeyExchangeGroup[] groups, bool pskWithoutForwardSecrecy, bool stream, bool shangMi)
	{
		if (requested is null)
		{
			TlsKeyExchangeGroup classical = groups.FirstOrDefault(static group => !KeyShare.IsHybrid(group), groups[0]);
			TlsKeyExchangeGroup hybrid = stream ? groups.FirstOrDefault(KeyShare.IsHybrid, classical) : classical;
			return [.. groups.Where(group => group == classical || group == hybrid || (shangMi && group is TlsKeyExchangeGroup.CurveSM2))];
		}

		if (pskWithoutForwardSecrecy && requested.Count is not 0)
		{
			throw new ArgumentException("UsePskWithoutForwardSecrecy sends no key share, so InitialKeyShareGroups must be null or empty.", nameof(TlsClientOptionsBase.InitialKeyShareGroups));
		}

		int previous = -1;
		for (int i = 0; i < requested.Count; ++i)
		{
			TlsKeyExchangeGroup group = requested[i];
			if (!Enum.IsDefined(group))
			{
				throw new ArgumentOutOfRangeException(nameof(TlsClientOptionsBase.InitialKeyShareGroups), group, "Unsupported key exchange group.");
			}

			if (requested.IndexOf(group) < i)
			{
				throw new ArgumentException($"{group} is listed twice; a ClientHello offers one key share for each group (RFC 9846, Section 4.3.8).", nameof(TlsClientOptionsBase.InitialKeyShareGroups));
			}

			int index = Array.IndexOf(groups, group);
			if (index < 0)
			{
				throw new ArgumentException($"{group} is not one of KeyExchangeGroups, and a key share must be of a group that supported_groups lists (RFC 9846, Section 4.3.8).", nameof(TlsClientOptionsBase.InitialKeyShareGroups));
			}

			if (index < previous)
			{
				throw new ArgumentException($"{group} comes before {groups[previous]} in KeyExchangeGroups; the key shares follow the order of supported_groups (RFC 9846, Section 4.3.8).", nameof(TlsClientOptionsBase.InitialKeyShareGroups));
			}

			previous = index;
		}

		if (shangMi && !requested.Contains(TlsKeyExchangeGroup.CurveSM2))
		{
			throw new ArgumentException("A ClientHello that offers TLS_SM4_GCM_SM3 or TLS_SM4_CCM_SM3 carries a key share for curveSM2 (RFC 8998, Section 3.3.1.1), so InitialKeyShareGroups must list CurveSM2 with them.", nameof(TlsClientOptionsBase.InitialKeyShareGroups));
		}

		return [.. requested];
	}

	/// <summary>The client's signature_algorithms code points (RFC 9846, Section 4.3.3), or null for the defaults.</summary>
	/// <remarks>
	/// <para>The list must not be empty: a certificate-authenticating client sends the extension (RFC 9846, Section 4.3.3; RFC 9155, Section 2).</para>
	/// <para>A 1.3 server never signs handshakes with RSASSA-PKCS1-v1_5, so a list of only those leaves it nothing to sign CertificateVerify with.</para>
	/// <para>A 1.2 client requests SHA-256 through this extension (RFC 9325, Section 4.5).</para>
	/// <para>A client offering RFC 8998 suites lists sm2sig_sm3 (RFC 8998, Section 3.3.1.1); a DTLS client never does.</para>
	/// </remarks>
	//= 9155-2-1 9155-2-2 9325-4.5-6 9846-4.3.3-2 9846-4.3.3-20
	private static ushort[]? ValidateSignatureAlgorithms(List<TlsSignatureScheme>? schemes, Versions protocols, bool stream, bool shangMi)
	{
		const string name = nameof(TlsClientOptionsBase.SignatureAlgorithms);
		if (schemes is null)
		{
			return null;
		}

		if (schemes.Count is 0)
		{
			throw new ArgumentException("List at least one signature scheme: a client that authenticates servers with certificates sends signature_algorithms (RFC 9846, Section 4.3.3; RFC 9155, Section 2).", name);
		}

		ushort[] codes = ValidateSignatureSchemes(schemes, name, stream);
		//= 8998-3.3.1.1-2
		if (shangMi && Array.IndexOf(codes, (ushort)TlsSignatureScheme.Sm2SigSm3) < 0)
		{
			throw new ArgumentException("A ClientHello that offers TLS_SM4_GCM_SM3 or TLS_SM4_CCM_SM3 lists sm2sig_sm3 in signature_algorithms (RFC 8998, Section 3.3.1.1), so SignatureAlgorithms must list Sm2SigSm3 with them.", name);
		}

		if (protocols.HasFlag(Versions.V13) && Array.TrueForAll(codes, static code => SignatureSchemes.IsRsaPkcs1((SignatureScheme)code)))
		{
			throw new ArgumentException("A (D)TLS 1.3 server signs CertificateVerify with no RSASSA-PKCS1-v1_5 scheme (RFC 9846, Section 4.3.3), so list another one, or disable (D)TLS 1.3.", name);
		}

		if (protocols.HasFlag(Versions.V12) && !Array.Exists(codes, static code => code is (ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256 or (ushort)TlsSignatureScheme.RsaPssRsaeSha256 or (ushort)TlsSignatureScheme.RsaPssPssSha256 or (ushort)TlsSignatureScheme.RsaPkcs1Sha256))
		{
			throw new ArgumentException("A (D)TLS 1.2 client requests SHA-256 in signature_algorithms (RFC 9325, Section 4.5), so list a SHA-256 scheme, or disable (D)TLS 1.2.", name);
		}

		return codes;
	}

	/// <summary>
	/// The client's signature_algorithms_cert code points; empty sends no extension.
	/// The default is <see cref="SignatureSchemes.CertificateCodes" />, with sm2sig_sm3 for a client offering RFC 8998 suites, which lists it there "if present" (Section 3.3.1.1).
	/// </summary>
	//= 8998-3.3.1.1-3 9846-4.3.3-5
	private static ushort[] ValidateCertificateSignatureAlgorithms(List<TlsSignatureScheme>? schemes, bool stream, bool shangMi, bool prefersShangMi)
	{
		const string name = nameof(TlsClientOptionsBase.CertificateSignatureAlgorithms);
		if (schemes is null)
		{
			return shangMi ? SignatureSchemes.WithShangMi(SignatureSchemes.CertificateCodes, prefersShangMi) : SignatureSchemes.CertificateCodes;
		}

		ushort[] codes = ValidateSignatureSchemes(schemes, name, stream);
		if (shangMi && codes.Length is not 0 && Array.IndexOf(codes, (ushort)TlsSignatureScheme.Sm2SigSm3) < 0)
		{
			throw new ArgumentException("A ClientHello that offers TLS_SM4_GCM_SM3 or TLS_SM4_CCM_SM3 lists sm2sig_sm3 in signature_algorithms_cert when it sends one (RFC 8998, Section 3.3.1.1), so CertificateSignatureAlgorithms must list Sm2SigSm3 with them, or be empty.", name);
		}

		return codes;
	}

	/// <summary>Code points of a duplicate-free scheme list; sm2sig_sm3 is TLS 1.3 only (RFC 8998).</summary>
	private static ushort[] ValidateSignatureSchemes(List<TlsSignatureScheme> schemes, string name, bool stream)
	{
		ushort[] codes = new ushort[schemes.Count];
		for (int i = 0; i < schemes.Count; ++i)
		{
			TlsSignatureScheme scheme = schemes[i];
			if (!Enum.IsDefined(scheme))
			{
				throw new ArgumentOutOfRangeException(name, scheme, "Unsupported signature scheme.");
			}

			//= 8998-3.2.1-C1
			if (!stream && scheme is TlsSignatureScheme.Sm2SigSm3)
			{
				throw new ArgumentException("Sm2SigSm3 is for TLS 1.3 alone: RFC 8998 defines sm2sig_sm3 for the handshakes of TLS 1.3, with the identifier TLSv1.3+GM+Cipher+Suite, and not for DTLS.", name);
			}

			if (schemes.IndexOf(scheme) < i)
			{
				throw new ArgumentException($"{scheme} is listed twice.", name);
			}

			codes[i] = (ushort)scheme;
		}

		return codes;
	}

	private static LocalIdentity[] LoadIdentities(List<TlsCertificateContext>? contexts, string name, bool stream)
	{
		if (contexts is null)
		{
			return [];
		}

		LocalIdentity[] identities = new LocalIdentity[contexts.Count];
		for (int i = 0; i < identities.Length; ++i)
		{
			identities[i] = contexts[i]?.Identity ?? throw new ArgumentException($"{name} holds null at index {i}.", name);
			RefuseSm2InDtls(identities[i].Key, name, i, stream);
		}

		return identities;
	}

	/// <summary>An SM2 key signs only with sm2sig_sm3, which RFC 8998 defines for TLS 1.3 only.</summary>
	//= 8998-3.2.1-C1
	private static void RefuseSm2InDtls(CertificateKey key, string name, int index, bool stream)
	{
		if (!stream && key.Type is CertificateKeyType.Sm2)
		{
			throw new ArgumentException($"{name} holds an SM2 key at index {index}, which signs with sm2sig_sm3 alone, and RFC 8998 defines that for TLS 1.3, not for DTLS.", name);
		}
	}

	private static LocalRawPublicKey[] LoadRawPublicKeys(List<ISignatureKey>? keys, string name, bool stream)
	{
		if (keys is null)
		{
			return [];
		}

		LocalRawPublicKey[] loaded = new LocalRawPublicKey[keys.Count];
		for (int i = 0; i < loaded.Length; ++i)
		{
			loaded[i] = LocalRawPublicKey.Create(keys[i] ?? throw new ArgumentException($"{name} holds null at index {i}.", name), name);
			RefuseSm2InDtls(loaded[i].Key, name, i, stream);
		}

		return loaded;
	}

	/// <summary>Checks the certificate types accepted from the peer; null means X.509 only.</summary>
	/// <remarks>RawPublicKey needs a callback: only the application can bind a raw public key to the peer (RFC 7250, Section 6).</remarks>
	//= 7250-C7 7250-4.1-3
	private static TlsCertificateType[] ValidateCertificateTypes(List<TlsCertificateType>? types, TlsRawPublicKeyValidationCallback? callback, string name)
	{
		if (types is null)
		{
			return [TlsCertificateType.X509];
		}

		foreach (TlsCertificateType type in types)
		{
			if (!Enum.IsDefined(type))
			{
				throw new ArgumentOutOfRangeException(name, type, "Unsupported certificate type.");
			}
		}

		TlsCertificateType[] distinct = [.. types.Distinct()];
		if (distinct.Length is 0)
		{
			throw new ArgumentException("List at least one certificate type.", name);
		}

		if (callback is null && Array.IndexOf(distinct, TlsCertificateType.RawPublicKey) >= 0)
		{
			throw new ArgumentException("RawPublicKey needs RawPublicKeyValidationCallback: a raw public key authenticates the peer only once the application confirms it (RFC 7250, Section 6).", name);
		}

		return distinct;
	}

	/// <summary>Copies the DER CA names that CertificateRequests list; together they must fit certificate_authorities.</summary>
	/// <remarks>
	/// authorities&lt;3..2^16-1&gt; in 1.3 (RFC 9846, Section 4.3.4) and certificate_authorities&lt;0..2^16-1&gt; in 1.2 (RFC 5246, Section 7.4.4), each a DistinguishedName&lt;1..2^16-1&gt;.
	/// </remarks>
	//= 9846-4.3.4-3
	private static byte[][] ValidateCertificateAuthorities(List<ReadOnlyMemory<byte>>? names)
	{
		if (names is null)
		{
			return [];
		}

		byte[][] authorities = new byte[names.Count][];
		int length = 0;
		for (int i = 0; i < authorities.Length; ++i)
		{
			if (!DistinguishedNames.IsDerName(names[i].Span))
			{
				throw new ArgumentException($"The name at index {i} is not a DER-encoded Name (RFC 5280, Section 4.1.2.4).", nameof(TlsServerOptionsBase.ClientCertificateIssuers));
			}

			authorities[i] = names[i].ToArray();
			length += 2 + authorities[i].Length;
			if (length > ushort.MaxValue)
			{
				throw new ArgumentException($"The names take more than the {ushort.MaxValue} bytes of certificate_authorities (RFC 9846, Section 4.3.4; RFC 5246, Section 7.4.4).", nameof(TlsServerOptionsBase.ClientCertificateIssuers));
			}
		}

		return authorities;
	}

	/// <summary>
	/// Client: also checks that the ALPN extension fits a ClientHello's 2^16-1 bytes of extensions (RFC 9846, Section 4.2.2), counting a 2-byte GREASE identifier when <paramref name="greased" />.
	/// </summary>
	/// <remarks>
	/// A list that cannot fit would fail every handshake.
	/// One near the bound can still leave other extensions no room, which fails the handshake before anything goes out; no tighter bound holds for every configuration.
	/// </remarks>
	//= 7301-3.1-2
	private static SslApplicationProtocol[] ValidateOfferedApplicationProtocols(List<SslApplicationProtocol>? protocols, bool greased, string name)
	{
		SslApplicationProtocol[] validated = ValidateApplicationProtocols(protocols, name);
		// Extension header, ProtocolNameList length, then each name after its 1-byte length.
		int length = Extension.HeaderSize + 2 + (greased ? 1 + 2 : 0);
		foreach (SslApplicationProtocol protocol in validated)
		{
			length += 1 + protocol.Protocol.Length;
		}

		if (length > ushort.MaxValue)
		{
			throw new ArgumentException($"The application protocols make an ALPN extension of {length} bytes, more than the {ushort.MaxValue} bytes that the extensions of a ClientHello hold (RFC 7301, Section 3.1; RFC 9846, Section 4.2.2).", name);
		}

		return validated;
	}

	//= 7301-3.1-3 7301-3.1-4 8701-3.2-2
	private static SslApplicationProtocol[] ValidateApplicationProtocols(List<SslApplicationProtocol>? protocols, string name = nameof(TlsClientOptionsBase.ApplicationProtocols))
	{
		if (protocols is null)
		{
			return [];
		}

		foreach (SslApplicationProtocol protocol in protocols)
		{
			if (protocol.Protocol.Length is 0 or > byte.MaxValue)
			{
				throw new ArgumentException("Application protocol names must be 1 to 255 bytes.", name);
			}

			// RFC 8701, Sections 2 and 3.2: a server must never select a GREASE identifier from a greased offer.
			if (Grease.IsReserved(protocol.Protocol.Span))
			{
				throw new ArgumentException($"{Convert.ToHexString(protocol.Protocol.Span)} is a GREASE identifier, which RFC 8701 reserves and no application protocol may use.", name);
			}
		}

		return [.. protocols];
	}

	//= 7714-12-1
	private static DtlsSrtpProfile[] ValidateSrtpProfiles(List<DtlsSrtpProfile>? profiles, bool required)
	{
		if (required && profiles is not { Count: > 0 })
		{
			throw new ArgumentException("SrtpRequired needs SrtpProfiles.", nameof(DtlsClientOptions.SrtpRequired));
		}

		if (profiles is null)
		{
			return [];
		}

		foreach (DtlsSrtpProfile profile in profiles)
		{
			if (!Enum.IsDefined(profile))
			{
				throw new ArgumentOutOfRangeException(nameof(DtlsClientOptions.SrtpProfiles), profile, "Unsupported SRTP profile.");
			}
		}

		return [.. profiles.Distinct()];
	}

	/// <summary>
	/// Normalizes the host a client connects to for server_name and name checks (RFC 6066, Section 3; RFC 9525, Section 6.3): lowercase, A-labels, no trailing root dot.
	/// IDNA also maps other scripts' full stops, such as U+3002.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The DNS name must pass <see cref="HostNames.IsDnsName" />, the same rule CryptoBase.X509 matches certificates with.
	/// </para>
	/// <para>
	/// The result is lowercased explicitly: ICU lowercases every ASCII letter but Windows only those of non-ASCII names, so the same TargetHost would otherwise go out as two server names.
	/// Servers keep received names in lowercase too (<see cref="Protocol.ExtensionCodec.ParseServerName" />).
	/// </para>
	/// </remarks>
	//= 6066-3-8
	public static string NormalizeHostName(string host, string parameterName)
	{
		ArgumentException.ThrowIfNullOrWhiteSpace(host, parameterName);
		if (IsIPAddress(host))
		{
			// IPv6 hex digits may come in either case.
			return host.ToLowerInvariant();
		}

		string ascii;
		try
		{
			ascii = new IdnMapping().GetAscii(host);
		}
		catch (ArgumentException exception)
		{
			throw new ArgumentException($"The host name has a label that IDNA does not take: {exception.Message}", parameterName, exception);
		}

		// Strip one trailing root dot; a second one leaves an empty label, which the check refuses.
		string name = ascii.EndsWith('.') ? ascii.Substring(0, ascii.Length - 1) : ascii;
		if (!HostNames.IsDnsName(Encoding.ASCII.GetBytes(name), HostNames.MaxNameLength, underscores: true))
		{
			throw new ArgumentException("The host name is neither an IP address nor a DNS name of labels of 1 to 63 letters, digits, hyphens and underscores, none starting or ending with a hyphen, of at most 253 characters, the last label not reading as an IPv4 address.", parameterName);
		}

		return name.ToLowerInvariant();
	}

	/// <summary>
	/// Whether the host is an IP address, for which a client sends no server_name (RFC 6066, Section 3): dotted-decimal IPv4 (RFC 3986, Section 3.2.2) or IPv6 with or without brackets.
	/// </summary>
	/// <remarks>Uri also accepts short IPv4 forms such as 127.1; the round trip through IPAddress rejects them, and they are not DNS names either.</remarks>
	public static bool IsIPAddress(string host)
	{
		return Uri.CheckHostName(host) switch
		{
			UriHostNameType.IPv6 => true,
			UriHostNameType.IPv4 => IPAddress.TryParse(host, out IPAddress? address) && address.ToString() == host,
			_ => false
		};
	}
}
