using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using Tls.Crypto;
using Tls.Protocol;

namespace Tls.BogoShim;

/// <summary>Which connection of a test a configuration is for; flags prefixed with -on-initial, -on-resume or -on-retry apply to that one only.</summary>
internal enum ConnectionKind
{
	Initial,
	Resume,
	Retry
}

internal enum CredentialKind
{
	X509,

	/// <summary>A raw public key (RFC 7250), which has a key file alone.</summary>
	RawPublicKey,

	/// <summary>TLS 1.3 external PSK imported separately for each target KDF under RFC 9258.</summary>
	PreSharedKey
}

/// <summary>A credential added with -new-x509-credential, -new-rpk-credential or -new-psk-credential.</summary>
internal sealed class CredentialConfig
{
	public CredentialKind Kind { get; init; }

	public string? CertFile { get; set; }

	public string? KeyFile { get; set; }

	/// <summary>Applies -must-match-issuer to an explicitly added X.509 credential.</summary>
	public bool MustMatchIssuer { get; set; }

	/// <summary>-signing-prefs: the signature schemes of this credential in preference order.</summary>
	public List<ushort> SigningPrefs { get; } = [];

	/// <summary>External keying material (epsk in RFC 9258).</summary>
	public byte[]? PskKey { get; set; }

	/// <summary>External PSK identity (external_identity in RFC 9258).</summary>
	public byte[]? PskIdentity { get; set; }

	/// <summary>Per-credential context for imported PSK identities.</summary>
	public byte[] PskContext { get; set; } = [];

	/// <summary>Hash associated with the external PSK, independent of the target KDF (RFC 9258, Section 5.1).</summary>
	public HashAlgorithmName? PskHash { get; set; }

	/// <summary>Session ID context for sessions established with this credential (SSL_CREDENTIAL_set1_session_id_context).</summary>
	public byte[]? SessionIdContext { get; set; }

	/// <summary>Base64 OCSP response supplied by -ocsp-response for this credential (SSL_CREDENTIAL_set1_ocsp_response).</summary>
	public string? OcspResponse { get; set; }

	/// <summary>Base64 SignedCertificateTimestampList supplied by -signed-cert-timestamps for this credential (SSL_CREDENTIAL_set1_signed_cert_timestamp_list).</summary>
	public string? SignedCertificateTimestamps { get; set; }

	/// <summary>Base64 CertificatePropertyList supplied by -cert-properties for this credential (SSL_CREDENTIAL_set1_certificate_properties).</summary>
	public string? Properties { get; set; }
}

/// <summary>An X.509 credential with its files, signing preferences and index among the credentials of the test.</summary>
internal sealed record ShimCertificate(string CertFile, string KeyFile, string SigningPrefs, bool MustMatchIssuer, string? Properties, string? OcspResponse, string? SignedCertificateTimestamps, int Index);

/// <summary>Per-connection options parsed by <see cref="ShimFlags" /> from the bssl_shim command line.</summary>
internal sealed class ShimConfig
{
	/// <summary>BoringSSL's default initial retransmission timeout in milliseconds, which the runner's timer schedules assume.</summary>
	public const int DefaultInitialTimeoutMs = 400;

	/// <summary>
	/// BoringSSL fails a flight on its thirteenth timeout.
	/// The library bounds the whole handshake, and each later flight that waits for an acknowledgement, and the runner exercises up to twelve timeouts of several flights in a row, so the deadline must outlast them.
	/// </summary>
	private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromHours(1);

	public int Port { get; set; }

	public bool UseIpv6 { get; set; }

	public ulong ShimId { get; set; }

	public bool IsServer { get; set; }

	public bool IsDtls { get; set; }

	public bool IsQuic { get; set; }

	public int ResumeCount { get; set; }

	/// <summary>Whether the handshake checks are skipped, as bssl_shim does when the handshake runs inside the first read or write.</summary>
	public bool ImplicitHandshake { get; set; }

	public ushort MinVersion { get; set; }

	public ushort MaxVersion { get; set; }

	public bool NoDtls13 { get; set; }

	public bool NoDtls12 { get; set; }

	public bool NoDtls10 { get; set; }

	/// <summary>-no-tls11, which only TLS has a version for.</summary>
	public bool NoTls11 { get; set; }

	public ushort ExpectVersion { get; set; }

	public string? CertFile { get; set; }

	public string? KeyFile { get; set; }

	/// <summary>Base64 OCSP response for the default credential (SSL_set_ocsp_response).</summary>
	public string? OcspResponse { get; set; }

	/// <summary>Enables LegacyOCSPCallback from test_config.cc through SSL_CTX_set_tlsext_status_cb.</summary>
	public bool UseOcspCallback { get; set; }

	/// <summary>Supplies the default credential's OCSP response from the server callback.</summary>
	public bool SetOcspInCallback { get; set; }

	/// <summary>A declining server callback suppresses stapling for every credential.</summary>
	public bool DeclineOcspCallback { get; set; }

	/// <summary>The legacy OCSP callback fails the handshake.</summary>
	public bool FailOcspCallback { get; set; }

	/// <summary>A client asks for a stapled OCSP response (SSL_enable_ocsp_stapling); a server ignores it.</summary>
	public bool EnableOcspStapling { get; set; }

	/// <summary>Stapled bytes the client expects to have available during certificate verification.</summary>
	public byte[]? ExpectOcspResponse { get; set; }

	/// <summary>Base64 SignedCertificateTimestampList for the default credential (SSL_CTX_set_signed_cert_timestamp_list).</summary>
	public string? SignedCertificateTimestamps { get; set; }

	/// <summary>A client asks for signed certificate timestamps (SSL_enable_signed_cert_timestamps); a server ignores it.</summary>
	public bool EnableSignedCertificateTimestamps { get; set; }

	/// <summary>The SignedCertificateTimestampList that the client expects the server to have sent (SSL_get0_signed_cert_timestamp_list).</summary>
	public byte[]? ExpectSignedCertificateTimestamps { get; set; }

	/// <summary>The trust anchor IDs that a client asks for (SSL_set1_requested_trust_anchors); null without the flag, for no trust_anchors, while an empty list goes as one.</summary>
	public byte[]? RequestedTrustAnchors { get; set; }

	/// <summary>The trust anchor IDs that the client expects in the server's EncryptedExtensions (SSL_get0_peer_available_trust_anchors).</summary>
	public byte[]? ExpectPeerAvailableTrustAnchors { get; set; }

	/// <summary>Whether the client expects the server to say that its certificate matches the trust anchors asked for (SSL_peer_matched_trust_anchor).</summary>
	public bool? ExpectPeerMatchTrustAnchor { get; set; }

	/// <summary>
	/// Whether a client's OCSP callback fails the handshake: BoringSSL calls a client's after it verifies the certificate, with or without a stapled response, but only once it asked for one (ssl_verify_peer_cert in ssl/handshake.cc).
	/// </summary>
	public bool ClientOcspCallbackFails => !IsServer && EnableOcspStapling && UseOcspCallback && FailOcspCallback;

	public List<CredentialConfig> Credentials { get; } = [];

	public int? ExpectSelectedCredential { get; set; }

	/// <summary>The client certificate is supplied when the server asks for it, at CertificateRequested.</summary>
	public bool UseOldClientCertCallback { get; set; }

	public bool VerifyPeer { get; set; }

	public bool RequireAnyClientCertificate { get; set; }

	public bool VerifyFail { get; set; }

	public bool ExpectVerifyResult { get; set; }

	public bool ExpectNoPeerCertificate { get; set; }

	/// <summary>Accepted peer certificate types, defaulting to X.509 (SSL_set1_accepted_peer_cert_types).</summary>
	public List<int> AcceptedPeerCertificateTypes { get; } = [];

	/// <summary>Offered client certificate types, derived from credentials by default (SSL_set1_available_client_cert_types).</summary>
	public List<int> AvailableClientCertificateTypes { get; } = [];

	public int? ExpectPeerCertificateType { get; set; }

	/// <summary>Expected SHA-256 digest of the peer's SubjectPublicKeyInfo (VerifyRawPublicKeyCallback).</summary>
	public byte[]? ExpectPeerRawPublicKeySha256 { get; set; }

	public string? Cipher { get; set; }

	public List<ushort> Curves { get; } = [];

	/// <summary>-verify-prefs: the signature schemes, in preference order, that the shim accepts in the peer's handshake signature.</summary>
	public List<ushort> VerifyPrefs { get; } = [];

	/// <summary>-signing-prefs of the default credential; see <see cref="LocalSignatureAlgorithms" />.</summary>
	public List<ushort> SigningPrefs { get; } = [];

	/// <summary>The signature schemes that the peer says it accepts, in its order (SSL_get0_peer_verify_algorithms).</summary>
	public List<ushort> ExpectPeerVerifyPrefs { get; } = [];

	/// <summary>The DER names of a server's CertificateRequest (SSL_CTX_set_client_CA_list); null without the flag.</summary>
	public List<ReadOnlyMemory<byte>>? ClientCaList { get; set; }

	/// <summary>The DER names that the client expects in the CertificateRequest (SSL_get_client_CA_list).</summary>
	public List<ReadOnlyMemory<byte>>? ExpectClientCaList { get; set; }

	/// <summary>The certificate_types that the client expects in a 1.2 CertificateRequest (SSL_get0_certificate_types).</summary>
	public byte[]? ExpectCertificateTypes { get; set; }

	public string? HostName { get; set; }

	public string? ExpectServerName { get; set; }

	public bool ExpectNoServerName { get; set; }

	public bool NoServerNameAck { get; set; }

	/// <summary>Client ALPN protocol names, each prefixed by its one-byte length.</summary>
	public string? AdvertiseAlpn { get; set; }

	public string? ExpectAlpn { get; set; }

	public string? SelectAlpn { get; set; }

	/// <summary>Expected client ALPN list on the server, excluding the two-byte list length.</summary>
	public string? ExpectAdvertisedAlpn { get; set; }

	public bool DeclineAlpn { get; set; }

	public bool RejectAlpn { get; set; }

	public string? SrtpProfiles { get; set; }

	public string? Psk { get; set; }

	public string? PskIdentity { get; set; }

	public bool NoTicket { get; set; }

	/// <summary>The session ID context, which only a server that shares it resumes a session of (SSL_CTX_set_session_id_context); see <see cref="ResumptionScope" />.</summary>
	public byte[] SessionIdContext { get; set; } = [];

	/// <summary>Seconds the clock moves on before each resumption.</summary>
	public int ResumptionDelaySeconds { get; set; }

	/// <summary>Initial ClientHello key share groups, or null for the library default.</summary>
	public List<ushort>? KeyShares { get; set; }

	public int ExpectCipher { get; set; }

	public int ExpectCurveId { get; set; }

	public int ExpectPeerSignatureAlgorithm { get; set; }

	public bool ExpectExtendedMasterSecret { get; set; }

	/// <summary>Expected peer certificate chain in PEM order for bssl_shim's certificate-by-certificate comparison.</summary>
	public string? ExpectPeerCertFile { get; set; }

	public bool ExpectSessionMiss { get; set; }

	/// <summary>Expects the client to receive no new-session notification (subject to <see cref="ClientKeepsSessions" />).</summary>
	public bool ExpectNoSession { get; set; }

	/// <summary>Checks for a new-session notification on the initial connection, corresponding to session ID caching by BoringSSL's 1.2 servers without tickets.</summary>
	public bool ExpectSessionId { get; set; }

	/// <summary>Checks that the initial connection caches no session by a session ID.</summary>
	public bool ExpectNoSessionId { get; set; }

	public bool ExpectHelloRetryRequest { get; set; }

	public bool ExpectNoHelloRetryRequest { get; set; }

	/// <summary>Enables the RFC 8701 GREASE values on the client (SSL_set_enable_grease).</summary>
	public bool EnableGrease { get; set; }

	public bool PermuteExtensions { get; set; }

	/// <summary>Client: the ECHConfigList to offer ECH with; empty offers none.</summary>
	public byte[] EchConfigList { get; set; } = [];

	/// <summary>
	/// Sends GREASE ECH when the client lacks a usable configuration.
	/// BoringSSL requires an explicit flag for GREASE ECH, which the library enables by default.
	/// </summary>
	public bool EnableEchGrease { get; set; }

	/// <summary>Client: fails rather than connect without ECH when the list has no config to use (SSL_set_reject_unusable_ech_config).</summary>
	public bool RejectUnusableEchConfig { get; set; }

	public List<byte[]> EchServerConfigs { get; } = [];

	public List<byte[]> EchServerKeys { get; } = [];

	public List<ushort> EchServerKems { get; } = [];

	public List<int> EchIsRetryConfig { get; } = [];

	public bool ExpectEchAccept { get; set; }

	public byte[] ExpectEchRetryConfigs { get; set; } = [];

	public bool ExpectNoEchRetryConfigs { get; set; }

	public string? ExpectEchNameOverride { get; set; }

	public bool ExpectNoEchNameOverride { get; set; }

	/// <summary>
	/// Expected retry configs on ECH rejection, empty for -expect-no-ech-retry-configs and null when no rejection check is requested.
	/// </summary>
	public byte[]? ExpectedEchRetryConfigs => ExpectNoEchRetryConfigs ? [] : ExpectEchRetryConfigs is { Length: > 0 } configs ? configs : null;

	public int Mtu { get; set; }

	public int InitialTimeoutMs { get; set; } = DefaultInitialTimeoutMs;

	/// <summary>
	/// Shim diagnostic flag for sending one record per datagram when the runner supplies no MTU.
	/// The runner then cannot tell whether the shim could have packed handshake messages into fewer records, which BoringSSL does and the RFCs do not require, so a diagnostic run with -shim-extra-flags gets past that check to what the tests examine next.
	/// </summary>
	public bool OneRecordPerDatagram { get; set; }

	public bool ShimWritesFirst { get; set; }

	public int RepeatShimInitialWrite { get; set; } = 1;

	/// <summary>Exchanges close_notify alerts instead of bssl_shim's default quiet shutdown.</summary>
	public bool CheckCloseNotify { get; set; }

	/// <summary>The shim, not the runner, ends the connection after the handshake, without reading.</summary>
	public bool ShimShutsDown { get; set; }

	public bool UseExporterBetweenReads { get; set; }

	/// <summary>Sends a KeyUpdate after each message that the shim reads.</summary>
	public bool KeyUpdate { get; set; }

	/// <summary>Sends a KeyUpdate before each message that the shim reads.</summary>
	public bool KeyUpdateBeforeRead { get; set; }

	public string ShimInitialWrite { get; set; } = "hello";

	public int ExportKeyingMaterial { get; set; }

	public string ExportLabel { get; set; } = "";

	public string ExportContext { get; set; } = "";

	public bool UseExportContext { get; set; }

	/// <summary>Whether the server routes the handshake through NeedsConfiguration to check the server name, which makes it acknowledge server_name.</summary>
	/// <remarks>
	/// BoringSSL acknowledges the name from its SNI callback, while the library does so when it selects a context, or the certificate of a context, by the name (RFC 6066, Section 3).
	/// The shim's contexts allow unrecognized names, so that the one certificate of a context goes whatever the name, without acknowledging it.
	/// </remarks>
	public bool RoutesByServerName => IsServer && ExpectServerName is not null && !NoServerNameAck;

	/// <summary>
	/// The client's TargetHost.
	/// The library keeps tickets only per server name (RFC 9846, Appendix C.4), so without -host-name a test that resumes sends "test", the name in the runner's certificates, and so does one that checks that the client caches no session, which a client without a name would never do.
	/// </summary>
	public string? ClientTargetHost => HostName ?? (ResumeCount > 0 || ExpectNoSession ? "test" : null);

	/// <summary>
	/// Whether the client can cache a session, which bssl_shim expects of each connection of a client: the library keeps none without a server name, nor with -no-ticket.
	/// BoringSSL takes -no-ticket for its 1.2 tickets alone, while the shim maps it to AllowResumption, which turns off every session.
	/// </summary>
	public bool ClientKeepsSessions => ClientTargetHost is not null && !NoTicket;

	/// <summary>
	/// X.509 credentials in bssl_shim preference order, ending with the default credential at index -1.
	/// </summary>
	/// <remarks>
	/// The context takes them in this order, and the handshake picks among them and the raw public keys.
	/// Entries with identical files, signing limits, issuer requirements, properties, OCSP responses and timestamp lists are one credential, with the first index.
	/// The OCSP response, in base64, is the one that a server staples (<see cref="StapledOcspResponse" />), and the SignedCertificateTimestampList, in base64, the one that it sends.
	/// </remarks>
	public List<ShimCertificate> Certificates
	{
		get
		{
			List<ShimCertificate> certificates = [];
			foreach ((CredentialConfig credential, int index) in CredentialsOf(CredentialKind.X509))
			{
				certificates.Add(new ShimCertificate(credential.CertFile ?? throw new ShimException("-new-x509-credential without -cert-file."), credential.KeyFile ?? throw new ShimException("-new-x509-credential without -key-file."), string.Join(',', credential.SigningPrefs), credential.MustMatchIssuer, credential.Properties, StapledOcspResponse(credential.OcspResponse, defaultCredential: false), credential.SignedCertificateTimestamps, index));
			}

			if (CertFile is not null || KeyFile is not null)
			{
				certificates.Add(new ShimCertificate(CertFile ?? throw new ShimException("-key-file without -cert-file."), KeyFile ?? throw new ShimException("-cert-file without -key-file."), string.Join(',', SigningPrefs), false, null, StapledOcspResponse(OcspResponse, defaultCredential: true), SignedCertificateTimestamps, -1));
			}

			return Distinct(certificates, static certificate => certificate with { Index = 0 });
		}
	}

	/// <summary>
	/// Checks a server's legacy OCSP callback, which the shim maps onto the response of each credential; a client's is part of its validation (<see cref="ShimCertificateValidator" />).
	/// </summary>
	/// <exception cref="UnimplementedException">A server's callback fails the handshake, which the library has no callback for.</exception>
	public void CheckOcspCallback()
	{
		if (IsServer && UseOcspCallback && FailOcspCallback)
		{
			throw new UnimplementedException(Capabilities.ServerOcspCallbackFailure, "The server's OCSP callback fails the handshake; the library staples the response of the TlsCertificateContext, with no callback that could fail.");
		}
	}

	/// <summary>
	/// The default credential's -signing-prefs when they apply to the configuration as a whole.
	/// </summary>
	/// <remarks>
	/// A server's RSASSA-PKCS1-v1_5 preferences go on the key: they can leave it with nothing to sign in 1.3, which bssl_shim discovers at handshake time.
	/// </remarks>
	private List<TlsSignatureScheme>? LocalSignatureAlgorithms => Credentials.Count is 0 && !(IsServer && SigningPrefs.Exists(static id => ((TlsSignatureScheme)id).IsRsaPkcs1)) ? SignatureSchemesOf(SigningPrefs) : null;

	/// <summary>Decodes a list of trust anchor IDs as the flags give it, without the length that precedes it in trust_anchors.</summary>
	/// <exception cref="AlertException">An ID does not decode, which BoringSSL refuses with INVALID_TRUST_ANCHOR_LIST.</exception>
	public static IReadOnlyList<TrustAnchorId> ParseTrustAnchorIds(byte[] list)
	{
		return ExtensionCodec.ParseTrustAnchorIds(BufferWriter.EncodeVector(list), allowEmpty: true);
	}

	/// <summary>Decodes names as DecodeHexX509Names does: hexadecimal DER, separated by commas, and none for &lt;NULL&gt; and &lt;EMPTY&gt;.</summary>
	public static List<ReadOnlyMemory<byte>> ParseNames(string value)
	{
		return value is "<NULL>" or "<EMPTY>" ? [] : [.. value.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(static name => new ReadOnlyMemory<byte>(Convert.FromHexString(name)))];
	}

	/// <summary>
	/// The OCSP response that a server staples to a credential, as test_config.cc sets it up.
	/// A credential's own response goes, the default credential's with -set-ocsp-in-callback only from a server's callback, and none once a server's callback declines OCSP.
	/// </summary>
	private string? StapledOcspResponse(string? response, bool defaultCredential)
	{
		bool callback = IsServer && UseOcspCallback;
		return (callback && DeclineOcspCallback) || (defaultCredential && SetOcspInCallback && !callback) ? null : response;
	}

	public List<(string KeyFile, string SigningPrefs, int Index)> RawPublicKeys => Distinct(CredentialsOf(CredentialKind.RawPublicKey).ConvertAll(static entry => (KeyFile: entry.Credential.KeyFile ?? throw new ShimException("-new-rpk-credential without -key-file."), SigningPrefs: string.Join(',', entry.Credential.SigningPrefs), entry.Index)), static key => (key.KeyFile, key.SigningPrefs));

	/// <summary>
	/// The PSK credential, if any, with its index.
	/// The shim configures it as the library's external PSK with UsePskImporter.
	/// </summary>
	/// <exception cref="UnimplementedException">
	/// The configuration has several PSK credentials, one beside -psk, or one associated with SHA-384: a context has one external PSK, which the library imports with SHA-256.
	/// </exception>
	public (CredentialConfig Credential, int Index)? PreSharedKeyCredential
	{
		get
		{
			List<(CredentialConfig Credential, int Index)> psks = CredentialsOf(CredentialKind.PreSharedKey);
			if (psks is not [var psk, ..])
			{
				return null;
			}

			if (psks.Count is not 1)
			{
				throw new UnimplementedException(Capabilities.ExternalPsks, "A client context offers one external PSK and a server context imports with one context, so the library cannot select among several PSK credentials.");
			}

			if (Psk is not null)
			{
				throw new UnimplementedException(Capabilities.ExternalPsks, "The library has one external PSK per context, so it cannot take -psk beside a PSK credential.");
			}

			CredentialConfig config = psk.Credential;
			if (config.PskKey is null || config.PskIdentity is null || config.PskHash is not { } hash)
			{
				throw new ShimException("-new-psk-credential without -psk-importer-key, -psk-importer-identity and a hash.");
			}

			// RFC 9258, Section 5.1 uses the external PSK's associated hash or defaults to SHA-256.
			if (hash != HashAlgorithmName.SHA256)
			{
				throw new UnimplementedException(Capabilities.PskSha384, $"The library imports external PSKs with SHA-256, as RFC 9258, Section 5.1 has for one without a hash of its own; it has no option for an external PSK associated with {hash.Name}.");
			}

			return psk;
		}
	}

	/// <summary>
	/// The library's default suites less the (D)TLS 1.2 PSK suites, in its default order: BoringSSL's PSK credentials serve (D)TLS 1.3 alone, while the library would use the PSK with the (D)TLS 1.2 PSK suites too.
	/// </summary>
	private static readonly List<TlsCipherSuite> DefaultSuitesWithoutDtls12Psk =
		[.. CipherSuiteInfo.All.Where(static suite => suite.IsDefault && !suite.UsesPsk).Select(static suite => suite.Id)];

	/// <summary>The credentials of a kind, in their order, each with its index among all the credentials, as test_config.cc reports it.</summary>
	private List<(CredentialConfig Credential, int Index)> CredentialsOf(CredentialKind kind)
	{
		return [.. Credentials.Index().Where(entry => entry.Item.Kind == kind).Select(static entry => (entry.Item, entry.Index))];
	}

	/// <summary>The credentials in their order, each distinct key once, with the first index that names it.</summary>
	private static List<T> Distinct<T, TKey>(List<T> credentials, Func<T, TKey> files)
	{
		HashSet<TKey> seen = [];
		return credentials.FindAll(credential => seen.Add(files(credential)));
	}

	/// <summary>The session ID contexts in the context key, of the context and of its credentials.</summary>
	private string ScopeKey => string.Join(',', [Convert.ToBase64String(SessionIdContext), .. Credentials.Select(static credential => credential.SessionIdContext is { } context ? Convert.ToBase64String(context) : "-")]);

	/// <summary>The ticket keys of every server context of the process, which share them as bssl_shim's SSL_CTX does.</summary>
	private static readonly TlsResumptionKeyRing ServerResumptionKeys = new([TlsResumptionKey.Generate(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), DateTimeOffset.UtcNow.AddDays(2))]);

	/// <summary>Whether a failed verification fails the handshake: either flag sets SSL_VERIFY_PEER, under which -verify-fail is fatal.</summary>
	public bool VerificationIsFatal => VerifyPeer || RequireAnyClientCertificate;

	/// <summary>
	/// What the context options depend on; a resumption reuses the contexts, which hold the tickets, only when it matches.
	/// Flags that only a client acts on, such as -enable-ocsp-stapling, count for a client alone, so that a server keeps its session cache when they change.
	/// </summary>
	public string ContextKey => string.Join('\n', IsServer, EnabledProtocols, Cipher, string.Join(',', Curves), string.Join(';', Certificates), string.Join(';', RawPublicKeys), string.Join(',', AcceptedPeerCertificateTypes), string.Join(',', AvailableClientCertificateTypes), string.Join(',', SigningPrefs), string.Join(',', ClientCaList?.Select(static name => Convert.ToHexString(name.Span)) ?? []), UseOldClientCertCallback, VerifyPeer, RequireAnyClientCertificate, ClientTargetHost,
		RoutesByServerName, AdvertiseAlpn, SelectAlpn, DeclineAlpn, RejectAlpn, SrtpProfiles, Psk, PskIdentity, PskCredentialKey, NoTicket, EnableGrease, PermuteExtensions, string.Join(',', VerifyPrefs), !IsServer && EnableOcspStapling, !IsServer && EnableSignedCertificateTimestamps, RequestedTrustAnchors is { } anchors ? Convert.ToBase64String(anchors) : "-",
		ScopeKey, KeyShares is null ? "default" : string.Join(',', KeyShares),
		Convert.ToBase64String(EchConfigList), EnableEchGrease, RejectUnusableEchConfig, string.Join(',', EchServerConfigs.Select(Convert.ToBase64String)),
		string.Join(',', EchServerKeys.Select(Convert.ToBase64String)), string.Join(',', EchServerKems), string.Join(',', EchIsRetryConfig));

	private string? PskCredentialKey => PreSharedKeyCredential is ({ PskKey: { } key, PskIdentity: { } identity } psk, var index)
		? $"{index}:{Convert.ToBase64String(key)}:{Convert.ToBase64String(identity)}:{Convert.ToBase64String(psk.PskContext)}"
		: null;

	/// <summary>The versions the shim can configure together with the exact signature preferences.</summary>
	public DtlsProtocols EnabledProtocols => AvailableProtocols & ~ExcludedByVerifyPrefs;

	/// <summary>
	/// If -verify-prefs works in just one of two available versions, use that one and skip if the runner needs the other.
	/// The runner sets its own maximum version without telling the shim. Never add a scheme or switch a single-version test.
	/// </summary>
	public DtlsProtocols ExcludedByVerifyPrefs
	{
		get
		{
			if (VerifyPrefs.Count is 0 || AvailableProtocols is not (DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13))
			{
				return DtlsProtocols.None;
			}

			bool accepts12 = IsServer
				? !RequestsClientCertificate || VerifyPrefs.Exists(static id => SignatureSchemes.SignsHandshakes((TlsSignatureScheme)id, Versions.V12))
				: VerifyPrefs.Exists(static id => SignatureSchemes.RequestsSha256In12((TlsSignatureScheme)id));
			bool accepts13 = VerifyPrefs.Exists(static id => SignatureSchemes.SignsHandshakes((TlsSignatureScheme)id, Versions.V13));
			return (accepts12, accepts13) switch
			{
				(false, true) => DtlsProtocols.Dtls12,
				(true, false) => DtlsProtocols.Dtls13,
				_ => DtlsProtocols.None
			};
		}
	}

	/// <summary>The runner's version range and -no-* exclusions, subject to the library's version and curve support.</summary>
	private DtlsProtocols AvailableProtocols
	{
		get
		{
			int min = MinVersion is 0 ? IsDtls ? 1 : 0 : VersionOrdinal(MinVersion);
			int max = MaxVersion is 0 ? 3 : VersionOrdinal(MaxVersion);
			DtlsProtocols protocols = DtlsProtocols.None;
			if (min <= 2 && max >= 2 && !NoDtls12)
			{
				protocols |= DtlsProtocols.Dtls12;
			}

			if (max >= 3 && !NoDtls13)
			{
				protocols |= DtlsProtocols.Dtls13;
			}

			if (protocols is DtlsProtocols.None && IsDtls && min <= 1 && !NoDtls10)
			{
				throw new UnimplementedException(Capabilities.Dtls10, "DTLS 1.0 is not supported.");
			}

			if (protocols is DtlsProtocols.None && !IsDtls && ((min <= 0 && max >= 0 && !NoDtls10) || (min <= 1 && max >= 1 && !NoTls11)))
			{
				throw new UnimplementedException(Capabilities.Tls10And11, "TLS 1.0 and 1.1 are not supported.");
			}

			// (D)TLS 1.2 ECDHE needs a classic curve. Without one bssl_shim reaches handshake failure, while the library rejects the configuration.
			bool lacksCurve = Curves.Count is not 0 && !Curves.Exists(static group => group is 23 or 24 or 25 or 29) && Psk is null;
			return lacksCurve && protocols.HasFlag(DtlsProtocols.Dtls13) ? DtlsProtocols.Dtls13 : protocols;
		}
	}

	private bool RequestsClientCertificate => VerifyPeer || RequireAnyClientCertificate;

	/// <summary>Applies the signing preferences to the key instances loaded for the credentials, preserving the exact TLS code points and their order.</summary>
	public TlsOptionsBase CreateOptions(List<TlsCertificateContext> certificates, List<ISignatureKey> rawPublicKeys, List<(ISignatureKey Key, int Index)> privateKeys, TlsEncryptedClientHelloKeyRing? echKeys)
	{
		TlsOptionsBase options = IsServer ? CreateServerOptions(certificates, rawPublicKeys, echKeys) : CreateClientOptions(certificates, rawPublicKeys);
		if (options.LocalSignatureAlgorithms is null)
		{
			foreach ((ISignatureKey key, int index) in privateKeys)
			{
				if (SignatureSchemesOf(index < 0 ? SigningPrefs : Credentials[index].SigningPrefs) is { } schemes)
				{
					(options.LocalSignatureAlgorithmsByKey ??= new(ReferenceEqualityComparer.Instance)).Add(key, schemes);
				}
			}
		}

		return options;
	}

	/// <summary>The client options of the test's protocol.</summary>
	/// <exception cref="UnimplementedException">The flags ask for DTLS-SRTP over TLS.</exception>
	/// <exception cref="AlertException">A trust anchor ID of -requested-trust-anchors does not decode.</exception>
	private TlsClientOptionsBase CreateClientOptions(List<TlsCertificateContext> certificates, List<ISignatureKey> rawPublicKeys)
	{
		List<DtlsSrtpProfile>? srtpProfiles = DatagramSrtpProfiles();
		TlsClientOptionsBase options = IsDtls
			? new DtlsClientOptions { EnabledProtocols = EnabledProtocols, SrtpProfiles = srtpProfiles }
			: new TlsClientOptions { EnabledProtocols = (TlsProtocols)(int)EnabledProtocols };
		options.TargetHost = ClientTargetHost;
		options.ClientCertificateContexts = UseOldClientCertCallback ? null : certificates;
		options.ClientRawPublicKeys = rawPublicKeys;
		options.LocalCertificateTypes = AvailableClientCertificateTypes.Count is 0 ? CredentialTypes : [.. AvailableClientCertificateTypes.Select(ToCertificateType)];
		options.LocalSignatureAlgorithms = LocalSignatureAlgorithms;
		options.AcceptedCertificateTypes = PeerCertificateTypes;
		options.RawPublicKeyValidationCallback = AcceptRawPublicKey;
		// The context's validator controls status_request, while each connection validates using its own flags.
		options.CertificateValidator = new ShimCertificateValidator(this);
		options.RequestedTrustAnchorIds = RequestedTrustAnchors is null ? null : [.. ParseTrustAnchorIds(RequestedTrustAnchors)];
		// bssl_shim checks none of the timestamps that it asked for, and compares the list that the engine received.
		options.SignedCertificateTimestampValidationCallback = EnableSignedCertificateTimestamps ? static _ => true : null;
		options.CipherSuites = CipherSuites;
		options.KeyExchangeGroups = KeyExchangeGroups;
		options.AcceptedSignatureAlgorithms = SignatureSchemesOf(VerifyPrefs);
		options.ApplicationProtocols = ParseAlpnList(AdvertiseAlpn);
		options.AllowResumption = !NoTicket;
		// BoringSSL clients take a TLS 1.2 server without extended_master_secret.
		options.AllowLegacyMainSecret = true;
		// BoringSSL clients send their first key share in the same group on every connection, and the HelloRetryRequest tests expect the resumption to ask for its share again.
		options.RememberKeyExchangeGroups = false;
		options.UseGrease = EnableGrease;
		options.ClientHelloLayout = PermuteExtensions ? TlsClientHelloLayout.CreatePermuted() : null;
		options.EncryptedClientHelloConfigList = EchConfigList;
		options.EncryptedClientHelloRequired = RejectUnusableEchConfig;
		options.UseEncryptedClientHelloGrease = EnableEchGrease;
		options.InitialKeyShareGroups = KeyShares?.ConvertAll(static group => (TlsKeyExchangeGroup)group);
		if (Psk is not null)
		{
			options.PskIdentity = PskIdentityBytes;
			options.PskKey = Encoding.Latin1.GetBytes(Psk);
			options.AllowShortPskKey = true;
		}

		if (PreSharedKeyCredential is var (psk, _))
		{
			options.PskIdentity = psk.PskIdentity;
			options.PskKey = psk.PskKey;
			options.UsePskImporter = true;
			options.PskImporterContext = psk.PskContext;
			options.CipherSuites ??= DefaultSuitesWithoutDtls12Psk;
		}

		return options;
	}

	/// <summary>
	/// The server options of the test's protocol, with <paramref name="certificates" /> as the server certificates; none for a context that routes certificate handshakes through NeedsConfiguration.
	/// </summary>
	/// <exception cref="UnimplementedException">The flags ask for DTLS-SRTP over TLS.</exception>
	private TlsServerOptionsBase CreateServerOptions(List<TlsCertificateContext> certificates, List<ISignatureKey> rawPublicKeys, TlsEncryptedClientHelloKeyRing? echKeys)
	{
		List<DtlsSrtpProfile>? srtpProfiles = DatagramSrtpProfiles();
		// BoringSSL servers never send HelloVerifyRequest or a cookie, and the runner's TCP connection has no spoofed sources.
		TlsServerOptionsBase options = IsDtls
			? new DtlsServerOptions { EnabledProtocols = EnabledProtocols, SrtpProfiles = srtpProfiles, CookieRequired = false }
			: new TlsServerOptions { EnabledProtocols = (TlsProtocols)(int)EnabledProtocols };
		options.ServerCertificateContexts = certificates;
		options.ServerRawPublicKeys = rawPublicKeys;
		// A server without credentials takes these from the configuration that it selects by server name.
		if (certificates.Count + rawPublicKeys.Count is not 0)
		{
			options.LocalCertificateTypes = CredentialTypes;
			options.AcceptedCertificateTypes = PeerCertificateTypes;
			options.LocalSignatureAlgorithms = LocalSignatureAlgorithms;
			options.AcceptedSignatureAlgorithms = SignatureSchemesOf(VerifyPrefs);
			options.ClientCertificateIssuers = ClientCaList;
			options.RawPublicKeyValidationCallback = AcceptRawPublicKey;
			// Both flags request a client certificate, but bssl_shim applies -verify-peer last, clearing SSL_VERIFY_FAIL_IF_NO_PEER_CERT.
			options.ClientCertificateRequested = RequestsClientCertificate;
			options.ClientCertificateRequired = RequireAnyClientCertificate && !VerifyPeer;
		}

		// The runner expects the default server credential to serve unrecognized names.
		options.AllowUnrecognizedServerName = true;
		// GREASE-Server-TLS13 expects a GREASE extension in TLS 1.3 tickets.
		options.UseGrease = true;
		options.CipherSuites = CipherSuites;
		options.KeyExchangeGroups = KeyExchangeGroups;
		options.ApplicationProtocols = ServerApplicationProtocols;
		// -no-ticket (SSL_OP_NO_TICKET): the server issues no tickets, so 1.2 sessions resume by session ID and 1.3 sessions do not resume.
		options.TicketsPerHandshake = NoTicket ? 0 : 2;
		// The scope holds the session ID context, so that only servers with the same context resume each other's sessions.
		options.ResumptionScope = (byte[])[.. "bogo-shim:"u8, .. ResumptionScope];
		options.ResumptionKeys = ServerResumptionKeys;
		options.EncryptedClientHelloKeys = echKeys;
		if (Psk is not null)
		{
			options.PskKeyResolver = EnablePsk;
			options.PskIdentityHint = PskIdentityBytes;
			options.AllowShortPskKey = true;
		}

		if (PreSharedKeyCredential is var (psk, _))
		{
			// The engine requests the external identity underlying the imported PSK.
			options.PskKeyResolver = EnablePsk;
			options.UsePskImporter = true;
			options.PskImporterContext = psk.PskContext;
			options.CipherSuites ??= DefaultSuitesWithoutDtls12Psk;
		}

		return options;
	}

	public DtlsEngineOptions CreateSessionOptions(TimeProvider clock)
	{
		return new DtlsEngineOptions
		{
			// The runner's framing has no MTU of its own.
			// BoringSSL writes application records up to 16 KiB whatever its MTU, while the library keeps every record within DatagramMtu, so without -mtu the shim takes the largest datagram.
			DatagramMtu = Mtu is 0 ? 65507 : Mtu,
			TimeProvider = clock,
			InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(InitialTimeoutMs),
			// DTLS-Replay-NonMonotonic-* exercises BoringSSL's 256-record replay window.
			// The library uses 64 records for DTLS 1.2.
			ReplayWindowSize = 256,
			HandshakeTimeout = HandshakeTimeout
		};
	}

	/// <summary>Lets a context take raw public keys, which it does only with a validation callback.</summary>
	/// <remarks>The shim resolves NeedsCertificateValidation itself, as it does for certificates, so the callback is never invoked.</remarks>
	private static readonly TlsRawPublicKeyValidationCallback AcceptRawPublicKey = static (_, _) => true;

	/// <summary>Lets a server context take PSKs, which it does only with a resolver.</summary>
	/// <remarks>The session asks the shim at NeedsPreSharedKey, so the resolver is never invoked.</remarks>
	private static readonly TlsPskKeyResolver EnablePsk = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);

	/// <summary>Accepted peer certificate types, or null for BoringSSL's X.509 default.</summary>
	private List<TlsCertificateType>? PeerCertificateTypes => AcceptedPeerCertificateTypes.Count is 0 ? null : [.. AcceptedPeerCertificateTypes.Select(ToCertificateType)];

	/// <summary>Pairs the flags by position, not config_id: several ECH configs can have the same identifier.</summary>
	/// <exception cref="ShimException">The counts differ or a key's KEM disagrees with its config.</exception>
	public TlsEncryptedClientHelloKeyRing? CreateEchKeyRing()
	{
		int count = EchServerConfigs.Count;
		if (count != EchServerKeys.Count || count != EchIsRetryConfig.Count || EchServerKems.Count is not 0 && count != EchServerKems.Count)
		{
			throw new ShimException("-ech-server-config, -ech-server-key, -ech-is-retry-config, and (if set) -ech-server-kem flags must match.");
		}

		if (count is 0)
		{
			return null;
		}

		TlsEncryptedClientHelloKey[] keys = new TlsEncryptedClientHelloKey[count];
		for (int i = 0; i < count; ++i)
		{
			// bssl_shim imports the private key with the specified KEM; the library takes it from the config.
			ushort kem = EchServerKems.Count is 0 ? (ushort)TlsHpkeKem.DhKemX25519 : EchServerKems[i];
			if (EchConfig.Parse(EchServerConfigs[i]).KemId != kem)
			{
				throw new ShimException($"ECH server key {i} uses KEM {kem}, which does not match its config.");
			}

			keys[i] = new TlsEncryptedClientHelloKey(EchServerConfigs[i], EchServerKeys[i], EchIsRetryConfig[i] is not 0);
		}

		return new TlsEncryptedClientHelloKeyRing(keys);
	}

	/// <summary>
	/// The server's session ID context: that of its credentials when they have one, as SSL_CREDENTIAL_set1_session_id_context sets it for sessions made with the credential, or else the context's.
	/// </summary>
	/// <exception cref="UnimplementedException">Credentials have different session ID contexts, or only some X.509 credentials have one: the library scopes resumption per configuration.</exception>
	private byte[] ResumptionScope
	{
		get
		{
			List<byte[]> scopes = [.. Credentials.Select(static credential => credential.SessionIdContext).OfType<byte[]>().DistinctBy(Convert.ToBase64String)];
			return scopes switch
			{
				[] => SessionIdContext,
				[var scope] when Credentials.TrueForAll(credential => credential.SessionIdContext is not null || credential.Kind is not CredentialKind.X509) => scope,
				_ => throw new UnimplementedException(Capabilities.ResumptionContext, "Credentials with session ID contexts of their own: the library scopes resumption per configuration.")
			};
		}
	}

	/// <summary>Whether a peer's raw public key passes -expect-peer-rpk-sha256, as VerifyRawPublicKeyCallback in test_config.cc checks it.</summary>
	public bool MatchesExpectedRawPublicKey(ReadOnlySpan<byte> subjectPublicKeyInfo)
	{
		return ExpectPeerRawPublicKeySha256 is not { } expected || SHA256.HashData(subjectPublicKeyInfo).AsSpan().SequenceEqual(expected);
	}

	/// <summary>
	/// The types of the X.509 and raw public key credentials as BoringSSL prefers them, in the order in which the test adds them and the default one last; null unless there are both, which leaves nothing to order.
	/// </summary>
	/// <remarks>With -use-old-client-cert-callback, a client has its default credential only once the server asks for a certificate.</remarks>
	private List<TlsCertificateType>? CredentialTypes
	{
		get
		{
			IEnumerable<CredentialKind> kinds = Credentials.Select(static credential => credential.Kind);
			if (CertFile is not null && !UseOldClientCertCallback)
			{
				kinds = kinds.Append(CredentialKind.X509);
			}

			List<TlsCertificateType> types = [.. kinds.Where(static kind => kind is not CredentialKind.PreSharedKey).Select(static kind => kind is CredentialKind.X509 ? TlsCertificateType.X509 : TlsCertificateType.RawPublicKey).Distinct()];
			return types.Count is 2 ? types : null;
		}
	}

	private static TlsCertificateType ToCertificateType(int value)
	{
		return value switch
		{
			(int)TlsCertificateType.X509 => TlsCertificateType.X509,
			(int)TlsCertificateType.RawPublicKey => TlsCertificateType.RawPublicKey,
			_ => throw new UnimplementedException(Capabilities.CertificateType, $"Unsupported certificate type {value}.")
		};
	}

	/// <summary>The PSK that the server accepts for an identity, or null.</summary>
	public byte[]? FindPsk(ReadOnlySpan<byte> identity)
	{
		if (PreSharedKeyCredential is var (psk, _))
		{
			return identity.SequenceEqual(psk.PskIdentity) ? psk.PskKey : null;
		}

		return Psk is not null && identity.SequenceEqual(PskIdentityBytes) ? Encoding.Latin1.GetBytes(Psk) : null;
	}

	private byte[] PskIdentityBytes => PskIdentity is { Length: > 0 } identity ? Encoding.Latin1.GetBytes(identity) : throw new UnimplementedException(Capabilities.EmptyPskIdentity, "The library needs a PSK identity of at least one byte.");

	private List<TlsCipherSuite>? CipherSuites => Cipher is null ? null :
	[
		.. Cipher.Split(':', StringSplitOptions.RemoveEmptyEntries).Select(static name => name.StartsWith("TLS_", StringComparison.Ordinal) && Enum.TryParse(name, out TlsCipherSuite suite) && Enum.IsDefined(suite)
			? suite
			: throw new UnimplementedException(Capabilities.CipherSuite, $"Unsupported cipher rule '{name}'."))
	];

	/// <summary>The signature schemes of -verify-prefs or -signing-prefs, or null for the default.</summary>
	/// <exception cref="UnimplementedException">A scheme that <see cref="TlsSignatureScheme" /> does not define, such as one with SHA-1 (RFC 9155).</exception>
	private static List<TlsSignatureScheme>? SignatureSchemesOf(List<ushort> prefs)
	{
		return Defined(prefs, static id => (TlsSignatureScheme)id, Capabilities.SignatureScheme, static id => $"Unsupported signature scheme 0x{id:X4}.");
	}

	private List<TlsKeyExchangeGroup>? KeyExchangeGroups => Defined(Curves, static id => (TlsKeyExchangeGroup)id, Capabilities.KeyExchangeGroup, static id => $"Unsupported group {id}.");

	/// <summary>Maps code points in runner preference order, returning null for the library default when none are specified.</summary>
	/// <exception cref="UnimplementedException">The library does not define a code point.</exception>
	private static List<T>? Defined<T>(List<ushort> ids, Func<ushort, T> convert, Capability capability, Func<ushort, string> refusal) where T : struct, Enum
	{
		return ids.Count is 0 ? null : ids.ConvertAll(id => convert(id) is var value && Enum.IsDefined(value) ? value : throw new UnimplementedException(capability, refusal(id)));
	}

	/// <summary>The server's ALPN choice: -select-alpn, none for -decline-alpn, and for -reject-alpn a name that no client offers, which fails as no overlap does.</summary>
	private List<SslApplicationProtocol>? ServerApplicationProtocols
	{
		get
		{
			if (RejectAlpn)
			{
				return [new SslApplicationProtocol("bogo-shim-rejects-alpn")];
			}

			if (DeclineAlpn || SelectAlpn is null)
			{
				return null;
			}

			return SelectAlpn.Length is 0 ? throw new UnimplementedException(Capabilities.AlpnEdgeCases, "The library cannot select an empty ALPN protocol.") : [new SslApplicationProtocol(Encoding.Latin1.GetBytes(SelectAlpn))];
		}
	}

	private static List<SslApplicationProtocol>? ParseAlpnList(string? wire)
	{
		if (wire is null)
		{
			return null;
		}

		byte[] bytes = Encoding.Latin1.GetBytes(wire);
		List<SslApplicationProtocol> protocols = [];
		int offset = 0;
		while (offset < bytes.Length)
		{
			int length = bytes[offset++];
			if (length is 0 || offset + length > bytes.Length)
			{
				throw new UnimplementedException(Capabilities.AlpnEdgeCases, "The library cannot advertise an empty or truncated ALPN protocol.");
			}

			protocols.Add(new SslApplicationProtocol(bytes.AsSpan(offset, length).ToArray()));
			offset += length;
		}

		return protocols;
	}

	/// <exception cref="UnimplementedException">The flags ask for DTLS-SRTP over TLS.</exception>
	private List<DtlsSrtpProfile>? DatagramSrtpProfiles()
	{
		List<DtlsSrtpProfile>? profiles = ParseSrtpProfiles(SrtpProfiles);
		return IsDtls || profiles is not { Count: > 0 } ? profiles : throw new UnimplementedException(Capabilities.SrtpProfile, "DTLS-SRTP is negotiated over DTLS alone.");
	}

	private static List<DtlsSrtpProfile>? ParseSrtpProfiles(string? names)
	{
		return names is null ? null :
		[
			.. names.Split(':', StringSplitOptions.RemoveEmptyEntries).Select(static name => name switch
			{
				"SRTP_AES128_CM_SHA1_80" => DtlsSrtpProfile.Aes128CmHmacSha1_80,
				"SRTP_AES128_CM_SHA1_32" => DtlsSrtpProfile.Aes128CmHmacSha1_32,
				"SRTP_AEAD_AES_128_GCM" => DtlsSrtpProfile.AeadAes128Gcm,
				"SRTP_AEAD_AES_256_GCM" => DtlsSrtpProfile.AeadAes256Gcm,
				_ => throw new UnimplementedException(Capabilities.SrtpProfile, $"Unsupported SRTP profile '{name}'.")
			})
		];
	}

	/// <summary>
	/// Orders the wire versions, which count down in DTLS: 1 to 3 for DTLS 1.0, 1.2 and 1.3, and 0 to 3 for TLS 1.0 to 1.3.
	/// </summary>
	private int VersionOrdinal(ushort version)
	{
		return (IsDtls, version) switch
		{
			(true, 0xFEFF) => 1,
			(true, 0xFEFD) => 2,
			(true, 0xFEFC) => 3,
			(false, 0x0301) => 0,
			(false, 0x0302) => 1,
			(false, 0x0303) => 2,
			(false, 0x0304) => 3,
			_ => throw new UnimplementedException(Capabilities.Version, $"Unsupported version 0x{version:X4}.")
		};
	}
}
