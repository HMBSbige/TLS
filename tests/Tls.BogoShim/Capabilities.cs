using System.Text.Json;

namespace Tls.BogoShim;

/// <summary>Something a test needs that the library or the shim lacks; the shim exits with 89 for it, so that the runner skips the test.</summary>
/// <param name="Id">Grouping key for skipped tests in eng/Bogo.</param>
/// <param name="Description">Reason shown for this skip in the report.</param>
internal sealed record Capability(string Id, string Description)
{
	/// <summary>The shim finds it only during the connection, from a message of the runner, so the -bogo-explain run cannot report it.</summary>
	public bool AtRuntime { get; init; }

	/// <summary>A skip for it points at a defect of the shim, the library or the test selection, which eng/Bogo reports as a problem.</summary>
	public bool IsProblem { get; init; }
}

/// <summary>Missing capability and the flag or failed check that identifies it.</summary>
internal sealed record MissingCapability(Capability Capability, string Detail);

/// <summary>Capability catalog exposed by -bogo-capabilities.</summary>
internal static class Capabilities
{
	/// <summary>The only argument with which the shim writes the catalog to stdout and exits.</summary>
	public const string Flag = "-bogo-capabilities";

	private static readonly List<Capability> All = [];

	// Unsupported library features.

	public static readonly Capability ServerOcspCallbackFailure = Add("server-ocsp-callback-failure", "A server whose OCSP callback fails the handshake: the library staples the response of the TlsCertificateContext, and has no callback.");

	public static readonly Capability Alps = Add("alps", "ALPS, the application settings of draft-vvv-tls-alps, which the library does not implement.");

	public static readonly Capability QuicTransportParameters = Add("quic-transport-parameters", "QUIC transport parameters, which do not apply to TLS and DTLS.");

	public static readonly Capability DelegatedCredentials = Add("delegated-credentials", "Delegated credentials (RFC 9345), which the library does not implement.");

	public static readonly Capability TrustAnchorIds = Add("trust-anchor-ids", "Trust anchor identifiers (draft-ietf-tls-trust-anchor-ids), which the library does not implement.");

	public static readonly Capability EarlyData = Add("early-data", "0-RTT, which the library does not support.");

	public static readonly Capability Renegotiation = Add("renegotiation", "(D)TLS 1.2 renegotiation, which the library does not support.");

	public static readonly Capability Npn = Add("npn", "NPN, which the library does not implement.");

	public static readonly Capability FalseStart = Add("false-start", "False Start, which the library does not support: it writes application data only after the handshake.");

	public static readonly Capability Dtls10 = Add("dtls10", "DTLS 1.0, which the library does not implement (RFC 8996).");

	public static readonly Capability Tls10And11 = Add("tls10-tls11", "TLS 1.0 and 1.1, which the library does not implement (RFC 8996).");

	public static readonly Capability ChannelId = Add("channel-id", "Channel ID, Google's draft-balfanz-tls-channelid, which the library does not implement.");

	public static readonly Capability ChannelBinding = Add("channel-binding", "Channel bindings such as tls-unique (RFC 5929), which the library does not offer.");

	public static readonly Capability Pake = Add("pake", "PAKE credentials (SPAKE2+), which the library does not implement.");

	public static readonly Capability CompliancePolicy = Add("compliance-policy", "BoringSSL's compliance policies (FIPS, WPA3, CNSA), which choose suites, groups and signature algorithms the library has no policy option for.");

	public static readonly Capability Sha256ClientCertificate = Add("sha256-client-certificate", "Keeping only the SHA-256 of the client certificate in the session, which the library does not do.");

	public static readonly Capability CustomCertificateCompression = Add("custom-certificate-compression", "Certificate compression algorithms that the application installs; the library implements those of IANA alone.");

	public static readonly Capability ServerPadding = Add("server-padding", "BoringSSL's experimental padding the client asks the server for, which the library does not implement.");

	public static readonly Capability FallbackScsv = Add("fallback-scsv", "Sending TLS_FALLBACK_SCSV, which a client sends only when it retries with a lower version; the library never retries.");

	public static readonly Capability Jdk11Workaround = Add("jdk11-workaround", "BoringSSL's workaround for the TLS 1.3 bugs of JDK 11 clients, which the library does not have.");

	// Features without a library API.

	public static readonly Capability ReverifyOnResume = Add("reverify-on-resume", "Validating the certificate again on resumption: a resumed session keeps what the original handshake validated, and the library has no callback for it.");

	public static readonly Capability SignatureAlgorithmPreferences = Add("signature-algorithm-preferences", "Ordering or restricting the signature algorithms that the shim signs with (-signing-prefs) or that a server's CertificateRequest lists (-verify-prefs on a server), and reporting those that the peer lists (-expect-peer-verify-pref), which the library has no option for. A client's -verify-prefs is SignatureAlgorithms, and -signing-prefs that list the only scheme of the key, as those for an ML-DSA or Ed25519 key do, restrict nothing.");

	public static readonly Capability KeyExchangeGroupPreferences = Add("key-exchange-group-preferences", "Equal preference between groups of a server (-curves-flags), or key shares that a client picks by a hint of the server's groups (-server-supported-groups-hint), which the library has no option for: a server goes by the order of its KeyExchangeGroups, and InitialKeyShareGroups names a client's key shares.");

	public static readonly Capability TicketCallbacks = Add("ticket-callbacks", "Session ticket callbacks, renewal and skipping: the server's ticket key stays inside its context.");

	public static readonly Capability KeyUpdateOnDemand = Add("key-update-on-demand", "Sending KeyUpdate when the application asks: the library updates its keys on its own.");

	public static readonly Capability SendAlert = Add("send-alert", "Sending an alert that the application chooses, which the library has no API for.");

	public static readonly Capability AlpnEdgeCases = Add("alpn-edge-cases", "ALPN outside RFC 7301: accepting a protocol that the client did not offer, or an empty or truncated protocol, which the library refuses by design.");

	public static readonly Capability MessageCallback = Add("message-callback", "The message callback, which the library does not have.");

	public static readonly Capability AsyncPrivateKey = Add("async-private-key", "Asynchronous private key operations: the library signs synchronously through ISignatureKey.");

	public static readonly Capability ClientHelloCallback = Add("client-hello-callback", "Callbacks that refuse a ClientHello before the handshake (the early callback, the DDoS callback), which the library does not have.");

	public static readonly Capability CertificateCallback = Add("certificate-callback", "A certificate callback that fails the handshake, which the library does not have.");

	public static readonly Capability AsynchronousIo = Add("asynchronous-io", "Reads and writes that the transport leaves half done, or reads that peek: the engine consumes and protects whole records.");

	public static readonly Capability RecordSizes = Add("record-sizes", "Choosing the size of each application record the shim sends, or a smaller maximum, which the library has no option for.");

	public static readonly Capability TrafficSecrets = Add("traffic-secrets", "Exporting the traffic secrets (key logging), which the library does not do.");

	public static readonly Capability HandshakeNeverDone = Add("handshake-never-done", "A handshake that the application never lets complete, which the library has no API for.");

	public static readonly Capability ResumptionAcrossNames = Add("resumption-across-names", "Resuming a session for another server name, which the library never does: it keeps tickets per name (RFC 9846, Appendix C.4).");

	public static readonly Capability ClientCaList = Add("client-ca-list", "The CA list of a CertificateRequest that the application sets or checks, and its certificate types: ClientCertificateIssuers takes DER names, which the shim does not map from the runner's files.");

	public static readonly Capability CertificateListLimit = Add("certificate-list-limit", "A limit on the size of the peer's certificate list (-max-cert-list), which the library has no option for.");

	public static readonly Capability EchRewind = Add("ech-rewind", "Giving up ECH from the certificate selection callback (-fail-early-callback-ech-rewind), which the library has no API for.");

	public static readonly Capability ExternalPsks = Add("external-psks", "Several external PSKs, or -psk beside a PSK credential: a client context offers one external PSK and a server context imports with one context.");

	public static readonly Capability PskSha384 = Add("psk-sha384", "An external PSK associated with SHA-384: the library imports every external PSK with SHA-256, as RFC 9258, Section 5.1 has for one without a hash of its own.");

	public static readonly Capability EmptyPskIdentity = Add("empty-psk-identity", "An empty PSK identity, which the library refuses.");

	public static readonly Capability ClientCertificateTypes = Add("client-certificate-types", "-available-client-cert-types that differ from the credentials: the library offers the certificate types of its credentials.");

	public static readonly Capability CertificateType = Add("certificate-type", "A certificate type other than X.509 and raw public keys.");

	public static readonly Capability RawPublicKeyByServerName = Add("raw-public-key-by-server-name", "A server that selects its context by server name and has a raw public key: such a context serves certificate types, so the session would not stop at NeedsConfiguration.");

	public static readonly Capability CipherSuite = Add("cipher-suite", "A cipher rule or suite that the library does not implement.");

	public static readonly Capability KeyExchangeGroup = Add("key-exchange-group", "A key exchange group that the library does not implement.");

	public static readonly Capability SignatureScheme = Add("signature-scheme", "A signature scheme that TlsSignatureScheme does not define, as the library does not implement it, such as one with SHA-1 (RFC 9155).");

	public static readonly Capability SignatureAlgorithmList = Add("signature-algorithm-list", "A -verify-prefs list that the library refuses for a client, which ShimContexts.RefusalCapability tells by the ArgumentException for SignatureAlgorithms whatever its reason: one that lists a scheme twice; one with a legacy code point of RFC 9963, which no ClientHello lists and which a server adds to its CertificateRequest itself when AllowLegacyRsaPkcs1ClientSignatures is set; one without a SHA-256 scheme while TLS 1.2 is enabled, which RFC 9325, Section 4.5 has a client request, except that for a list of ML-DSA alone the shim leaves out TLS 1.2 instead (ShimConfig.EnabledProtocols); one of rsa_pkcs1_* schemes alone while TLS 1.3 is, as those code points sign no TLS 1.3 handshake message (RFC 9846, Section 4.3.3); and an empty one, which the shim never passes, as it sets no list without -verify-prefs. A scheme that TlsSignatureScheme does not define is signature-scheme instead. BoringSSL refuses a duplicate too (sigalgs_unique in ssl/ssl_privkey.cc), but takes the other lists and fails the handshakes that need more.");

	public static readonly Capability SrtpProfile = Add("srtp-profile", "An SRTP profile that the library does not implement.");

	public static readonly Capability Version = Add("version", "A protocol version other than DTLS 1.0, 1.2 and 1.3 and TLS 1.0 to 1.3.");

	public static readonly Capability CertificateKey = Add("certificate-key", "A certificate key that the library does not take: RSA below 2048 bits, which RFC 9325, Section 4.5 forbids for servers' certificates and the library refuses for clients' certificates as well.");

	public static readonly Capability CredentialFormat = Add("credential-format", "A certificate or private key file that does not load.");

	public static readonly Capability ResumptionContext = Add("resumption-context", "A resumption that needs other context options: a new context would not hold the tickets of the session.");

	public static readonly Capability UpdateTimeout = Add("update-timeout", "Changing the initial retransmission timeout of a running session (the runner's U command), which the library has no API for.", atRuntime: true);

	public static readonly Capability Mtu = Add("mtu", "An MTU that the library does not support (the runner's M command).", atRuntime: true);

	// Defects reported by eng/Bogo.

	public static readonly Capability UnknownFlag = Add("unknown-flag", "A flag that ShimFlags neither maps nor declares unsupported; declare it in ShimFlags.Table.", isProblem: true);

	public static readonly Capability LibraryRefusal = Add("library-refusal", "The library refuses the configuration with an ArgumentException or NotSupportedException: a capability that the shim should name, or a defect of the library.", isProblem: true);

	public static readonly Capability Quic = Add("quic", "QUIC: the library implements TLS and DTLS, so the selection of the tests should not include it.", isProblem: true);

	/// <summary>Writes every capability as a JSON array, for eng/Bogo.</summary>
	public static void WriteCatalog(Stream output)
	{
		using Utf8JsonWriter writer = new(output, new JsonWriterOptions { Indented = true });
		writer.WriteStartArray();
		foreach (Capability capability in All)
		{
			writer.WriteStartObject();
			writer.WriteString("id", capability.Id);
			writer.WriteString("description", capability.Description);
			writer.WriteBoolean("atRuntime", capability.AtRuntime);
			writer.WriteBoolean("isProblem", capability.IsProblem);
			writer.WriteEndObject();
		}

		writer.WriteEndArray();
	}

	private static Capability Add(string id, string description, bool atRuntime = false, bool isProblem = false)
	{
		Capability capability = new(id, description) { AtRuntime = atRuntime, IsProblem = isProblem };
		All.Add(capability);
		return capability;
	}
}
