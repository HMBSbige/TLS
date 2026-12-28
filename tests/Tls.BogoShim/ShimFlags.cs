using System.Globalization;
using System.Security.Cryptography;

namespace Tls.BogoShim;

/// <summary>Parses the bssl_shim command-line flags defined in ssl/test/test_config.cc.</summary>
/// <remarks>
/// A flag is mapped, declared unsupported with the capability that it needs, or unknown.
/// The last two make the shim exit with 89, so the runner skips the test as unimplemented.
/// eng/Bogo counts the skips by capability and reports a skip for an unknown flag as a problem, so that a flag that a new runner adds, or a mapping deleted by mistake, is not lost among the skips.
/// </remarks>
internal static class ShimFlags
{
	private static readonly Dictionary<string, Flag> Table = new(StringComparer.Ordinal)
	{
		["-port"] = Int(static (config, value) => config.Port = value),
		["-ipv6"] = Bool(static config => config.UseIpv6 = true),
		["-shim-id"] = Text(static (config, value) => config.ShimId = ulong.Parse(value, CultureInfo.InvariantCulture)),
		["-server"] = Bool(static config => config.IsServer = true),
		["-dtls"] = Bool(static config => config.IsDtls = true),
		["-quic"] = Bool(static config => config.IsQuic = true),
		["-resume-count"] = Int(static (config, value) => config.ResumeCount = value),
		// The engine has no blocking I/O or callbacks to make asynchronous, so -async changes nothing.
		["-async"] = Bool(static _ => { }),
		["-implicit-handshake"] = Bool(static config => config.ImplicitHandshake = true),
		// bssl_shim ignores the trust anchor and accepts the peer unless -verify-fail says otherwise.
		["-trust-cert"] = Text(static (_, _) => { }),
		// The engine uses the configured credential regardless of when bssl_shim would install it.
		["-use-early-callback"] = Bool(static _ => { }),

		// Protocol version flags use wire encodings.
		["-min-version"] = Int(static (config, value) => config.MinVersion = checked((ushort)value)),
		["-max-version"] = Int(static (config, value) => config.MaxVersion = checked((ushort)value)),
		["-no-tls13"] = Bool(static config => config.NoDtls13 = true),
		["-no-tls12"] = Bool(static config => config.NoDtls12 = true),
		["-no-tls11"] = Bool(static config => config.NoTls11 = true),
		["-no-tls1"] = Bool(static config => config.NoDtls10 = true),
		["-expect-version"] = Int(static (config, value) => config.ExpectVersion = checked((ushort)value)),

		// Certificate and key files apply to the most recently added credential, or to the default before any are added.
		["-cert-file"] = CredentialText(static (credential, value) => credential.CertFile = value, static (config, value) => config.CertFile = value),
		["-key-file"] = CredentialText(static (credential, value) => credential.KeyFile = value, static (config, value) => config.KeyFile = value),
		["-new-x509-credential"] = Bool(static config => config.Credentials.Add(new CredentialConfig())),
		["-new-rpk-credential"] = Bool(static config => config.Credentials.Add(new CredentialConfig { Kind = CredentialKind.RawPublicKey })),
		// bssl_shim imports TLS 1.3 external PSK credentials using RFC 9258 (SSL_CREDENTIAL_new_pre_shared_key).
		["-new-psk-credential"] = Bool(static config => config.Credentials.Add(new CredentialConfig { Kind = CredentialKind.PreSharedKey })),
		["-psk-importer-key"] = Text(static (config, value) => LastCredential(config, "-psk-importer-key").PskKey = Convert.FromBase64String(value)),
		["-psk-importer-identity"] = Text(static (config, value) => LastCredential(config, "-psk-importer-identity").PskIdentity = Convert.FromBase64String(value)),
		["-psk-importer-context"] = Text(static (config, value) => LastCredential(config, "-psk-importer-context").PskContext = Convert.FromBase64String(value)),
		["-psk-importer-sha256"] = Bool(static config => LastCredential(config, "-psk-importer-sha256").PskHash = HashAlgorithmName.SHA256),
		["-psk-importer-sha384"] = Bool(static config => LastCredential(config, "-psk-importer-sha384").PskHash = HashAlgorithmName.SHA384),
		// Maps SSL_CREDENTIAL_set_must_match_issuer to TlsCertificateContext.Create's requireAcceptableIssuer argument.
		["-must-match-issuer"] = Bool(static config => LastCredential(config, "-must-match-issuer").MustMatchIssuer = true),
		["-expect-selected-credential"] = Int(static (config, value) => config.ExpectSelectedCredential = value),
		["-use-old-client-cert-callback"] = Bool(static config => config.UseOldClientCertCallback = true),

		["-verify-peer"] = Bool(static config => config.VerifyPeer = true),
		["-require-any-client-certificate"] = Bool(static config => config.RequireAnyClientCertificate = true),
		["-verify-fail"] = Bool(static config => config.VerifyFail = true),
		// bssl_shim's custom and default verify callbacks both accept unless -verify-fail and differ only in the alert, which the library picks.
		["-use-custom-verify-callback"] = Bool(static _ => { }),
		["-expect-verify-result"] = Bool(static config => config.ExpectVerifyResult = true),
		["-expect-no-peer-cert"] = Bool(static config => config.ExpectNoPeerCertificate = true),

		// Raw public keys (RFC 7250).
		["-accepted-peer-cert-types"] = Int(static (config, value) => config.AcceptedPeerCertificateTypes.Add(value)),
		["-available-client-cert-types"] = Int(static (config, value) => config.AvailableClientCertificateTypes.Add(value)),
		["-expect-peer-certificate-type"] = Int(static (config, value) => config.ExpectPeerCertificateType = value),
		["-expect-peer-rpk-sha256"] = Text(static (config, value) => config.ExpectPeerRawPublicKeySha256 = Convert.FromBase64String(value)),

		["-cipher"] = Text(static (config, value) => config.Cipher = value),
		["-curves"] = Int(static (config, value) => config.Curves.Add(checked((ushort)value))),
		// SSL_CTX_set_verify_algorithm_prefs is AcceptedSignatureAlgorithms on either side.
		["-verify-prefs"] = Int(static (config, value) => config.VerifyPrefs.Add(checked((ushort)value))),
		// SSL_set_signing_algorithm_prefs, or SSL_CREDENTIAL_set1_signing_algorithm_prefs for a credential; see ShimConfig.LocalSignatureAlgorithms.
		["-signing-prefs"] = CredentialText(static (credential, value) => credential.SigningPrefs.Add(ushort.Parse(value, CultureInfo.InvariantCulture)), static (config, value) => config.SigningPrefs.Add(ushort.Parse(value, CultureInfo.InvariantCulture))),
		["-expect-peer-verify-pref"] = Int(static (config, value) => config.ExpectPeerVerifyPrefs.Add(checked((ushort)value))),
		// The runner checks none of the names that a server's CertificateRequest lists; ClientAuthenticationTests.ClientCertificateIssuers_AreTheAuthoritiesThatGuideTheClient does.
		["-use-client-ca-list"] = Text(static (config, value) => config.ClientCaList = ShimConfig.ParseNames(value)),
		["-expect-client-ca-list"] = Text(static (config, value) => config.ExpectClientCaList = ShimConfig.ParseNames(value)),
		["-expect-certificate-types"] = Text(static (config, value) => config.ExpectCertificateTypes = Convert.FromBase64String(value)),
		["-host-name"] = Text(static (config, value) => config.HostName = value),
		["-expect-server-name"] = Text(static (config, value) => config.ExpectServerName = value),
		["-expect-no-server-name"] = Bool(static config => config.ExpectNoServerName = true),
		["-no-server-name-ack"] = Bool(static config => config.NoServerNameAck = true),
		["-advertise-alpn"] = Text(static (config, value) => config.AdvertiseAlpn = value),
		["-expect-alpn"] = Text(static (config, value) => config.ExpectAlpn = value),
		["-select-alpn"] = Text(static (config, value) => config.SelectAlpn = value),
		["-expect-advertised-alpn"] = Text(static (config, value) => config.ExpectAdvertisedAlpn = value),
		["-decline-alpn"] = Bool(static config => config.DeclineAlpn = true),
		["-reject-alpn"] = Bool(static config => config.RejectAlpn = true),
		["-srtp-profiles"] = Text(static (config, value) => config.SrtpProfiles = value),
		["-psk"] = Text(static (config, value) => config.Psk = value),
		["-psk-identity"] = Text(static (config, value) => config.PskIdentity = value),
		["-expect-hrr"] = Bool(static config => config.ExpectHelloRetryRequest = true),
		["-expect-no-hrr"] = Bool(static config => config.ExpectNoHelloRetryRequest = true),
		["-enable-grease"] = Bool(static config => config.EnableGrease = true),
		// SSL_set_permute_extensions permutes the ClientHello alone: TlsClientHelloLayout.CreatePermuted() for a client, nothing for a server.
		["-permute-extensions"] = Bool(static config => config.PermuteExtensions = true),

		// Encrypted Client Hello (RFC 9849).
		// Each ECH configuration has a corresponding private key and retry flag.
		["-ech-config-list"] = Text(static (config, value) => config.EchConfigList = Convert.FromBase64String(value)),
		["-enable-ech-grease"] = Bool(static config => config.EnableEchGrease = true),
		["-reject-unusable-ech-config"] = Bool(static config => config.RejectUnusableEchConfig = true),
		["-ech-server-config"] = Text(static (config, value) => config.EchServerConfigs.Add(Convert.FromBase64String(value))),
		["-ech-server-key"] = Text(static (config, value) => config.EchServerKeys.Add(Convert.FromBase64String(value))),
		["-ech-server-kem"] = Int(static (config, value) => config.EchServerKems.Add(checked((ushort)value))),
		["-ech-is-retry-config"] = Int(static (config, value) => config.EchIsRetryConfig.Add(value)),
		["-expect-ech-accept"] = Bool(static config => config.ExpectEchAccept = true),
		["-expect-ech-retry-configs"] = Text(static (config, value) => config.ExpectEchRetryConfigs = Convert.FromBase64String(value)),
		["-expect-no-ech-retry-configs"] = Bool(static config => config.ExpectNoEchRetryConfigs = true),
		["-expect-ech-name-override"] = Text(static (config, value) => config.ExpectEchNameOverride = value),
		["-expect-no-ech-name-override"] = Bool(static config => config.ExpectNoEchNameOverride = true),

		["-no-ticket"] = Bool(static config => config.NoTicket = true),
		["-session-id-context"] = CredentialText(static (credential, value) => credential.SessionIdContext = Convert.FromBase64String(value), static (config, value) => config.SessionIdContext = Convert.FromBase64String(value)),
		["-resumption-delay"] = Int(static (config, value) => config.ResumptionDelaySeconds = value),
		["-expect-session-miss"] = Bool(static config => config.ExpectSessionMiss = true),
		// bssl_shim checks on every connection of a client, without these flags too, whether it cached a new session (ShimConnection.CheckNewSessionOfHandshake and CheckNewSessionOfExchange).
		["-expect-no-session"] = Bool(static config => config.ExpectNoSession = true),
		["-expect-session-id"] = Bool(static config => config.ExpectSessionId = true),
		["-expect-no-session-id"] = Bool(static config => config.ExpectNoSessionId = true),
		// bssl_shim checks early data only for TLS, and the library supports 0-RTT for neither protocol.
		["-expect-early-data-reason"] = Text(static (_, _) => { }),
		["-enable-early-data"] = Bool(static _ => { }),

		["-mtu"] = Int(static (config, value) => config.Mtu = value),
		["-initial-timeout-duration-ms"] = Int(static (config, value) => config.InitialTimeoutMs = value),
		// Shim-only diagnostic option (see ShimConfig.OneRecordPerDatagram).
		["-one-record-per-datagram"] = Bool(static config => config.OneRecordPerDatagram = true),

		["-shim-writes-first"] = Bool(static config => config.ShimWritesFirst = true),
		["-repeat-shim-initial-write"] = Int(static (config, value) => config.RepeatShimInitialWrite = value),
		["-check-close-notify"] = Bool(static config => config.CheckCloseNotify = true),
		["-shim-shuts-down"] = Bool(static config => config.ShimShutsDown = true),
		["-use-exporter-between-reads"] = Bool(static config => config.UseExporterBetweenReads = true),
		["-key-update"] = Bool(static config => config.KeyUpdate = true),
		["-key-update-before-read"] = Bool(static config => config.KeyUpdateBeforeRead = true),
		// The engine returns a record's data whole, and the runner sees only what the shim writes back, which the size of a read does not change.
		["-read-size"] = Int(static (_, _) => { }),
		// bssl_shim's extra SSL_do_handshake call succeeds on an established connection.
		["-no-op-extra-handshake"] = Bool(static _ => { }),
		["-handshake-twice"] = Bool(static _ => { }),

		["-expect-cipher"] = Int(static (config, value) => config.ExpectCipher = value),
		["-expect-curve-id"] = Int(static (config, value) => config.ExpectCurveId = value),
		["-expect-peer-signature-algorithm"] = Int(static (config, value) => config.ExpectPeerSignatureAlgorithm = value),
		["-expect-extended-master-secret"] = Bool(static config => config.ExpectExtendedMasterSecret = true),
		["-expect-peer-cert-file"] = Text(static (config, value) => config.ExpectPeerCertFile = value),
		// The library's (D)TLS 1.2 client refuses a server without renegotiation_info (RFC 9325, Section 3.5), so every handshake that it completes has it.
		["-expect-secure-renegotiation"] = Bool(static _ => { }),
		["-no-legacy-server-connect"] = Bool(static _ => { }),
		// The library never offers early data, which this checks of a client.
		["-expect-no-offer-early-data"] = Bool(static _ => { }),
		// Split-handshaker hints have no effect in this shim.
		["-allow-hint-mismatch"] = Bool(static _ => { }),
		["-key-shares"] = Int(static (config, value) => (config.KeyShares ??= []).Add(checked((ushort)value))),
		["-no-key-shares"] = Bool(static config => config.KeyShares = []),
		["-shim-initial-write"] = Text(static (config, value) => config.ShimInitialWrite = value),
		["-export-keying-material"] = Int(static (config, value) => config.ExportKeyingMaterial = value),
		["-export-label"] = Text(static (config, value) => config.ExportLabel = value),
		["-export-context"] = Text(static (config, value) => config.ExportContext = value),
		["-use-export-context"] = Bool(static config => config.UseExportContext = true),

		// BoGo supplies arbitrary OCSP bytes, so the server uses TlsCertificateContext.UpdateOcspResponseUnchecked.
		// Server OCSP callback flags apply uniformly across handshakes and determine each credential's stapled response.
		["-ocsp-response"] = X509CredentialText(static (credential, value) => credential.OcspResponse = value, static (config, value) => config.OcspResponse = value),
		["-use-ocsp-callback"] = Bool(static config => config.UseOcspCallback = true),
		["-set-ocsp-in-callback"] = Bool(static config => config.SetOcspInCallback = true),
		["-decline-ocsp-callback"] = Bool(static config => config.DeclineOcspCallback = true),
		["-fail-ocsp-callback"] = Bool(static config => config.FailOcspCallback = true),
		// ShimCertificateValidator requests stapling and checks the response on the client.
		["-enable-ocsp-stapling"] = Bool(static config => config.EnableOcspStapling = true),
		["-expect-ocsp-response"] = Text(static (config, value) => config.ExpectOcspResponse = Convert.FromBase64String(value)),

		// Signed certificate timestamps (RFC 6962): a server sends each credential's list from its TlsCertificateContext, and a client asks for them with a SignedCertificateTimestampValidationCallback.
		["-signed-cert-timestamps"] = X509CredentialText(static (credential, value) => credential.SignedCertificateTimestamps = value, static (config, value) => config.SignedCertificateTimestamps = value),
		["-enable-signed-cert-timestamps"] = Bool(static config => config.EnableSignedCertificateTimestamps = true),
		["-expect-signed-cert-timestamps"] = Text(static (config, value) => config.ExpectSignedCertificateTimestamps = Convert.FromBase64String(value)),

		// Trust anchor IDs (draft-ietf-tls-trust-anchor-ids); ShimConfig.ParseTrustAnchorIds decodes the lists.
		["-requested-trust-anchors"] = Text(static (config, value) => config.RequestedTrustAnchors = Convert.FromBase64String(value)),
		["-cert-properties"] = Text(static (config, value) => LastCredential(config, "-cert-properties").Properties = value),
		["-expect-peer-available-trust-anchors"] = Text(static (config, value) => config.ExpectPeerAvailableTrustAnchors = Convert.FromBase64String(value)),
		["-expect-peer-match-trust-anchor"] = Bool(static config => config.ExpectPeerMatchTrustAnchor = true),
		["-expect-no-peer-match-trust-anchor"] = Bool(static config => config.ExpectPeerMatchTrustAnchor = false),

		// Unsupported: the flags of the DTLS tests that need what the library lacks, with whether test_config.cc gives them a parameter.
		["-application-settings"] = Unsupported(Capabilities.Alps, hasValue: true),
		["-expect-peer-application-settings"] = Unsupported(Capabilities.Alps, hasValue: true),
		["-alps-use-new-codepoint"] = Unsupported(Capabilities.Alps, hasValue: true),
		["-defer-alps"] = Unsupported(Capabilities.Alps),
		["-quic-transport-params"] = Unsupported(Capabilities.QuicTransportParameters, hasValue: true),
		["-expect-quic-transport-params"] = Unsupported(Capabilities.QuicTransportParameters, hasValue: true),
		["-quic-use-legacy-codepoint"] = Unsupported(Capabilities.QuicTransportParameters, hasValue: true),
		["-new-delegated-credential"] = Unsupported(Capabilities.DelegatedCredentials),
		["-delegated-credential"] = Unsupported(Capabilities.DelegatedCredentials, hasValue: true),
		["-expect-ticket-supports-early-data"] = Unsupported(Capabilities.EarlyData),
		["-expect-accept-early-data"] = Unsupported(Capabilities.EarlyData),
		["-expect-reject-early-data"] = Unsupported(Capabilities.EarlyData),
		["-renegotiate-freely"] = Unsupported(Capabilities.Renegotiation),
		["-select-next-proto"] = Unsupported(Capabilities.Npn, hasValue: true),
		["-false-start"] = Unsupported(Capabilities.FalseStart),
		["-reverify-on-resume"] = Unsupported(Capabilities.ReverifyOnResume),
		["-use-ticket-callback"] = Unsupported(Capabilities.TicketCallbacks),
		["-use-ticket-aead-callback"] = Unsupported(Capabilities.TicketCallbacks),
		["-renew-ticket"] = Unsupported(Capabilities.TicketCallbacks),
		["-skip-ticket"] = Unsupported(Capabilities.TicketCallbacks),
		["-expect-ticket-renewal"] = Unsupported(Capabilities.TicketCallbacks),
		["-send-alert"] = Unsupported(Capabilities.SendAlert),
		["-allow-unknown-alpn-protos"] = Unsupported(Capabilities.AlpnEdgeCases),
		["-select-empty-alpn"] = Unsupported(Capabilities.AlpnEdgeCases),
		["-expect-msg-callback"] = Unsupported(Capabilities.MessageCallback, hasValue: true),
		["-private-key-delay-ms"] = Unsupported(Capabilities.AsyncPrivateKey, hasValue: true),
		["-max-cert-list"] = Unsupported(Capabilities.CertificateListLimit, hasValue: true),
		["-fail-early-callback-ech-rewind"] = Unsupported(Capabilities.EchRewind),

		// Unsupported: the flags of the TLS tests that need what the library lacks.
		["-fips-202205"] = Unsupported(Capabilities.CompliancePolicy),
		["-fips-202609"] = Unsupported(Capabilities.CompliancePolicy),
		["-wpa-202304"] = Unsupported(Capabilities.CompliancePolicy),
		["-cnsa-202407"] = Unsupported(Capabilities.CompliancePolicy),
		["-cnsa1-202603"] = Unsupported(Capabilities.CompliancePolicy),
		["-cnsa2-202603"] = Unsupported(Capabilities.CompliancePolicy),
		["-enable-channel-id"] = Unsupported(Capabilities.ChannelId),
		["-send-channel-id"] = Unsupported(Capabilities.ChannelId, hasValue: true),
		["-expect-channel-id"] = Unsupported(Capabilities.ChannelId, hasValue: true),
		["-tls-unique"] = Unsupported(Capabilities.ChannelBinding),
		["-advertise-npn"] = Unsupported(Capabilities.Npn, hasValue: true),
		["-advertise-empty-npn"] = Unsupported(Capabilities.Npn),
		["-expect-next-proto"] = Unsupported(Capabilities.Npn, hasValue: true),
		["-expect-no-next-proto"] = Unsupported(Capabilities.Npn),
		["-select-empty-next-proto"] = Unsupported(Capabilities.Npn),
		["-renegotiate-once"] = Unsupported(Capabilities.Renegotiation),
		["-renegotiate-ignore"] = Unsupported(Capabilities.Renegotiation),
		["-renegotiate-explicit"] = Unsupported(Capabilities.Renegotiation),
		["-expect-total-renegotiations"] = Unsupported(Capabilities.Renegotiation, hasValue: true),
		["-forbid-renegotiation-after-handshake"] = Unsupported(Capabilities.Renegotiation),
		["-expect-no-secure-renegotiation"] = Unsupported(Capabilities.Renegotiation),
		["-allow-false-start-without-alpn"] = Unsupported(Capabilities.FalseStart),
		["-new-spake2plusv1-credential"] = Unsupported(Capabilities.Pake),
		["-pake-context"] = Unsupported(Capabilities.Pake, hasValue: true),
		["-pake-client-id"] = Unsupported(Capabilities.Pake, hasValue: true),
		["-pake-server-id"] = Unsupported(Capabilities.Pake, hasValue: true),
		["-pake-password"] = Unsupported(Capabilities.Pake, hasValue: true),
		["-wrong-pake-role"] = Unsupported(Capabilities.Pake),
		["-jdk11-workaround"] = Unsupported(Capabilities.Jdk11Workaround),
		["-retain-only-sha256-client-cert"] = Unsupported(Capabilities.Sha256ClientCertificate),
		["-expect-sha256-client-cert"] = Unsupported(Capabilities.Sha256ClientCertificate),
		["-install-cert-compression-algs"] = Unsupported(Capabilities.CustomCertificateCompression),
		["-install-one-cert-compression-alg"] = Unsupported(Capabilities.CustomCertificateCompression, hasValue: true),
		["-install-ddos-callback"] = Unsupported(Capabilities.ClientHelloCallback),
		["-fail-ddos-callback"] = Unsupported(Capabilities.ClientHelloCallback),
		["-fail-early-callback"] = Unsupported(Capabilities.ClientHelloCallback),
		["-fail-cert-callback"] = Unsupported(Capabilities.CertificateCallback),
		["-fail-cert-callback-alert"] = Unsupported(Capabilities.CertificateCallback, hasValue: true),
		["-read-with-unfinished-write"] = Unsupported(Capabilities.AsynchronousIo),
		["-partial-write"] = Unsupported(Capabilities.AsynchronousIo),
		["-peek-then-read"] = Unsupported(Capabilities.AsynchronousIo),
		["-write-different-record-sizes"] = Unsupported(Capabilities.RecordSizes),
		["-max-send-fragment"] = Unsupported(Capabilities.RecordSizes, hasValue: true),
		["-cbc-record-splitting"] = Unsupported(Capabilities.CipherSuite),
		["-tls13-ciphers"] = Unsupported(Capabilities.CipherSuite, hasValue: true),
		["-tls13-ciphers-flags"] = Unsupported(Capabilities.CipherSuite, hasValue: true),
		["-expect-cipher-aes"] = Unsupported(Capabilities.CipherSuite, hasValue: true),
		["-expect-cipher-no-aes"] = Unsupported(Capabilities.CipherSuite, hasValue: true),
		["-curves-flags"] = Unsupported(Capabilities.KeyExchangeGroupPreferences, hasValue: true),
		["-server-supported-groups-hint"] = Unsupported(Capabilities.KeyExchangeGroupPreferences, hasValue: true),
		["-export-traffic-secrets"] = Unsupported(Capabilities.TrafficSecrets),
		["-early-write-after-message"] = Unsupported(Capabilities.EarlyData, hasValue: true),
		["-handshake-never-done"] = Unsupported(Capabilities.HandshakeNeverDone),
		["-ticket-key"] = Unsupported(Capabilities.TicketCallbacks, hasValue: true),
		["-expect-ticket-age-skew"] = Unsupported(Capabilities.TicketCallbacks, hasValue: true),
		["-resumption-across-names-enabled"] = Unsupported(Capabilities.ResumptionAcrossNames),
		["-expect-resumable-across-names"] = Unsupported(Capabilities.ResumptionAcrossNames),
		["-expect-not-resumable-across-names"] = Unsupported(Capabilities.ResumptionAcrossNames),
		["-request-server-padding"] = Unsupported(Capabilities.ServerPadding, hasValue: true),
		["-server-supports-padding"] = Unsupported(Capabilities.ServerPadding),
		["-expect-server-sent-requested-padding"] = Unsupported(Capabilities.ServerPadding),
		["-fallback-scsv"] = Unsupported(Capabilities.FallbackScsv),
		["-available-trust-anchors"] = Unsupported(Capabilities.AvailableTrustAnchorOverride, hasValue: true)
	};

	/// <summary>Parses unprefixed flags and flags for <paramref name="kind" />.</summary>
	/// <remarks>
	/// Explanation mode collects unsupported flags in <paramref name="missing" />, while normal runs throw on the first one.
	/// A parameter of an unknown flag is told apart only by not looking like a flag.
	/// </remarks>
	/// <exception cref="UnimplementedException">A flag is not supported, and <paramref name="missing" /> is null.</exception>
	/// <exception cref="ShimException">A required flag argument or credential is missing, or an integer flag has an invalid value.</exception>
	public static ShimConfig Parse(string[] args, ConnectionKind kind, List<MissingCapability>? missing = null)
	{
		ShimConfig config = new();
		for (int i = 0; i < args.Length; ++i)
		{
			string name = args[i];
			// -on-shim and -on-handshaker pick the process; the shim runs no separate handshaker, so it skips the latter.
			bool skip = false;
			if (!TryRemovePrefix(ref name, "-on-shim") && TryRemovePrefix(ref name, "-on-handshaker"))
			{
				skip = true;
			}

			ConnectionKind? only = null;
			if (TryRemovePrefix(ref name, "-on-initial"))
			{
				only = ConnectionKind.Initial;
			}
			else if (TryRemovePrefix(ref name, "-on-resume"))
			{
				only = ConnectionKind.Resume;
			}
			else if (TryRemovePrefix(ref name, "-on-retry"))
			{
				only = ConnectionKind.Retry;
			}

			if (!Table.TryGetValue(name, out Flag? flag) || flag.Unsupported is not null)
			{
				Capability capability = flag?.Unsupported ?? Capabilities.UnknownFlag;
				if (missing is null)
				{
					throw new UnimplementedException(capability, $"Unsupported flag {name}.");
				}

				missing.Add(new MissingCapability(capability, name));
				if (flag?.HasValue ?? i + 1 < args.Length && LooksLikeParameter(args[i + 1]))
				{
					++i;
				}

				continue;
			}

			string value = "";
			if (flag.HasValue)
			{
				if (++i >= args.Length)
				{
					throw new ShimException($"Missing parameter for {name}.");
				}

				value = args[i];
			}

			if (!skip && (only is null || only == kind))
			{
				try
				{
					flag.Apply(config, value);
				}
				catch (ShimException) when (missing is { Count: > 0 })
				{
					// A flag of an unsupported credential, such as -must-match-issuer after -new-delegated-credential, finds no credential; the test lacks what the unsupported flag needs anyway.
				}
			}
		}

		return config;
	}

	/// <summary>Removes a prefix followed by '-', keeping the '-', as RemovePrefix in test_config.cc does.</summary>
	private static bool TryRemovePrefix(ref string name, string prefix)
	{
		if (name.Length <= prefix.Length || !name.StartsWith(prefix, StringComparison.Ordinal) || name[prefix.Length] is not '-')
		{
			return false;
		}

		name = name.Substring(prefix.Length);
		return true;
	}

	/// <summary>The credential that a credential flag applies to: the last one added, as CredentialFlag in test_config.cc requires.</summary>
	private static CredentialConfig LastCredential(ShimConfig config, string name)
	{
		return config.Credentials is [.., { } credential] ? credential : throw new ShimException($"{name} without a credential.");
	}

	/// <summary>Whether an argument after an unknown flag is its parameter: anything but a flag, where a negative number is no flag.</summary>
	private static bool LooksLikeParameter(string argument)
	{
		return argument is not ['-', not (>= '0' and <= '9'), ..];
	}

	private static Flag Unsupported(Capability capability, bool hasValue = false)
	{
		return new Flag(hasValue, static (_, _) => { }, capability);
	}

	private static Flag Bool(Action<ShimConfig> apply)
	{
		return new Flag(false, (config, _) => apply(config));
	}

	private static Flag Text(Action<ShimConfig, string> apply)
	{
		return new Flag(true, apply);
	}

	/// <summary>
	/// A flag whose parameter goes to the last credential added, or before any to the context or its default credential.
	/// </summary>
	private static Flag CredentialText(Action<CredentialConfig, string> credential, Action<ShimConfig, string> context)
	{
		return Text((config, value) =>
		{
			if (config.Credentials is [.., { } last])
			{
				credential(last, value);
			}
			else
			{
				context(config, value);
			}
		});
	}

	/// <summary>
	/// A <see cref="CredentialText" /> flag that only an X.509 credential takes: a parameter for another credential fails the configuration, as SSL_CREDENTIAL_set1_ocsp_response and SSL_CREDENTIAL_set1_signed_cert_timestamp_list fail.
	/// </summary>
	private static Flag X509CredentialText(Action<CredentialConfig, string> credential, Action<ShimConfig, string> context)
	{
		return CredentialText((last, value) =>
		{
			if (value.Length is not 0 && last.Kind is not CredentialKind.X509)
			{
				throw new ShimException($"A {last.Kind} credential takes no OCSP response or SignedCertificateTimestampList.");
			}

			credential(last, value);
		}, context);
	}

	private static Flag Int(Action<ShimConfig, int> apply)
	{
		return new Flag(true, (config, value) =>
		{
			if (!int.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int number))
			{
				throw new ShimException($"Invalid integer '{value}'.");
			}

			apply(config, number);
		});
	}

	/// <param name="HasValue">Whether the parser consumes the following argument as the flag value.</param>
	/// <param name="Apply">Applies the flag to the configuration, given its parameter, or an empty string for a flag without one.</param>
	/// <param name="Unsupported">Missing capability, or null for a supported flag.</param>
	private sealed record Flag(bool HasValue, Action<ShimConfig, string> Apply, Capability? Unsupported = null);
}
