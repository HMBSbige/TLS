using CryptoBase.Abstractions.Signatures;

namespace Tls.BogoShim;

/// <summary>
/// The library objects that a configuration needs.
/// Connections share them, as the client context keeps the tickets and the server context the keys that seal them.
/// </summary>
/// <param name="key">The <see cref="ShimConfig.ContextKey" /> that these contexts were created for.</param>
/// <param name="context">TLS or DTLS configuration used to create sessions.</param>
/// <param name="certificateContext">Certificate-bearing server context selected at NeedsConfiguration when routing by name.</param>
/// <param name="certificates">Certificates in preference order, with bssl_shim's credential indices.</param>
/// <param name="rawPublicKeys">Raw public keys in preference order, with bssl_shim's credential indices.</param>
/// <param name="privateKeys">Credential keys retained by reference until all contexts are disposed.</param>
internal sealed class ShimContexts(string key, TlsConfigurationBase context, TlsConfigurationBase? certificateContext, List<(TlsCertificateContext Context, int Index)> certificates, List<(ISignatureKey Key, int Index)> rawPublicKeys, ISignatureKey[] privateKeys) : IDisposable
{
	public string Key => key;

	public TlsConfigurationBase Context => context;

	public TlsConfigurationBase? CertificateContext => certificateContext;

	/// <summary>The certificate that a client without certificates in its context supplies at CertificateRequested: the first, as the old client certificate callback has one.</summary>
	public TlsCertificateContext? Credential => certificates is [var (first, _), ..] ? first : null;

	/// <summary>Returns the runner's index for the matching local certificate or raw public key, or null if neither matches.</summary>
	public int? SelectedIndex(TlsEngineBase session)
	{
		if (session.LocalCertificate is { } certificate)
		{
			return certificates.Find(entry => entry.Context.TargetCertificate.Encoded.Span.SequenceEqual(certificate.Encoded.Span)) is { Context: not null } found ? found.Index : null;
		}

		if (session.LocalRawPublicKey is { } publicKey)
		{
			foreach ((ISignatureKey key, int index) in rawPublicKeys)
			{
				byte[] encoded = new byte[key.SubjectPublicKeyInfoLength];
				if (key.ExportSubjectPublicKeyInfo(encoded) == encoded.Length && publicKey.Encoded.Span.SequenceEqual(encoded))
				{
					return index;
				}
			}
		}

		return null;
	}

	/// <summary>Checks that a resumption can reuse these contexts, which hold the session's tickets.</summary>
	/// <exception cref="UnimplementedException">The resumption needs other context options, or its configuration is unsupported.</exception>
	public void CheckResumption(ShimConfig config)
	{
		if (Key != config.ContextKey)
		{
			throw new UnimplementedException(Capabilities.ResumptionContext, "The resumption needs other context options, and a new context would not hold the session's tickets.");
		}
	}

	/// <exception cref="UnimplementedException">The library refuses the credential or the configuration.</exception>
	public static ShimContexts Create(ShimConfig config)
	{
		// A configuration without versions fails rather than skips, as BoringSSL fails it with NO_SUPPORTED_VERSIONS_ENABLED.
		bool versionsEnabled = config.EnabledProtocols is not DtlsProtocols.None;
		List<ISignatureKey> privateKeys = [];
		TlsConfigurationBase? certificateContext = null;
		try
		{
			config.CheckOcspCallback();
			List<(TlsCertificateContext Context, int Index)> certificates = [];
			foreach ((string certFile, string keyFile, bool mustMatchIssuer, string? ocspResponse, string? signedCertificateTimestamps, int index) in config.Certificates)
			{
				(TlsCertificateContext credential, ISignatureKey credentialKey) = PemCredentials.Load(certFile, keyFile, mustMatchIssuer);
				privateKeys.Add(credentialKey);
				if (ocspResponse is not null)
				{
					credential.UpdateOcspResponseUnchecked(Convert.FromBase64String(ocspResponse));
				}

				if (signedCertificateTimestamps is not null)
				{
					credential.UpdateSignedCertificateTimestampList(Convert.FromBase64String(signedCertificateTimestamps));
				}

				certificates.Add((credential, index));
			}

			// The contexts keep the raw public keys by reference, so the keys go with them.
			List<(ISignatureKey Key, int Index)> rawPublicKeys = [];
			foreach ((string keyFile, int index) in config.RawPublicKeys)
			{
				ISignatureKey rawPublicKey = PemCredentials.LoadKey(keyFile);
				privateKeys.Add(rawPublicKey);
				rawPublicKeys.Add((rawPublicKey, index));
			}

			List<TlsCertificateContext> certificateContexts = certificates.ConvertAll(static entry => entry.Context);
			List<ISignatureKey> rawPublicKeyList = rawPublicKeys.ConvertAll(static entry => entry.Key);
			if (!config.IsServer)
			{
				return new ShimContexts(config.ContextKey, CreateClient(config.CreateClientOptions(certificateContexts, rawPublicKeyList)), null, certificates, rawPublicKeys, [.. privateKeys]);
			}

			if (!config.RoutesByServerName)
			{
				return new ShimContexts(config.ContextKey, CreateServer(config.CreateServerOptions(certificateContexts, rawPublicKeyList)), null, certificates, rawPublicKeys, [.. privateKeys]);
			}

			// A server with raw public keys negotiates certificate types without stopping at NeedsConfiguration.
			if (rawPublicKeys.Count is not 0)
			{
				throw new UnimplementedException(Capabilities.RawPublicKeyByServerName, "A server context with a raw public key does not select a context by server name.");
			}

			// The session starts without the certificates, and the shim selects the context that has them once the ClientHello names the server.
			certificateContext = certificates.Count is 0 ? null : CreateServer(config.CreateServerOptions(certificateContexts, []));
			return new ShimContexts(config.ContextKey, CreateServer(config.CreateServerOptions([], [])), certificateContext, certificates, rawPublicKeys, [.. privateKeys]);
		}
		catch (Exception exception)
		{
			certificateContext?.Dispose();
			privateKeys.ForEach(static key => key.Dispose());
			if ((exception is ArgumentException or NotSupportedException or UnimplementedException) && versionsEnabled && !IsRefusedEchConfigList(exception) && !IsRefusedTimestampList(exception))
			{
				throw exception as UnimplementedException ?? new UnimplementedException(RefusalCapability(exception), $"The library refuses the configuration: {exception.Message}");
			}

			throw;
		}
	}

	/// <summary>
	/// What a test needs when the library refuses its configuration by design: a cipher suite that it does not implement, such as a CBC one, a certificate key that it does not take, such as ML-DSA or RSA below 2048 bits, or a signature algorithm list that a client may not offer.
	/// Any other refusal is a defect of the shim or of the library.
	/// </summary>
	private static Capability RefusalCapability(Exception exception)
	{
		if (exception is ArgumentException { ParamName: nameof(DtlsClientOptions.SignatureAlgorithms) })
		{
			return Capabilities.SignatureAlgorithmList;
		}

		string message = exception.Message;
		if (message.StartsWith("Cipher suite ", StringComparison.Ordinal) && message.EndsWith(" is not supported.", StringComparison.Ordinal))
		{
			return Capabilities.CipherSuite;
		}

		return message.StartsWith("The certificate key must be ", StringComparison.Ordinal) || message.Contains(" RSA key has ", StringComparison.Ordinal)
			? Capabilities.CertificateKey
			: Capabilities.LibraryRefusal;
	}

	private static TlsConfigurationBase CreateClient(TlsClientOptionsBase options)
	{
		return options switch
		{
			TlsClientOptions tls => TlsConfiguration.CreateClient(tls),
			DtlsClientOptions dtls => DtlsConfiguration.CreateClient(dtls)
		};
	}

	private static TlsConfigurationBase CreateServer(TlsServerOptionsBase options)
	{
		return options switch
		{
			TlsServerOptions tls => TlsConfiguration.CreateServer(tls),
			DtlsServerOptions dtls => DtlsConfiguration.CreateServer(dtls)
		};
	}

	/// <summary>
	/// A client context refuses an ECHConfigList that does not decode or comes without (D)TLS 1.3 enabled, and with EncryptedClientHelloRequired one without a config to use, which BoringSSL fails with INVALID_ECH_CONFIG_LIST and UNUSABLE_ECH_CONFIG_LIST.
	/// The tests expect those failures, so they are no reason to skip.
	/// </summary>
	private static bool IsRefusedEchConfigList(Exception exception)
	{
		return exception is ArgumentException { ParamName: nameof(DtlsClientOptions.EncryptedClientHelloConfigList) };
	}

	/// <summary>
	/// A credential refuses a SignedCertificateTimestampList that does not decode or holds no timestamp, which BoringSSL fails with INVALID_SCT_LIST; the tests expect that failure.
	/// </summary>
	private static bool IsRefusedTimestampList(Exception exception)
	{
		return exception is ArgumentException { ParamName: "signedCertificateTimestampList" };
	}

	public void Dispose()
	{
		Context.Dispose();
		CertificateContext?.Dispose();
		foreach (ISignatureKey key in privateKeys)
		{
			key.Dispose();
		}
	}
}
