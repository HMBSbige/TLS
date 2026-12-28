using CryptoBase.Abstractions.Signatures;
using Tls.Protocol;

namespace Tls.BogoShim;

/// <summary>
/// The library objects that a configuration needs.
/// Connections share them, as the client context keeps the tickets and the server context the keys that seal them.
/// </summary>
/// <param name="key">The <see cref="ShimConfig.ContextKey" /> that these contexts were created for.</param>
/// <param name="context">TLS or DTLS configuration used to create sessions.</param>
/// <param name="certificateContext">Server context with certificates or raw public keys selected at NeedsConfiguration when routing by name.</param>
/// <param name="credential">The first certificate for the old client certificate callback.</param>
/// <param name="privateKeys">One key instance per signing credential, with bssl_shim's index, retained until all contexts are disposed.</param>
/// <param name="echKeys">The ECH keys shared by the server contexts, which do not own them.</param>
internal sealed class ShimContexts(string key, TlsConfigurationBase context, TlsConfigurationBase? certificateContext, TlsCertificateContext? credential, List<(ISignatureKey Key, int Index)> privateKeys, TlsEncryptedClientHelloKeyRing? echKeys) : IDisposable
{
	public string Key => key;

	public TlsConfigurationBase Context => context;

	public TlsConfigurationBase? CertificateContext => certificateContext;

	/// <summary>The certificate that a client without certificates in its context supplies at CertificateRequested: the first, as the old client certificate callback has one.</summary>
	public TlsCertificateContext? Credential => credential;

	/// <summary>Returns the runner's index of the credential that signed, or null if none did.</summary>
	public int? SelectedIndex(TlsEngineBase session)
	{
		// Credentials with different signing limits or issuer requirements can share the same certificate or raw public key.
		foreach ((ISignatureKey key, int index) in privateKeys)
		{
			if (session.Core.SignedWith(key))
			{
				return index;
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
	/// <exception cref="AlertException">A trust anchor ID or a CertificatePropertyList of the flags does not decode, which BoringSSL refuses too, as the tests expect.</exception>
	public static ShimContexts Create(ShimConfig config)
	{
		// A configuration without versions fails rather than skips, as BoringSSL fails it with NO_SUPPORTED_VERSIONS_ENABLED.
		bool versionsEnabled = config.EnabledProtocols is not DtlsProtocols.None;
		List<(ISignatureKey Key, int Index)> privateKeys = [];
		TlsConfigurationBase? certificateContext = null;
		TlsEncryptedClientHelloKeyRing? echKeys = null;
		try
		{
			config.CheckOcspCallback();
			List<TlsCertificateContext> certificates = [];
			foreach ((string certFile, string keyFile, _, bool mustMatchIssuer, string? properties, string? ocspResponse, string? signedCertificateTimestamps, int index) in config.Certificates)
			{
				(TlsCertificateContext credential, ISignatureKey credentialKey) = PemCredentials.Load(certFile, keyFile, mustMatchIssuer, properties is null ? null : CertificatePropertyList.Parse(Convert.FromBase64String(properties)));
				privateKeys.Add((credentialKey, index));
				if (ocspResponse is not null)
				{
					credential.UpdateOcspResponseUnchecked(Convert.FromBase64String(ocspResponse));
				}

				if (signedCertificateTimestamps is not null)
				{
					credential.UpdateSignedCertificateTimestampList(Convert.FromBase64String(signedCertificateTimestamps));
				}

				certificates.Add(credential);
			}

			List<ISignatureKey> rawPublicKeys = [];
			foreach ((string keyFile, _, int index) in config.RawPublicKeys)
			{
				ISignatureKey rawPublicKey = PemCredentials.LoadKey(keyFile);
				privateKeys.Add((rawPublicKey, index));
				rawPublicKeys.Add(rawPublicKey);
			}

			string key = config.ContextKey;
			echKeys = config.IsServer ? config.CreateEchKeyRing() : null;
			TlsConfigurationBase context = CreateContext(config.CreateOptions(certificates, rawPublicKeys, privateKeys, echKeys));
			if (config.RoutesByServerName && privateKeys.Count is not 0)
			{
				// The shim selects the signing credentials only once the ClientHello names the server.
				certificateContext = context;
				context = CreateContext(config.CreateOptions([], [], [], echKeys));
			}

			return new ShimContexts(key, context, certificateContext, certificates.FirstOrDefault(), privateKeys, echKeys);
		}
		catch (Exception exception)
		{
			certificateContext?.Dispose();
			echKeys?.Dispose();
			privateKeys.ForEach(static entry => entry.Key.Dispose());
			if ((exception is ArgumentException or NotSupportedException or UnimplementedException) && versionsEnabled && !IsRefusedEchConfigList(exception) && !IsRefusedTimestampList(exception))
			{
				throw exception as UnimplementedException ?? new UnimplementedException(RefusalCapability(exception), $"The library refuses the configuration: {exception.Message}");
			}

			throw;
		}
	}

	/// <summary>
	/// What a test needs when the library refuses its configuration by design: a cipher suite that it does not implement, such as a CBC one, an RSA certificate key below 2048 bits, or a signature algorithm list that a client may not offer.
	/// Any other refusal is a defect of the shim or of the library.
	/// </summary>
	private static Capability RefusalCapability(Exception exception)
	{
		if (exception is ArgumentException { ParamName: nameof(DtlsClientOptions.AcceptedSignatureAlgorithms) })
		{
			return Capabilities.SignatureAlgorithmList;
		}

		if (exception is ArgumentException { ParamName: nameof(DtlsClientOptions.LocalCertificateTypes) })
		{
			return Capabilities.ClientCertificateTypes;
		}

		string message = exception.Message;
		if (message.StartsWith("Cipher suite ", StringComparison.Ordinal) && message.EndsWith(" is not supported.", StringComparison.Ordinal))
		{
			return Capabilities.CipherSuite;
		}

		return message.Contains(" RSA key has ", StringComparison.Ordinal) ? Capabilities.CertificateKey : Capabilities.LibraryRefusal;
	}

	private static TlsConfigurationBase CreateContext(TlsOptionsBase options)
	{
		return options switch
		{
			TlsClientOptions tls => TlsConfiguration.CreateClient(tls),
			DtlsClientOptions dtls => DtlsConfiguration.CreateClient(dtls),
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
		echKeys?.Dispose();
		privateKeys.ForEach(static entry => entry.Key.Dispose());
	}
}
