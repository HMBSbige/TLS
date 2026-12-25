using CryptoBase.X509;

namespace Tls.Tests;

/// <summary>How <see cref="SessionPump" /> and <see cref="ProtocolPeers" /> resolve what suspends an engine, as DtlsTransport, TlsStream and TlsPipe do.</summary>
internal abstract class HandshakeResolver
{
	/// <summary>The client's answer to CertificateRequested; null sends none.</summary>
	public TlsCertificateContext? ClientCertificate { get; init; }

	/// <summary>The result both engines take at NeedsCertificateValidation; null runs the default validation.</summary>
	public CertificateValidationResult? ValidationResult { get; init; }

	/// <summary>Resolves NeedsCertificateValidation in place of <see cref="ValidationResult" />: returns the result, or null once it resolved the validation itself.</summary>
	public Func<TlsEngineBase, CertificateValidationResult?>? Validate { get; init; }

	/// <summary>The server's configuration at NeedsConfiguration; null refuses the server name.</summary>
	public TlsConfigurationBase? SelectedConfiguration { get; init; }

	/// <summary>Selects the configuration at NeedsConfiguration in place of <see cref="SelectedConfiguration" />, from the server's TargetHostName; null refuses the name.</summary>
	public Func<TlsEngineBase, TlsConfigurationBase?>? SelectConfiguration { get; init; }

	/// <summary>Whether the server answers NeedsConfiguration with RejectCertificateHandshake, as one without a certificate configuration does.</summary>
	public bool RefusesCertificateHandshakes { get; init; }

	/// <summary>Where the server looks sessions up at NeedsStoredSession, and where <see cref="RunStoreRequests" /> writes; null finds none.</summary>
	public ITlsSessionStore? Store { get; init; }

	/// <summary>Resolves <paramref name="status" />; false when it is not a status that suspends an engine.</summary>
	protected bool Resolve(TlsEngineBase engine, TlsEngineStatus status)
	{
		switch (status)
		{
			case TlsEngineStatus.NeedsCertificateValidation when Validate is { } validate:
				if (validate(engine) is { } decided)
				{
					engine.SetRemoteCertificateValidationResult(decided);
				}

				return true;
			case TlsEngineStatus.NeedsCertificateValidation when ValidationResult is { } result:
				engine.SetRemoteCertificateValidationResult(result);
				return true;
			case TlsEngineStatus.NeedsCertificateValidation:
				engine.AcceptWithDefaultValidation();
				return true;
			case TlsEngineStatus.CertificateRequested:
				engine.SetClientCertificateContext(ClientCertificate);
				return true;
			case TlsEngineStatus.NeedsStoredSession:
				engine.ResolveStoredSession(Store?.GetAsync(engine.StoredSessionKey, default).AsTask().GetAwaiter().GetResult());
				return true;
			case TlsEngineStatus.NeedsConfiguration when RefusesCertificateHandshakes:
				engine.RejectCertificateHandshake();
				return true;
			case TlsEngineStatus.NeedsConfiguration when (SelectConfiguration is { } select ? select(engine) : SelectedConfiguration) is { } selected:
				engine.Core.SetConfiguration(selected);
				return true;
			case TlsEngineStatus.NeedsConfiguration:
				engine.RejectConfiguration();
				return true;
			case TlsEngineStatus.NeedsPreSharedKey:
				if (engine.Core.PskResolver?.Invoke(engine.OfferedPskIdentity, default).AsTask().GetAwaiter().GetResult() is { } key)
				{
					engine.SetPreSharedKey(key.Span);
				}
				else
				{
					engine.RejectPreSharedKey();
				}

				return true;
			default:
				return false;
		}
	}

	/// <summary>Carries out the engine's writes to <see cref="Store" />; without a store they stay queued.</summary>
	public void RunStoreRequests(TlsEngineBase engine)
	{
		while (Store is { } store && engine.TryTakeSessionStoreRequest(out TlsSessionStoreRequest? request))
		{
			request.ExecuteAsync(store).AsTask().GetAwaiter().GetResult();
		}
	}
}
