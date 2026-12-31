using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using System.Net.Security;
using System.Text;
using Tls;

namespace Interop;

internal static class LibraryOptions
{
	public static readonly SslApplicationProtocol Unknown = new("x-interop");

	public static readonly byte[] PskIdentity = Encoding.ASCII.GetBytes(CaseContext.PskIdentity);

	public static void ConfigureClient(TlsClientOptionsBase options, CaseContext context, byte[]? peerEchConfigList, ILoggerFactory loggerFactory)
	{
		InteropCase @case = context.Case;
		options.TargetHost = @case.Feature is Feature.Sni or Feature.Ech ? Credentials.ServerName : "localhost";
		ConfigureValidation(options, context);
		options.LoggerFactory = loggerFactory;
		if (context.ClientCredential is { } client)
		{
			options.ClientCertificateContexts = [client.Context()];
		}

		switch (@case)
		{
			case { Suite: { } suite }:
				options.CipherSuites = [suite];
				break;
			case { Feature: Feature.HelloRetryRequest, Group: { } group }:
				// The server takes only the second group, whose share it has to ask for.
				options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, group];
				options.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519];
				break;
			case { Group: { } group }:
				options.KeyExchangeGroups = [group];
				break;
			case { Feature: Feature.Signature, Scheme: { } scheme }:
				// In TLS 1.2 the client must advertise SHA-256 (RFC 9325, Section 4.5).
				// An RSA scheme satisfies this requirement without adding a second choice for an EC or EdDSA key.
				options.AcceptedSignatureAlgorithms = @case.Is13 || scheme is TlsSignatureScheme.RsaPssRsaeSha256 or TlsSignatureScheme.RsaPkcs1Sha256 ? [scheme] : [scheme, TlsSignatureScheme.RsaPssRsaeSha256];
				break;
			case { Feature: Feature.Alpn }:
				options.ApplicationProtocols = [Unknown, SslApplicationProtocol.Http11];
				break;
			case { Feature: Feature.Cookie, Is13: true }:
				// The first ClientHello has the key share of its only group, so nothing but a cookie calls for a second one.
				options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
				break;
			case { Feature: Feature.RecordSizeLimit }:
				options.RecordSizeLimit = 512;
				break;
			case { Compression: { } compression }:
				options.CertificateDecompressionAlgorithms = [compression];
				break;
			case { Feature: Feature.Ech }:
				options.EncryptedClientHelloConfigList = peerEchConfigList;
				options.EncryptedClientHelloRequired = true;
				break;
			case { Feature: Feature.Psk }:
				options.PskIdentity = PskIdentity;
				options.PskKey = context.PskKey;
				break;
			case { Feature: Feature.OcspStapling }:
				context.StapleRecorder = new StapleRecorder(context.Root.CreateValidator(checksRevocation: true));
				options.CertificateValidator = context.StapleRecorder;
				break;
			case { TrustAnchorPath: { } path }:
				AskForPath(options, context.Credentials.TrustAnchors, path);
				if (@case.ClientCredential is not null)
				{
					options.ClientCertificateContexts = context.Credentials.TrustAnchors.Client.Contexts();
				}

				break;
		}
	}

	public static void ConfigureServer(TlsServerOptionsBase options, CaseContext context, TlsEncryptedClientHelloKeyRing? echKeys, ILoggerFactory loggerFactory)
	{
		InteropCase @case = context.Case;
		TlsCertificateContext certificate = context.ServerCredential.Context();
		if (@case.Feature is Feature.OcspStapling)
		{
			certificate.UpdateOcspResponse(context.StapledResponse.Encoded, context.Root.Certificate);
		}

		options.ServerCertificateContexts = [certificate];
		options.LoggerFactory = loggerFactory;
		if (@case.ClientCredential is not null)
		{
			ConfigureValidation(options, context);
			options.ClientCertificateRequired = @case.Feature is not Feature.PostHandshakeAuthentication;
		}

		switch (@case)
		{
			case { Suite: { } suite }:
				options.CipherSuites = [suite];
				break;
			case { Group: { } group }:
				options.KeyExchangeGroups = [group];
				break;
			case { Feature: Feature.Alpn }:
				options.ApplicationProtocols = [SslApplicationProtocol.Http11];
				break;
			case { Feature: Feature.RecordSizeLimit }:
				options.RecordSizeLimit = 512;
				break;
			case { Compression: { } compression }:
				options.CertificateCompressionAlgorithms = [compression];
				break;
			case { Feature: Feature.Ech }:
				options.EncryptedClientHelloKeys = echKeys;
				break;
			case { Feature: Feature.Psk }:
				byte[] key = context.PskKey;
				options.PskKeyResolver = (identity, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(identity.Span.SequenceEqual(PskIdentity) ? key : null);
				break;
			case { TrustAnchorPath: { } path }:
				options.ServerCertificateContexts = context.Credentials.TrustAnchors.Server.Contexts();
				if (@case.ClientCredential is not null)
				{
					AskForPath(options, context.Credentials.TrustAnchors, path);
				}

				break;
		}
	}

	private static void ConfigureValidation(TlsOptionsBase options, CaseContext context)
	{
		options.CertificateValidator = context.Root.CreateValidator();
		if (context.Case is { HasMLDsaIntermediate: true, Scheme: { } scheme })
		{
			options.AcceptedSignatureAlgorithms = [scheme];
			// The cross-signed control differs from the refusal only in the list enforced on the validated path.
			if (context.Case.Parameter is not InteropCase.CrossSigned)
			{
				options.AcceptedCertificateSignatureAlgorithms = [scheme];
			}
		}
	}

	/// <summary>Has the library ask its peer for <paramref name="path" />: with the IDs that its validator names, or for the fallback with one that its validator does not have.</summary>
	private static void AskForPath(TlsOptionsBase options, TrustAnchorCredentials anchors, TrustAnchorPath path)
	{
		if (path is TrustAnchorPath.Fallback)
		{
			options.RequestedTrustAnchorIds = [TrustAnchorId.Parse(anchors.RequestedId(path))];
		}
		else
		{
			options.CertificateValidator = anchors.CreateValidator(path);
			options.RequestValidatorTrustAnchorIds = true;
		}
	}
}

/// <summary>Captures the peer's OCSP staple and delegates validation and stapling policy to <paramref name="inner" />.</summary>
internal sealed class StapleRecorder(ICertificateValidator inner) : ICertificateValidator
{
	public bool UsesStapledOcspResponse => inner.UsesStapledOcspResponse;

	/// <summary>Last stapled response, empty when the peer omits it and null before the first validation.</summary>
	public byte[]? StapledOcspResponse { get; private set; }

	public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
	{
		StapledOcspResponse = context.StapledOcspResponse.ToArray();
		return inner.ValidateAsync(context, cancellationToken);
	}
}

/// <summary>Collects library events, peer commands and output, and case steps in one log.</summary>
internal sealed class CaseLog : ILoggerFactory
{
	private readonly StringBuilder _text = new();

	private readonly Lock _gate = new();

	private readonly long _start = TimeProvider.System.GetTimestamp();

	public void Write(string line)
	{
		lock (_gate)
		{
			_text.Append($"[{TimeProvider.System.GetElapsedTime(_start).TotalSeconds,7:0.000}] ").AppendLine(line);
		}
	}

	public override string ToString()
	{
		lock (_gate)
		{
			return _text.ToString();
		}
	}

	public ILogger CreateLogger(string categoryName)
	{
		return new Logger(this, categoryName);
	}

	public void AddProvider(ILoggerProvider provider)
	{
		throw new NotSupportedException();
	}

	public void Dispose()
	{
	}

	private sealed class Logger(CaseLog log, string category) : ILogger
	{
		public IDisposable? BeginScope<TState>(TState state) where TState : notnull
		{
			return null;
		}

		public bool IsEnabled(LogLevel logLevel)
		{
			return logLevel >= LogLevel.Debug;
		}

		public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
		{
			log.Write($"{category} {logLevel} {eventId.Id}: {formatter(state, exception)}{(exception is null ? "" : " " + exception)}");
		}
	}
}
