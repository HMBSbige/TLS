using Microsoft.Extensions.Logging;
using Tls.Engine;

namespace Tls;

/// <summary>Immutable, thread-safe credentials and policy that TLS engines and streams share.</summary>
public sealed class TlsConfiguration : TlsConfigurationBase
{
	private TlsConfiguration(ContextSettings settings, Loggers loggers, TlsServerConfigurationSelector? selector)
		: base(settings, loggers.Engine)
	{
		ConfigurationSelector = selector;
		StreamLogger = new BestEffortLogger(loggers.Stream);
	}

	/// <summary>Creates a client configuration from a snapshot of <paramref name="options" />.</summary>
	/// <exception cref="ArgumentNullException"><paramref name="options" /> is null.</exception>
	/// <exception cref="ArgumentException">The options are not valid together, as their members describe.</exception>
	public static TlsConfiguration CreateClient(TlsClientOptions options)
	{
		return CreateClient(options, null);
	}

	/// <summary>Exposes allocated secrets to <paramref name="secretMade" /> for erasure checks.</summary>
	internal static TlsConfiguration CreateClient(TlsClientOptions options, Action<byte[]>? secretMade)
	{
		ArgumentNullException.ThrowIfNull(options);
		Loggers loggers = Loggers.Create(options.LoggerFactory);
		return new TlsConfiguration(ContextSettings.ForClient(options, secretMade), loggers, null);
	}

	/// <summary>Creates a server configuration from a snapshot of <paramref name="options" />.</summary>
	/// <exception cref="ArgumentNullException"><paramref name="options" /> is null.</exception>
	/// <exception cref="ArgumentException">The options are not valid together, as their members describe.</exception>
	public static TlsConfiguration CreateServer(TlsServerOptions options)
	{
		return CreateServer(options, null);
	}

	/// <summary>Uses <paramref name="cookieTime" /> to control cookie key rotation.</summary>
	internal static TlsConfiguration CreateServer(TlsServerOptions options, TimeProvider? cookieTime)
	{
		ArgumentNullException.ThrowIfNull(options);
		Loggers loggers = Loggers.Create(options.LoggerFactory);
		return new TlsConfiguration(ContextSettings.ForServer(options, cookieTime), loggers, options.ServerConfigurationSelector);
	}

	/// <summary>The logger of the streams and pipes created with the configuration, in the category Tls.TlsStream.</summary>
	internal ILogger StreamLogger { get; }

	internal TlsServerConfigurationSelector? ConfigurationSelector { get; }

	/// <remarks>
	/// Created before the settings, as the application's logger factory can throw and the settings hold secrets that only disposing the configuration erases.
	/// </remarks>
	private readonly record struct Loggers(ILogger Engine, ILogger Stream)
	{
		public static Loggers Create(ILoggerFactory? factory)
		{
			ArgumentNullException.ThrowIfNull(factory, nameof(TlsClientOptions.LoggerFactory));
			return new Loggers(factory.CreateLogger<TlsEngine>(), factory.CreateLogger<TlsStream>());
		}
	}
}
