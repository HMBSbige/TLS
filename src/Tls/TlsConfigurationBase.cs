using Microsoft.Extensions.Logging;
using Tls.Engine;

namespace Tls;

/// <summary>Immutable, thread-safe credentials and policy shared by <see cref="TlsConfiguration" /> and <see cref="DtlsConfiguration" />.</summary>
/// <remarks>Engines created with a configuration keep its settings alive after <see cref="Dispose" />.</remarks>
public abstract class TlsConfigurationBase : IDisposable
{
	private readonly Lock _sync = new();
	private ContextSettings? _settings;

	private protected TlsConfigurationBase(ContextSettings settings, ILogger engineLogger)
	{
		_settings = settings;
		EngineLogger = new BestEffortLogger(engineLogger);
	}

	/// <summary>
	/// The logger of the engines created with the configuration, which they keep whatever configuration they select later; it swallows provider exceptions (<see cref="BestEffortLogger" />).
	/// </summary>
	internal ILogger EngineLogger { get; }

	internal bool IsServer
	{
		get
		{
			ContextSettings settings = AcquireSettings();
			try
			{
				return settings.IsServer;
			}
			finally
			{
				settings.Release();
			}
		}
	}

	/// <summary>Returns the settings with an added reference that the caller must release.</summary>
	internal ContextSettings AcquireSettings()
	{
		lock (_sync)
		{
			ObjectDisposedException.ThrowIf(_settings is null, this);
			_settings.AddReference();
			return _settings;
		}
	}

	/// <summary>
	/// Returns the settings with an added reference that the caller must release, or null once disposed, so that a caller can tell disposal apart from an ObjectDisposedException that application code throws.
	/// </summary>
	internal ContextSettings? TryAcquireSettings()
	{
		lock (_sync)
		{
			_settings?.AddReference();
			return _settings;
		}
	}

	internal bool IsDisposed => Volatile.Read(ref _settings) is null;

	/// <summary>Releases the configuration's reference to its settings, which are erased once every engine created with it has released them too.</summary>
	/// <remarks>
	/// Whichever releases them last, this or an engine's Dispose, erases them fully and then throws anything the application's clock threw while their cache timers stopped.
	/// </remarks>
	public void Dispose()
	{
		ContextSettings? settings;
		lock (_sync)
		{
			settings = _settings;
			_settings = null;
		}

		settings?.Release();
	}
}
