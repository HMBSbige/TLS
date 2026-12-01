using Microsoft.Extensions.Logging;

namespace Tls.Engine;

/// <summary>
/// Suppresses exceptions from the configured logger.
/// Thread safety depends on the wrapped logger.
/// </summary>
/// <remarks>
/// <para>
/// Logging can occur between sealing a record and sending it, while handling an alert, or before key erasure.
/// Propagating a logger exception can interrupt a state transition or leave a gap in the TLS record sequence.
/// Failing the session instead would end a usable connection for a fault that is not the connection's.
/// In transports, streams, pipes and listeners a throwing logger would end a DtlsTransport receive loop, or turn a fail-open session store lookup into a failed handshake.
/// </para>
/// <para>
/// A throwing logger loses the event, as a disabled one would: IsEnabled returns false and BeginScope returns null.
/// </para>
/// <para>
/// The logger runs outside the engine-call mark (<see cref="EngineCall" />), like any application code, so a logger that calls back into the library sees the usual exceptions.
/// </para>
/// </remarks>
internal sealed class BestEffortLogger(ILogger logger) : ILogger
{
	public IDisposable? BeginScope<TState>(TState state) where TState : notnull
	{
		using EngineCall.Scope application = EngineCall.EnterApplicationCode(out _);
		try
		{
			return logger.BeginScope(state);
		}
		catch (Exception)
		{
			return null;
		}
	}

	public bool IsEnabled(LogLevel logLevel)
	{
		using EngineCall.Scope application = EngineCall.EnterApplicationCode(out _);
		try
		{
			return logger.IsEnabled(logLevel);
		}
		catch (Exception)
		{
			return false;
		}
	}

	public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
	{
		using EngineCall.Scope application = EngineCall.EnterApplicationCode(out _);
		try
		{
			logger.Log(logLevel, eventId, state, exception, formatter);
		}
		catch (Exception)
		{
		}
	}
}
