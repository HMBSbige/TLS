using Microsoft.Extensions.Logging;

namespace Tls.Tests;

/// <summary>
/// A provider whose loggers throw an <see cref="IOException" /> for the events of one ID, as a failing sink does; a LoggerFactory hands it to the caller of the log in an AggregateException.
/// </summary>
internal sealed class ThrowingLoggerProvider(int eventId) : ILoggerProvider
{
	private int _throws;

	public int Throws => Volatile.Read(ref _throws);

	/// <summary>A factory that passes events of every level to this provider; the caller disposes it.</summary>
	public ILoggerFactory CreateFactory()
	{
		return LoggerFactory.Create(builder => builder.AddProvider(this).SetMinimumLevel(LogLevel.Trace));
	}

	public ILogger CreateLogger(string categoryName)
	{
		return new ThrowingLogger(this);
	}

	public void Dispose()
	{
	}

	private void ThrowFor(EventId logged)
	{
		if (logged.Id == eventId)
		{
			Interlocked.Increment(ref _throws);
			throw new IOException("The log sink failed.");
		}
	}

	private sealed class ThrowingLogger(ThrowingLoggerProvider provider) : ILogger
	{
		public IDisposable? BeginScope<TState>(TState state) where TState : notnull
		{
			return null;
		}

		public bool IsEnabled(LogLevel logLevel)
		{
			return true;
		}

		public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
		{
			provider.ThrowFor(eventId);
		}
	}
}
