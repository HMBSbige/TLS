using Microsoft.Extensions.Logging;
using System.Collections.Concurrent;

namespace Tls.Tests;

/// <summary>Keeps every log event with its structured values; thread-safe, as transports log from their own loops.</summary>
internal sealed class CapturingLoggerProvider : ILoggerProvider
{
	private readonly ConcurrentQueue<LogEntry> _entries = new();

	public IReadOnlyList<LogEntry> Entries => [.. _entries];

	/// <summary>Runs with each entry once it is kept, on the thread that logs it.</summary>
	public Action<LogEntry>? Logged { get; set; }

	/// <summary>Creates a factory with the given minimum level for the caller to dispose.</summary>
	public ILoggerFactory CreateFactory(LogLevel minimumLevel = LogLevel.Trace)
	{
		return LoggerFactory.Create(builder => builder.AddProvider(this).SetMinimumLevel(minimumLevel));
	}

	public List<LogEntry> WithId(int eventId)
	{
		return [.. _entries.Where(entry => entry.EventId == eventId)];
	}

	public ILogger CreateLogger(string categoryName)
	{
		return new CapturingLogger(this, categoryName);
	}

	public void Dispose()
	{
	}

	private sealed class CapturingLogger(CapturingLoggerProvider provider, string category) : ILogger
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
			IReadOnlyList<KeyValuePair<string, object?>> values = state as IReadOnlyList<KeyValuePair<string, object?>> ?? [];
			LogEntry entry = new(category, logLevel, eventId.Id, formatter(state, exception), exception, [.. values]);
			provider._entries.Enqueue(entry);
			provider.Logged?.Invoke(entry);
		}
	}
}

/// <summary>
/// A log event as a provider receives it.
/// <paramref name="Values" /> includes the named template arguments and "{OriginalFormat}".
/// </summary>
internal sealed record LogEntry(string Category, LogLevel Level, int EventId, string Message, Exception? Exception, IReadOnlyList<KeyValuePair<string, object?>> Values)
{
	/// <summary>The value of a placeholder, or null when the event has none of that name.</summary>
	public object? this[string name] => Values.FirstOrDefault(pair => pair.Key == name).Value;
}
