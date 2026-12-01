using Microsoft.Extensions.Logging;
using System.Net;
using System.Threading.Channels;
using Tls.Engine;

namespace Tls.Tests;

/// <summary>
/// Collects failed handshakes (event 3) and failed connections (event 5) from Tls.DtlsEngine in arrival order across concurrent server sessions.
/// </summary>
internal sealed class HandshakeFailures : ILoggerProvider
{
	private const int HandshakeFailed = 3;
	private const int ConnectionFailed = 5;

	private readonly Channel<HandshakeFailure> _logged = Channel.CreateUnbounded<HandshakeFailure>();

	public HandshakeFailures()
	{
		Factory = LoggerFactory.Create(builder => builder.AddProvider(this).SetMinimumLevel(LogLevel.Information));
	}

	public ILoggerFactory Factory { get; }

	/// <summary>The failures that <see cref="NextAsync" /> has not taken yet.</summary>
	public int Count => _logged.Reader.Count;

	/// <summary>Has <paramref name="options" /> log to <see cref="Factory" />, and returns them.</summary>
	public DtlsServerOptions Logging(DtlsServerOptions options)
	{
		options.LoggerFactory = Factory;
		return options;
	}

	/// <summary>Takes the next failure, waiting up to ten seconds.</summary>
	/// <exception cref="TimeoutException">None came in time.</exception>
	public async Task<HandshakeFailure> NextAsync(CancellationToken cancellationToken)
	{
		using CancellationTokenSource timer = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		timer.CancelAfter(TimeSpan.FromSeconds(10));
		try
		{
			// The timer cancels at any moment, which a .NET 10 channel must not see before it registered the token (ChannelCalls).
			return await ChannelCalls.ReadAsync(_logged.Reader, timer.Token);
		}
		catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested)
		{
			throw new TimeoutException("The server logged no failed handshake in time.", exception);
		}
	}

	public ILogger CreateLogger(string categoryName)
	{
		return new FailureLogger(this, categoryName);
	}

	public void Dispose()
	{
	}

	private sealed class FailureLogger(HandshakeFailures failures, string category) : ILogger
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
			if (category is "Tls.DtlsEngine" && eventId.Id is HandshakeFailed or ConnectionFailed && exception is not null
				&& state is IReadOnlyList<KeyValuePair<string, object?>> values && values.FirstOrDefault(static pair => pair.Key == "RemoteEndPoint").Value is IPEndPoint remoteEndPoint)
			{
				failures._logged.Writer.TryWrite(new HandshakeFailure(remoteEndPoint, exception));
			}
		}
	}
}

internal sealed record HandshakeFailure(IPEndPoint RemoteEndPoint, Exception Exception);
