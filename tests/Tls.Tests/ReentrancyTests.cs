using Microsoft.Extensions.Logging;
using System.Buffers;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>
/// Calls into a <see cref="DtlsTransport" />, a <see cref="TlsStream" /> or a <see cref="TlsPipe" /> from application code that it runs within one of its calls or steps, such as its engine's clock and logger.
/// Queries are taken, and calls that change it are refused, the keying material exporter among them, which is no query.
/// </summary>
public class ReentrancyTests : ProtocolTestBase
{
	/// <summary>What TlsStream and TlsPipe throw for a call that they refuse from the code that runs within one of their steps.</summary>
	private const string RefusedOverTls = "The TLS connection takes no call that changes it from code that runs within one of its own steps, such as its logger, its clock, the GetSpan or Advance of its transport or the memory of a buffer it was given: make the call once that code returned.";

	/// <summary>What DtlsTransport throws for a call that it refuses from the code that runs under its lock.</summary>
	private const string RefusedOverDtls = "The DTLS connection takes no call that changes it from code that runs within one of its own calls, such as its clock, its connection ID generator, its logger or the memory of a message that it sends: make the call once that code returned.";

	/// <summary>The application's code that runs within a call or a step of a transport, a stream or a pipe, from which a test calls it.</summary>
	public enum CodeUnderTheLock
	{
		/// <summary>The logger of the engine, as the engine logs that the handshake completed (event 2), within the call that completed it.</summary>
		EnginesLoggerAsTheHandshakeCompletes,

		/// <summary>The clock of the engine, as the engine reads it to note when the handshake completed, within the call that completed it.</summary>
		EnginesClockAsTheHandshakeCompletes,

		/// <summary>
		/// What the owner runs between the calls of its engine: the clock that TlsStream and TlsPipe read to size the record that they seal, and the memory of the message that a send of DtlsTransport seals.
		/// </summary>
		OwnersCodeBetweenTheEnginesCalls
	}

	[Test]
	[MatrixDataSource]
	public async Task ExportOfKeyingMaterial_FromTheCodeThatACallRunsUnderTheLock_IsRefusedWhicheverRunsIt_WhileTheQueriesAreTaken(
		[Matrix(TestProtocol.Tls13, TestProtocol.TlsPipe13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix] CodeUnderTheLock code,
		CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		HookingLoggerProvider logs = new();
		using ILoggerFactory loggerFactory = LoggerFactory.Create(builder => builder.AddProvider(logs).SetMinimumLevel(LogLevel.Trace));
		CallingClock clock = new();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.LoggerFactory = loggerFactory;
		// The client runs on the clock that calls it, and the server on one of its own.
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions(), new DtlsEngineOptions { TimeProvider = clock }, serverEngineOptions: new DtlsEngineOptions());
		ProtocolTransport client = transports.Client;
		List<Exception?> exports = [];
		bool? exportComplete = null;
		void CallTheClient()
		{
			exports.Add(ProtocolTransports.Capture(() => client.ExportKeyingMaterial("EXPORTER-test"u8, new byte[32])));
			exports.Add(ProtocolTransports.Capture(() => client.ExportKeyingMaterial("EXPORTER-test"u8, "context"u8, new byte[32])));
			exportComplete = client.IsKeyingMaterialExportComplete;
		}

		if (code is CodeUnderTheLock.EnginesLoggerAsTheHandshakeCompletes)
		{
			int armed = 1;
			logs.Logging = (_, eventId) =>
			{
				if (eventId is 2 && Interlocked.Exchange(ref armed, 0) is 1)
				{
					CallTheClient();
				}
			};
		}
		else if (code is CodeUnderTheLock.EnginesClockAsTheHandshakeCompletes)
		{
			// The first reading once the handshake is complete, which the engine makes as it notes when it completed; a connection takes no call of its own within its step, so its engine is reached as it is.
			EngineCore? engine = null;
			client.WithCore(core => engine = core);
			clock.CallOnceWhen(() => engine?.IsHandshakeComplete ?? false, CallTheClient);
		}

		await transports.HandshakeAsync(timeout.Token);
		byte[]? received = null;
		if (code is CodeUnderTheLock.OwnersCodeBetweenTheEnginesCalls)
		{
			if (client.Dtls is { } dtls)
			{
				CallingMemory message = new("outer"u8.ToArray());
				// Memory reads the span for its length, before the send.
				ReadOnlyMemory<byte> memory = message.Memory;
				message.CallOnce(CallTheClient);
				await dtls.SendAsync(memory, timeout.Token);
			}
			else
			{
				// The next reading of the client's clock, which runs in a step: the size of the record that the outbound pump seals, unless the client reads it first as it takes what the server sent after the handshake.
				clock.CallOnceWhen(static () => true, CallTheClient);
				await client.SendAsync("outer"u8.ToArray(), timeout.Token);
			}

			received = await transports.Server.ReceiveAsync(timeout.Token);
		}

		byte[] atClient = new byte[32];
		byte[] atServer = new byte[32];
		client.ExportKeyingMaterial("EXPORTER-test"u8, atClient);
		transports.Server.ExportKeyingMaterial("EXPORTER-test"u8, atServer);

		// Each export is refused before it reads anything, as the engine refuses it from the code that it runs, whether that code runs within a call of the engine's or between two, within a call of the transport or a step of the stream or the pipe, and once the handshake is complete too, while the queries are taken.
		// The call under way goes on as if none had come, and the export works once it returned.
		await Assert.That(exports.Count).IsEqualTo(2);
		foreach (Exception? export in exports)
		{
			await Assert.That(export).IsTypeOf<InvalidOperationException>();
			await Assert.That(export?.Message).IsEqualTo(protocol.IsStream ? RefusedOverTls : RefusedOverDtls);
		}

		await Assert.That(exportComplete).IsFalse();
		await Assert.That(code is not CodeUnderTheLock.OwnersCodeBetweenTheEnginesCalls || received.AsSpan().SequenceEqual("outer"u8)).IsTrue();
		await Assert.That(atClient).IsEquivalentTo(atServer, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	/// <summary>A provider whose loggers run <see cref="Logging" /> with the category and the ID of each event that they log, at every level, on the thread that logs it.</summary>
	private sealed class HookingLoggerProvider : ILoggerProvider
	{
		public Action<string, int>? Logging
		{
			get => Volatile.Read(ref field);
			set => Volatile.Write(ref field, value);
		}

		public ILogger CreateLogger(string categoryName)
		{
			return new HookingLogger(this, categoryName);
		}

		public void Dispose()
		{
		}

		private sealed class HookingLogger(HookingLoggerProvider provider, string category) : ILogger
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
				provider.Logging?.Invoke(category, eventId.Id);
			}
		}
	}

	/// <summary>A clock that stands still and runs an action once, as it is read next once a condition holds (<see cref="CallOnceWhen" />).</summary>
	private sealed class CallingClock : TimeProvider
	{
		private readonly ManualTimeProvider _time = new();
		private Armed? _armed;

		public override long TimestampFrequency => _time.TimestampFrequency;

		public void CallOnceWhen(Func<bool> condition, Action action)
		{
			Volatile.Write(ref _armed, new Armed(condition, action));
		}

		public override long GetTimestamp()
		{
			Call();
			return _time.GetTimestamp();
		}

		public override DateTimeOffset GetUtcNow()
		{
			Call();
			return _time.GetUtcNow();
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			return _time.CreateTimer(callback, state, dueTime, period);
		}

		private void Call()
		{
			if (Volatile.Read(ref _armed) is { } armed && armed.Condition() && ReferenceEquals(Interlocked.CompareExchange(ref _armed, null, armed), armed))
			{
				armed.Action();
			}
		}

		private sealed record Armed(Func<bool> Condition, Action Action);
	}

	/// <summary>Memory of the application's own, whose span runs an action once, as it is read next once armed (<see cref="CallOnce" />).</summary>
	private sealed class CallingMemory(byte[] data) : MemoryManager<byte>
	{
		private Action? _atSpan;

		public void CallOnce(Action action)
		{
			_atSpan = action;
		}

		public override Span<byte> GetSpan()
		{
			Interlocked.Exchange(ref _atSpan, null)?.Invoke();
			return data;
		}

		public override MemoryHandle Pin(int elementIndex = 0)
		{
			throw new NotSupportedException();
		}

		public override void Unpin()
		{
		}

		protected override void Dispose(bool disposing)
		{
		}
	}
}
