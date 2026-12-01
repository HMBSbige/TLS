using System.Runtime.InteropServices;
using System.Security.Authentication;
using Tls;

namespace Fuzz;

/// <summary>Drives an in-memory engine with complete DTLS datagrams or buffered TLS stream fragments.</summary>
/// <remarks>
/// Resolves pauses synchronously using default certificate validation, the configured client certificate and server configuration, and the device-1 PSK.
/// Stored-session lookups return a miss.
/// </remarks>
internal sealed class Endpoint : IDisposable
{
	/// <summary>The most engine calls per datagram or stream turn; more means the engine is stuck in a loop.</summary>
	private const int MaxCalls = 4096;

	public static readonly byte[] ClientConnectionId = [0xC1, 0xC2, 0xC3, 0xC4];
	public static readonly byte[] ServerConnectionId = [0x5E, 0x5E, 0x5E, 0x01];

	private readonly byte[] _output = new byte[65536];
	private readonly byte[] _plaintext = new byte[TlsEngineBase.MaxPlaintextRecordSize];
	private readonly List<byte> _unconsumed = [];
	private readonly TlsCertificateContext? _clientCertificate;
	private readonly TlsConfigurationBase? _selectedConfiguration;
	private int _generated;

	public Endpoint(TlsConfigurationBase configuration, bool isClient, TlsCertificateContext? clientCertificate = null, TlsConfigurationBase? selectedConfiguration = null)
	{
		_clientCertificate = clientCertificate;
		_selectedConfiguration = selectedConfiguration;
		Engine = configuration switch
		{
			TlsConfiguration tls => new TlsEngine(tls, new TlsEngineOptions { TimeProvider = Clock }),
			DtlsConfiguration dtls => new DtlsEngine(dtls, new DtlsEngineOptions
			{
				TimeProvider = Clock,
				ConnectionId = isClient ? ClientConnectionId : ServerConnectionId,
				ConnectionIdGenerator = Generate
			}),
			_ => throw new ArgumentException("Not a TLS or DTLS configuration.", nameof(configuration))
		};
	}

	public FixedClock Clock { get; } = new();

	public TlsEngineBase Engine { get; }

	public bool IsStream => Engine is TlsEngine;

	/// <summary>Whether the peer's close_notify arrived.</summary>
	public bool IsClosed { get; private set; }

	/// <summary>Starts the handshake: a client queues its ClientHello.</summary>
	public void Start()
	{
		Receive([]);
	}

	/// <summary>Passes one datagram, or the next bytes of the stream, to the engine, resolving each pause.</summary>
	/// <exception cref="InvariantException">The engine took <see cref="MaxCalls" /> calls on one datagram or stream turn.</exception>
	public void Receive(ReadOnlySpan<byte> data)
	{
		if (Engine is TlsEngine tls)
		{
			_unconsumed.AddRange(data);
			int consumed = ReceiveStream(tls, CollectionsMarshal.AsSpan(_unconsumed));
			_unconsumed.RemoveRange(0, consumed);
			return;
		}

		DtlsEngine dtls = (DtlsEngine)Engine;
		ReadOnlySpan<byte> rest = data;
		for (int calls = 0; ; ++calls)
		{
			CheckProgress(calls);
			TlsEngineStatus status = Step(dtls, rest, out int consumed);
			rest = rest.Slice(consumed);
			if (Resolve(status))
			{
				continue;
			}

			if (status is TlsEngineStatus.Closed)
			{
				IsClosed = true;
				return;
			}

			if (rest.IsEmpty || (consumed is 0 && status is not TlsEngineStatus.Complete))
			{
				return;
			}
		}
	}

	private int ReceiveStream(TlsEngine tls, ReadOnlySpan<byte> source)
	{
		int total = 0;
		for (int calls = 0; ; ++calls)
		{
			CheckProgress(calls);
			ReadOnlySpan<byte> rest = source.Slice(total);
			TlsEngineStatus status = Step(tls, rest, out int consumed);
			total += consumed;
			if (Resolve(status))
			{
				continue;
			}

			if (status is TlsEngineStatus.Closed)
			{
				IsClosed = true;
				return total;
			}

			if (status is TlsEngineStatus.NeedMoreData || total == source.Length || (consumed is 0 && status is not TlsEngineStatus.Complete))
			{
				return total;
			}
		}
	}

	private TlsEngineStatus Step(DtlsEngine dtls, ReadOnlySpan<byte> source, out int consumed)
	{
		if (dtls.IsHandshakeComplete)
		{
			return dtls.Read(source, _plaintext, out consumed, out _);
		}

		return dtls.Handshake(source, out consumed);
	}

	private TlsEngineStatus Step(TlsEngine tls, ReadOnlySpan<byte> source, out int consumed)
	{
		if (tls.IsHandshakeComplete)
		{
			return tls.Read(source, _plaintext, out consumed, out _);
		}

		return tls.Handshake(source, out consumed);
	}

	/// <summary>Advances the DTLS clock one millisecond past the next deadline and runs the timers: the engine retransmits, sends ACKs or fails at its handshake deadline.</summary>
	public void Timeout()
	{
		if (Engine is DtlsEngine dtls && dtls.GetNextTimeout() is { } due)
		{
			Clock.Advance(due + TimeSpan.FromMilliseconds(1));
			dtls.HandleTimeout();
		}
	}

	/// <summary>Returns queued DTLS datagrams individually or TLS output as a single buffer.</summary>
	public List<byte[]> Drain()
	{
		List<byte[]> drained = [];
		List<byte> stream = [];
		while (Engine.HasPendingOutput)
		{
			int written = Engine switch
			{
				TlsEngine tls => tls.DrainPendingOutput(_output, out int bytes) is TlsEngineStatus.Complete ? bytes : throw new InvariantException("DrainPendingOutput did not fit 64 KiB."),
				DtlsEngine dtls => dtls.DrainPendingOutput(_output, out int bytes) is TlsEngineStatus.Complete ? bytes : throw new InvariantException("A datagram did not fit 64 KiB."),
				_ => 0
			};
			if (written is 0)
			{
				break;
			}

			if (IsStream)
			{
				stream.AddRange(_output.AsSpan(0, written));
			}
			else
			{
				drained.Add(_output.AsSpan(0, written).ToArray());
			}
		}

		if (stream.Count is not 0)
		{
			drained.Add([.. stream]);
		}

		return drained;
	}

	public void Dispose()
	{
		Engine.Dispose();
	}

	private static void CheckProgress(int calls)
	{
		if (calls >= MaxCalls)
		{
			throw new InvariantException($"The engine returned {MaxCalls} times on one input without stopping: an endless loop.");
		}
	}

	private bool Generate(Span<byte> connectionId)
	{
		connectionId.Clear();
		connectionId[^1] = (byte)++_generated;
		connectionId[0] = 0xA0;
		return true;
	}

	private bool Resolve(TlsEngineStatus status)
	{
		switch (status)
		{
			case TlsEngineStatus.NeedsCertificateValidation:
				Engine.AcceptWithDefaultValidation();
				return true;
			case TlsEngineStatus.CertificateRequested:
				Engine.SetClientCertificateContext(_clientCertificate);
				return true;
			case TlsEngineStatus.NeedsConfiguration:
				switch ((Engine, _selectedConfiguration))
				{
					case (TlsEngine tls, TlsConfiguration selected):
						tls.SetConfiguration(selected);
						break;
					case (DtlsEngine dtls, DtlsConfiguration selected):
						dtls.SetConfiguration(selected);
						break;
					default:
						Engine.RejectConfiguration();
						break;
				}

				return true;
			case TlsEngineStatus.NeedsPreSharedKey when Engine.PskIdentity.Span.SequenceEqual(Material.PskIdentity):
				Engine.SetPreSharedKey(Material.PskKey);
				return true;
			case TlsEngineStatus.NeedsPreSharedKey:
				Engine.RejectPreSharedKey();
				return true;
			case TlsEngineStatus.NeedsStoredSession:
				Engine.RejectStoredSession();
				return true;
			default:
				return false;
		}
	}
}

internal static class Exchange
{
	private const int MaxRounds = 64;

	/// <summary>
	/// Exchanges pending output and advances timers during idle rounds until both handshakes complete or a round limit is reached.
	/// <paramref name="observe" /> sees each datagram or stream turn before delivery, and whether the client sent it.
	/// </summary>
	/// <returns>Whether both handshakes completed.</returns>
	public static bool Run(Endpoint client, Endpoint server, Action<bool, byte[]>? observe = null)
	{
		int idle = 0;
		for (int round = 0; round < MaxRounds; ++round)
		{
			List<byte[]> fromClient = client.Drain();
			List<byte[]> fromServer = server.Drain();
			if (fromClient.Count is 0 && fromServer.Count is 0)
			{
				if ((client.Engine.IsHandshakeComplete && server.Engine.IsHandshakeComplete) || ++idle > 3)
				{
					break;
				}

				Deliver(client, null);
				Deliver(server, null);
				continue;
			}

			foreach (byte[] chunk in fromClient)
			{
				observe?.Invoke(true, chunk);
				Deliver(server, chunk);
			}

			foreach (byte[] chunk in fromServer)
			{
				observe?.Invoke(false, chunk);
				Deliver(client, chunk);
			}
		}

		return client.Engine.IsHandshakeComplete && server.Engine.IsHandshakeComplete;
	}

	/// <summary>Delivers input or runs the endpoint timers when <paramref name="chunk" /> is null.</summary>
	/// <exception cref="EndpointException">Wraps endpoint failures except <see cref="InvariantException" />.</exception>
	public static void Deliver(Endpoint endpoint, byte[]? chunk)
	{
		try
		{
			if (chunk is null)
			{
				endpoint.Timeout();
			}
			else
			{
				endpoint.Receive(chunk);
			}
		}
		catch (Exception exception) when (exception is not InvariantException)
		{
			throw new EndpointException(endpoint, exception);
		}
	}
}

internal static class EngineChecks
{
	/// <summary>
	/// Checks a failure that escaped an engine: a <see cref="TlsException" />, or an <see cref="AuthenticationException" /> wrapping one, whose alert is the one the engine queued or received.
	/// Another receive must throw the same exception type and message (fail-stop).
	/// </summary>
	/// <exception cref="InvariantException">The failure breaks the engine's contract.</exception>
	public static string Failure(Endpoint endpoint, Exception exception)
	{
		TlsException tls = exception switch
		{
			TlsException direct => direct,
			AuthenticationException { InnerException: TlsException inner } => inner,
			_ => throw new InvariantException($"The engine failed with {exception.GetType().Name}, which it does not document: {exception}")
		};

		List<TlsAlert> alerts = [];
		while (endpoint.Engine.TryDequeueAlert(out TlsAlert alert))
		{
			alerts.Add(alert);
		}

		List<TlsAlert> sentFatal = [.. alerts.Where(static alert => !alert.IsReceived && alert.Level is TlsAlertLevel.Fatal)];
		if (tls.Error is TlsError.AlertReceived)
		{
			int received = alerts.FindLastIndex(alert => alert.IsReceived && alert.Description == tls.Alert);
			if (received < 0)
			{
				throw new InvariantException($"The engine failed for a received {tls.Alert} that it did not report as received; alerts: {Describe(alerts)}.");
			}

			// A received close_notify, whatever its level, is a closure that the engine may answer with its own (RFC 5246, Section 7.2.1); an error alert gets no answer.
			bool closure = tls.Alert is TlsAlertDescription.CloseNotify;
			if (alerts.Skip(received + 1).Any(alert => !alert.IsReceived && !(closure && alert.Description is TlsAlertDescription.CloseNotify)))
			{
				throw new InvariantException($"The engine sent an alert after the peer's {tls.Alert}; alerts: {Describe(alerts)}.");
			}
		}
		else if (tls.Alert is { } description)
		{
			if (sentFatal is not [{ } only] || only.Description != description)
			{
				throw new InvariantException($"The engine failed with {description} but sent {Describe(sentFatal)}: {tls.Message}");
			}
		}
		else if (sentFatal.Count is not 0)
		{
			throw new InvariantException($"The engine failed without an alert but sent {Describe(sentFatal)}: {tls.Message}");
		}

		Exception? again = null;
		try
		{
			endpoint.Receive([0x16]);
		}
		catch (Exception exception2)
		{
			again = exception2;
		}

		if (again is null || again.GetType() != exception.GetType() || again.Message != exception.Message)
		{
			throw new InvariantException($"A failed engine took more input: the next call threw {again?.GetType().Name ?? "nothing"}, not {exception.GetType().Name} again.");
		}

		return $"{exception.GetType().Name}:{tls.Error}:{tls.Alert}:{FuzzTarget.Normalize(tls.Message)}";
	}

	private static string Describe(List<TlsAlert> alerts)
	{
		return alerts.Count is 0 ? "none" : string.Join(", ", alerts.Select(static alert => $"{(alert.IsReceived ? "received" : "sent")} {alert.Level} {alert.Description}"));
	}
}

internal sealed class EndpointException(Endpoint endpoint, Exception inner) : Exception($"An endpoint threw {inner.GetType().Name}: {inner.Message}", inner)
{
	public Endpoint Endpoint { get; } = endpoint;

	public Exception Thrown { get; } = inner;
}
