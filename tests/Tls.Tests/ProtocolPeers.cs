using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Net.Security;
using System.Reflection;
using Tls.Crypto;
using Tls.Engine;

namespace Tls.Tests;

/// <summary>
/// A client and a server engine of either protocol, made from one set of options and driven against each other in memory: DTLS datagrams through <see cref="SessionPump" />, TLS bytes through <see cref="TlsWire" />s.
/// </summary>
/// <remarks>
/// <para>
/// A test writes DTLS options once for both protocols.
/// For TLS, <see cref="ToTls(DtlsClientOptions)" /> and its overloads copy each option to the TLS option of the same name and type, and the versions to the TLS versions of the same number.
/// An option that TLS lacks, such as DTLS-SRTP, must keep its default, so that a TLS test fails rather than run without it.
/// </para>
/// <para>
/// The engines exist from the start, so a test can set core hooks such as <see cref="EngineCore.OutgoingMessageFilter" /> before <see cref="Handshake" />.
/// <see cref="Handshake" /> resolves suspensions as <see cref="HandshakeResolver" /> says, with the server configuration's session store.
/// Sessions resume through the configurations, which outlive the engines (<see cref="ProtocolEndpoints" />).
/// </para>
/// </remarks>
internal sealed class ProtocolPeers : HandshakeResolver, IDisposable
{
	/// <summary>Maximum TLS exchange rounds before <see cref="DeliverPending" /> reports a loop.</summary>
	private const int MaxTlsRounds = 16;

	private readonly TlsConfigurationBase _clientConfiguration;
	private readonly TlsConfigurationBase _serverConfiguration;
	private readonly bool _ownsConfigurations;
	private readonly TlsWire _toServer = new();
	private readonly TlsWire _toClient = new();

	public ProtocolPeers(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, DtlsEngineOptions? engineOptions = null)
		: this(protocol, CreateClientConfiguration(protocol, clientOptions), CreateServerConfiguration(protocol, serverOptions), engineOptions, engineOptions, ownsConfigurations: true)
	{
	}

	/// <summary>Engines of configurations that the caller made with <see cref="CreateClientConfiguration" /> and <see cref="CreateServerConfiguration" />, and disposes.</summary>
	public ProtocolPeers(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, DtlsEngineOptions? engineOptions = null)
		: this(protocol, clientConfiguration, serverConfiguration, engineOptions, engineOptions, ownsConfigurations: false)
	{
	}

	/// <inheritdoc cref="ProtocolPeers(TestProtocol, TlsConfigurationBase, TlsConfigurationBase, DtlsEngineOptions?)" />
	public ProtocolPeers(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, DtlsEngineOptions? clientEngineOptions, DtlsEngineOptions? serverEngineOptions)
		: this(protocol, clientConfiguration, serverConfiguration, clientEngineOptions, serverEngineOptions, ownsConfigurations: false)
	{
	}

	private ProtocolPeers(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, DtlsEngineOptions? clientEngineOptions, DtlsEngineOptions? serverEngineOptions, bool ownsConfigurations)
	{
		Protocol = protocol;
		(_clientConfiguration, _serverConfiguration, _ownsConfigurations) = (clientConfiguration, serverConfiguration, ownsConfigurations);
		if (protocol.IsStream != (clientConfiguration is TlsConfiguration) || protocol.IsStream != (serverConfiguration is TlsConfiguration))
		{
			throw new ArgumentException("Both configurations must match the test protocol.", nameof(protocol));
		}

		Client = CreateEngine(clientConfiguration, clientEngineOptions);
		Server = CreateEngine(serverConfiguration, serverEngineOptions);
		Store = Server.Core.SessionStore;
	}

	public TestProtocol Protocol { get; }

	public TlsEngineBase Client { get; }

	public TlsEngineBase Server { get; }

	public static TlsEngineBase CreateEngine(TlsConfigurationBase configuration, DtlsEngineOptions? options = null)
	{
		return configuration switch
		{
			TlsConfiguration tls => new TlsEngine(tls, ToTls(options)),
			DtlsConfiguration dtls => new DtlsEngine(dtls, options)
		};
	}

	public static TlsConfigurationBase CreateClientConfiguration(TestProtocol protocol, DtlsClientOptions options)
	{
		return protocol.IsStream ? TlsConfiguration.CreateClient(ToTls(options)) : DtlsConfiguration.CreateClient(options);
	}

	public static TlsConfigurationBase CreateServerConfiguration(TestProtocol protocol, DtlsServerOptions options)
	{
		return protocol.IsStream ? TlsConfiguration.CreateServer(ToTls(options)) : DtlsConfiguration.CreateServer(options);
	}

	/// <summary>How many sessions a client configuration keeps to resume: one per 1.3 ticket, and one for a 1.2 session.</summary>
	public static int CachedTickets(TlsConfigurationBase clientConfiguration)
	{
		ContextSettings settings = clientConfiguration.AcquireSettings();
		try
		{
			return settings.ClientTickets?.Count ?? 0;
		}
		finally
		{
			settings.Release();
		}
	}

	/// <summary>
	/// Caches in <paramref name="clientConfiguration" /> a made-up TLS_AES_128_GCM_SHA256 ticket of <paramref name="length" /> bytes for <paramref name="serverName" />, which no server opens, so a handshake that offers it does not resume.
	/// <paramref name="secret" /> is the ticket's PSK, kept by reference so a test can see it erased; 32 zeros when null.
	/// </summary>
	public static void CacheTicket13(TlsConfigurationBase clientConfiguration, string serverName, int length, byte[]? secret = null)
	{
		CacheTicket(clientConfiguration, serverName, TlsCipherSuite.TLS_AES_128_GCM_SHA256, length, secret ?? new byte[32]);
	}

	/// <summary>Caches in <paramref name="clientConfiguration" /> a made-up ticket like that of <see cref="CacheTicket13" />, of the version of <paramref name="suite" />.</summary>
	/// <param name="clientConfiguration">The configuration of the client that offers the ticket.</param>
	/// <param name="serverName">The server that the ticket is for.</param>
	/// <param name="suite">The cipher suite of the session.</param>
	/// <param name="length">The length of the ticket.</param>
	/// <param name="secret">The PSK of 1.3, or the master secret of 1.2.</param>
	public static void CacheTicket(TlsConfigurationBase clientConfiguration, string serverName, TlsCipherSuite suite, int length, byte[] secret)
	{
		ContextSettings settings = clientConfiguration.AcquireSettings();
		try
		{
			DateTimeOffset now = DateTimeOffset.UtcNow;
			CipherSuiteInfo info = CipherSuiteInfo.Find((ushort)suite) ?? throw new InvalidOperationException();
			(settings.ClientTickets ?? throw new InvalidOperationException("No ticket cache.")).Add(serverName, new ClientTicket
			{
				Protocol = info.Protocol,
				Suite = info,
				Ticket = new byte[length],
				Secret = secret,
				ReceivedAt = now,
				AuthenticatedAt = now,
				ExpiresAt = now.AddHours(1),
				Peer = null
			}, TimeProvider.System);
		}
		finally
		{
			settings.Release();
		}
	}

	/// <summary>Moves the tickets for localhost of one client configuration to another, as if a client had changed its options between two connections.</summary>
	public static void MoveTickets(TlsConfigurationBase from, TlsConfigurationBase to)
	{
		ContextSettings source = from.AcquireSettings();
		ContextSettings target = to.AcquireSettings();
		try
		{
			while (source.ClientTickets?.Take("localhost", DateTimeOffset.UtcNow) is { } ticket)
			{
				target.ClientTickets?.Add("localhost", ticket, TimeProvider.System);
			}
		}
		finally
		{
			source.Release();
			target.Release();
		}
	}

	/// <summary>The first flight of a new client with these options.</summary>
	/// <returns>The datagrams of the flight in DTLS, or in TLS its bytes as one element.</returns>
	public static List<byte[]> FirstFlight(TestProtocol protocol, DtlsClientOptions options)
	{
		using TlsConfigurationBase configuration = CreateClientConfiguration(protocol, options);
		return FirstFlight(configuration);
	}

	/// <summary>The first flight of a new client of <paramref name="configuration" />.</summary>
	/// <returns>The datagrams of the flight in DTLS, or in TLS its bytes as one element.</returns>
	public static List<byte[]> FirstFlight(TlsConfigurationBase configuration)
	{
		using TlsEngineBase client = CreateEngine(configuration);
		client.Handshake([], out _);
		return DrainFlight(client);
	}

	/// <summary>Completes both handshakes and delivers queued post-handshake messages, including TLS or DTLS 1.3 tickets.</summary>
	/// <exception cref="InvalidOperationException">The handshake did not complete.</exception>
	/// <exception cref="TlsException">An engine failed; the alert says why.
	/// A failed authentication throws an AuthenticationException around one.</exception>
	public void Handshake()
	{
		if (Client is not TlsEngine client || Server is not TlsEngine server)
		{
			Pump.Handshake();
			return;
		}

		try
		{
			TlsPeers.Connect(client, server, _toServer, _toClient, Resolve);
		}
		finally
		{
			RunStoreRequests(server);
		}

		DeliverPending();
	}

	/// <summary>What the client sent, in order: its datagrams in DTLS, and in TLS the bytes of each turn it had.</summary>
	public List<byte[]> ClientSent => Protocol.IsStream ? _toServer.Taken : Pump.ClientDatagrams;

	/// <summary>What the server sent, in order: its datagrams in DTLS, and in TLS the bytes of each turn it had.</summary>
	public List<byte[]> ServerSent => Protocol.IsStream ? _toClient.Taken : Pump.ServerDatagrams;

	/// <summary>Starts the client's handshake and returns its first flight, for a test that drives the handshake with <see cref="DeliverTo" />.</summary>
	/// <returns>The datagrams of the flight in DTLS, or in TLS its bytes as one element.</returns>
	public List<byte[]> Start()
	{
		Client.Handshake([], out _);
		return Drain(Client);
	}

	/// <summary>
	/// Hands a flight to <paramref name="peer" />, resolving suspensions as <see cref="Handshake" /> does, and returns its answer without handing it on.
	/// Application data that arrives after the handshake is dropped.
	/// </summary>
	/// <returns>The datagrams of the answer in DTLS, or in TLS its bytes as one element; empty when the peer sends nothing.</returns>
	public List<byte[]> DeliverTo(TlsEngineBase peer, IEnumerable<byte[]> flight)
	{
		return peer switch
		{
			TlsEngine tls => DeliverTls(tls, flight),
			DtlsEngine dtls => Pump.DeliverTo(dtls, flight)
		};
	}

	private List<byte[]> DeliverTls(TlsEngine engine, IEnumerable<byte[]> flight)
	{
		TlsWire input = BufferInput(engine);
		foreach (byte[] bytes in flight)
		{
			input.Add(bytes);
		}

		try
		{
			TlsPeers.Step(engine, input, Resolve);
			if (engine.IsHandshakeComplete)
			{
				ReadPending(engine, input);
			}
		}
		finally
		{
			RunStoreRequests(engine);
		}

		return Drain(engine);
	}

	/// <summary>Reads an application record, past any post-handshake messages before it.</summary>
	public byte[] Read(TlsEngineBase receiver, byte[] data)
	{
		return receiver switch
		{
			TlsEngine tls => TlsPeers.ReceiveData(tls, BufferInput(tls, data)),
			DtlsEngine dtls => SessionPump.Read(dtls, data)
		};
	}

	/// <summary>Hands <paramref name="data" /> to <paramref name="receiver" /> in one read, for a record that may deliver nothing, such as an alert.</summary>
	/// <exception cref="TlsException">The receiver failed.</exception>
	public (TlsEngineStatus Status, byte[] Data) Receive(TlsEngineBase receiver, byte[] data)
	{
		if (receiver is TlsEngine tls)
		{
			return TlsPeers.Receive(tls, BufferInput(tls, data));
		}

		return receiver.ReadRecord(data, out _);
	}

	/// <summary>Delivers what either engine sends after the handshake, both ways, until neither sends more; TLS drops application data that arrives.</summary>
	/// <exception cref="InvalidOperationException">The exchange does not end.</exception>
	public void DeliverPending()
	{
		if (Client is not TlsEngine client || Server is not TlsEngine server)
		{
			Pump.Exchange();
			return;
		}

		try
		{
			for (int round = 0; ; ++round)
			{
				_toClient.Take(server);
				_toServer.Take(client);
				int waiting = _toClient.Length + _toServer.Length;
				if (waiting is 0)
				{
					return;
				}

				if (round == MaxTlsRounds)
				{
					throw UnsettledTls($"did not end within {MaxTlsRounds} rounds", client, server);
				}

				ReadPending(client, _toClient);
				ReadPending(server, _toServer);
				if (_toClient.Length + _toServer.Length == waiting && !client.HasPendingOutput && !server.HasPendingOutput)
				{
					throw UnsettledTls("left bytes that neither engine reads", client, server);
				}
			}
		}
		finally
		{
			RunStoreRequests(server);
		}
	}

	private InvalidOperationException UnsettledTls(string reason, TlsEngine client, TlsEngine server)
	{
		return new InvalidOperationException($"The exchange {reason}: {_toServer.Length} bytes wait for the server and {_toClient.Length} for the client; the client {(client.HasPendingOutput ? "has" : "has no")} output pending, and the server {(server.HasPendingOutput ? "has" : "has no")}.");
	}

	/// <summary>Takes what a peer has to send, such as the alert of a failed handshake, without handing it on.</summary>
	/// <returns>The datagrams in DTLS, or in TLS the bytes as one element; empty when the peer has nothing to send.</returns>
	public List<byte[]> Drain(TlsEngineBase peer)
	{
		List<byte[]> flight = DrainFlight(peer);
		(peer == Client ? ClientSent : ServerSent).AddRange(flight);
		return flight;
	}

	private static List<byte[]> DrainFlight(TlsEngineBase peer)
	{
		return peer switch
		{
			TlsEngine tls => TlsWire.Drain(tls) is { Length: > 0 } bytes ? [bytes] : [],
			DtlsEngine dtls => SessionPump.Drain(dtls)
		};
	}

	/// <summary>Sends <paramref name="data" /> each way and returns what arrived, past post-handshake messages such as tickets.</summary>
	public (byte[] AtServer, byte[] AtClient) Exchange(ReadOnlySpan<byte> data)
	{
		if (Client is TlsEngine client && Server is TlsEngine server)
		{
			return TlsPeers.Exchange(client, server, _toServer, _toClient, data);
		}

		byte[] atServer = Read(Server, Client.WriteRecord(data));
		byte[] atClient = Read(Client, Server.WriteRecord(data));
		return (atServer, atClient);
	}

	/// <summary>TLS options with the values of DTLS ones.</summary>
	/// <exception cref="ArgumentException">An option that TLS does not have is set.</exception>
	public static TlsClientOptions ToTls(DtlsClientOptions options)
	{
		TlsClientOptions tls = new() { EnabledProtocols = (TlsProtocols)options.EnabledProtocols, LocalSignatureAlgorithmsByKey = options.LocalSignatureAlgorithmsByKey };
		CopyShared(options, tls, nameof(DtlsClientOptions.EnabledProtocols));
		return tls;
	}

	/// <inheritdoc cref="ToTls(DtlsClientOptions)" />
	public static TlsServerOptions ToTls(DtlsServerOptions options)
	{
		TlsServerOptions tls = new() { EnabledProtocols = (TlsProtocols)options.EnabledProtocols, LocalSignatureAlgorithmsByKey = options.LocalSignatureAlgorithmsByKey };
		CopyShared(options, tls, nameof(DtlsServerOptions.EnabledProtocols));
		return tls;
	}

	/// <inheritdoc cref="ToTls(DtlsClientOptions)" />
	/// <returns>Null for null, with which an engine takes its defaults.</returns>
	public static TlsEngineOptions? ToTls(DtlsEngineOptions? options)
	{
		if (options is null)
		{
			return null;
		}

		TlsEngineOptions tls = new();
		CopyShared(options, tls);
		return tls;
	}

	public void Dispose()
	{
		Client.Dispose();
		Server.Dispose();
		if (_ownsConfigurations)
		{
			_clientConfiguration.Dispose();
			_serverConfiguration.Dispose();
		}
	}

	/// <exception cref="ArgumentException">A property of the source that the target does not have differs from its default.</exception>
	private static void CopyShared<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TSource, [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TTarget>(TSource source, TTarget target, string? handled = null) where TSource : new()
	{
		TSource defaults = new();
		foreach (PropertyInfo property in typeof(TSource).GetProperties(BindingFlags.Public | BindingFlags.Instance))
		{
			if (property.Name == handled)
			{
				continue;
			}

			object? value = property.GetValue(source);
			if (typeof(TTarget).GetProperty(property.Name, BindingFlags.Public | BindingFlags.Instance) is { CanWrite: true } counterpart && counterpart.PropertyType == property.PropertyType)
			{
				counterpart.SetValue(target, value);
			}
			else if (!Equals(value, property.GetValue(defaults)))
			{
				throw new ArgumentException($"{typeof(TSource).Name}.{property.Name} has no counterpart of its type in {typeof(TTarget).Name}, so a test over TLS cannot keep it; set it over DTLS alone.", nameof(source));
			}
		}
	}

	/// <summary>Reads the whole records that wait for a TLS engine after its handshake.</summary>
	private void ReadPending(TlsEngine engine, TlsWire input)
	{
		using IMemoryOwner<byte> owner = MemoryPool<byte>.Shared.Rent(TlsEngineBase.MaxPlaintextRecordSize);
		Span<byte> destination = owner.Memory.Span;
		while (true)
		{
			TlsEngineStatus status = engine.Read(input.Peek(), destination, out int consumed, out _);
			input.Consume(consumed);
			if (status is TlsEngineStatus.NeedsCertificateValidation)
			{
				Resolve(engine, status);
			}
			else if (status is not TlsEngineStatus.Complete || input.Length is 0)
			{
				return;
			}
		}
	}

	private TlsWire BufferInput(TlsEngine peer, ReadOnlySpan<byte> data = default)
	{
		TlsWire input = peer == Client ? _toClient : _toServer;
		input.Add(data);
		return input;
	}

	private SessionPump Pump => field ??= (Client, Server) switch
	{
		(DtlsEngine client, DtlsEngine server) => new SessionPump(client, server)
		{
			ClientCertificate = ClientCertificate,
			ValidationResult = ValidationResult,
			Validate = Validate,
			SelectedConfiguration = SelectedConfiguration,
			SelectConfiguration = SelectConfiguration,
			RefusesCertificateHandshakes = RefusesCertificateHandshakes,
			Store = Store,
			// A clock that both engines share and only the test moves: the pump then moves it to the ACKs that a flight of more records than one transmission waits for.
			Time = client.Core.TimeProvider.Application == server.Core.TimeProvider.Application ? client.Core.TimeProvider.Application as ManualTimeProvider : null
		},
		_ => throw new InvalidOperationException("Only DTLS peers have a datagram pump.")
	};
}

/// <summary>Engine helpers for tests of either protocol.</summary>
internal static class ProtocolEngines
{
	extension(TlsEngineBase engine)
	{
		/// <summary>Whether the engine is a server, for a callback that both peers get.</summary>
		public bool IsServer => Conformance.ConformanceHandshake.HandshakeContextOf(engine).IsServer;

		/// <summary>The negotiated protocol and version, such as <see cref="TestProtocol.Tls13" />; null before the handshake completes.</summary>
		public TestProtocol? NegotiatedProtocol => engine switch
		{
			TlsEngine { NegotiatedProtocol: TlsProtocols.None } or DtlsEngine { NegotiatedProtocol: DtlsProtocols.None } => null,
			TlsEngine tls => TestProtocol.Tls.WithVersions((DtlsProtocols)tls.NegotiatedProtocol),
			DtlsEngine dtls => TestProtocol.Dtls.WithVersions(dtls.NegotiatedProtocol)
		};

		/// <summary>Takes the queued alerts in order; null when there are none.</summary>
		public List<TlsAlert>? DequeueAlerts()
		{
			List<TlsAlert>? alerts = null;
			while (engine.TryDequeueAlert(out TlsAlert alert))
			{
				(alerts ??= []).Add(alert);
			}

			return alerts;
		}

		public (TlsEngineStatus Status, byte[] Data) ReadRecord(ReadOnlySpan<byte> input, out int consumed)
		{
			using IMemoryOwner<byte> owner = MemoryPool<byte>.Shared.Rent(TlsEngineBase.MaxPlaintextRecordSize);
			Span<byte> destination = owner.Memory.Span;
			TlsEngineStatus status = engine.Read(input, destination, out consumed, out int written);
			return (status, destination.Slice(0, written).ToArray());
		}

		/// <summary>Protects one message and returns its record without handing it on.</summary>
		public byte[] WriteRecord(ReadOnlySpan<byte> data)
		{
			byte[] record = new byte[data.Length + engine.Core.ApplicationRecordOverhead];
			TlsEngineStatus status = engine.Write(data, record, out int written);
			if (status is not TlsEngineStatus.Complete)
			{
				throw new InvalidOperationException($"Write returned {status}.");
			}

			Array.Resize(ref record, written);
			return record;
		}

		/// <summary>Sends close_notify and returns what the engine wrote, without handing it on.</summary>
		public byte[] Shutdown()
		{
			// TLS writes any pending flight ahead of the closing alerts.
			int pending = engine.Core.PendingStreamOutput;
			Span<byte> destination = pending is 0 ? stackalloc byte[1024] : new byte[pending + 1024];
			if (engine.Shutdown(destination, out int written) is TlsEngineStatus.DestinationTooSmall)
			{
				throw new InvalidOperationException("The closing alerts did not fit.");
			}

			return destination.Slice(0, written).ToArray();
		}
	}
}
