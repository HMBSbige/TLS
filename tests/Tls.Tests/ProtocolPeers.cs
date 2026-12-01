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
	private SessionPump? _pump;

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
		if (protocol.IsStream)
		{
			(Client, Server) = (new TlsEngine((TlsConfiguration)clientConfiguration, ToTls(clientEngineOptions)), new TlsEngine((TlsConfiguration)serverConfiguration, ToTls(serverEngineOptions)));
		}
		else
		{
			(Client, Server) = (new DtlsEngine((DtlsConfiguration)clientConfiguration, clientEngineOptions), new DtlsEngine((DtlsConfiguration)serverConfiguration, serverEngineOptions));
		}

		Store = Server.Core.SessionStore;
	}

	public TestProtocol Protocol { get; }

	public TlsEngineBase Client { get; }

	public TlsEngineBase Server { get; }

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
		ContextSettings settings = clientConfiguration.AcquireSettings();
		try
		{
			DateTimeOffset now = DateTimeOffset.UtcNow;
			(settings.ClientTickets ?? throw new InvalidOperationException("No ticket cache.")).Add(serverName, new ClientTicket
			{
				Protocol = Versions.V13,
				Suite = CipherSuiteInfo.Find((ushort)TlsCipherSuite.TLS_AES_128_GCM_SHA256) ?? throw new InvalidOperationException(),
				Ticket = new byte[length],
				Secret = secret ?? new byte[32],
				ReceivedAt = now,
				AuthenticatedAt = now,
				ExpiresAt = now.AddHours(1),
				PeerChain = []
			}, TimeProvider.System);
		}
		finally
		{
			settings.Release();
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
		if (configuration is TlsConfiguration tls)
		{
			using TlsEngine client = new(tls);
			client.Handshake([], out _);
			return [TlsWire.Drain(client)];
		}

		using DtlsEngine dtlsClient = new((DtlsConfiguration)configuration);
		dtlsClient.Handshake([], out _);
		return SessionPump.Drain(dtlsClient);
	}

	/// <summary>Completes both handshakes and delivers queued post-handshake messages, including TLS or DTLS 1.3 tickets.</summary>
	/// <exception cref="InvalidOperationException">The handshake did not complete.</exception>
	/// <exception cref="TlsException">An engine failed; the alert says why.
	/// A failed authentication throws an AuthenticationException around one.</exception>
	public void Handshake()
	{
		if (Client is not TlsEngine client || Server is not TlsEngine server)
		{
			GetPump().Handshake();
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
	public List<byte[]> ClientSent => Protocol.IsStream ? _toServer.Taken : GetPump().ClientDatagrams;

	/// <summary>What the server sent, in order: its datagrams in DTLS, and in TLS the bytes of each turn it had.</summary>
	public List<byte[]> ServerSent => Protocol.IsStream ? _toClient.Taken : GetPump().ServerDatagrams;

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
		if (peer is not TlsEngine engine)
		{
			return GetPump().DeliverTo((DtlsEngine)peer, flight);
		}

		TlsWire input = InputOf(peer);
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

		return Drain(peer);
	}

	/// <summary>Protects application data without handing it on: a datagram in DTLS, the record's bytes in TLS.</summary>
	public byte[] Write(TlsEngineBase sender, ReadOnlySpan<byte> data)
	{
		return sender is TlsEngine tls ? TlsPeers.Send(tls, data) : SessionPump.Write((DtlsEngine)sender, data);
	}

	/// <summary>Reads what <see cref="Write" /> protected, past any post-handshake messages before it.</summary>
	public byte[] Read(TlsEngineBase receiver, byte[] data)
	{
		if (receiver is not TlsEngine tls)
		{
			return SessionPump.Read((DtlsEngine)receiver, data);
		}

		TlsWire input = InputOf(receiver);
		input.Add(data);
		return TlsPeers.ReceiveData(tls, input);
	}

	/// <summary>Hands <paramref name="data" /> to <paramref name="receiver" /> in one read, for a record that may deliver nothing, such as an alert.</summary>
	/// <exception cref="TlsException">The receiver failed.</exception>
	public (TlsEngineStatus Status, byte[] Data) Receive(TlsEngineBase receiver, byte[] data)
	{
		if (receiver is TlsEngine tls)
		{
			TlsWire input = InputOf(receiver);
			input.Add(data);
			(TlsEngineStatus status, byte[] delivered) = TlsPeers.Receive(tls, input);
			return (status, delivered);
		}

		byte[] destination = new byte[TlsEngineBase.MaxPlaintextRecordSize];
		TlsEngineStatus dtlsStatus = receiver.Read(data, destination, out _, out int written);
		return (dtlsStatus, destination.AsSpan(0, written).ToArray());
	}

	/// <summary>Delivers what either engine sends after the handshake, both ways, until neither sends more; TLS drops application data that arrives.</summary>
	/// <exception cref="InvalidOperationException">The exchange does not end.</exception>
	public void DeliverPending()
	{
		if (Client is not TlsEngine client || Server is not TlsEngine server)
		{
			GetPump().Exchange();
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
		if (peer is not TlsEngine engine)
		{
			List<byte[]> datagrams = SessionPump.Drain((DtlsEngine)peer);
			(peer == Client ? GetPump().ClientDatagrams : GetPump().ServerDatagrams).AddRange(datagrams);
			return datagrams;
		}

		if (TlsWire.Drain(engine) is not { Length: not 0 } bytes)
		{
			return [];
		}

		(peer == Client ? _toServer : _toClient).Taken.Add(bytes);
		return [bytes];
	}

	/// <summary>Sends <paramref name="data" /> each way and returns what arrived, past post-handshake messages such as tickets.</summary>
	public (byte[] AtServer, byte[] AtClient) Exchange(ReadOnlySpan<byte> data)
	{
		if (Client is TlsEngine client && Server is TlsEngine server)
		{
			return TlsPeers.Exchange(client, server, _toServer, _toClient, data);
		}

		byte[] atServer = Read(Server, Write(Client, data));
		byte[] atClient = Read(Client, Write(Server, data));
		return (atServer, atClient);
	}

	/// <summary>TLS options with the values of DTLS ones.</summary>
	/// <exception cref="ArgumentException">An option that TLS does not have is set.</exception>
	public static TlsClientOptions ToTls(DtlsClientOptions options)
	{
		TlsClientOptions tls = new() { EnabledProtocols = (TlsProtocols)(int)options.EnabledProtocols };
		CopyShared(options, tls, nameof(DtlsClientOptions.EnabledProtocols));
		return tls;
	}

	/// <inheritdoc cref="ToTls(DtlsClientOptions)" />
	public static TlsServerOptions ToTls(DtlsServerOptions options)
	{
		TlsServerOptions tls = new() { EnabledProtocols = (TlsProtocols)(int)options.EnabledProtocols };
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
	private static void CopyShared<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TSource, [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TTarget>(TSource source, TTarget target, params string[] handled) where TSource : new()
	{
		TSource defaults = new();
		foreach (PropertyInfo property in typeof(TSource).GetProperties(BindingFlags.Public | BindingFlags.Instance))
		{
			if (handled.Contains(property.Name))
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
		byte[] destination = new byte[TlsEngineBase.MaxPlaintextRecordSize];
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

	private TlsWire InputOf(TlsEngineBase peer)
	{
		return peer == Client ? _toClient : _toServer;
	}

	private SessionPump GetPump()
	{
		return _pump ??= new SessionPump((DtlsEngine)Client, (DtlsEngine)Server)
		{
			ClientCertificate = ClientCertificate,
			ValidationResult = ValidationResult,
			Validate = Validate,
			SelectedConfiguration = SelectedConfiguration,
			SelectConfiguration = SelectConfiguration,
			RefusesCertificateHandshakes = RefusesCertificateHandshakes,
			Store = Store
		};
	}
}

/// <summary>What <see cref="TlsEngineBase" /> leaves to <see cref="TlsEngine" /> and <see cref="DtlsEngine" />, for tests of either protocol.</summary>
internal static class ProtocolEngines
{
	extension(TlsEngineBase engine)
	{
		/// <summary>Whether the engine is a server, for a callback that both peers get.</summary>
		public bool IsServer => Conformance.ConformanceHandshake.HandshakeContextOf(engine).IsServer;

		/// <summary>The negotiated protocol and version, such as <see cref="TestProtocol.Tls13" />; null before the handshake completes.</summary>
		public TestProtocol? NegotiatedProtocol => engine.Core.NegotiatedProtocol is Versions.None ? null : (engine is TlsEngine ? TestProtocol.Tls : TestProtocol.Dtls).WithVersions((DtlsProtocols)engine.Core.NegotiatedProtocol);

		/// <remarks>Without input a client starts: it takes the session to offer from its configuration and writes its first flight.</remarks>
		public TlsEngineStatus Handshake(ReadOnlySpan<byte> source, out int bytesConsumed)
		{
			return engine is TlsEngine tls ? tls.Handshake(source, out bytesConsumed) : ((DtlsEngine)engine).Handshake(source, out bytesConsumed);
		}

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

		public TlsEngineStatus Read(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten)
		{
			return engine is TlsEngine tls ? tls.Read(source, destination, out bytesConsumed, out bytesWritten) : ((DtlsEngine)engine).Read(source, destination, out bytesConsumed, out bytesWritten);
		}

		public TlsEngineStatus Shutdown(Span<byte> destination, out int bytesWritten)
		{
			return engine is TlsEngine tls ? tls.Shutdown(destination, out bytesWritten) : ((DtlsEngine)engine).Shutdown(destination, out bytesWritten);
		}

		/// <summary>Sends close_notify and returns what the engine wrote, without handing it on.</summary>
		public byte[] Shutdown()
		{
			Span<byte> destination = stackalloc byte[1024];
			engine.Shutdown(destination, out int written);
			return destination.Slice(0, written).ToArray();
		}

		/// <summary>Server, at NeedsConfiguration: goes on with <paramref name="configuration" />.</summary>
		public void SetConfiguration(TlsConfigurationBase configuration)
		{
			if (engine is TlsEngine tls)
			{
				tls.SetConfiguration((TlsConfiguration)configuration);
			}
			else
			{
				((DtlsEngine)engine).SetConfiguration((DtlsConfiguration)configuration);
			}
		}
	}
}
