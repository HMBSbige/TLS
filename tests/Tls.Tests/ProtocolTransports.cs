using CryptoBase.X509;
using System.Buffers;
using System.IO.Pipelines;
using System.Net.Security;
using System.Runtime.CompilerServices;
using Tls.Records;

namespace Tls.Tests;

/// <summary>
/// A client and a server transport of either protocol, connected in memory and made from one set of options: a <see cref="DtlsTransport" /> over <see cref="ChannelDatagramTransport" />, a <see cref="TlsStream" /> over <see cref="MemoryDuplexStream" />, or a <see cref="TlsPipe" /> over <see cref="MemoryDuplexPipe" />.
/// </summary>
/// <remarks>
/// <see cref="ProtocolPeers" /> one layer up: DTLS options carry over to TLS as <see cref="ProtocolPeers.ToTls(DtlsClientOptions)" /> does.
/// TLS has no handshake deadline, so a test that bounds a DTLS handshake passes <see cref="HandshakeDeadline" />.
/// Each end records what it sends.
/// </remarks>
internal sealed class ProtocolTransports : IAsyncDisposable
{
	/// <summary>Bounds <see cref="HandshakeAsync" /> and <see cref="TryHandshakeAsync" />, so that a hanging TLS handshake fails the test.</summary>
	private static readonly TimeSpan Guard = TimeSpan.FromSeconds(20);

	private readonly TlsConfigurationBase? _clientConfiguration;
	private readonly TlsConfigurationBase? _serverConfiguration;

	/// <summary>Ends of configurations made from <paramref name="clientOptions" /> and <paramref name="serverOptions" />, which they dispose.</summary>
	/// <remarks>
	/// <paramref name="engineOptions" /> are the engine options of both ends, unless <paramref name="serverEngineOptions" /> gives the server its own.
	/// In TLS, <paramref name="leaveInnerStreamsOpen" /> tells whether disposing a stream leaves its inner stream open, which the end disposes after it.
	/// </remarks>
	public ProtocolTransports(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, DtlsEngineOptions? engineOptions = null, bool leaveInnerStreamsOpen = false, DtlsEngineOptions? serverEngineOptions = null)
		: this(protocol, ProtocolPeers.CreateClientConfiguration(protocol, clientOptions), ProtocolPeers.CreateServerConfiguration(protocol, serverOptions), engineOptions, ownsConfigurations: true, leaveInnerStreamsOpen, serverEngineOptions)
	{
	}

	/// <summary>Ends of configurations that the caller keeps and disposes.</summary>
	public ProtocolTransports(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, DtlsEngineOptions? engineOptions = null)
		: this(protocol, clientConfiguration, serverConfiguration, engineOptions, ownsConfigurations: false, leaveInnerStreamsOpen: false)
	{
	}

	private ProtocolTransports(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, DtlsEngineOptions? engineOptions, bool ownsConfigurations, bool leaveInnerStreamsOpen, DtlsEngineOptions? serverEngineOptions = null)
	{
		Protocol = protocol;
		if (ownsConfigurations)
		{
			(_clientConfiguration, _serverConfiguration) = (clientConfiguration, serverConfiguration);
		}

		serverEngineOptions ??= engineOptions;
		if (protocol.IsStream)
		{
			TlsEngineOptions? options;
			TlsEngineOptions? serverTlsOptions;
			try
			{
				options = ProtocolPeers.ToTls(engineOptions);
				serverTlsOptions = ReferenceEquals(serverEngineOptions, engineOptions) ? options : ProtocolPeers.ToTls(serverEngineOptions);
			}
			catch
			{
				_clientConfiguration?.Dispose();
				_serverConfiguration?.Dispose();
				throw;
			}

			if (protocol.IsPipe)
			{
				(MemoryDuplexPipe client, MemoryDuplexPipe server) = MemoryDuplexPipe.CreatePair();
				Client = new ProtocolTransport.OverPipe(client, (TlsConfiguration)clientConfiguration, options, isServer: false, leaveInnerStreamsOpen);
				Server = new ProtocolTransport.OverPipe(server, (TlsConfiguration)serverConfiguration, serverTlsOptions, isServer: true, leaveInnerStreamsOpen);
			}
			else
			{
				(MemoryDuplexStream client, MemoryDuplexStream server) = MemoryDuplexStream.CreatePair();
				Client = new ProtocolTransport.OverStream(client, (TlsConfiguration)clientConfiguration, options, isServer: false, leaveInnerStreamsOpen);
				Server = new ProtocolTransport.OverStream(server, (TlsConfiguration)serverConfiguration, serverTlsOptions, isServer: true, leaveInnerStreamsOpen);
			}
		}
		else
		{
			(IDatagramTransport client, IDatagramTransport server) = ChannelDatagramTransport.CreatePair();
			Client = new ProtocolTransport.OverDatagrams(client, (DtlsConfiguration)clientConfiguration, engineOptions, isServer: false);
			Server = new ProtocolTransport.OverDatagrams(server, (DtlsConfiguration)serverConfiguration, serverEngineOptions, isServer: true);
		}
	}

	public TestProtocol Protocol { get; }

	public ProtocolTransport Client { get; }

	public ProtocolTransport Server { get; }

	/// <summary>Makes transports of the options and runs both handshakes.</summary>
	/// <inheritdoc cref="ProtocolTransports(TestProtocol, DtlsClientOptions, DtlsServerOptions, DtlsEngineOptions?, bool, DtlsEngineOptions?)" path="/remarks" />
	/// <exception cref="Exception">A handshake failed; the client's failure takes precedence over the server's.</exception>
	public static async Task<ProtocolTransports> ConnectAsync(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, CancellationToken cancellationToken, DtlsEngineOptions? engineOptions = null, bool leaveInnerStreamsOpen = false, DtlsEngineOptions? serverEngineOptions = null)
	{
		ProtocolTransports transports = new(protocol, clientOptions, serverOptions, engineOptions, leaveInnerStreamsOpen, serverEngineOptions);
		return await HandshakeOrDisposeAsync(transports, cancellationToken);
	}

	/// <summary>Makes transports of configurations that the caller keeps and disposes, and runs both handshakes.</summary>
	/// <inheritdoc cref="ConnectAsync(TestProtocol, DtlsClientOptions, DtlsServerOptions, CancellationToken, DtlsEngineOptions?, bool, DtlsEngineOptions?)" path="/exception" />
	public static async Task<ProtocolTransports> ConnectAsync(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, CancellationToken cancellationToken, DtlsEngineOptions? engineOptions = null)
	{
		ProtocolTransports transports = new(protocol, clientConfiguration, serverConfiguration, engineOptions);
		return await HandshakeOrDisposeAsync(transports, cancellationToken);
	}

	/// <summary>
	/// Engine options that bound a DTLS handshake by <paramref name="timeout" />, so that a peer that hears nothing fails early.
	/// Null for TLS, whose stream delivers the alert of a failure or ends, and whose wait <see cref="TryHandshakeAsync" /> bounds.
	/// </summary>
	public static DtlsEngineOptions? HandshakeDeadline(TestProtocol protocol, TimeSpan timeout)
	{
		return protocol.IsStream ? null : new DtlsEngineOptions { HandshakeTimeout = timeout };
	}

	/// <summary>
	/// Engine options whose clock stands still, for a DTLS handshake meant to end with a failure's alert, which a deadline could otherwise beat on a busy machine.
	/// Null for TLS.
	/// </summary>
	public static DtlsEngineOptions? StillClock(TestProtocol protocol)
	{
		return protocol.IsStream ? null : new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() };
	}

	/// <summary>
	/// A server configuration whose selector, <paramref name="select" />, returns a configuration of the protocol for each ClientHello, or null to refuse the name; DTLS options cannot carry it, as the selectors of the two protocols return different types.
	/// </summary>
	public static TlsConfigurationBase CreateRoutingServer(TestProtocol protocol, DtlsServerOptions options, Func<TlsClientHelloInfo, CancellationToken, ValueTask<TlsConfigurationBase?>> select)
	{
		if (protocol.IsStream)
		{
			TlsServerOptions tls = ProtocolPeers.ToTls(options);
			tls.ServerConfigurationSelector = async (hello, cancellationToken) => (TlsConfiguration?)await select(hello, cancellationToken);
			return TlsConfiguration.CreateServer(tls);
		}

		options.ServerConfigurationSelector = async (hello, cancellationToken) => (DtlsConfiguration?)await select(hello, cancellationToken);
		return DtlsConfiguration.CreateServer(options);
	}

	/// <summary>Runs both handshakes until they complete.</summary>
	/// <exception cref="Exception">A handshake failed; the client's failure takes precedence over the server's.</exception>
	public async Task HandshakeAsync(CancellationToken cancellationToken)
	{
		using CancellationTokenSource guard = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		guard.CancelAfter(Guard);
		await Task.WhenAll(Client.HandshakeAsync(guard.Token), Server.HandshakeAsync(guard.Token));
	}

	/// <summary>Runs both handshakes until each completes or fails, and returns each one's exception, or null.</summary>
	/// <remarks>The server's handshake starts first, so that a DTLS server reads the client's first flight.</remarks>
	public async Task<(Exception? Client, Exception? Server)> TryHandshakeAsync(CancellationToken cancellationToken)
	{
		using CancellationTokenSource guard = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		guard.CancelAfter(Guard);
		Task<Exception?> server = CaptureAsync(Server.HandshakeAsync(guard.Token));
		Task<Exception?> client = CaptureAsync(Client.HandshakeAsync(guard.Token));
		return (await client, await server);
	}

	/// <summary>Sends <paramref name="data" /> each way and returns what arrived at each end.</summary>
	public async Task<(byte[] AtServer, byte[] AtClient)> ExchangeAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
	{
		await Client.SendAsync(data, cancellationToken);
		byte[] atServer = await Server.ReceiveAsync(cancellationToken);
		await Server.SendAsync(data, cancellationToken);
		byte[] atClient = await Client.ReceiveAsync(cancellationToken);
		return (atServer, atClient);
	}

	public async Task AssertRoundTripAsync(CancellationToken cancellationToken)
	{
		byte[] ping = "ping"u8.ToArray();
		(byte[] atServer, byte[] atClient) = await ExchangeAsync(ping, cancellationToken);
		await Assert.That(atServer).IsSequenceEqualTo(ping);
		await Assert.That(atClient).IsSequenceEqualTo(ping);
	}

	public async ValueTask DisposeAsync()
	{
		await Client.DisposeAsync();
		await Server.DisposeAsync();
		_clientConfiguration?.Dispose();
		_serverConfiguration?.Dispose();
	}

	/// <summary>
	/// Disposes both ends, each within <paramref name="bound" />, so that a gate an operation failed to release, such as the send gate of DtlsTransport, fails an assertion rather than hang the test's cleanup.
	/// </summary>
	/// <returns>Whether both ends were disposed in time.</returns>
	public async Task<bool> DisposeWithinAsync(TimeSpan bound)
	{
		bool client = await Client.DisposeWithinAsync(bound);
		bool server = await Server.DisposeWithinAsync(bound);
		_clientConfiguration?.Dispose();
		_serverConfiguration?.Dispose();
		return client && server;
	}

	/// <summary>Runs <paramref name="call" /> and returns its exception, or null.</summary>
	public static Exception? Capture(Action call)
	{
		try
		{
			call();
			return null;
		}
		catch (Exception exception)
		{
			return exception;
		}
	}

	/// <summary>
	/// Lifts the limit on the records that <paramref name="core" /> reads, as after a handshake with a peer that sent no record_size_limit (RFC 8449, Section 4).
	/// Two ends of this library always negotiate one.
	/// </summary>
	public static void LiftReadLimit(EngineCore core)
	{
		ReadEpochsOf(core).Limit = default;
	}

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_readEpochs")]
	private static extern ref readonly ReadEpochs ReadEpochsOf(EngineCore core);

	/// <summary>Awaits <paramref name="task" /> and returns its exception, or null.</summary>
	public static Task<Exception?> CaptureAsync(Task task)
	{
		return CaptureAsync(new ValueTask(task));
	}

	/// <inheritdoc cref="CaptureAsync(Task)" />
	public static async Task<Exception?> CaptureAsync(ValueTask task)
	{
		try
		{
			await task;
			return null;
		}
		catch (Exception exception)
		{
			return exception;
		}
	}

	/// <inheritdoc cref="CaptureAsync(Task)" />
	public static async Task<Exception?> CaptureAsync<T>(ValueTask<T> task)
	{
		try
		{
			await task;
			return null;
		}
		catch (Exception exception)
		{
			return exception;
		}
	}

	private static async Task<ProtocolTransports> HandshakeOrDisposeAsync(ProtocolTransports transports, CancellationToken cancellationToken)
	{
		try
		{
			await transports.HandshakeAsync(cancellationToken);
			return transports;
		}
		catch
		{
			await transports.DisposeAsync();
			throw;
		}
	}
}

/// <summary>One end of <see cref="ProtocolTransports" />: a <see cref="DtlsTransport" />, a <see cref="TlsStream" /> or a <see cref="TlsPipe" />.</summary>
internal closed class ProtocolTransport(bool isServer) : IAsyncDisposable
{
	public bool IsServer { get; } = isServer;

	/// <summary>The connection itself, so tests can dispose it without also disposing the underlying transport.</summary>
	public abstract IAsyncDisposable Connection { get; }

	public DtlsTransport? Dtls => Connection as DtlsTransport;

	public TlsStream? Tls => Connection as TlsStream;

	public TlsPipe? Pipe => Connection as TlsPipe;

	public T GetConnection<T>() where T : class, IAsyncDisposable
	{
		return Connection as T ?? throw new InvalidOperationException($"Expected {typeof(T).Name}, got {Connection.GetType().Name}.");
	}

	/// <summary>The stream under <see cref="Tls" />, or null.</summary>
	public virtual MemoryDuplexStream? InnerStream => null;

	/// <summary>What this end sent, in order: datagrams, or the bytes of each write to the inner stream or each flush of the pipe's transport.</summary>
	public abstract byte[][] Sent { get; }

	/// <summary>How often the output of the transport under <see cref="Pipe" /> was completed, as releasing the transport completes it; 0 for an end of another kind.</summary>
	public virtual int TransportCompletions => 0;

	/// <summary>What the handshake negotiated; null before it completes.</summary>
	public abstract TlsConnectionInfoBase? ConnectionInfo { get; }

	/// <summary>The negotiated protocol and version, such as <see cref="TestProtocol.Tls13" />; null before the handshake completes.</summary>
	public TestProtocol? NegotiatedProtocol => ConnectionInfo switch
	{
		DtlsConnectionInfo dtls => TestProtocol.Dtls.WithVersions(dtls.Protocol),
		TlsConnectionInfo tls => (Pipe is not null ? TestProtocol.TlsPipe : TestProtocol.Tls).WithVersions((DtlsProtocols)(int)tls.Protocol),
		null => null
	};

	public TlsCipherSuite NegotiatedCipherSuite => ConnectionInfo?.CipherSuite ?? default;

	public SslApplicationProtocol NegotiatedApplicationProtocol => ConnectionInfo?.ApplicationProtocol ?? default;

	public Certificate? RemoteCertificate => ConnectionInfo?.RemoteCertificate;

	public IReadOnlyList<Certificate>? RemoteCertificates => ConnectionInfo?.RemoteCertificates;

	public SubjectPublicKeyInfo? RemoteRawPublicKey => ConnectionInfo?.RemoteRawPublicKey;

	public string? TargetHostName => ConnectionInfo?.ServerName;

	public ReadOnlyMemory<byte> PskIdentity => ConnectionInfo?.PskIdentity ?? default;

	public ReadOnlyMemory<byte> ClientHello => ConnectionInfo?.ClientHello ?? default;

	public IReadOnlyList<ReadOnlyMemory<byte>>? AcceptableIssuers => ConnectionInfo?.AcceptableIssuers;

	public ReadOnlyMemory<byte> ClientHelloOuter => ConnectionInfo?.ClientHelloOuter ?? default;

	public int? NegotiatedMaxFragmentLength => ConnectionInfo?.MaxFragmentLength;

	public int? RemoteRecordSizeLimit => ConnectionInfo?.RemoteRecordSizeLimit;

	public bool IsResumed => ConnectionInfo?.IsResumed ?? false;

	public bool UsesExtendedMainSecret => ConnectionInfo?.UsesExtendedMainSecret ?? false;

	public abstract bool IsKeyingMaterialExportComplete { get; }

	/// <summary>The clock of this end's closing bounds (<see cref="Connections.Connection.ClosingClock" />).</summary>
	public abstract TimeProvider ClosingClock { set; }

	/// <summary>Wakes this end's inbound or outbound pump from a step of its connection, as a call does, whether or not the handshake started the pumps.</summary>
	public abstract void WakePump(bool outbound);

	/// <summary>Raised for each alert this end sends, under the end's lock, so a handler must not call into it.</summary>
	public event EventHandler<TlsAlert>? AlertSent;

	/// <summary>Raised for each alert the peer sends, as <see cref="AlertSent" /> is.</summary>
	public event EventHandler<TlsAlert>? AlertReceived;

	protected void Observe(TlsAlert alert)
	{
		(alert.IsReceived ? AlertReceived : AlertSent)?.Invoke(this, alert);
	}

	/// <remarks>Async, so that what a TLS connection throws synchronously, as once disposed, comes out of the task.</remarks>
	public async Task HandshakeAsync(CancellationToken cancellationToken)
	{
		await (this switch
		{
			OverDatagrams end => end.Connection.HandshakeAsync(cancellationToken),
			OverStream end => end.Connection.HandshakeAsync(cancellationToken),
			OverPipe end => end.Connection.HandshakeAsync(cancellationToken)
		});
	}

	public abstract ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken);

	/// <summary>Receives application data and returns its length, or -1 once the peer's close_notify ended the data.</summary>
	public abstract ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken);

	/// <exception cref="EndOfStreamException">The peer's close_notify ended the data.</exception>
	public async Task<byte[]> ReceiveAsync(CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];
		int received = await ReceiveAsync(buffer, cancellationToken);
		return received < 0 ? throw new EndOfStreamException("The peer's close_notify ended the data.") : buffer.AsSpan(0, received).ToArray();
	}

	/// <summary>TLS over a stream: receives application data with a blocking read smaller than a record.</summary>
	/// <exception cref="EndOfStreamException">The peer's close_notify ended the data.</exception>
	public byte[] Receive()
	{
		Span<byte> buffer = stackalloc byte[256];
		int received = GetConnection<TlsStream>().Read(buffer);
		return received is 0 ? throw new EndOfStreamException("The peer's close_notify ended the data.") : buffer.Slice(0, received).ToArray();
	}

	/// <summary>Has the engine send a KeyUpdate, which no public member does.</summary>
	public void UpdateKeys(bool requestPeerUpdate)
	{
		WithCore(core => core.UpdateKeys(requestPeerUpdate));
	}

	public bool HasPendingOutput
	{
		get
		{
			bool pending = false;
			WithCore(core => pending = core.HasPendingOutput);
			return pending;
		}
	}

	public async Task NegotiateClientCertificateAsync(CancellationToken cancellationToken)
	{
		await (this switch
		{
			OverDatagrams end => end.Connection.NegotiateClientCertificateAsync(cancellationToken),
			OverStream end => end.Connection.NegotiateClientCertificateAsync(cancellationToken),
			OverPipe end => end.Connection.NegotiateClientCertificateAsync(cancellationToken)
		});
	}

	/// <summary>Sends close_notify; a pipe sends it as its output completes, which takes no token.</summary>
	public async Task ShutdownAsync(CancellationToken cancellationToken)
	{
		await (this switch
		{
			OverDatagrams end => end.Connection.ShutdownAsync(cancellationToken),
			OverStream end => end.Connection.ShutdownAsync(cancellationToken),
			OverPipe end => end.Connection.Output.CompleteAsync()
		});
	}

	public abstract void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination);

	public abstract void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination);

	public abstract void CompleteKeyingMaterialExport();

	/// <summary>Sends <paramref name="record" /> straight to the inner transport, as a faulty peer would; <see cref="Sent" /> records it too.</summary>
	/// <remarks>A record that <see cref="EngineCore.ProtectRecord(Protocol.ContentType, ReadOnlySpan{byte})" /> protects takes the next sequence number of the keys.</remarks>
	public abstract Task SendRawAsync(byte[] record, CancellationToken cancellationToken);

	/// <summary>Runs <paramref name="action" /> on the engine's core under the end's lock, as for setting hooks such as <see cref="EngineCore.OutgoingMessageFilter" />.</summary>
	public abstract void WithCore(Action<EngineCore> action);

	/// <summary>Ends the inner transport, as when the network or the peer goes away without a word; what the peer sends from then on is lost.</summary>
	public abstract void EndInnerTransport();

	private EndableTransport Datagrams => this is OverDatagrams end ? end.Inner : throw new InvalidOperationException("DTLS only.");

	/// <summary>DTLS: has the inner transport's receives throw <paramref name="failure" /> from now on, as a socket that breaks.</summary>
	public void FailInnerTransport(Exception failure)
	{
		Datagrams.End(failure);
	}

	/// <summary>Simulates a connection reset by failing subsequent sends with an <see cref="IOException" />.</summary>
	public abstract void FailSends();

	/// <summary>Lets the sends that <see cref="HangSends" /> holds go, and those after them.</summary>
	public abstract void ReleaseSends();

	/// <summary>Simulates a stalled reader by blocking subsequent sends until cancellation or <see cref="ReleaseSends" />.</summary>
	public abstract void HangSends();

	/// <inheritdoc cref="EndableTransport.HangNextSend" />
	public void HangNextSend(Action atCancellation, Func<CancellationToken, Exception> failure)
	{
		Datagrams.HangNextSend(atCancellation, failure);
	}

	/// <summary>
	/// TLS: has the next send deliver part (<see cref="MemoryDuplexStream.CutNextWrite" />) or all (<see cref="MemoryDuplexPipe.CutNextFlush" />) of its bytes and then throw what <paramref name="failure" /> makes of its token.
	/// </summary>
	public abstract void CutNextSend(Func<CancellationToken, Exception> failure);

	/// <summary>
	/// Has the next send throw what <paramref name="failure" /> makes of its token: a DTLS datagram goes nowhere, TLS bytes go as <see cref="CutNextSend" /> says.
	/// </summary>
	public virtual void FailNextSend(Func<CancellationToken, Exception> failure)
	{
		CutNextSend(failure);
	}

	/// <summary>DTLS: drops the datagrams this end sends from now on while its sends succeed, as a network that loses them.</summary>
	public void DropSends()
	{
		Datagrams.DropSends();
	}

	/// <summary>
	/// Disposes this end within <paramref name="bound" />: false when that did not end in time, after which the inner transport ends, so that what still runs of this end, such as the DTLS inbound pump, ends with it.
	/// </summary>
	public async Task<bool> DisposeWithinAsync(TimeSpan bound)
	{
		Task disposing = DisposeAsync().AsTask();
		try
		{
			await disposing.WaitAsync(bound);
			return true;
		}
		catch (TimeoutException) when (!disposing.IsFaulted)
		{
			await DisposeInnerAsync();
			return false;
		}
	}

	protected abstract ValueTask DisposeInnerAsync();

	public abstract ValueTask DisposeAsync();

	/// <summary>Receives application data from the input of a <see cref="TlsPipe" />, as <see cref="ReceiveAsync(Memory{byte}, CancellationToken)" /> does.</summary>
	public static async ValueTask<int> ReceiveAsync(PipeReader input, Memory<byte> buffer, CancellationToken cancellationToken)
	{
		while (true)
		{
			ReadResult result = await input.ReadAsync(cancellationToken);
			ReadOnlySequence<byte> data = result.Buffer;
			if (!data.IsEmpty)
			{
				int length = (int)Math.Min(buffer.Length, data.Length);
				data.Slice(0, length).CopyTo(buffer.Span);
				input.AdvanceTo(data.GetPosition(length));
				return length;
			}

			input.AdvanceTo(data.End);
			if (result.IsCompleted)
			{
				return -1;
			}
		}
	}

	public sealed class OverDatagrams : ProtocolTransport
	{
		private readonly RecordingTransport _datagrams;

		public OverDatagrams(IDatagramTransport inner, DtlsConfiguration configuration, DtlsEngineOptions? options, bool isServer) : base(isServer)
		{
			Inner = new(inner);
			_datagrams = new(Inner);
			Connection = new(_datagrams, configuration, options) { AlertObserved = Observe };
		}

		public override DtlsTransport Connection { get; }

		public EndableTransport Inner { get; }

		public override byte[][] Sent => _datagrams.Sent;

		public override TlsConnectionInfoBase? ConnectionInfo => Connection.ConnectionInfo;

		public override bool IsKeyingMaterialExportComplete => Connection.IsKeyingMaterialExportComplete;

		public override TimeProvider ClosingClock
		{
			set => Connection.ClosingClock = value;
		}

		public override void WakePump(bool outbound)
		{
			Connection.WakePump(outbound);
		}

		public override async ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
		{
			await Connection.SendAsync(data, cancellationToken);
		}

		public override async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
		{
			return await Connection.ReceiveAsync(buffer, cancellationToken);
		}

		public override void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
		{
			Connection.ExportKeyingMaterial(label, destination);
		}

		public override void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
		{
			Connection.ExportKeyingMaterial(label, context, destination);
		}

		public override void CompleteKeyingMaterialExport()
		{
			Connection.CompleteKeyingMaterialExport();
		}

		public override async Task SendRawAsync(byte[] record, CancellationToken cancellationToken)
		{
			await _datagrams.SendAsync(record, cancellationToken);
		}

		public override void WithCore(Action<EngineCore> action)
		{
			Connection.WithSession(session => action(session.Core));
		}

		public override void EndInnerTransport()
		{
			Inner.End();
		}

		public override void FailSends()
		{
			Inner.FailSends(new IOException("The peer reset the connection."));
		}

		public override void ReleaseSends()
		{
			Inner.ReleaseSends();
		}

		public override void HangSends()
		{
			Inner.HangSends();
		}

		public override void CutNextSend(Func<CancellationToken, Exception> failure)
		{
			throw new InvalidOperationException("A datagram goes whole or not at all.");
		}

		public override void FailNextSend(Func<CancellationToken, Exception> failure)
		{
			Inner.FailNextSend(failure);
		}

		protected override ValueTask DisposeInnerAsync()
		{
			Inner.End();
			return ValueTask.CompletedTask;
		}

		public override async ValueTask DisposeAsync()
		{
			await Connection.DisposeAsync();
		}
	}

	public sealed class OverStream : ProtocolTransport
	{
		private readonly RecordingStream _bytes;

		public OverStream(MemoryDuplexStream inner, TlsConfiguration configuration, TlsEngineOptions? options, bool isServer, bool leaveInnerStreamOpen) : base(isServer)
		{
			InnerStream = inner;
			_bytes = new(inner);
			Connection = new(_bytes, configuration, leaveInnerStreamOpen, options) { AlertObserved = Observe };
		}

		public override TlsStream Connection { get; }

		public override MemoryDuplexStream InnerStream { get; }

		public override byte[][] Sent => _bytes.Written;

		public override TlsConnectionInfoBase? ConnectionInfo => Connection.ConnectionInfo;

		public override bool IsKeyingMaterialExportComplete => Connection.IsKeyingMaterialExportComplete;

		public override TimeProvider ClosingClock
		{
			set => Connection.ClosingClock = value;
		}

		public override void WakePump(bool outbound)
		{
			Connection.WakePump(outbound);
		}

		public override async ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
		{
			await Connection.WriteAsync(data, cancellationToken);
		}

		public override async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
		{
			int read = await Connection.ReadAsync(buffer, cancellationToken);
			return read is 0 && !buffer.IsEmpty ? -1 : read;
		}

		public override void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
		{
			Connection.ExportKeyingMaterial(label, destination);
		}

		public override void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
		{
			Connection.ExportKeyingMaterial(label, context, destination);
		}

		public override void CompleteKeyingMaterialExport()
		{
			Connection.CompleteKeyingMaterialExport();
		}

		public override async Task SendRawAsync(byte[] record, CancellationToken cancellationToken)
		{
			await _bytes.WriteAsync(record, cancellationToken);
		}

		public override void WithCore(Action<EngineCore> action)
		{
			Connection.WithCore(action);
		}

		public override void EndInnerTransport()
		{
			InnerStream.EndInput();
		}

		public override void FailSends()
		{
			InnerStream.FailWrites();
		}

		public override void ReleaseSends()
		{
			InnerStream.ReleaseWrites();
		}

		public override void HangSends()
		{
			InnerStream.HangWrites();
		}

		public override void CutNextSend(Func<CancellationToken, Exception> failure)
		{
			InnerStream.CutNextWrite(failure);
		}

		protected override ValueTask DisposeInnerAsync()
		{
			return _bytes.DisposeAsync();
		}

		public override async ValueTask DisposeAsync()
		{
			try
			{
				await Connection.DisposeAsync();
			}
			finally
			{
				await _bytes.DisposeAsync();
			}
		}
	}

	public sealed class OverPipe : ProtocolTransport
	{
		private readonly MemoryDuplexPipe _transport;

		public OverPipe(MemoryDuplexPipe transport, TlsConfiguration configuration, TlsEngineOptions? options, bool isServer, bool leaveTransportOpen) : base(isServer)
		{
			_transport = transport;
			Connection = new(transport, configuration, leaveTransportOpen, options) { AlertObserved = Observe };
		}

		public override TlsPipe Connection { get; }

		public override int TransportCompletions => _transport.OutputCompletions;

		public override byte[][] Sent => _transport.Written;

		public override TlsConnectionInfoBase? ConnectionInfo => Connection.ConnectionInfo;

		public override bool IsKeyingMaterialExportComplete => Connection.IsKeyingMaterialExportComplete;

		public override TimeProvider ClosingClock
		{
			set => Connection.ClosingClock = value;
		}

		public override void WakePump(bool outbound)
		{
			Connection.WakePump(outbound);
		}

		public override async ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
		{
			await Connection.Output.WriteAsync(data, cancellationToken);
		}

		public override async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
		{
			return buffer.IsEmpty ? 0 : await ReceiveAsync(Connection.Input, buffer, cancellationToken);
		}

		public override void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
		{
			Connection.ExportKeyingMaterial(label, destination);
		}

		public override void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
		{
			Connection.ExportKeyingMaterial(label, context, destination);
		}

		public override void CompleteKeyingMaterialExport()
		{
			Connection.CompleteKeyingMaterialExport();
		}

		public override async Task SendRawAsync(byte[] record, CancellationToken cancellationToken)
		{
			await _transport.WriteRawAsync(record, cancellationToken);
		}

		public override void WithCore(Action<EngineCore> action)
		{
			Connection.WithCore(action);
		}

		public override void EndInnerTransport()
		{
			_transport.EndInput();
		}

		public override void FailSends()
		{
			_transport.FailWrites();
		}

		public override void ReleaseSends()
		{
			_transport.ReleaseWrites();
		}

		public override void HangSends()
		{
			_transport.HangWrites();
		}

		public override void CutNextSend(Func<CancellationToken, Exception> failure)
		{
			_transport.CutNextFlush(failure);
		}

		protected override ValueTask DisposeInnerAsync()
		{
			return _transport.DisposeAsync();
		}

		public override async ValueTask DisposeAsync()
		{
			try
			{
				await Connection.DisposeAsync();
			}
			finally
			{
				await DisposeInnerAsync();
			}
		}
	}
}

/// <summary>The connection info of a completed handshake.</summary>
internal static class CompletedConnections
{
	extension(DtlsTransport transport)
	{
		public DtlsConnectionInfo Info => transport.ConnectionInfo ?? throw NotCompleted();
	}

	extension(TlsStream stream)
	{
		public TlsConnectionInfo Info => stream.ConnectionInfo ?? throw NotCompleted();
	}

	extension(TlsPipe pipe)
	{
		public TlsConnectionInfo Info => pipe.ConnectionInfo ?? throw NotCompleted();
	}

	private static InvalidOperationException NotCompleted()
	{
		return new InvalidOperationException("The handshake has not completed.");
	}
}
