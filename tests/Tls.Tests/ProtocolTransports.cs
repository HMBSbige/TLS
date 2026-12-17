using CryptoBase.X509;
using System.Buffers;
using System.IO.Pipelines;
using System.Net.Security;
using System.Runtime.CompilerServices;
using Tls.Records;
using TUnit.Assertions.Enums;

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
				Client = new ProtocolTransport(client, (TlsConfiguration)clientConfiguration, options, isServer: false, leaveInnerStreamsOpen);
				Server = new ProtocolTransport(server, (TlsConfiguration)serverConfiguration, serverTlsOptions, isServer: true, leaveInnerStreamsOpen);
			}
			else
			{
				(MemoryDuplexStream client, MemoryDuplexStream server) = MemoryDuplexStream.CreatePair();
				Client = new ProtocolTransport(client, (TlsConfiguration)clientConfiguration, options, isServer: false, leaveInnerStreamsOpen);
				Server = new ProtocolTransport(server, (TlsConfiguration)serverConfiguration, serverTlsOptions, isServer: true, leaveInnerStreamsOpen);
			}
		}
		else
		{
			(IDatagramTransport client, IDatagramTransport server) = ChannelDatagramTransport.CreatePair();
			Client = new ProtocolTransport(client, (DtlsConfiguration)clientConfiguration, engineOptions, isServer: false);
			Server = new ProtocolTransport(server, (DtlsConfiguration)serverConfiguration, serverEngineOptions, isServer: true);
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
		(byte[] atServer, byte[] atClient) = await ExchangeAsync("ping"u8.ToArray(), cancellationToken);
		await Assert.That(atServer).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(atClient).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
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
	public static async Task<Exception?> CaptureAsync(Task task)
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
	public static Task<Exception?> CaptureAsync(ValueTask task)
	{
		return CaptureAsync(task.AsTask());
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
internal sealed class ProtocolTransport : IAsyncDisposable
{
	private readonly EndableTransport? _endable;
	private readonly RecordingTransport? _datagrams;
	private readonly RecordingStream? _bytes;
	private readonly MemoryDuplexPipe? _pipe;

	public ProtocolTransport(IDatagramTransport inner, DtlsConfiguration configuration, DtlsEngineOptions? options, bool isServer)
	{
		_endable = new EndableTransport(inner);
		_datagrams = new RecordingTransport(_endable);
		Dtls = new DtlsTransport(_datagrams, configuration, options) { AlertObserved = Observe };
		IsServer = isServer;
	}

	/// <summary>A TLS end over <paramref name="inner" />; <paramref name="leaveInnerStreamOpen" /> tells whether disposing the stream leaves the inner stream open, which <see cref="DisposeAsync" /> disposes after it.</summary>
	public ProtocolTransport(MemoryDuplexStream inner, TlsConfiguration configuration, TlsEngineOptions? options, bool isServer, bool leaveInnerStreamOpen = false)
	{
		InnerStream = inner;
		_bytes = new RecordingStream(inner);
		Tls = new TlsStream(_bytes, configuration, leaveInnerStreamOpen, options) { AlertObserved = Observe };
		IsServer = isServer;
	}

	/// <summary>A TLS end over <paramref name="transport" />; <paramref name="leaveTransportOpen" /> tells whether disposing the pipe leaves its transport open, which <see cref="DisposeAsync" /> completes after it.</summary>
	public ProtocolTransport(MemoryDuplexPipe transport, TlsConfiguration configuration, TlsEngineOptions? options, bool isServer, bool leaveTransportOpen = false)
	{
		_pipe = transport;
		Pipe = new TlsPipe(transport, configuration, leaveTransportOpen, options) { AlertObserved = Observe };
		IsServer = isServer;
	}

	/// <summary>The stream under <see cref="Tls" />, or null.</summary>
	public MemoryDuplexStream? InnerStream { get; }

	public bool IsServer { get; }

	public DtlsTransport? Dtls { get; }

	public TlsStream? Tls { get; }

	public TlsPipe? Pipe { get; }

	/// <summary>What this end sent, in order: datagrams, or the bytes of each write to the inner stream or each flush of the pipe's transport.</summary>
	public byte[][] Sent => _datagrams?.Sent ?? _bytes?.Written ?? _pipe?.Written ?? [];

	/// <summary>How often the output of the transport under <see cref="Pipe" /> was completed, as releasing the transport completes it; 0 for an end of another kind.</summary>
	public int TransportCompletions => _pipe?.OutputCompletions ?? 0;

	/// <summary>What the handshake negotiated; null before it completes.</summary>
	public TlsConnectionInfoBase? ConnectionInfo => Dtls is { } dtls ? dtls.ConnectionInfo : Pipe is { } pipe ? pipe.ConnectionInfo : GetTls().ConnectionInfo;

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

	public bool IsKeyingMaterialExportComplete => Dtls?.IsKeyingMaterialExportComplete ?? Pipe?.IsKeyingMaterialExportComplete ?? GetTls().IsKeyingMaterialExportComplete;

	/// <summary>The clock of this end's closing bounds (<see cref="Connections.Connection.ClosingClock" />).</summary>
	public TimeProvider ClosingClock
	{
		set
		{
			if (Dtls is { } dtls)
			{
				dtls.ClosingClock = value;
			}
			else if (Pipe is { } pipe)
			{
				pipe.ClosingClock = value;
			}
			else
			{
				GetTls().ClosingClock = value;
			}
		}
	}

	/// <summary>Wakes this end's inbound or outbound pump from a step of its connection, as a call does, whether or not the handshake started the pumps.</summary>
	public void WakePump(bool outbound)
	{
		if (Dtls is { } dtls)
		{
			dtls.WakePump(outbound);
		}
		else if (Pipe is { } pipe)
		{
			pipe.WakePump(outbound);
		}
		else
		{
			GetTls().WakePump(outbound);
		}
	}

	/// <summary>Raised for each alert this end sends, under the end's lock, so a handler must not call into it.</summary>
	public event EventHandler<TlsAlert>? AlertSent;

	/// <summary>Raised for each alert the peer sends, as <see cref="AlertSent" /> is.</summary>
	public event EventHandler<TlsAlert>? AlertReceived;

	private void Observe(TlsAlert alert)
	{
		(alert.IsReceived ? AlertReceived : AlertSent)?.Invoke(this, alert);
	}

	/// <remarks>Async, so that what a TLS connection throws synchronously, as once disposed, comes out of the task.</remarks>
	public async Task HandshakeAsync(CancellationToken cancellationToken)
	{
		await (Dtls is { } dtls ? dtls.HandshakeAsync(cancellationToken) : Pipe is { } pipe ? pipe.HandshakeAsync(cancellationToken) : GetTls().HandshakeAsync(cancellationToken));
	}

	public async ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
	{
		if (Dtls is { } dtls)
		{
			await dtls.SendAsync(data, cancellationToken);
		}
		else if (Pipe is { } pipe)
		{
			await pipe.Output.WriteAsync(data, cancellationToken);
		}
		else
		{
			await GetTls().WriteAsync(data, cancellationToken);
		}
	}

	/// <summary>Receives application data and returns its length, or -1 once the peer's close_notify ended the data.</summary>
	public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
	{
		if (Dtls is { } dtls)
		{
			return await dtls.ReceiveAsync(buffer, cancellationToken);
		}

		if (Pipe is { } pipe)
		{
			return buffer.IsEmpty ? 0 : await ReceiveAsync(pipe.Input, buffer, cancellationToken);
		}

		int read = await GetTls().ReadAsync(buffer, cancellationToken);
		return read is 0 && !buffer.IsEmpty ? -1 : read;
	}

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
		byte[] buffer = new byte[256];
		int received = GetTls().Read(buffer);
		return received is 0 ? throw new EndOfStreamException("The peer's close_notify ended the data.") : buffer.AsSpan(0, received).ToArray();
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
		await (Dtls is { } dtls ? dtls.NegotiateClientCertificateAsync(cancellationToken)
			: Pipe is { } pipe ? pipe.NegotiateClientCertificateAsync(cancellationToken) : GetTls().NegotiateClientCertificateAsync(cancellationToken));
	}

	/// <summary>Sends close_notify; a pipe sends it as its output completes, which takes no token.</summary>
	public async Task ShutdownAsync(CancellationToken cancellationToken)
	{
		await (Dtls is { } dtls ? dtls.ShutdownAsync(cancellationToken) : Pipe is { } pipe ? pipe.Output.CompleteAsync() : GetTls().ShutdownAsync(cancellationToken));
	}

	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, Span<byte> destination)
	{
		if (Dtls is { } dtls)
		{
			dtls.ExportKeyingMaterial(label, destination);
		}
		else if (Pipe is { } pipe)
		{
			pipe.ExportKeyingMaterial(label, destination);
		}
		else
		{
			GetTls().ExportKeyingMaterial(label, destination);
		}
	}

	public void ExportKeyingMaterial(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, Span<byte> destination)
	{
		if (Dtls is { } dtls)
		{
			dtls.ExportKeyingMaterial(label, context, destination);
		}
		else if (Pipe is { } pipe)
		{
			pipe.ExportKeyingMaterial(label, context, destination);
		}
		else
		{
			GetTls().ExportKeyingMaterial(label, context, destination);
		}
	}

	public void CompleteKeyingMaterialExport()
	{
		if (Dtls is { } dtls)
		{
			dtls.CompleteKeyingMaterialExport();
		}
		else if (Pipe is { } pipe)
		{
			pipe.CompleteKeyingMaterialExport();
		}
		else
		{
			GetTls().CompleteKeyingMaterialExport();
		}
	}

	/// <summary>Sends <paramref name="record" /> straight to the inner transport, as a faulty peer would; <see cref="Sent" /> records it too.</summary>
	/// <remarks>A record that <see cref="EngineCore.ProtectRecord(Protocol.ContentType, ReadOnlySpan{byte})" /> protects takes the next sequence number of the keys.</remarks>
	public async Task SendRawAsync(byte[] record, CancellationToken cancellationToken)
	{
		if (_datagrams is { } datagrams)
		{
			await datagrams.SendAsync(record, cancellationToken);
		}
		else if (_pipe is { } pipe)
		{
			await pipe.WriteRawAsync(record, cancellationToken);
		}
		else
		{
			await (_bytes ?? throw new InvalidOperationException("No inner stream.")).WriteAsync(record, cancellationToken);
		}
	}

	/// <summary>Runs <paramref name="action" /> on the engine's core under the end's lock, as for setting hooks such as <see cref="EngineCore.OutgoingMessageFilter" />.</summary>
	public void WithCore(Action<EngineCore> action)
	{
		if (Dtls is { } dtls)
		{
			dtls.WithSession(session => action(session.Core));
			return;
		}

		if (Pipe is { } pipe)
		{
			pipe.WithCore(action);
		}
		else
		{
			GetTls().WithCore(action);
		}
	}

	/// <summary>Ends the inner transport, as when the network or the peer goes away without a word; what the peer sends from then on is lost.</summary>
	public void EndInnerTransport()
	{
		if (_endable is { } endable)
		{
			endable.End();
		}
		else if (_pipe is { } pipe)
		{
			pipe.EndInput();
		}
		else
		{
			(InnerStream ?? throw new InvalidOperationException("No inner stream.")).EndInput();
		}
	}

	/// <summary>DTLS: has the inner transport's receives throw <paramref name="failure" /> from now on, as a socket that breaks.</summary>
	public void FailInnerTransport(Exception failure)
	{
		(_endable ?? throw new InvalidOperationException("DTLS only.")).End(failure);
	}

	/// <summary>Simulates a connection reset by failing subsequent sends with an <see cref="IOException" />.</summary>
	public void FailSends()
	{
		if (_endable is { } endable)
		{
			endable.FailSends(new IOException("The peer reset the connection."));
		}
		else if (_pipe is { } pipe)
		{
			pipe.FailWrites();
		}
		else
		{
			(InnerStream ?? throw new InvalidOperationException("No inner stream.")).FailWrites();
		}
	}

	/// <summary>Lets the sends that <see cref="HangSends" /> holds go, and those after them.</summary>
	public void ReleaseSends()
	{
		if (_endable is { } endable)
		{
			endable.ReleaseSends();
		}
		else if (_pipe is { } pipe)
		{
			pipe.ReleaseWrites();
		}
		else
		{
			(InnerStream ?? throw new InvalidOperationException("No inner stream.")).ReleaseWrites();
		}
	}

	/// <summary>Simulates a stalled reader by blocking subsequent sends until cancellation or <see cref="ReleaseSends" />.</summary>
	public void HangSends()
	{
		if (_endable is { } endable)
		{
			endable.HangSends();
		}
		else if (_pipe is { } pipe)
		{
			pipe.HangWrites();
		}
		else
		{
			(InnerStream ?? throw new InvalidOperationException("No inner stream.")).HangWrites();
		}
	}

	/// <inheritdoc cref="EndableTransport.HangNextSend" />
	public void HangNextSend(Action atCancellation, Func<CancellationToken, Exception> failure)
	{
		(_endable ?? throw new InvalidOperationException("DTLS only.")).HangNextSend(atCancellation, failure);
	}

	/// <summary>
	/// TLS: has the next send deliver part (<see cref="MemoryDuplexStream.CutNextWrite" />) or all (<see cref="MemoryDuplexPipe.CutNextFlush" />) of its bytes and then throw what <paramref name="failure" /> makes of its token.
	/// </summary>
	public void CutNextSend(Func<CancellationToken, Exception> failure)
	{
		if (_pipe is { } pipe)
		{
			pipe.CutNextFlush(failure);
		}
		else
		{
			(InnerStream ?? throw new InvalidOperationException("A datagram goes whole or not at all.")).CutNextWrite(failure);
		}
	}

	/// <summary>
	/// Has the next send throw what <paramref name="failure" /> makes of its token: a DTLS datagram goes nowhere, TLS bytes go as <see cref="CutNextSend" /> says.
	/// </summary>
	public void FailNextSend(Func<CancellationToken, Exception> failure)
	{
		if (_endable is { } endable)
		{
			endable.FailNextSend(failure);
		}
		else
		{
			CutNextSend(failure);
		}
	}

	/// <summary>DTLS: drops the datagrams this end sends from now on while its sends succeed, as a network that loses them.</summary>
	public void DropSends()
	{
		(_endable ?? throw new InvalidOperationException("A stream loses nothing.")).DropSends();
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
			_endable?.End();
			if (_bytes is { } bytes)
			{
				await bytes.DisposeAsync();
			}

			if (_pipe is { } pipe)
			{
				await pipe.DisposeAsync();
			}

			return false;
		}
	}

	public async ValueTask DisposeAsync()
	{
		if (Dtls is { } dtls)
		{
			await dtls.DisposeAsync();
		}
		else if (Pipe is { } pipe)
		{
			await pipe.DisposeAsync();
			await (_pipe ?? throw new InvalidOperationException("No transport.")).DisposeAsync();
		}
		else
		{
			await GetTls().DisposeAsync();
			await (_bytes ?? throw new InvalidOperationException("No inner stream.")).DisposeAsync();
		}
	}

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

	private TlsStream GetTls()
	{
		return Tls ?? throw new InvalidOperationException("No TlsStream.");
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
