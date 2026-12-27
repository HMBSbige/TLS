using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.EncryptedClientHelloTestBase;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>The events logged through the ILoggerFactory of the options (RFC 9147, Section 4.5.2; RFC 6347, Sections 4.1.2.1 and 4.1.2.7).</summary>
public class LoggingTests : DtlsTestBase
{
	private const int HandshakeStarted = 1;
	private const int HandshakeCompleted = 2;
	private const int HandshakeFailed = 3;
	private const int HandshakeCanceled = 4;
	private const int ConnectionFailed = 5;
	private const int AlertSent = 6;
	private const int AlertReceived = 7;
	private const int RecordDiscarded = 8;
	private const int RecordIgnored = 9;
	private const int FlightsRetransmitted = 10;
	private const int HandshakeRecordsShrunk = 12;
	private const int ApplicationDataDropped = 106;
	private const int Listening = 200;
	private const int ClientHelloAnswered = 201;
	private const int ClientHelloAccepted = 210;

	/// <summary>The application messages that a DtlsTransport keeps for ReceiveAsync, past which it drops them.</summary>
	private const int ReceiveQueueCapacity = 256;

	[Test]
	public async Task WithoutALoggerFactory_TheContextLogsNothing_AndRefusesNull()
	{
		await Assert.That(new DtlsClientOptions().LoggerFactory).IsSameReferenceAs(NullLoggerFactory.Instance);
		await Assert.That(new DtlsServerOptions().LoggerFactory).IsSameReferenceAs(NullLoggerFactory.Instance);

		DtlsClientOptions clientOptions = ClientOptions();
		clientOptions.LoggerFactory = null!;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = null!;
		ArgumentNullException? client = await Assert.That(() => DtlsConfiguration.CreateClient(clientOptions)).Throws<ArgumentNullException>();
		ArgumentNullException? server = await Assert.That(() => DtlsConfiguration.CreateServer(serverOptions)).Throws<ArgumentNullException>();

		// A null factory is refused when the configuration is created, rather than failing the first session that logs.
		await Assert.That(client?.ParamName).IsEqualTo(nameof(DtlsClientOptions.LoggerFactory));
		await Assert.That(server?.ParamName).IsEqualTo(nameof(DtlsServerOptions.LoggerFactory));
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task CompletedHandshake_IsLoggedWithWhatWasNegotiated(DtlsProtocols protocol)
	{
		CapturingLoggerProvider clientLog = new();
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory clientFactory = clientLog.CreateFactory();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(protocol, clientFactory);
		using DtlsConfiguration serverContext = ServerContext(serverFactory);
		using DtlsEngine firstClient = new(clientContext);
		using DtlsEngine firstServer = new(serverContext);
		new SessionPump(firstClient, firstServer).Handshake();
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		new SessionPump(client, server).Handshake();

		// The event comes once the handshake completes, so it carries the negotiated suite and group and, for the second handshake, the resumption.
		await AssertCompletedAsync(clientLog, client, "client");
		await AssertCompletedAsync(serverLog, server, "server");
		List<LogEntry> started = clientLog.WithId(HandshakeStarted);
		await Assert.That(started).Count().IsEqualTo(2);
		await Assert.That(started[0].Level).IsEqualTo(LogLevel.Debug);
	}

	private static async Task AssertCompletedAsync(CapturingLoggerProvider log, DtlsEngine session, string role)
	{
		List<LogEntry> completed = log.WithId(HandshakeCompleted);
		await Assert.That(completed.Select(static entry => entry["IsResumed"])).IsSequenceEqualTo((object?[])[false, true]);
		LogEntry entry = completed[1];
		await Assert.That(entry.Category).IsEqualTo("Tls.DtlsEngine");
		await Assert.That(entry.Level).IsEqualTo(LogLevel.Information);
		await Assert.That(entry["Role"]).IsEqualTo(role);
		await Assert.That(entry["Protocol"]).IsEqualTo(session.NegotiatedProtocol);
		await Assert.That(entry["CipherSuite"]).IsEqualTo(session.NegotiatedCipherSuite);
		await Assert.That(entry["KeyExchangeGroup"]).IsEqualTo(session.Core.KeyExchangeGroup?.ToString() ?? "none");
		await Assert.That(entry["IsResumed"]).IsEqualTo(session.IsResumed);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompletedHandshake_IsLoggedWithTheVersionOfTheEnginesProtocol(TestProtocol protocol)
	{
		CapturingLoggerProvider clientLog = new();
		using ILoggerFactory clientFactory = clientLog.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.LoggerFactory = clientFactory;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		peers.Handshake();

		// The engine core counts the versions of both protocols as DtlsProtocols; a TLS engine logs the TlsProtocols that its NegotiatedProtocol gives.
		// The messages name no protocol, which the category tells.
		LogEntry started = await Assert.That(clientLog.WithId(HandshakeStarted)).HasSingleItem();
		LogEntry completed = await Assert.That(clientLog.WithId(HandshakeCompleted)).HasSingleItem();
		await Assert.That(completed.Category).IsEqualTo(protocol.IsStream ? "Tls.TlsEngine" : "Tls.DtlsEngine");
		await Assert.That(completed["Protocol"]).IsEqualTo(protocol.IsStream ? (TlsProtocols)(int)protocol.Versions : protocol.Versions);
		await Assert.That(started.Message).StartsWith("Starting a handshake as the client");
		await Assert.That(completed.Message).StartsWith("Handshake as the client");
	}

	[Test]
	[Covers("6347-4.1.2.1-3")]
	[Covers("6347-4.1.2.7-2")]
	[Covers("9147-4.5.2-2")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ForgedRecord_IsLoggedAtDebug_AndTheSessionGoesOn(DtlsProtocols protocol)
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext(serverFactory);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		new SessionPump(client, server).Handshake();
		byte[] forged = client.Core.ProtectRecord(ContentType.ApplicationData, "forged"u8);
		forged[^1] ^= 1;

		TlsEngineStatus status = server.Read(forged, new byte[DtlsEngine.MaxPlaintextRecordSize], out _, out _);

		// Unauthenticated senders can trigger record discards, so the diagnostic uses Debug (RFC 9147, Section 4.5.2).
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		LogEntry discarded = await Assert.That(serverLog.WithId(RecordDiscarded)).HasSingleItem();
		await Assert.That(discarded.Level).IsEqualTo(LogLevel.Debug);
		await Assert.That(discarded["Reason"]).IsEqualTo(RecordDiscardReason.AuthenticationFailed);
		await Assert.That(discarded["Length"]).IsEqualTo(forged.Length);
		await Assert.That(serverLog.Entries).DoesNotContain(static entry => entry.Level >= LogLevel.Information && entry.EventId is not HandshakeCompleted);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ReplayedRecord_IsLoggedAtTrace_NotAsInvalid(DtlsProtocols protocol)
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext(serverFactory);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		new SessionPump(client, server).Handshake();
		byte[] datagram = client.WriteRecord("once"u8);
		SessionPump.Read(server, datagram);

		server.Read(datagram, new byte[DtlsEngine.MaxPlaintextRecordSize], out _, out _);

		// Network duplication is routine, so replay events use Trace.
		LogEntry ignored = await Assert.That(serverLog.WithId(RecordIgnored)).HasSingleItem();
		await Assert.That(ignored.Level).IsEqualTo(LogLevel.Trace);
		await Assert.That(ignored["Reason"]).IsEqualTo(RecordDiscardReason.Replayed);
		await Assert.That(serverLog.WithId(RecordDiscarded)).IsEmpty();
	}

	[Test]
	[Covers("9846-6.2-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FailedHandshake_IsLoggedOnBothSides_WithTheAlertAndTheException(TestProtocol protocol)
	{
		CapturingLoggerProvider clientLog = new();
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory clientFactory = clientLog.CreateFactory();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a")];
		clientOptions.LoggerFactory = clientFactory;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		serverOptions.LoggerFactory = serverFactory;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		await Assert.That(peers.Handshake).Throws<TlsException>();
		await Assert.That(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server))).Throws<TlsException>();

		// Any client can trigger no_application_protocol, so the server logs this handshake failure at Information (RFC 7301, Section 3.2).
		LogEntry serverFailure = await Assert.That(serverLog.WithId(HandshakeFailed)).HasSingleItem();
		await Assert.That(serverFailure.Level).IsEqualTo(LogLevel.Information);
		await Assert.That(serverFailure["Alert"]).IsEqualTo(nameof(TlsAlertDescription.NoApplicationProtocol));
		await Assert.That(serverFailure["Reason"]).IsEqualTo(nameof(TlsError.ProtocolError));
		await Assert.That(serverFailure.Exception).IsTypeOf<TlsException>();
		LogEntry sent = await Assert.That(serverLog.WithId(AlertSent)).HasSingleItem();
		await Assert.That(sent["AlertDescription"]).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
		// The client chose this server, so its failure is a Warning, with the alert it received.
		LogEntry clientFailure = await Assert.That(clientLog.WithId(HandshakeFailed)).HasSingleItem();
		await Assert.That(clientFailure.Level).IsEqualTo(LogLevel.Warning);
		await Assert.That(clientFailure["Reason"]).IsEqualTo(nameof(TlsError.AlertReceived));
		await Assert.That(clientFailure["Alert"]).IsEqualTo("none");
		await Assert.That(clientFailure.Exception?.Message).Contains(nameof(TlsAlertDescription.NoApplicationProtocol));
		LogEntry received = await Assert.That(clientLog.WithId(AlertReceived)).HasSingleItem();
		await Assert.That(received["AlertLevel"]).IsEqualTo(TlsAlertLevel.Fatal);
	}

	[Test]
	[Covers("9846-6-4")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task HandshakeTimeoutThatTheLoggerFailsToLog_StillFailsTheHandshake_AndErasesItsKeys(DtlsProtocols protocol)
	{
		// The failed handshake of a client is a Warning, for which its logger throws.
		ThrowingLoggerProvider log = new(HandshakeFailed);
		using ILoggerFactory factory = log.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(protocol, factory);
		ManualTimeProvider time = new();
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time, HandshakeTimeout = TimeSpan.FromSeconds(10) });
		client.Handshake([], out _);
		SessionPump.Drain(client);
		bool heldHelloState = client.Core.HoldsClientHelloState;
		time.Advance(TimeSpan.FromSeconds(10));

		TlsException? failure = await Assert.That(client.HandleTimeout).Throws<TlsException>();

		// The session fails with its own failure, which is what the caller acts on, rather than the logger's, and forgets its secrets (RFC 9846, Section 6) with nothing left due, which a timer of the transport would otherwise take for due at once, for ever.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await Assert.That(log.Throws).IsEqualTo(1);
		await Assert.That(client.Core.IsFaulted).IsTrue();
		await Assert.That(heldHelloState).IsTrue();
		await Assert.That(client.Core.HoldsClientHelloState).IsFalse();
		await Assert.That(client.Core.HoldsEphemeralKey).IsFalse();
		await Assert.That(client.GetNextTimeout()).IsNull();
		TlsException? again = await Assert.That(client.HandleTimeout).Throws<TlsException>();
		await Assert.That(again).IsSameReferenceAs(failure);
	}

	[Test]
	[Covers("9846-6-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FatalAlertThatTheLoggerFailsToLog_StillFailsTheSession_AndErasesItsKeys(TestProtocol protocol)
	{
		// The server refuses the client with no_application_protocol (RFC 7301, Section 3.2), and the client's logger throws for the alert it receives.
		ThrowingLoggerProvider log = new(AlertReceived);
		using ILoggerFactory factory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a")];
		clientOptions.LoggerFactory = factory;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		await Assert.That(peers.Handshake).Throws<TlsException>();
		bool heldHelloState = peers.Client.Core.HoldsClientHelloState;

		TlsException? failure = await Assert.That(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server))).Throws<TlsException>();

		// The alert still ends the session and clears its secrets (RFC 9846, Section 6).
		await Assert.That(failure?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
		await Assert.That(log.Throws).IsEqualTo(1);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(heldHelloState).IsTrue();
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();
		await Assert.That(peers.Client.Core.HoldsEphemeralKey).IsFalse();
	}

	[Test]
	[Covers("9846-6-4")]
	[MatrixDataSource]
	public async Task RefusalThatTheLoggerFailsToLog_StillSendsItsAlert_AndFailsTheSession([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(AlertSent, HandshakeFailed)] int eventId)
	{
		// One group on both sides and no cookie, so that a ServerHello answers the first ClientHello, and a client whose logger throws for the alert it sends, or for its failure.
		ThrowingLoggerProvider log = new(eventId);
		using ILoggerFactory factory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		clientOptions.LoggerFactory = factory;
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(protocol.Versions), cookieRequired: false);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		// The client refuses a ServerHello with an extension that it did not offer (RFC 9846, Section 4.3).
		TlsAlertDescription? refusal = ClientRefusal(peers, static hello => hello.IsHelloRetryRequest ? null : With(hello, extensions: [.. hello.Extensions, new Extension(53, [0])]));

		// The refusal throws the session's failure, the alert goes out, and the session keeps it to send again and forgets its secrets (RFC 9846, Section 6), as with a logger that throws nothing.
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
		await Assert.That(log.Throws).IsEqualTo(1);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(peers.Client.Core.FailureAlert?.Description).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
		await Assert.That(peers.Drain(peers.Client)).IsNotEmpty();
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();
		await Assert.That(peers.Client.Core.HoldsEphemeralKey).IsFalse();
	}

	[Test]
	public async Task MessageDroppedByATransportWhoseLoggerFailsToLogIt_EndsNothing(CancellationToken cancellationToken)
	{
		// The server's transport logs the application message that its inbound pump drops as the queue for ReceiveAsync is full, for which its logger throws.
		ThrowingLoggerProvider log = new(ApplicationDataDropped);
		using ILoggerFactory factory = log.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext(factory);
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
			for (int index = 0; index <= ReceiveQueueCapacity; ++index)
			{
				await client.SendAsync(Encoding.ASCII.GetBytes($"m{index}"), timeout.Token);
			}

			bool dropped = await WaitForAsync(() => log.Throws is 1 && server.QueuedMessageCount is ReceiveQueueCapacity, timeout.Token);
			byte[] buffer = new byte[16];
			for (int index = 0; index < ReceiveQueueCapacity; ++index)
			{
				await server.ReceiveAsync(buffer, timeout.Token);
			}

			await client.SendAsync("after"u8.ToArray(), timeout.Token);
			int length = await server.ReceiveAsync(buffer, timeout.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);

			// The event is lost, as a disabled log drops it, and the inbound pump goes on rather than end the connection with the logger's exception.
			await Assert.That(dropped).IsTrue();
			await Assert.That(Encoding.ASCII.GetString(buffer, 0, length)).IsEqualTo("after");
		}
	}

	[Test]
	public async Task HandshakeTheApplicationAbandons_IsNoFailure()
	{
		CapturingLoggerProvider clientLog = new();
		using ILoggerFactory clientFactory = clientLog.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13, clientFactory);
		using DtlsEngine client = new(clientContext);
		client.Handshake([], out _);
		SessionPump.Drain(client);

		client.Shutdown(new byte[1500], out _);

		// Shutdown during the handshake, as when a DtlsTransport's handshake is canceled, is the application's choice, not a warning.
		// The ClientHello went out, so the alerts that give the handshake up follow it.
		LogEntry canceled = await Assert.That(clientLog.WithId(HandshakeCanceled)).HasSingleItem();
		await Assert.That(canceled.Level).IsEqualTo(LogLevel.Debug);
		await Assert.That(clientLog.WithId(HandshakeFailed)).IsEmpty();
		await Assert.That(clientLog.WithId(AlertSent).Select(static entry => entry["AlertDescription"])).IsSequenceEqualTo((object?[])[TlsAlertDescription.UserCanceled, TlsAlertDescription.CloseNotify]);
	}

	[Test]
	public async Task FatalAlertAfterTheHandshake_IsAWarning()
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext(serverFactory);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		new SessionPump(client, server).Handshake();
		byte[] alert = client.Core.ProtectRecord(ContentType.Alert, [2, (byte)TlsAlertDescription.InternalError]);

		await Assert.That(() => server.Read(alert, new byte[DtlsEngine.MaxPlaintextRecordSize], out _, out _)).Throws<TlsException>();

		// Only a peer that completed a handshake can end a connection with a protected alert, so a server is warned of it as a client is.
		LogEntry failure = await Assert.That(serverLog.WithId(ConnectionFailed)).HasSingleItem();
		await Assert.That(failure.Level).IsEqualTo(LogLevel.Warning);
		await Assert.That(failure["Reason"]).IsEqualTo(nameof(TlsError.AlertReceived));
		await Assert.That(serverLog.WithId(HandshakeFailed)).IsEmpty();
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task UnansweredFlight_LogsEachRetransmission_AndTheBackoffOnce(DtlsProtocols protocol)
	{
		CapturingLoggerProvider clientLog = new();
		using ILoggerFactory clientFactory = clientLog.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(protocol, clientFactory);
		ManualTimeProvider time = new();
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time, HandshakeTimeout = TimeSpan.FromHours(1) });
		client.Handshake([], out _);
		for (int retransmission = 0; retransmission < 5; ++retransmission)
		{
			time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			client.HandleTimeout();
			SessionPump.Drain(client);
		}

		// Each event names the doubled timer (RFC 9147, Section 5.8.2); the records shrink after the third unanswered one (Section 4.4), once.
		List<LogEntry> retransmissions = clientLog.WithId(FlightsRetransmitted);
		await Assert.That(retransmissions.Select(static entry => (entry["Timeout"] as TimeSpan?)?.TotalSeconds)).IsSequenceEqualTo((double?[])[2, 4, 8, 16, 32]);
		await Assert.That(retransmissions).All(static entry => entry.Level is LogLevel.Debug);
		LogEntry shrunk = await Assert.That(clientLog.WithId(HandshakeRecordsShrunk)).HasSingleItem();
		await Assert.That(shrunk["Mtu"]).IsEqualTo(548);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task NoEvent_CarriesTheKeyTheIdentityOrExportedKeyingMaterial(DtlsProtocols protocol)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		byte[] identity = "device-1"u8.ToArray();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(new DtlsClientOptions { PskIdentity = identity, PskKey = PskKey, EnabledProtocols = protocol, LoggerFactory = factory });
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.LoggerFactory = factory;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		new SessionPump(client, server).Handshake();
		byte[] exported = new byte[32];
		client.ExportKeyingMaterial("EXPORTER-test"u8, exported);
		byte[] forged = client.Core.ProtectRecord(ContentType.ApplicationData, "forged"u8);
		forged[^1] ^= 1;
		server.Read(forged, new byte[DtlsEngine.MaxPlaintextRecordSize], out _, out _);
		client.Shutdown(new byte[1500], out _);

		// Every event of a PSK handshake, at every level, holds no bytes and names neither the PSK, nor its identity, which may identify a device or its user (RFC 9846, Appendix C.4), nor what the exporter gave.
		await Assert.That(log.Entries).Count().IsGreaterThan(5);
		string[] secrets = [Encoding.ASCII.GetString(identity), Encoding.ASCII.GetString(PskKey), Convert.ToHexString(PskKey), Convert.ToHexString(exported), Convert.ToBase64String(exported)];
		foreach (LogEntry entry in log.Entries)
		{
			await Assert.That(entry.Values).DoesNotContain(static pair => pair.Value is byte[] or ReadOnlyMemory<byte> or Memory<byte> or ArraySegment<byte>);
			foreach (string secret in secrets)
			{
				await Assert.That(entry.Message.Contains(secret, StringComparison.OrdinalIgnoreCase)).IsFalse();
			}
		}
	}

	[Test]
	[Timeout(30_000)]
	public async Task Listener_LogsTheCookieExchange_AndEachSideNamesItsPeer(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider serverLog = new();
		CapturingLoggerProvider clientLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using ILoggerFactory clientFactory = clientLog.CreateFactory();
		using DtlsConfiguration serverContext = ServerContext(serverFactory);
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13, clientFactory);

		// The client's clock stands still, so it sends each ClientHello once however slowly the server answers; loopback loses nothing.
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }, cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		// The listener's events come under its own category; the cookie exchange is at Debug, as spoofed sources can make it run at will.
		LogEntry listening = await Assert.That(serverLog.WithId(Listening)).HasSingleItem();
		await Assert.That(listening.Category).IsEqualTo("Tls.DtlsListener");
		await Assert.That(listening["LocalEndPoint"]?.ToString()).IsEqualTo(listener.LocalEndPoint.ToString());
		LogEntry answered = await Assert.That(serverLog.WithId(ClientHelloAnswered)).HasSingleItem();
		await Assert.That(answered.Level).IsEqualTo(LogLevel.Debug);
		await Assert.That(answered["Status"]).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
		await Assert.That(answered["RemoteEndPoint"]?.ToString()).IsEqualTo(server.RemoteEndPoint?.ToString());
		await Assert.That(serverLog.WithId(ClientHelloAccepted)).HasSingleItem();
		// A server session names the client the listener gave it, and a client the server it connected to, so that the events of many connections can be told apart.
		LogEntry serverCompleted = await Assert.That(serverLog.WithId(HandshakeCompleted)).HasSingleItem();
		await Assert.That(serverCompleted["RemoteEndPoint"]?.ToString()).IsEqualTo(server.RemoteEndPoint?.ToString());
		LogEntry clientCompleted = await Assert.That(clientLog.WithId(HandshakeCompleted)).HasSingleItem();
		await Assert.That(clientCompleted["RemoteEndPoint"]?.ToString()).IsEqualTo(listener.LocalEndPoint.ToString());
	}

	[Test]
	[Timeout(30_000)]
	[Arguments(true)]
	[Arguments(false)]
	public async Task FailedHandshakeOfAListener_IsLoggedOnce_WhetherItsSessionFailedOrNot(bool failsInTheSession, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = serverFactory;
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext);
		// Either the session refuses the client's application protocol and fails with its alert, or the socket fails the connection's first send, as for an address that can no longer send, which ends the handshake outside the session.
		// The listener's own answers, those of the cookie exchange, still go out.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol(failsInTheSession ? "a" : "b")];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		int sendFailures = failsInTheSession ? 0 : 1;
		listener.Sending = _ =>
		{
			if (Interlocked.Exchange(ref sendFailures, 0) is 1)
			{
				throw new SocketException((int)SocketError.AddressNotAvailable);
			}
		};
		using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
		// The client's clock stands, so that it sends its ClientHello again for the cookie alone, and not once more after the failure, which would start another connection.
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken).AsTask());
		bool failed = await WaitForAsync(() => serverLog.WithId(HandshakeFailed).Count is not 0, cancellationToken);
		await client.DisposeAsync();
		await handshake;

		// Either way the failed handshake is logged once, at Information as any client can fail one, with the exception that it failed with: by the session as it failed, or by the listener on its behalf, without an alert.
		await Assert.That(failed).IsTrue();
		LogEntry logged = await Assert.That(serverLog.WithId(HandshakeFailed)).HasSingleItem();
		await Assert.That(logged.Category).IsEqualTo("Tls.DtlsEngine");
		await Assert.That(logged.Level).IsEqualTo(LogLevel.Information);
		await Assert.That(logged.Exception).IsNotNull();
		await Assert.That(logged["Role"]).IsEqualTo("server");
		await Assert.That(logged["RemoteEndPoint"]?.ToString()).IsEqualTo(udp.Client.LocalEndPoint?.ToString());
		await Assert.That(logged["Alert"]).IsEqualTo(failsInTheSession ? nameof(TlsAlertDescription.NoApplicationProtocol) : "none");
	}

	[Test]
	[MatrixDataSource]
	public async Task FailedHandshakeOfATransport_IsLoggedOnce_WhetherItsSessionFailedOrNot([Matrix(TestProtocol.Tls, TestProtocol.TlsPipe, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool server, [Matrix] bool failsInTheSession, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		// The server refuses the client's application protocol, and its session fails with its alert, as the client's fails with the alert it receives; or the transport under the end ends before the peer says anything, as a connection that the network drops, which ends the handshake outside the session.
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = OptionsLoggingAt(protocol, server, factory);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol(failsInTheSession ? "a" : "b")];
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];

		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions);
		ProtocolTransport end = server ? transports.Server : transports.Client;
		Exception? failure;
		if (failsInTheSession)
		{
			(Exception? clientFailure, Exception? serverFailure) = await transports.TryHandshakeAsync(cancellationToken);
			failure = server ? serverFailure : clientFailure;
		}
		else
		{
			end.EndInnerTransport();
			failure = await ProtocolTransports.CaptureAsync(end.HandshakeAsync(cancellationToken));
		}

		// The application disposes the ends once the handshake threw, which ends what is left of the session.
		await transports.DisposeAsync();

		// Either way the failed handshake is logged once, by the session as it failed, or by the transport on its behalf, without an alert: at Information on a server, as any client can fail one, and as a Warning on a client, which chose its server.
		// Disposing logs it no more, as abandoned or otherwise, as the handshake had ended.
		LogEntry logged = await Assert.That(log.WithId(HandshakeFailed)).HasSingleItem();
		await Assert.That(failure).IsNotNull();
		await Assert.That(logged.Category).IsEqualTo(protocol.IsStream ? "Tls.TlsEngine" : "Tls.DtlsEngine");
		await Assert.That(logged.Level).IsEqualTo(server ? LogLevel.Information : LogLevel.Warning);
		await Assert.That(logged["Role"]).IsEqualTo(server ? "server" : "client");
		await Assert.That(logged["Alert"]).IsEqualTo(failsInTheSession && server ? nameof(TlsAlertDescription.NoApplicationProtocol) : "none");
		await Assert.That(logged["Reason"]).IsEqualTo(failsInTheSession ? server ? nameof(TlsError.ProtocolError) : nameof(TlsError.AlertReceived) : nameof(IOException));
		if (!failsInTheSession)
		{
			await Assert.That(logged.Exception).IsSameReferenceAs(failure);
		}

		await Assert.That(log.WithId(HandshakeCanceled)).IsEmpty();
	}

	[Test]
	[MatrixDataSource]
	public async Task HandshakeThatTheTransportEnded_IsLoggedOnce_ThoughTheApplicationShutsTheConnectionDownAfterIt([Matrix(TestProtocol.Tls, TestProtocol.TlsPipe)] TestProtocol protocol, [Matrix] bool server, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = OptionsLoggingAt(protocol, server, factory);
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions);
		ProtocolTransport end = server ? transports.Server : transports.Client;
		ConcurrentQueue<TlsAlert> sent = [];
		end.AlertSent += (_, alert) => sent.Enqueue(alert);

		// The stream or the pipe under the end ends before the peer says anything, which ends the handshake outside the session; the application then shuts the connection down, as in its clean-up, and disposes it.
		end.EndInnerTransport();
		Exception? failure = await ProtocolTransports.CaptureAsync(end.HandshakeAsync(cancellationToken));
		Exception? shutdown = await ProtocolTransports.CaptureAsync(end.ShutdownAsync(cancellationToken));
		await transports.DisposeAsync();

		// The end of the transport failed the connection, which the shutdown throws, with nothing sent; and neither it nor disposing logs the handshake again as abandoned: it was logged once, as failed.
		await Assert.That(failure).IsTypeOf<IOException>();
		await Assert.That(shutdown).IsSameReferenceAs(failure);
		await Assert.That(sent).IsEmpty();
		await Assert.That(log.WithId(HandshakeFailed)).HasSingleItem();
		await Assert.That(log.WithId(HandshakeCanceled)).IsEmpty();
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.TlsPipe)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HandshakeWhoseSendFailsOnceDisposingBegan_IsLoggedOnceAsAbandoned_AsItThrowsObjectDisposedException(TestProtocol protocol, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.LoggerFactory = factory;
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions());
		ProtocolTransport client = transports.Client;
		ConcurrentQueue<TlsAlert> sent = [];
		client.AlertSent += (_, alert) => sent.Enqueue(alert);
		Task disposing = Task.CompletedTask;
		bool canceled = false;
		// The send of the client's first flight fails as the connection breaks under it, once the application began disposing the client, whose cancellation of the handshake runs in the background and has reached the send: the send throws the failure rather than the cancellation.
		client.FailNextSend(token =>
		{
			disposing = client.DisposeAsync().AsTask();
			canceled = SpinWait.SpinUntil(() => token.IsCancellationRequested, TimeSpan.FromSeconds(10));
			return new IOException("The peer reset the connection.");
		});
		Exception? failure = await ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken));
		await disposing;
		await transports.DisposeAsync();

		// Disposing gave the handshake up, whatever else ended it meanwhile, as the ObjectDisposedException that the handshake throws tells: logged once, as abandoned, as when the cancellation of disposing ends it, rather than left out of the log, and not as failed.
		// No alert goes out: in DTLS the ClientHello never left, so the server has not heard of the client, whose first record must be its ClientHello (RFC 9846, Section 4.2.2).
		// In TLS the failed send may have left part of a record behind, after which nothing can follow.
		await Assert.That(canceled).IsTrue();
		await Assert.That(failure).IsTypeOf<ObjectDisposedException>();
		await Assert.That(log.WithId(HandshakeCanceled)).HasSingleItem();
		await Assert.That(log.WithId(HandshakeFailed)).IsEmpty();
		await Assert.That(sent).IsEmpty();
	}

	[Test]
	public async Task HandshakeWhoseClockThrowsAsItCreatesTheTimerOfTheDeadline_IsLoggedOnceAsFailed_WithWhatTheClockThrew(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.Dtls);
		clientOptions.LoggerFactory = factory;
		// The clock of the engine options, whose first timer is that of the handshake's deadline.
		FailingClock clock = new() { FailsToCreateTimers = true };
		Exception? failure;
		await using (ProtocolTransports transports = new(TestProtocol.Dtls, clientOptions, ServerOptions(), new DtlsEngineOptions { TimeProvider = clock }))
		{
			failure = await ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(cancellationToken));
			clock.FailsToCreateTimers = false;
		}

		// What the clock throws as the deadline's timer is made fails the session within the exits of the handshake, as within a call of the engine's, which throws it as it is, logged once as a failed handshake with it.
		LogEntry logged = await Assert.That(log.WithId(HandshakeFailed)).HasSingleItem();
		await Assert.That(failure).IsTypeOf<ClockFailure>();
		await Assert.That(logged.Exception).IsSameReferenceAs(failure);
		await Assert.That(logged["Reason"]).IsEqualTo(nameof(ClockFailure));
		await Assert.That(log.WithId(HandshakeCanceled)).IsEmpty();
	}

	[Test]
	public async Task HandshakeWhoseSendFails_ThrowsThatFailure_WhateverTheClockThrowsAsTheTimerStopsAfterIt(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.Dtls);
		clientOptions.LoggerFactory = factory;
		FailingClock clock = new();
		IOException reset = new("The peer reset the connection.");
		Exception? failure;
		await using (ProtocolTransports transports = new(TestProtocol.Dtls, clientOptions, ServerOptions(), new DtlsEngineOptions { TimeProvider = clock }))
		{
			// The send of the client's first flight fails as the connection breaks under it, and the clock throws as the timer stops once it did.
			transports.Client.FailNextSend(_ => reset);
			clock.FailsToStopTimers = true;
			try
			{
				failure = await ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(cancellationToken));
			}
			finally
			{
				clock.FailsToStopTimers = false;
			}
		}

		// The failure of the send came first, and is what the handshake throws and logs once, as a failure of the transport with the send's exception inside, as the first failure of the steps of disposing stands: what the clock throws as the timer stops after it is dropped.
		LogEntry logged = await Assert.That(log.WithId(HandshakeFailed)).HasSingleItem();
		await Assert.That(failure?.InnerException).IsSameReferenceAs(reset);
		await Assert.That(logged.Exception).IsSameReferenceAs(failure);
	}

	[Test]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.TlsPipe12, true)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task CompletedHandshakeWhoseLastFlightTheTransportFailsToSend_IsLoggedAsCompleted_ThenAsAFailedConnection(TestProtocol protocol, bool server, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		ProtocolTransport? end = null;
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		// The end logs its completion before the flight that follows it goes out, and from then on its sends fail: that flight, the client's Finished in 1.3 and the server's ChangeCipherSpec and Finished in 1.2, does not go out.
		// Sends do not fail any earlier, as output queued before the completion may still be on its way, such as the ChangeCipherSpec that a TLS 1.3 client sends in middlebox compatibility mode once it has its handshake keys (RFC 9846, Appendix E.4).
		log.Logged = entry =>
		{
			if (entry.EventId is HandshakeCompleted)
			{
				end?.FailSends();
			}
		};
		if (server)
		{
			serverOptions.LoggerFactory = factory;
		}
		else
		{
			clientOptions.LoggerFactory = factory;
		}

		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions);
		end = server ? transports.Server : transports.Client;
		ProtocolTransport peer = server ? transports.Client : transports.Server;
		Task<Exception?> peerHandshake = ProtocolTransports.CaptureAsync(peer.HandshakeAsync(cancellationToken));
		Exception? failure = await ProtocolTransports.CaptureAsync(end.HandshakeAsync(cancellationToken));
		// The peer is still waiting for the failed flight.
		await peer.DisposeAsync();
		await peerHandshake;

		// The session completed its handshake, which is logged, and then the connection failed, with what HandshakeAsync throws and no alert, as a Warning, as one that fails after its handshake is: not a second outcome of the handshake.
		await Assert.That(failure).IsTypeOf<IOException>();
		LogEntry failed = await AssertConnectionFailedAfterHandshakeAsync(log);
		await Assert.That(failed.Exception).IsSameReferenceAs(failure);
		await Assert.That(failed.Category).IsEqualTo(protocol.IsStream ? "Tls.TlsEngine" : "Tls.DtlsEngine");
		await Assert.That(failed["Reason"]).IsEqualTo(nameof(IOException));
	}

	[Test]
	[Timeout(30_000)]
	public async Task CompletedHandshakeOfAListenerWhoseLastFlightTheSocketFailsToSend_IsLoggedAsCompleted_ThenAsAFailedConnection(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		int failing = 0;
		// The server validates the client's certificate just before the client's Finished completes its handshake, and from then on the socket fails every send of the connection, as for an address that can no longer send.
		// So the server's ChangeCipherSpec and Finished do not go out.
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = serverFactory;
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = new TestValidators.Wrapping(Trusting(clientCertificate), (_, result) =>
		{
			Volatile.Write(ref failing, 1);
			return result;
		});
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext);
		listener.Sending = _ =>
		{
			if (Volatile.Read(ref failing) is 1)
			{
				throw new SocketException((int)SocketError.AddressNotAvailable);
			}
		};
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls12));
		using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
		// The fixed client clock prevents retransmissions.
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken).AsTask());
		bool failed = await WaitForAsync(() => serverLog.WithId(ConnectionFailed).Count is not 0, cancellationToken);
		await client.DisposeAsync();
		await handshake;

		// As for any transport: the completion, then the failure of the connection, a failure of the transport with the socket's exception inside, as a Warning.
		await Assert.That(failed).IsTrue();
		LogEntry failure = await AssertConnectionFailedAfterHandshakeAsync(serverLog);
		await Assert.That(failure.Exception).IsTypeOf<IOException>();
		await Assert.That(failure.Exception?.InnerException).IsTypeOf<SocketException>();
		await Assert.That(failure["RemoteEndPoint"]?.ToString()).IsEqualTo(udp.Client.LocalEndPoint?.ToString());
	}

	private static async Task<LogEntry> AssertConnectionFailedAfterHandshakeAsync(CapturingLoggerProvider log)
	{
		LogEntry[] outcomes = [.. log.Entries.Where(static entry => entry.EventId is HandshakeCompleted or HandshakeFailed or HandshakeCanceled or ConnectionFailed)];
		await Assert.That(outcomes.Select(static entry => entry.EventId)).IsSequenceEqualTo([HandshakeCompleted, ConnectionFailed]);
		await Assert.That(outcomes[1].Level).IsEqualTo(LogLevel.Warning);
		await Assert.That(outcomes[1]["Alert"]).IsEqualTo("none");
		return outcomes[1];
	}

	[Test]
	[MatrixDataSource]
	public async Task HandshakeOfATransportThatItsCallerCancels_IsLoggedAsCanceled_NotAsFailed([Matrix(TestProtocol.Tls, TestProtocol.TlsPipe, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool server, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = OptionsLoggingAt(protocol, server, factory);
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions);
		ProtocolTransport end = server ? transports.Server : transports.Client;
		using CancellationTokenSource caller = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		// The end waits for its peer, which never answers, as its handshake never starts, until the caller gives up.
		Task handshake = end.HandshakeAsync(caller.Token);
		await Task.Delay(50, cancellationToken);
		await caller.CancelAsync();

		Exception? failure = await ProtocolTransports.CaptureAsync(handshake);

		// The application's choice, which the session logs at Debug as it tells the peer, rather than a failure.
		await Assert.That(failure).IsAssignableTo<OperationCanceledException>();
		await Assert.That(log.WithId(HandshakeCanceled)).HasSingleItem();
		await Assert.That(log.WithId(HandshakeFailed)).IsEmpty();
	}

	[Test]
	[MatrixDataSource]
	public async Task HandshakeGivenUpWhileTheTransportHoldsItsFlight_IsLoggedAsCanceledOnce_ThoughNoAlertGoesOut([Matrix(TestProtocol.Tls, TestProtocol.TlsPipe, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool server, [Matrix] bool disposing, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = OptionsLoggingAt(protocol, server, factory);
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions);
		ProtocolTransport end = server ? transports.Server : transports.Client;
		ProtocolTransport peer = server ? transports.Client : transports.Server;
		using CancellationTokenSource caller = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		using CancellationTokenSource peerCaller = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		// The transport holds what the end sends from its first flight on, as one whose buffers are full, until the send is canceled or the end disposed.
		end.HangSends();
		Task handshake = end.HandshakeAsync(caller.Token);
		Task<Exception?> peerHandshake = ProtocolTransports.CaptureAsync(peer.HandshakeAsync(peerCaller.Token));
		bool held = await WaitForAsync(() => end.Sent.Length is not 0, cancellationToken);
		if (disposing)
		{
			await end.DisposeAsync();
		}
		else
		{
			await caller.CancelAsync();
		}

		Exception? failure = await ProtocolTransports.CaptureAsync(handshake);
		int canceledBeforeDisposing = log.WithId(HandshakeCanceled).Count;
		await end.DisposeAsync();
		await peerCaller.CancelAsync();
		await peerHandshake;

		// No alert follows: the user_canceled of the cancellation waits behind the flight that the transport holds, so the handshake is logged as abandoned once disposing ends the session, which gives the transport up.
		await Assert.That(held).IsTrue();
		if (disposing)
		{
			await Assert.That(failure).IsAssignableTo<ObjectDisposedException>();
		}
		else
		{
			await Assert.That(failure).IsAssignableTo<OperationCanceledException>();
		}

		await Assert.That(canceledBeforeDisposing).IsEqualTo(disposing ? 1 : 0);
		await Assert.That(log.WithId(HandshakeCanceled)).HasSingleItem();
		await Assert.That(log.WithId(HandshakeFailed)).IsEmpty();
	}

	[Test]
	[MatrixDataSource]
	public async Task TransportDisposedBeforeItsHandshake_LogsNoHandshake([Matrix(TestProtocol.Tls, TestProtocol.TlsPipe, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool server)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = OptionsLoggingAt(protocol, server, factory);
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions);
		await (server ? transports.Server : transports.Client).DisposeAsync();

		// Disposing gives up no handshake that never started, so none is logged as abandoned.
		await Assert.That(log.WithId(HandshakeStarted)).IsEmpty();
		await Assert.That(log.WithId(HandshakeCanceled)).IsEmpty();
		await Assert.That(log.WithId(HandshakeFailed)).IsEmpty();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task InnerServerNameThatTheServerRefuses_IsInNoEvent(TestProtocol protocol)
	{
		const string innerName = "secret.example";
		CapturingLoggerProvider clientLog = new();
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory clientFactory = clientLog.CreateFactory();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate("public.example", 7);
		using TlsEncryptedClientHelloKeyRing ring = new([key]);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.TargetHost = innerName;
		clientOptions.EncryptedClientHelloConfigList = TlsEncryptedClientHelloKey.CreateConfigList([key]);
		clientOptions.LoggerFactory = clientFactory;
		// The server decrypts ClientHelloInner but has no configuration for its name, as when the name's virtual host was just removed.
		DtlsServerOptions serverOptions = WithCookie(protocol, new DtlsServerOptions { EncryptedClientHelloKeys = ring, LoggerFactory = serverFactory }, cookieRequired: false);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		TlsAlertDescription? refusal = Refusal(peers, peers.Server);

		// ECH hides the inner name from everyone on the path (RFC 9849, Section 10.10), and a reader of the logs learns it from no event either: the failure says that no configuration serves the name, not which name it is, which the application has from the engine.
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.UnrecognizedName);
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(innerName);
		await Assert.That(serverLog.WithId(HandshakeFailed)).HasSingleItem();
		await AssertNoEventCarriesAsync([.. serverLog.Entries, .. clientLog.Entries], innerName);
	}

	[Test]
	[MatrixDataSource]
	public async Task RefusedCertificate_IsLoggedWithoutTheServerNameOrTheSubject([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool clientCertificate)
	{
		const string hostName = "secret.example";
		const string subject = "Alice Example";
		CapturingLoggerProvider clientLog = new();
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory clientFactory = clientLog.CreateFactory();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using X509Certificate2 peerCertificate = TestCertificateFactory.CreateEcdsaSelfSigned($"CN={subject}", static names => names.AddDnsName("other.example"));
		using X509Certificate2 otherRoot = TestCertificateFactory.CreateEcdsaSelfSigned("CN=Other Root", static names => names.AddDnsName("root.example"));
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.LoggerFactory = clientFactory;
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		serverOptions.LoggerFactory = serverFactory;
		if (clientCertificate)
		{
			// The server refuses a client certificate that no trust anchor of its own issued.
			clientOptions.CertificateValidator = TestValidators.AcceptAny;
			clientOptions.ClientCertificateContexts = [TestCredentials.Context(peerCertificate)];
			serverOptions.ClientCertificateRequired = true;
			serverOptions.CertificateValidator = TestValidators.TrustAnchor(Certificate.Decode(otherRoot.RawData));
		}
		else
		{
			// The client refuses a server certificate that does not name the host it connects to, which the server serves all the same.
			clientOptions.TargetHost = hostName;
			serverOptions.ServerCertificateContexts = [TestCredentials.Context(peerCertificate)];
			serverOptions.AllowUnrecognizedServerName = true;
			clientOptions.CertificateValidator = TestValidators.TrustAnchor(Certificate.Decode(peerCertificate.RawData));
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		TlsEngineBase refusing = clientCertificate ? peers.Server : peers.Client;

		TlsAlertDescription? refusal = Refusal(peers, refusing);

		// The failure names the errors, which the application reads with the validator's message from the result it gets or gives.
		await Assert.That(refusal).IsEqualTo(clientCertificate ? TlsAlertDescription.UnknownCa : TlsAlertDescription.CertificateUnknown);
		LogEntry failure = await Assert.That((clientCertificate ? serverLog : clientLog).WithId(HandshakeFailed)).HasSingleItem();
		await Assert.That(failure.Exception?.Message).Contains(clientCertificate ? nameof(CertificateValidationError.UntrustedRoot) : nameof(CertificateValidationError.NameMismatch));
		await AssertNoEventCarriesAsync([.. serverLog.Entries, .. clientLog.Entries], hostName, subject);
	}

	/// <summary>How a handshake ends whose messages and credentials hold trust anchor IDs.</summary>
	public enum TrustAnchorOutcome
	{
		/// <summary>Both peers authenticate with the certificate asked for.</summary>
		Completion,

		/// <summary>The IDs that the client's validator names do not fit its ClientHello.</summary>
		LongRequest,

		/// <summary>An ID of the ClientHello does not decode.</summary>
		MalformedRequest,

		/// <summary>An ID of the EncryptedExtensions does not decode.</summary>
		MalformedAvailableList,

		/// <summary>The EncryptedExtensions have a list for a client that sent none.</summary>
		UnrequestedAvailableList,

		/// <summary>The trust_anchors of the Certificate, which has to be empty, holds a list.</summary>
		MatchWithData,

		/// <summary>An ID of the CertificateRequest does not decode.</summary>
		MalformedCertificateRequest,

		/// <summary>The server has a certificate only for clients that ask for another trust anchor.</summary>
		NoServerCertificate,

		/// <summary>The client has a certificate only of another trust anchor than the server asks for.</summary>
		NoClientCertificate,

		/// <summary>The client refuses the server's certificate, with an exception that gives the ID to retry with.</summary>
		UntrustedServerCertificate,

		/// <summary>The server refuses the client's certificate.</summary>
		UntrustedClientCertificate,

		/// <summary>The client accepts no certificate that is signed as the Merkle Tree CA of the server's signs.</summary>
		UnlistedMerkleTreeAlgorithm
	}

	[Test]
	[MatrixDataSource]
	public async Task TrustAnchorIds_AreInNoEventAndNoException([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] TrustAnchorOutcome outcome)
	{
		// Every ID starts so, as text and in the bytes that the messages hold.
		const string prefix = "32473.48879";
		TrustAnchorId serverId = TrustAnchorId.Parse($"{prefix}.1");
		TrustAnchorId clientId = TrustAnchorId.Parse($"{prefix}.2");
		TrustAnchorId otherId = TrustAnchorId.Parse($"{prefix}.3");
		using TestMerkleTreeAuthority authority = new($"{prefix}.4");
		CapturingLoggerProvider log = new();
		using ILoggerFactory factory = log.CreateFactory();
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned("CN=Client", static names => names.AddDnsName("client.example"));
		// Each peer asks for the trust anchor of the other's certificate.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.LoggerFactory = factory;
		clientOptions.RequestedTrustAnchorIds = [serverId];
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(clientCertificate, trustAnchorId: clientId)];
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.LoggerFactory = factory;
		serverOptions.RequestedTrustAnchorIds = [clientId];
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(Cert, trustAnchorId: serverId)];
		switch (outcome)
		{
			case TrustAnchorOutcome.LongRequest:
				TrustAnchorId[] ids = [.. Enumerable.Range(0, 10_000).Select(static index => TrustAnchorId.Parse($"{prefix}.5.{index}"))];
				clientOptions.RequestedTrustAnchorIds = null;
				clientOptions.RequestValidatorTrustAnchorIds = true;
				clientOptions.CertificateValidator = new TestValidators.Naming(FixtureTrust, _ => ids);
				break;
			case TrustAnchorOutcome.UnrequestedAvailableList:
				clientOptions.RequestedTrustAnchorIds = null;
				break;
			case TrustAnchorOutcome.MalformedCertificateRequest:
				serverOptions.RequestedTrustAnchorIds = null;
				break;
			case TrustAnchorOutcome.NoServerCertificate:
				clientOptions.RequestedTrustAnchorIds = [otherId];
				serverOptions.ServerCertificateContexts = [TlsCertificateContext.Create(TestCredentials.Chain(Cert), TestCredentials.PrivateKey(Cert), requireAcceptableIssuer: true, serverId)];
				break;
			case TrustAnchorOutcome.NoClientCertificate:
				serverOptions.RequestedTrustAnchorIds = [otherId];
				break;
			case TrustAnchorOutcome.UntrustedServerCertificate:
				clientOptions.RequestedTrustAnchorIds = [];
				clientOptions.CertificateValidator = TestValidators.TrustAnchor(TestCredentials.Decode(clientCertificate));
				break;
			case TrustAnchorOutcome.UntrustedClientCertificate:
				serverOptions.CertificateValidator = FixtureTrust;
				break;
			case TrustAnchorOutcome.UnlistedMerkleTreeAlgorithm:
				clientOptions.RequestedTrustAnchorIds = [authority.Authority.Id];
				clientOptions.CertificateValidator = TestValidators.TrustAnchor(authority.Authority);
				clientOptions.AcceptedCertificateSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp384r1Sha384];
				serverOptions.ServerCertificateContexts = [TlsCertificateContext.Create([authority.Issue(TestCredentials.Decode(Cert)).Standalone], TestCredentials.PrivateKey(Cert))];
				break;
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		Extension list = new(ExtensionType.TrustAnchors, ExtensionCodec.WriteTrustAnchorIds([serverId]));
		// The last byte of the last ID says that another one follows.
		Extension malformed = new(ExtensionType.TrustAnchors, [.. list.Data.AsSpan(0, list.Data.Length - 1), 0x81]);
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => outcome is TrustAnchorOutcome.MalformedRequest ? Replace(extensions, malformed) : extensions, protocol.IsStream);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => (type, outcome) switch
		{
			(HandshakeType.EncryptedExtensions, TrustAnchorOutcome.MalformedAvailableList) => EncodeExtensions(Replace(ParseEncryptedExtensions(body), malformed)),
			(HandshakeType.EncryptedExtensions, TrustAnchorOutcome.UnrequestedAvailableList) => EncodeExtensions([.. ParseEncryptedExtensions(body), list]),
			(HandshakeType.CertificateRequest, TrustAnchorOutcome.MalformedCertificateRequest) => WithCertificateRequestExtension(body, malformed),
			(HandshakeType.Certificate, TrustAnchorOutcome.MatchWithData) => EditEntries13(body, (_, extensions) => Replace(extensions, list)),
			_ => body
		};

		(Exception? client, Exception? server) = RunToFailure(peers);

		TlsAlertDescription? alert = outcome switch
		{
			TrustAnchorOutcome.Completion or TrustAnchorOutcome.LongRequest => null,
			TrustAnchorOutcome.UnrequestedAvailableList => TlsAlertDescription.UnsupportedExtension,
			TrustAnchorOutcome.NoServerCertificate => TlsAlertDescription.HandshakeFailure,
			TrustAnchorOutcome.NoClientCertificate => TlsAlertDescription.CertificateRequired,
			TrustAnchorOutcome.UntrustedServerCertificate or TrustAnchorOutcome.UntrustedClientCertificate => TlsAlertDescription.UnknownCa,
			TrustAnchorOutcome.UnlistedMerkleTreeAlgorithm => TlsAlertDescription.UnsupportedCertificate,
			_ => TlsAlertDescription.DecodeError
		};
		await Assert.That(client is null).IsEqualTo(outcome is TrustAnchorOutcome.Completion);
		await Assert.That(AlertOf(client)).IsEqualTo(alert);
		await Assert.That(AlertOf(server)).IsEqualTo(alert);
		await Assert.That((client?.InnerException as TlsException)?.SelectRetryTrustAnchorId([serverId])).IsEqualTo(outcome is TrustAnchorOutcome.UntrustedServerCertificate ? serverId : null);
		// The IDs tell which CAs a peer trusts, and those of a client may tell which server Encrypted Client Hello hides (RFC 9849, Section 10.5).
		string[] texts = [prefix, Convert.ToHexString(TrustAnchorId.Parse(prefix).Encoded.Span)];
		await AssertNoEventCarriesAsync(log.Entries, texts);
		await AssertCarriesNoneAsync($"{client}\n{server}", texts);
	}

	/// <summary>Checks that no event holds any of <paramref name="texts" />, in its message, its values or its exception with all it wraps.</summary>
	private static async Task AssertNoEventCarriesAsync(IReadOnlyList<LogEntry> entries, params string[] texts)
	{
		await Assert.That(entries).IsNotEmpty();
		foreach (LogEntry entry in entries)
		{
			await AssertCarriesNoneAsync(string.Join("\n", [entry.Message, entry.Exception?.ToString() ?? "", .. entry.Values.Select(static pair => pair.Value?.ToString() ?? "")]), texts);
		}
	}

	private static async Task AssertCarriesNoneAsync(string record, string[] texts)
	{
		foreach (string text in texts)
		{
			await Assert.That(record.Contains(text, StringComparison.OrdinalIgnoreCase)).IsFalse();
		}
	}

	/// <summary>Options of <paramref name="protocol" /> under which the server, when <paramref name="server" />, or else the client logs to <paramref name="factory" />.</summary>
	private (DtlsClientOptions Client, DtlsServerOptions Server) OptionsLoggingAt(TestProtocol protocol, bool server, ILoggerFactory factory)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		DtlsServerOptions serverOptions = ServerOptions();
		if (server)
		{
			serverOptions.LoggerFactory = factory;
		}
		else
		{
			clientOptions.LoggerFactory = factory;
		}

		return (clientOptions, serverOptions);
	}

	private DtlsConfiguration ClientContext(DtlsProtocols protocol, ILoggerFactory loggerFactory)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.LoggerFactory = loggerFactory;
		return DtlsConfiguration.CreateClient(options);
	}
}
