using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Tls.Connections;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>
/// TLS and DTLS 1.2 resumption by session ID across servers that share an <see cref="ITlsSessionStore" />: a server stores the session of a full handshake sealed with the shared resumption keys, another resumes it, and a fatal alert invalidates it everywhere (RFC 5246, Section 7.2).
/// </summary>
public class SessionStoreTests : DtlsTestBase
{
	private static readonly byte[] Scope = "tests-v1"u8.ToArray();

	private const int SessionStoreLookupFailed = 110;

	[Test]
	[Covers("7925-7-4")]
	public async Task SessionIdOfOneServer_ResumesOnAnotherThatSharesTheStore()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = Ring(time);
		TlsMemorySessionStore store = new(timeProvider: time);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		byte[] given;
		using (DtlsConfiguration first = DtlsConfiguration.CreateServer(Storing(ring, store)))
		using (DtlsEngine firstClient = new(clientContext, options))
		using (DtlsEngine firstServer = new(first, options))
		{
			List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(firstServer);
			new SessionPump(firstClient, firstServer) { Store = store }.Handshake();
			given = ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello)).SessionId;
		}

		// The first server is gone, as after a restart or on another machine; one that shares the store and the keys resumes the session by its ID.
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = ServerEngine(Storing(ring, store), options);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server) { Store = store }.Handshake();

		await Assert.That(given.Length).IsEqualTo(32);
		await Assert.That(store.Count).IsEqualTo(1);
		await Assert.That(client.IsResumed).IsTrue();
		await Assert.That(server.IsResumed).IsTrue();
		await Assert.That(ServerHello.Parse(HandshakeEdits.Single(answered, HandshakeType.ServerHello)).SessionId).IsEquivalentTo(given, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task StoredSessionWhoseKeysReadAClockThatThrows_FailsTheSessionWithThatExceptionAsItIs()
	{
		FailingClock time = new();
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		using TlsResumptionKeyRing ring = Ring(time);
		TlsMemorySessionStore store = new();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Storing(ring, store));
		using (DtlsEngine firstClient = new(clientContext))
		using (DtlsEngine firstServer = new(serverContext))
		{
			new SessionPump(firstClient, firstServer) { Store = store }.Handshake();
		}

		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		// The store gives the record of the session that the client offers again, and the clock of the keys that open it throws from then on.
		RedirectingStore failing = new(store, key =>
		{
			time.Fails = true;
			return key;
		});

		ClockFailure? failure = await Assert.That(() => new SessionPump(client, server) { Store = failing }.Handshake()).Throws<ClockFailure>();
		time.Fails = false;

		// A clock failure while opening the stored record becomes the session failure, preserved for subsequent calls and reported to the peer as internal_error.
		await Assert.That(failure).IsSameReferenceAs(thrown);
		await Assert.That(server.Core.Failure).IsSameReferenceAs(thrown);
		await Assert.That(string.Join(",", (server.DequeueAlerts() ?? []).Where(static alert => !alert.IsReceived).Select(static alert => alert.Description))).IsEqualTo("InternalError");
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task TransportWhoseStoredSessionReadsAClockThatThrowsAsItOpens_FailsTheHandshakeWithThatExceptionAsItIs_AndReachesTheClientAsInternalError(TestProtocol protocol, CancellationToken cancellationToken)
	{
		FailingClock time = new();
		ClockFailure thrown = new();
		time.Failure = () => thrown;
		using TlsResumptionKeyRing ring = Ring(time);
		TlsMemorySessionStore store = new();
		// The store gives the record of the session that the client offers again, and the clock of the keys that open it throws from then on.
		RedirectingStore failing = new(store, key =>
		{
			time.Fails = true;
			return key;
		});
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, Storing(ring, failing));
		await (await ProtocolTransports.ConnectAsync(protocol, clientConfiguration, serverConfiguration, cancellationToken)).DisposeAsync();
		await using ProtocolTransports transports = new(protocol, clientConfiguration, serverConfiguration);

		(Exception? client, Exception? server) = await transports.TryHandshakeAsync(cancellationToken);
		time.Fails = false;

		// The transport sends internal_error before propagating the clock exception raised while opening the stored session (RFC 9846, Section 6.2).
		await Assert.That(server).IsSameReferenceAs(thrown);
		await Assert.That(client is TlsException { Error: TlsError.AlertReceived, Alert: TlsAlertDescription.InternalError }).IsTrue();
	}

	[Test]
	public async Task ContextWithAStore_KeepsNoSessionCache_AndASealedRecordUnderTheScopeAndSessionId()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = Ring(time);
		RecordingStore store = new(new TlsMemorySessionStore(timeProvider: time));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Storing(ring, store));
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12, options);
		using DtlsEngine server = new(serverContext, options);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server) { Store = store }.Handshake();
		byte[] sessionId = ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello)).SessionId;
		(byte[] key, byte[] record, DateTimeOffset expiresAt) = store.Created.Single();
		Engine.ContextSettings settings = serverContext.AcquireSettings();
		bool cached;
		try
		{
			cached = settings.Sessions is not null;
		}
		finally
		{
			settings.Release();
		}

		// The store replaces the local cache and keeps, under the scope and the session ID, a record of its marker, the key's name and what that key sealed, for at most the ticket lifetime.
		await Assert.That(cached).IsFalse();
		await Assert.That(key).IsEquivalentTo((byte[])[(byte)Scope.Length, .. Scope, .. sessionId], EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(record.AsMemory(0, 2)).IsEquivalentTo((byte[])[0xd7, 0x17], EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(record.AsSpan().IndexOf(sessionId) < 0).IsTrue();
		await Assert.That(expiresAt).IsLessThanOrEqualTo(time.GetUtcNow() + TimeSpan.FromHours(2));
	}

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task RoutingContext_ResumesAStoredSession_UnderTheContextThatIssuedItAlone(bool sameSelected)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = Ring(time);
		TlsMemorySessionStore store = new(timeProvider: time);
		// Neither selected context names a resumption scope, so each resumes only its own sessions, although the routing contexts store them all.
		using DtlsConfiguration issuing = ServerContext();
		using DtlsConfiguration other = ServerContext();
		DtlsServerOptions routingOptions = new() { ResumptionKeys = ring, ResumptionScope = Scope, SessionStore = store, TicketsPerHandshake = 0 };
		using DtlsConfiguration firstRouting = DtlsConfiguration.CreateServer(routingOptions);
		using DtlsConfiguration secondRouting = DtlsConfiguration.CreateServer(routingOptions);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using (DtlsEngine firstClient = new(clientContext, options))
		using (DtlsEngine firstServer = new(firstRouting, options))
		{
			new SessionPump(firstClient, firstServer) { Store = store, SelectedConfiguration = issuing }.Handshake();
		}

		// The routing context looks the session up in the store first, then has the context for the server name chosen, which resumes it if it issued it.
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(secondRouting, options);
		new SessionPump(client, server) { Store = store, SelectedConfiguration = sameSelected ? issuing : other }.Handshake();

		await Assert.That(client.IsResumed).IsEqualTo(sameSelected);
		await Assert.That(server.IsResumed).IsEqualTo(sameSelected);
	}

	[Test]
	[Arguments("empty")]
	[Arguments("record of another session ID")]
	[Arguments("record of another scope")]
	public async Task StoreThatGivesNoRecordThatOpens_GetsAFullHandshake(string answer)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = Ring(time);
		RecordingStore store = new(new TlsMemorySessionStore(timeProvider: time));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Storing(ring, store));
		DtlsServerOptions otherScopeOptions = Storing(ring, store);
		otherScopeOptions.ResumptionScope = "tests-v2"u8.ToArray();
		using DtlsConfiguration otherScope = DtlsConfiguration.CreateServer(otherScopeOptions);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration otherClient = ClientContext(DtlsProtocols.Dtls12);
		Handshake(clientContext, serverContext, options, store);
		Handshake(otherClient, serverContext, options, store);
		byte[] key = store.Created[0].Key;
		byte[] otherKey = store.Created[1].Key;

		// The store holds nothing, hands out another session's record under this session ID as a mixed-up or tampered store would, or hands a server of another scope the first scope's record.
		// The sealed record authenticates both the session ID and the scope.
		ITlsSessionStore answering = answer switch
		{
			"empty" => new TlsMemorySessionStore(timeProvider: time),
			"record of another session ID" => new RedirectingStore(store, stored => stored.Span.SequenceEqual(key) ? otherKey : stored),
			_ => new RedirectingStore(store, static stored => (byte[])[(byte)Scope.Length, .. Scope, .. stored.Span.Slice(1 + stored.Span[0])])
		};
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(answer is "record of another scope" ? otherScope : serverContext, options);
		new SessionPump(client, server) { Store = answering }.Handshake();

		await Assert.That(client.IsResumed).IsFalse();
		await Assert.That(server.IsResumed).IsFalse();
	}

	[Test]
	[Covers("5246-7.2-1")]
	public async Task SessionEndedByAFatalAlert_IsInvalidatedForEveryServer_AndALateCreationBringsNothingBack()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = Ring(time);
		RecordingStore store = new(new TlsMemorySessionStore(timeProvider: time));
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration first = DtlsConfiguration.CreateServer(Storing(ring, store));
		using DtlsConfiguration second = DtlsConfiguration.CreateServer(Storing(ring, store));
		Handshake(clientContext, first, options, store);
		(byte[] key, byte[] record, DateTimeOffset expiresAt) = store.Created.Single();

		// The second server resumes the session, which then ends there with a fatal alert.
		// It asks for the invalidation even after it failed and was disposed, as a transport does when it lets the session go.
		DtlsEngine resumedServer = new(second, options);
		bool resumed;
		using (DtlsEngine resumedClient = new(clientContext, options))
		{
			new SessionPump(resumedClient, resumedServer) { Store = store }.Handshake();
			resumed = resumedServer.IsResumed;
			byte[] alert = resumedClient.Core.ProtectRecord(ContentType.Alert, [2, (byte)TlsAlertDescription.InternalError]);
			await Assert.That(() => resumedServer.Read(alert, new byte[64], out _, out _)).Throws<TlsException>();
		}

		resumedServer.Dispose();
		await Assert.That(resumedServer.TryTakeSessionStoreRequest(out TlsSessionStoreRequest? request)).IsTrue();
		await (request ?? throw new InvalidOperationException("No request.")).ExecuteAsync(store);
		bool more = resumedServer.TryTakeSessionStoreRequest(out _);
		// A creation that arrives after the invalidation, as a retry would, stores nothing.
		await store.CreateAsync(key, record, expiresAt, default);

		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(first, options);
		new SessionPump(client, server) { Store = store }.Handshake();

		// Invalidation must reach the original server even though only the second server saw the fatal alert (RFC 5246, Section 7.2).
		await Assert.That(resumed).IsTrue();
		await Assert.That(request?.Operation).IsEqualTo(TlsSessionStoreOperation.Invalidate);
		await Assert.That(request?.Key.Span.SequenceEqual(key)).IsTrue();
		await Assert.That(request?.ExpiresAt).IsEqualTo(expiresAt);
		await Assert.That(more).IsFalse();
		await Assert.That(await store.GetAsync(key, default)).IsNull();
		await Assert.That(client.IsResumed).IsFalse();
	}

	[Test]
	public async Task FatalAlertBeforeTheCreationIsTaken_DropsTheCreation()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = Ring(time);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12, options);
		using DtlsEngine server = ServerEngine(Storing(ring, new TlsMemorySessionStore(timeProvider: time)), options);
		new SessionPump(client, server).Handshake();
		byte[] alert = client.Core.ProtectRecord(ContentType.Alert, [2, (byte)TlsAlertDescription.InternalError]);
		await Assert.That(() => server.Read(alert, new byte[64], out _, out _)).Throws<TlsException>();

		// Nobody took the creation before the session failed, so nothing was written, and nothing needs invalidating.
		await Assert.That(server.TryTakeSessionStoreRequest(out _)).IsFalse();
	}

	[Test]
	[Covers("5077-3.4-5")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientThatPresentsATicket_IsNotLookedUpByItsSessionId(TestProtocol protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = Ring(time);
		CountingStore store = new(new TlsMemorySessionStore(timeProvider: time));
		DtlsServerOptions serverOptions = Storing(ring, store);
		serverOptions.TicketsPerHandshake = 1;
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls12;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		endpoints.Connect(options).Dispose();
		// In TLS the first ClientHello carries the random session ID of middlebox compatibility mode (RFC 9846, Appendix E.4), which the server looks up as any other; in DTLS it carries none.
		int lookupsBefore = store.Lookups;

		using ProtocolPeers peers = endpoints.CreatePeers(options);
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(peers.Client);
		peers.Handshake();
		ClientHello hello = ClientHello.Parse(offered.Last(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);

		// RFC 5077, Section 3.4: "If a ticket is presented by the client, the server MUST NOT attempt to use the Session ID in the ClientHello for stateful session resumption".
		// The ClientHello, which offers 1.3 too, carries a session ID beside the ticket; the store is never asked.
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket) is { Length: > 0 }).IsTrue();
		await Assert.That(hello.SessionId.Length).IsEqualTo(32);
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(lookupsBefore).IsEqualTo(protocol.IsStream ? 1 : 0);
		await Assert.That(store.Lookups).IsEqualTo(lookupsBefore);
	}

	[Test]
	public async Task Transports_ResumeThroughTheStore_OnANewServerContext(CancellationToken cancellationToken)
	{
		using TlsResumptionKeyRing ring = Ring(TimeProvider.System);
		TlsMemorySessionStore store = new();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using (DtlsConfiguration first = DtlsConfiguration.CreateServer(Storing(ring, store)))
		{
			(DtlsTransport firstClient, DtlsTransport firstServer) = await ConnectAsync(clientContext, first, cancellationToken);
			await firstClient.DisposeAsync();
			await firstServer.DisposeAsync();
		}

		using DtlsConfiguration second = DtlsConfiguration.CreateServer(Storing(ring, store));
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, second, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(store.Count).IsEqualTo(1);
			await Assert.That(client.ConnectionInfo?.IsResumed).IsTrue();
			await Assert.That(server.ConnectionInfo?.IsResumed).IsTrue();
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	public async Task StoreThatDoesNotAnswer_GetsAFullHandshakeAfterTheTimeout(CancellationToken cancellationToken)
	{
		using CapturingLoggerProvider logs = new();
		using ILoggerFactory loggerFactory = logs.CreateFactory();
		using TlsResumptionKeyRing ring = Ring(TimeProvider.System);
		HangingStore store = new(new TlsMemorySessionStore());
		DtlsServerOptions serverOptions = Storing(ring, store);
		serverOptions.SessionStoreTimeout = TimeSpan.FromMilliseconds(200);
		serverOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(DtlsTransport firstClient, DtlsTransport firstServer) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await firstClient.DisposeAsync();
		await firstServer.DisposeAsync();

		// The store holds the session but never answers the lookup, which heeds no token either: after the timeout the handshake goes on in full.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(server.ConnectionInfo?.IsResumed).IsFalse();
			await Assert.That(logs.WithId(109)).HasSingleItem();
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	public async Task StoreThatFails_GetsAFullHandshake_AndIsLogged(CancellationToken cancellationToken)
	{
		using CapturingLoggerProvider logs = new();
		using ILoggerFactory loggerFactory = logs.CreateFactory();
		using TlsResumptionKeyRing ring = Ring(TimeProvider.System);
		DtlsServerOptions serverOptions = Storing(ring, new FailingStore());
		serverOptions.LoggerFactory = loggerFactory;
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls12);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		(DtlsTransport firstClient, DtlsTransport firstServer) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await firstClient.DisposeAsync();
		await firstServer.DisposeAsync();
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		bool resumed = server.Info.IsResumed;
		await client.DisposeAsync();
		await server.DisposeAsync();

		// The lookup of the second handshake failed, so it went on in full; the creations of both failed, each logged as a warning, by the time the transports were disposed.
		await Assert.That(resumed).IsFalse();
		await Assert.That(logs.WithId(110)).HasSingleItem();
		await Assert.That(logs.WithId(111)).Count().IsEqualTo(2);
		await Assert.That(logs.WithId(111)).All(static entry => entry.Level is LogLevel.Warning);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task StoreThatFails_WhoseFailureTheLoggerFailsToLog_StillGetsAFullHandshake(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// The logger of the server's transport, stream or pipe throws for the lookup that the store fails.
		ThrowingLoggerProvider log = new(SessionStoreLookupFailed);
		using ILoggerFactory loggerFactory = log.CreateFactory();
		using TlsResumptionKeyRing ring = Ring(TimeProvider.System);
		DtlsServerOptions serverOptions = Storing(ring, new FailingStore());
		serverOptions.LoggerFactory = loggerFactory;
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		await (await ProtocolTransports.ConnectAsync(protocol, clientConfiguration, serverConfiguration, cancellationToken)).DisposeAsync();

		// The second connection offers the first one's session ID, which the server looks up.
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientConfiguration, serverConfiguration, cancellationToken);

		// The lookup fails open and the handshake goes on in full, rather than fail with internal_error for the logger's exception.
		await Assert.That(log.Throws).IsEqualTo(1);
		await Assert.That(transports.Server.IsResumed).IsFalse();
		await transports.ExchangeAsync("ping"u8.ToArray(), cancellationToken);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task StoreWhoseRecordThrowsAsItIsRead_GetsAFullHandshake_AndIsLogged(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using CapturingLoggerProvider logs = new();
		using ILoggerFactory loggerFactory = logs.CreateFactory();
		using TlsResumptionKeyRing ring = Ring(TimeProvider.System);
		IOException failure = new("The storage of the record went away.");
		ThrowingMemory memory = new(failure);
		// The store keeps the session of the first handshake, and answers the lookup of the second with memory of its own whose span throws.
		DtlsServerOptions serverOptions = Storing(ring, new AnsweringStore(new TlsMemorySessionStore(), memory.Of(64)));
		serverOptions.LoggerFactory = loggerFactory;
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		await (await ProtocolTransports.ConnectAsync(protocol, clientConfiguration, serverConfiguration, cancellationToken)).DisposeAsync();

		// The second connection offers the first one's session ID, which the server looks up.
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientConfiguration, serverConfiguration, cancellationToken);

		// Reading store-owned memory can throw, so a span access failure follows the same logging and full-handshake fallback as a failed lookup.
		await Assert.That(memory.Reads).IsGreaterThan(0);
		await Assert.That(transports.Server.IsResumed).IsFalse();
		await Assert.That(logs.WithId(SessionStoreLookupFailed)).HasSingleItem();
		await Assert.That(logs.WithId(SessionStoreLookupFailed)[0].Exception).IsSameReferenceAs(failure);
		await transports.ExchangeAsync("ping"u8.ToArray(), cancellationToken);
	}

	[Test]
	public async Task LookupOfAKeyThatTheStoreDoesNotHold_GetsNoRecord()
	{
		ReadOnlyMemory<byte>? record = await SessionStoreCalls.LookUpAsync(new TlsMemorySessionStore(), new byte[16], TimeSpan.FromSeconds(1), TimeProvider.System, NullLogger.Instance, null, CancellationToken.None);

		// The store's null for a key without a record stays null, not an empty record.
		await Assert.That(record.HasValue).IsFalse();
	}

	[Test]
	public async Task LookupThatBlocksBeforeItAnswers_GetsNoRecordAtTheTimeout(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(1);
		BlockingStore store = new();
		// Off the test's thread, which a store that blocks before returning its task would hold up.
		Task<ReadOnlyMemory<byte>?> lookup = Task.Run(async () => await SessionStoreCalls.LookUpAsync(store, new byte[16], timeout, time, NullLogger.Instance, null, CancellationToken.None), CancellationToken.None);
		try
		{
			CancellationToken storeToken = await store.Entered.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			bool armed = await WaitForAsync(() => time.IsArmedFor(timeout), cancellationToken);
			time.Advance(timeout);
			ReadOnlyMemory<byte>? record = await lookup.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// SessionStoreTimeout bounds synchronous store work as well as its task, canceling the lookup and allowing a full handshake.
			await Assert.That(armed).IsTrue();
			await Assert.That(record).IsNull();
			await Assert.That(storeToken.IsCancellationRequested).IsTrue();
		}
		finally
		{
			store.Release();
			await lookup.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		}
	}

	[Test]
	public async Task LookupThatFailsAfterTheTimeout_LeavesNoExceptionUnobserved(CancellationToken cancellationToken)
	{
		string marker = $"The store failed after the timeout ({Guid.NewGuid()}).";
		ConcurrentQueue<Exception> unobserved = [];
		void Collect(object? sender, UnobservedTaskExceptionEventArgs arguments)
		{
			foreach (Exception exception in arguments.Exception.InnerExceptions)
			{
				if (exception.Message == marker)
				{
					unobserved.Enqueue(exception);
				}
			}
		}

		TaskScheduler.UnobservedTaskException += Collect;
		try
		{
			ReadOnlyMemory<byte>? record = await TimeOutALookupAsync(marker, cancellationToken);
			// The finalizer of a task reports an exception that no one observed, once nothing refers to the task.
			for (int i = 0; i < 3; i++)
			{
				GC.Collect();
				GC.WaitForPendingFinalizers();
			}

			// The lookup got no record at its timeout, and what the store threw afterwards was observed rather than left to the finalizer thread.
			await Assert.That(record).IsNull();
			await Assert.That(unobserved).IsEmpty();
		}
		finally
		{
			TaskScheduler.UnobservedTaskException -= Collect;
		}
	}

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task LookupWhoseClockThrowsAsItsTimerStops_ThrowsWhatTheClockThrew_RatherThanTheTimerOrTheStoreThatAnswers(bool answers, CancellationToken cancellationToken)
	{
		FailingClock time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(1);
		PendingStore store = new();
		Task<ReadOnlyMemory<byte>?> lookup = SessionStoreCalls.LookUpAsync(store, new byte[16], timeout, time, NullLogger.Instance, null, CancellationToken.None).AsTask();
		await store.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		bool armed = await WaitForAsync(() => time.IsArmedFor(timeout), cancellationToken);
		time.FailsToStopTimers = true;
		Exception? ending = null;
		Exception? looked;
		try
		{
			try
			{
				// The store answers, or the clock fires the timeout's timer, on the test's thread, so an exception escaping either callback would reach the test.
				if (answers)
				{
					store.Answer.SetResult(new byte[32]);
				}
				else
				{
					time.Advance(timeout);
				}
			}
			catch (Exception exception)
			{
				ending = exception;
			}

			looked = await ProtocolTransports.CaptureAsync(lookup.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken));
		}
		finally
		{
			time.FailsToStopTimers = false;
		}

		// What the clock throws as the timeout's timer stops reaches the lookup's caller, not the timer's callback, where a system timer would end the process, nor the store's code that completed the call.
		await Assert.That(armed).IsTrue();
		await Assert.That(ending).IsNull();
		await Assert.That(looked).IsTypeOf<ClockFailure>();
	}

	[Test]
	public async Task LookupWhoseClockThrowsATimeoutExceptionAsItsTimerStarts_ThrowsThatException_RatherThanTakingItForTheTimeoutOfTheStore(CancellationToken cancellationToken)
	{
		FailingClock time = new();
		TimeoutException thrown = new("The clock timed out.");
		time.Failure = () => thrown;
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		PendingStore store = new();
		time.FailsToCreateTimers = true;
		Exception? looked;
		try
		{
			looked = await ProtocolTransports.CaptureAsync(SessionStoreCalls.LookUpAsync(store, new byte[16], TimeSpan.FromSeconds(1), time, loggerFactory.CreateLogger("Tls.DtlsTransport"), null, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken));
		}
		finally
		{
			time.FailsToCreateTimers = false;
		}

		// A TimeoutException thrown while creating the timer is an application clock failure and must reach the lookup caller unchanged.
		await Assert.That(looked).IsSameReferenceAs(thrown);
		await Assert.That(log.WithId(109)).IsEmpty();
	}

	[Test]
	[Arguments(TlsSessionStoreOperation.Create)]
	[Arguments(TlsSessionStoreOperation.Invalidate)]
	public async Task WriteThatTimesOutOnAClockThatThrowsAsItsTimerStops_IsLoggedWithWhatTheClockThrew_RatherThanThrowingFromTheTimer(TlsSessionStoreOperation operation, CancellationToken cancellationToken)
	{
		FailingClock time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(1);
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		BlockingStore store = new();
		TlsSessionStoreRequest request = new(operation, new byte[16], operation is TlsSessionStoreOperation.Create ? new byte[32] : [], time.GetUtcNow() + TimeSpan.FromHours(1));
		// Creation gets one attempt and invalidation gets three.
		int attempts = operation is TlsSessionStoreOperation.Create ? 1 : 3;
		Task writing = SessionStoreCalls.WriteAsync(Task.CompletedTask, store, [request], timeout, time, loggerFactory.CreateLogger("Tls.DtlsTransport"), null);
		bool armed = true;
		Exception? ending = null;
		try
		{
			await store.Entered.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			time.FailsToStopTimers = true;
			for (int attempt = 0; attempt < attempts; ++attempt)
			{
				// The store's call runs on the thread pool, which under load may start it after the attempt's timer, so the clock moves only once the store holds the call and each timed-out attempt is counted exactly once.
				// A thread pool short of threads may take seconds to start the call.
				armed &= await WaitForAsync(() => store.Calls > attempt && time.IsArmedFor(timeout), cancellationToken, attempts: 1500);
				try
				{
					// The attempt takes the timeout, as the store blocks; the timer fires on the test's thread.
					time.Advance(timeout);
				}
				catch (Exception exception)
				{
					ending ??= exception;
				}
			}

			await writing.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		}
		finally
		{
			time.FailsToStopTimers = false;
			store.Release();
		}

		// Nothing awaits a background write, so it logs what the clock threw as the last attempt's timer stopped, at Error for an invalidation the store missed.
		List<LogEntry> logged = log.WithId(111);
		await Assert.That(armed).IsTrue();
		await Assert.That(ending).IsNull();
		await Assert.That(store.Calls).IsEqualTo(attempts);
		await Assert.That(logged.Count).IsEqualTo(1);
		await Assert.That(logged[0].Exception).IsTypeOf<ClockFailure>();
		await Assert.That(logged[0].Level).IsEqualTo(operation is TlsSessionStoreOperation.Create ? LogLevel.Warning : LogLevel.Error);
	}

	[Test]
	public async Task LookupThatTimesOut_KeepsNeitherTheStoreNorTheKey_AndReadsNoRecordThatComesLater(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(1);
		TaskCompletionSource<ReadOnlyMemory<byte>?> shared = new();
		TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		(Task<ReadOnlyMemory<byte>?> lookup, WeakReference store, WeakReference key) = StartLookup(shared.Task, entered, timeout, time);
		await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		await WaitForAsync(() => time.IsArmedFor(timeout), cancellationToken);
		time.Advance(timeout);
		ReadOnlyMemory<byte>? record = await lookup.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		await CollectAsync(() => store.IsAlive || key.IsAlive, cancellationToken);
		ThrowingMemory late = new(new InvalidOperationException("The lookup read a record after it gave the store up."));
		shared.SetResult(late.Of(32));

		// The store's task, which another lookup may share, never ends in time; what waits for it no longer holds the store, the key or the call, and a record that it gives later is not read, as the store's code may run to read it.
		await Assert.That(record).IsNull();
		await Assert.That(store.IsAlive).IsFalse();
		await Assert.That(key.IsAlive).IsFalse();
		await Assert.That(late.Reads).IsEqualTo(0);
	}

	[Test]
	public async Task LookupGivenUp_ReadsNoRecordThatTheStoreReturnsAfterward()
	{
		using CancellationTokenSource givenUp = new();
		ThrowingMemory late = new(new InvalidOperationException("The lookup read a record after it was given up."));
		// A store that blocked before it returned its task, until after the lookup was given up, and then returns a record at once.
		CallbackStore store = new((_, _) =>
		{
			_ = givenUp.CancelAsync();
			return new ValueTask<ReadOnlyMemory<byte>?>(late.Of(32));
		});

		Exception? thrown = await ProtocolTransports.CaptureAsync(SessionStoreCalls.GetCopyAsync(store, new byte[16], givenUp.Token).AsTask());

		// The record is not read, as the store's code may run to read it.
		await Assert.That(thrown).IsTypeOf<OperationCanceledException>();
		await Assert.That(late.Reads).IsEqualTo(0);
	}

	[Test]
	public async Task LookupGivenUpWhileTheStoreWaits_EndsAtOnce_AndReadsNoRecordThatComesLater(CancellationToken cancellationToken)
	{
		using CancellationTokenSource givenUp = new();
		TaskCompletionSource<ReadOnlyMemory<byte>?> answer = new();
		ThrowingMemory late = new(new InvalidOperationException("The lookup read a record after it was given up."));
		CallbackStore store = new((_, _) => new ValueTask<ReadOnlyMemory<byte>?>(answer.Task));
		Task<byte[]?> copy = SessionStoreCalls.GetCopyAsync(store, new byte[16], givenUp.Token).AsTask();

		await givenUp.CancelAsync();
		Exception? thrown = await ProtocolTransports.CaptureAsync(copy.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken));
		bool answered = answer.Task.IsCompleted;
		answer.SetResult(late.Of(32));

		// The copy ends as it is given up, while the store has not answered, and the record that the store gives afterward, whose continuations run as it does, is not read.
		await Assert.That(thrown).IsAssignableTo<OperationCanceledException>();
		await Assert.That(answered).IsFalse();
		await Assert.That(late.Reads).IsEqualTo(0);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task LookupThatTheStoreEndsWithinAStepOfAConnection_ReadsTheRecordAndEndsOutsideTheStep(bool failing, CancellationToken cancellationToken)
	{
		PendingStore store = new();
		bool? readWithinAStep = null;
		InvalidOperationException failure = new(failing ? "The store is down." : "The store's memory failed.");
		ThrowingMemory record = new(failure, () => readWithinAStep = StepGate.InAnyStep);
		// On the test's thread, so that the copy waits for the store by the time the store answers.
		Task<byte[]?> copy = SessionStoreCalls.GetCopyAsync(store, new byte[16], CancellationToken.None).AsTask();
		Task<bool> endedWithinAStep = WithinAStepAtTheEndOf(copy);

		// The store ends its call from code that a step runs, such as the clock or the logger of a connection, and what awaits the call goes on where it ends.
		WithinAStep(() =>
		{
			if (failing)
			{
				store.Answer.SetException(failure);
			}
			else
			{
				store.Answer.SetResult(record.Of(32));
			}
		});
		Exception? thrown = await ProtocolTransports.CaptureAsync(copy.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken));

		// The store's memory is read, and the call ends for the lookup that waits for it, once it left the step: the store's code runs under no connection's lock.
		await Assert.That(thrown).IsSameReferenceAs(failure);
		await Assert.That(readWithinAStep).IsEqualTo(failing ? null : false);
		await Assert.That(await endedWithinAStep).IsFalse();
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task WriteThatTheStoreEndsWithinAStepOfAConnection_EndsOutsideTheStep(bool failing, CancellationToken cancellationToken)
	{
		// Without RunContinuationsAsynchronously, so that what awaits the store's call goes on where the test ends it.
		TaskCompletionSource creation = new();
		CallbackStore store = new(static (_, _) => default, () => new ValueTask(creation.Task));
		TlsSessionStoreRequest request = new(TlsSessionStoreOperation.Create, new byte[16], new byte[32], DateTimeOffset.UtcNow + TimeSpan.FromHours(1));
		InvalidOperationException failure = new("The store is down.");
		// On the test's thread, so that the write waits for the store by the time the store ends its call.
		Task write = SessionStoreCalls.ExecuteAsync(store, request, CancellationToken.None).AsTask();
		Task<bool> endedWithinAStep = WithinAStepAtTheEndOf(write);

		WithinAStep(() =>
		{
			if (failing)
			{
				creation.SetException(failure);
			}
			else
			{
				creation.SetResult();
			}
		});
		Exception? thrown = await ProtocolTransports.CaptureAsync(write.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken));

		// A connection that is disposed waits for its writes, and goes on where the last one ends, to enter a step of its own.
		await Assert.That(thrown).IsSameReferenceAs(failing ? failure : null);
		await Assert.That(await endedWithinAStep).IsFalse();
	}

	/// <summary>Runs <paramref name="action" /> within a step, as the code that a connection's step runs.</summary>
	private static void WithinAStep(Action action)
	{
		using Step step = new StepGate().Enter();
		action();
	}

	/// <summary>Tells whether the thread that ends <paramref name="task" /> runs a step as it does, where what awaits the task goes on.</summary>
	private static Task<bool> WithinAStepAtTheEndOf(Task task)
	{
		return task.ContinueWith(static _ => StepGate.InAnyStep, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
	}

	[MethodImpl(MethodImplOptions.NoInlining)]
	private static (Task<ReadOnlyMemory<byte>?> Lookup, WeakReference Store, WeakReference Key) StartLookup(Task<ReadOnlyMemory<byte>?> answer, TaskCompletionSource entered, TimeSpan timeout, TimeProvider time)
	{
		SharedAnswerStore store = new(answer, entered);
		byte[] key = new byte[16];
		return (SessionStoreCalls.LookUpAsync(store, key, timeout, time, NullLogger.Instance, null, CancellationToken.None).AsTask(), new WeakReference(store), new WeakReference(key));
	}

	/// <summary>Has a lookup time out while the store's answer waits, then fails the answer with <paramref name="marker" />; returns what the lookup gave.</summary>
	private async Task<ReadOnlyMemory<byte>?> TimeOutALookupAsync(string marker, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(1);
		PendingStore store = new();
		Task<ReadOnlyMemory<byte>?> lookup = SessionStoreCalls.LookUpAsync(store, new byte[16], timeout, time, NullLogger.Instance, null, CancellationToken.None).AsTask();
		await store.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		await WaitForAsync(() => time.IsArmedFor(timeout), cancellationToken);
		time.Advance(timeout);
		ReadOnlyMemory<byte>? record = await lookup.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		store.Answer.SetException(new InvalidOperationException(marker));
		return record;
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.TlsPipe12)]
	public async Task WriteThatBlocksBeforeItAnswers_HoldsUpDisposingNoLongerThanTheTimeout(TestProtocol protocol, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(1);
		using TlsResumptionKeyRing ring = Ring(time);
		BlockingStore store = new();
		DtlsServerOptions serverOptions = Storing(ring, store);
		serverOptions.SessionStoreTimeout = timeout;
		ProtocolTransports transports = new(protocol, ClientOptions(protocol), serverOptions, new DtlsEngineOptions { TimeProvider = time });
		try
		{
			await transports.HandshakeAsync(cancellationToken);
			// The full handshake gave a session ID, whose creation the store takes no further than a call that blocks.
			await store.Entered.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Task disposing = transports.Server.DisposeAsync().AsTask();
			bool armed = await WaitForAsync(() => time.IsArmedFor(timeout), cancellationToken);
			time.Advance(timeout);
			Exception? disposed = await ProtocolTransports.CaptureAsync(disposing.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken));

			// Disposing waits for the writes to the store, each at most SessionStoreTimeout, which bounds the part of the call that runs before it returns its task as well.
			await Assert.That(armed).IsTrue();
			await Assert.That(disposed).IsNull();
		}
		finally
		{
			store.Release();
			await transports.DisposeAsync();
		}
	}

	[Test]
	public async Task LookupWhoseTokenHandlerBlocks_GetsNoRecordAtTheTimeout_WithoutWaitingForTheHandler(CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(1);
		CancellationHoldingStore store = new(new TlsMemorySessionStore(), holdsLookups: true);
		Task<ReadOnlyMemory<byte>?> lookup = SessionStoreCalls.LookUpAsync(store, new byte[16], timeout, time, NullLogger.Instance, null, CancellationToken.None).AsTask();
		Task advancing = Task.CompletedTask;
		try
		{
			// The store registers its handler once the lookup waits for it, so that the handler runs before anything that the lookup registered on the token.
			store.AllowRegistration();
			await store.Registered.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			bool armed = await WaitForAsync(() => time.IsArmedFor(timeout), cancellationToken);
			// Off the test's thread, where the clock fires its timers and the store's cancellation handler would block.
			advancing = Task.Run(() => time.Advance(timeout), CancellationToken.None);
			await store.Canceled.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			ReadOnlyMemory<byte>? record = await lookup.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// A timer of its own ends the lookup at the timeout, with no record, while the handler of the store's token, which the lookup cancels in the background, still blocks.
			await Assert.That(armed).IsTrue();
			await Assert.That(record).IsNull();
		}
		finally
		{
			store.Release();
			await advancing.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.TlsPipe12)]
	public async Task LookupWhoseTokenHandlerBlocks_LeavesTheHandshakeToGoOnInFullAtTheTimeout(TestProtocol protocol, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(1);
		using TlsResumptionKeyRing ring = Ring(time);
		CancellationHoldingStore store = new(new TlsMemorySessionStore(), holdsLookups: true);
		DtlsServerOptions serverOptions = Storing(ring, store);
		serverOptions.SessionStoreTimeout = timeout;
		DtlsEngineOptions engineOptions = new() { TimeProvider = time };
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		// The first connection leaves its session in the store, under the session ID that the client offers next.
		await using (await ProtocolTransports.ConnectAsync(protocol, clientConfiguration, serverConfiguration, cancellationToken, engineOptions))
		{
		}

		await using ProtocolTransports transports = new(protocol, clientConfiguration, serverConfiguration, engineOptions);
		Task<(Exception? Client, Exception? Server)> handshakes = transports.TryHandshakeAsync(cancellationToken);
		Task advancing = Task.CompletedTask;
		try
		{
			store.AllowRegistration();
			await store.Registered.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			bool armed = await WaitForAsync(() => time.IsArmedFor(timeout), cancellationToken);
			advancing = Task.Run(() => time.Advance(timeout), CancellationToken.None);
			await store.Canceled.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			(Exception? clientError, Exception? serverError) = await handshakes.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

			// The timed-out lookup falls back to a full handshake while the store's cancellation handler still blocks, which no transport waits for.
			await Assert.That(armed).IsTrue();
			await Assert.That(clientError).IsNull();
			await Assert.That(serverError).IsNull();
			await Assert.That(transports.Server.IsResumed).IsFalse();
		}
		finally
		{
			store.Release();
			await advancing.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.TlsPipe12)]
	public async Task WriteWhoseTokenHandlerBlocks_HoldsUpDisposingNoLongerThanTheTimeout(TestProtocol protocol, CancellationToken cancellationToken)
	{
		ManualTimeProvider time = new();
		TimeSpan timeout = TimeSpan.FromSeconds(1);
		using TlsResumptionKeyRing ring = Ring(time);
		CancellationHoldingStore store = new(new TlsMemorySessionStore(), holdsLookups: false);
		DtlsServerOptions serverOptions = Storing(ring, store);
		serverOptions.SessionStoreTimeout = timeout;
		ProtocolTransports transports = new(protocol, ClientOptions(protocol), serverOptions, new DtlsEngineOptions { TimeProvider = time });
		Task advancing = Task.CompletedTask;
		try
		{
			await transports.HandshakeAsync(cancellationToken);
			// The full handshake gave a session ID, whose creation the store never answers, with a handler on its token that blocks.
			store.AllowRegistration();
			await store.Registered.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Task disposing = transports.Server.DisposeAsync().AsTask();
			bool armed = await WaitForAsync(() => time.IsArmedFor(timeout), cancellationToken);
			advancing = Task.Run(() => time.Advance(timeout), CancellationToken.None);
			await store.Canceled.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Exception? disposed = await ProtocolTransports.CaptureAsync(disposing.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken));

			// Disposal waits for background writes only through SessionStoreTimeout, even when their cancellation handlers block.
			await Assert.That(armed).IsTrue();
			await Assert.That(disposed).IsNull();
		}
		finally
		{
			store.Release();
			await advancing.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			await transports.DisposeAsync();
		}
	}

	[Test]
	public async Task SessionStore_NeedsResumptionKeys_AndATimeoutOfAtMostAMinute()
	{
		DtlsServerOptions withoutKeys = ServerOptions();
		withoutKeys.SessionStore = new TlsMemorySessionStore();
		using TlsResumptionKeyRing ring = new();
		DtlsServerOptions tooLong = Storing(ring, new TlsMemorySessionStore());
		tooLong.SessionStoreTimeout = TimeSpan.FromMinutes(1) + TimeSpan.FromTicks(1);
		DtlsServerOptions none = Storing(ring, new TlsMemorySessionStore());
		none.SessionStoreTimeout = TimeSpan.Zero;

		await Assert.That(() => DtlsConfiguration.CreateServer(withoutKeys)).Throws<ArgumentException>().WithParameterName(nameof(DtlsServerOptions.SessionStore));
		await Assert.That(() => DtlsConfiguration.CreateServer(tooLong)).Throws<ArgumentOutOfRangeException>().WithParameterName(nameof(DtlsServerOptions.SessionStoreTimeout));
		await Assert.That(() => DtlsConfiguration.CreateServer(none)).Throws<ArgumentOutOfRangeException>().WithParameterName(nameof(DtlsServerOptions.SessionStoreTimeout));
	}

	[Test]
	[Covers("5246-7.2-1")]
	// The store keeps the sealed records that servers of both protocols give it, as bytes under keys, with no protocol of its own.
	[RunsTls]
	[RunsDtls]
	public async Task MemoryStore_KeepsTheFirstRecord_AndAnInvalidationUntilItsExpiry()
	{
		ManualTimeProvider time = new();
		TlsMemorySessionStore store = new(timeProvider: time);
		byte[] key = [1, 2, 3];
		DateTimeOffset expiry = time.GetUtcNow() + TimeSpan.FromHours(1);
		await store.CreateAsync(key, new byte[] { 10 }, expiry, default);
		await store.CreateAsync(key, new byte[] { 11 }, expiry, default);
		byte[]? first = (await store.GetAsync(key, default))?.ToArray();
		await store.InvalidateAsync(key, expiry, default);
		await store.CreateAsync(key, new byte[] { 12 }, expiry + TimeSpan.FromHours(1), default);
		bool invalidated = await store.GetAsync(key, default) is null;
		time.Advance(TimeSpan.FromHours(1));
		await store.CreateAsync(key, new byte[] { 13 }, time.GetUtcNow() + TimeSpan.FromHours(1), default);
		byte[]? afterExpiry = (await store.GetAsync(key, default))?.ToArray();

		// A key keeps its first record; an invalidation keeps any record out until the expiry it was given, then the key is free again.
		await Assert.That(first is [10]).IsTrue();
		await Assert.That(invalidated).IsTrue();
		await Assert.That(afterExpiry is [13]).IsTrue();
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Arguments(false)]
	[Arguments(true)]
	public async Task MemoryStoreWhoseClockWaitsForAThreadThatUsesTheStore_AsALookupOrItsCountReadsIt_HoldsThatThreadNotUp(bool count)
	{
		FailingClock time = new();
		TlsMemorySessionStore store = new(timeProvider: time);
		byte[] key = [1, 2, 3];
		await store.CreateAsync(key, new byte[] { 10 }, time.GetUtcNow() + TimeSpan.FromHours(1), default);
		// The clock hands its reading to a thread of its own, which reads how much the store holds, and waits for it.
		Task<bool> heldInTime = time.WaitAtTheNextReadingFor(() => _ = store.HeldEntries);
		int found = count ? store.Count : (await store.GetAsync(key, default))?.Length ?? 0;

		// Reading the application clock outside the store lock permits a concurrent call from the clock's worker thread.
		await Assert.That(await heldInTime.WaitAsync(TimeSpan.FromSeconds(10))).IsTrue();
		await Assert.That(found).IsEqualTo(1);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	public async Task MemoryStore_MakesRoomByTheRecordThatExpiresFirst_AndKeepsInvalidations()
	{
		ManualTimeProvider time = new();
		TlsMemorySessionStore store = new(capacity: 2, timeProvider: time);
		DateTimeOffset now = time.GetUtcNow();
		await store.CreateAsync(new byte[] { 1 }, new byte[] { 1 }, now + TimeSpan.FromHours(3), default);
		await store.CreateAsync(new byte[] { 2 }, new byte[] { 2 }, now + TimeSpan.FromHours(1), default);
		await store.InvalidateAsync(new byte[] { 3 }, now + TimeSpan.FromHours(1), default);
		await store.CreateAsync(new byte[] { 4 }, new byte[] { 4 }, now + TimeSpan.FromHours(2), default);
		await store.CreateAsync(new byte[] { 3 }, new byte[] { 3 }, now + TimeSpan.FromHours(2), default);

		await Assert.That(store.Count).IsEqualTo(2);
		await Assert.That(await store.GetAsync(new byte[] { 1 }, default)).IsNotNull();
		await Assert.That(await store.GetAsync(new byte[] { 2 }, default)).IsNull();
		await Assert.That(await store.GetAsync(new byte[] { 3 }, default)).IsNull();
		await Assert.That(await store.GetAsync(new byte[] { 4 }, default)).IsNotNull();
	}

	[Test]
	[Covers("5246-7.2-1")]
	[RunsTls]
	[RunsDtls]
	public async Task MemoryStore_DropsExpiredInvalidations_AtTheNextWrite()
	{
		ManualTimeProvider time = new();
		TlsMemorySessionStore store = new(timeProvider: time);
		for (int i = 0; i < 1000; ++i)
		{
			await store.InvalidateAsync(BitConverter.GetBytes(i), time.GetUtcNow() + TimeSpan.FromHours(1), default);
		}

		int live = store.HeldEntries;
		time.Advance(TimeSpan.FromHours(2));
		await store.CreateAsync(new byte[] { 1 }, new byte[] { 1 }, time.GetUtcNow() + TimeSpan.FromHours(1), default);

		// Far below the capacity of records, and with no read of Count: the invalidations go once they have expired.
		await Assert.That(live).IsEqualTo(1000);
		await Assert.That(store.HeldEntries).IsEqualTo(1);
	}

	[Test]
	[Covers("5246-7.2-1")]
	[RunsTls]
	[RunsDtls]
	public async Task MemoryStore_SessionsCreatedAndInvalidated_StayBounded_AndNeverResume()
	{
		// A client that ends each of its sessions in a fatal alert (RFC 5246, Section 7.2) has the store create and then invalidate one, while the records stay far below the capacity.
		ManualTimeProvider time = new();
		TlsMemorySessionStore store = new(capacity: 8, timeProvider: time);
		DateTimeOffset expiry = time.GetUtcNow() + TimeSpan.FromHours(1);
		for (int i = 0; i < 100; ++i)
		{
			await store.CreateAsync(BitConverter.GetBytes(i), new byte[] { 1 }, expiry, default);
			await store.InvalidateAsync(BitConverter.GetBytes(i), expiry, default);
		}

		List<int> found = [];
		for (int i = 0; i < 100; ++i)
		{
			if (await store.GetAsync(BitConverter.GetBytes(i), default) is not null)
			{
				found.Add(i);
			}
		}

		// The store holds at most eight records and eight invalidations, and none of the sessions comes back.
		await Assert.That(store.HeldEntries).IsLessThanOrEqualTo(16);
		await Assert.That(found).IsEmpty();
	}

	[Test]
	[Covers("5246-7.2-1")]
	[RunsTls]
	[RunsDtls]
	public async Task MemoryStore_FullOfLiveInvalidations_TakesNoRecordUntilTheOneItHadNoRoomForExpires()
	{
		ManualTimeProvider time = new();
		TlsMemorySessionStore store = new(capacity: 2, timeProvider: time);
		DateTimeOffset now = time.GetUtcNow();
		await store.InvalidateAsync(new byte[] { 1 }, now + TimeSpan.FromHours(1), default);
		await store.InvalidateAsync(new byte[] { 2 }, now + TimeSpan.FromHours(2), default);
		// No room for a third invalidation: rather than forget one, the store takes no record until this one would have expired.
		await store.InvalidateAsync(new byte[] { 3 }, now + TimeSpan.FromHours(3), default);
		await store.CreateAsync(new byte[] { 3 }, new byte[] { 3 }, now + TimeSpan.FromHours(4), default);
		await store.CreateAsync(new byte[] { 4 }, new byte[] { 4 }, now + TimeSpan.FromHours(4), default);
		int held = store.HeldEntries;
		time.Advance(TimeSpan.FromHours(2.5));
		await store.CreateAsync(new byte[] { 3 }, new byte[] { 3 }, now + TimeSpan.FromHours(4), default);
		await store.CreateAsync(new byte[] { 5 }, new byte[] { 5 }, now + TimeSpan.FromHours(4), default);
		bool refusedBeforeTheExpiry = await store.GetAsync(new byte[] { 3 }, default) is null && await store.GetAsync(new byte[] { 5 }, default) is null;
		time.Advance(TimeSpan.FromHours(1));
		await store.CreateAsync(new byte[] { 6 }, new byte[] { 6 }, now + TimeSpan.FromHours(4), default);

		await Assert.That(held).IsEqualTo(2);
		await Assert.That(await store.GetAsync(new byte[] { 4 }, default)).IsNull();
		await Assert.That(refusedBeforeTheExpiry).IsTrue();
		await Assert.That(await store.GetAsync(new byte[] { 6 }, default)).IsNotNull();
	}

	private static TlsResumptionKeyRing Ring(TimeProvider time)
	{
		DateTimeOffset from = time.GetUtcNow();
		return new TlsResumptionKeyRing([TlsResumptionKey.Generate(from, from + TimeSpan.FromDays(1), from + TimeSpan.FromDays(2))], time);
	}

	/// <summary>Server options that keep the sessions of 1.2 clients in <paramref name="store" /> and issue no tickets, so that clients get session IDs.</summary>
	private DtlsServerOptions Storing(TlsResumptionKeyRing ring, ITlsSessionStore store)
	{
		DtlsServerOptions options = ServerOptions();
		options.ResumptionKeys = ring;
		options.ResumptionScope = Scope;
		options.SessionStore = store;
		options.TicketsPerHandshake = 0;
		return options;
	}

	private static void Handshake(DtlsConfiguration clientContext, DtlsConfiguration serverContext, DtlsEngineOptions options, ITlsSessionStore store)
	{
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		new SessionPump(client, server) { Store = store }.Handshake();
	}

	private abstract class ForwardingStore(ITlsSessionStore inner) : ITlsSessionStore
	{
		public virtual ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			return inner.GetAsync(key, cancellationToken);
		}

		public virtual ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return inner.CreateAsync(key, record, expiresAt, cancellationToken);
		}

		public ValueTask InvalidateAsync(ReadOnlyMemory<byte> key, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return inner.InvalidateAsync(key, expiresAt, cancellationToken);
		}
	}

	/// <summary>Keeps the records created through it.</summary>
	private sealed class RecordingStore(ITlsSessionStore inner) : ForwardingStore(inner)
	{
		public List<(byte[] Key, byte[] Record, DateTimeOffset ExpiresAt)> Created { get; } = [];

		public override ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			Created.Add((key.ToArray(), record.ToArray(), expiresAt));
			return base.CreateAsync(key, record, expiresAt, cancellationToken);
		}
	}

	/// <summary>Looks keys up under the key that a function gives, as a store that mixes keys up would.</summary>
	private sealed class RedirectingStore(ITlsSessionStore inner, Func<ReadOnlyMemory<byte>, ReadOnlyMemory<byte>> redirect) : ForwardingStore(inner)
	{
		public override ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			return base.GetAsync(redirect(key), cancellationToken);
		}
	}

	/// <summary>Answers every lookup with <paramref name="answer" />, memory of the store's own.</summary>
	private sealed class AnsweringStore(ITlsSessionStore inner, ReadOnlyMemory<byte> answer) : ForwardingStore(inner)
	{
		public override ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			return ValueTask.FromResult<ReadOnlyMemory<byte>?>(answer);
		}
	}

	private sealed class CountingStore(ITlsSessionStore inner) : ForwardingStore(inner)
	{
		private int _lookups;

		public int Lookups => Volatile.Read(ref _lookups);

		public override ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			Interlocked.Increment(ref _lookups);
			return base.GetAsync(key, cancellationToken);
		}
	}

	/// <summary>Never answers a lookup, and heeds no token.</summary>
	private sealed class HangingStore(ITlsSessionStore inner) : ForwardingStore(inner)
	{
		public override ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			return new ValueTask<ReadOnlyMemory<byte>?>(new TaskCompletionSource<ReadOnlyMemory<byte>?>().Task);
		}
	}

	/// <summary>
	/// Blocks each call's thread before it returns its task, as synchronous store I/O does, until released whatever its token says, and then answers a lookup with a record.
	/// </summary>
	private sealed class BlockingStore : ITlsSessionStore
	{
		private readonly TaskCompletionSource<CancellationToken> _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly ManualResetEventSlim _released = new();
		private int _calls;

		/// <summary>Completes with the token of the first call once it blocks.</summary>
		public Task<CancellationToken> Entered => _entered.Task;

		public int Calls => Volatile.Read(ref _calls);

		public void Release()
		{
			_released.Set();
		}

		public ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			Block(cancellationToken);
			return ValueTask.FromResult<ReadOnlyMemory<byte>?>(new byte[32]);
		}

		public ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			Block(cancellationToken);
			return ValueTask.CompletedTask;
		}

		public ValueTask InvalidateAsync(ReadOnlyMemory<byte> key, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			Block(cancellationToken);
			return ValueTask.CompletedTask;
		}

		private void Block(CancellationToken cancellationToken)
		{
			Interlocked.Increment(ref _calls);
			_entered.TrySetResult(cancellationToken);
			_released.Wait(TimeSpan.FromSeconds(30));
		}
	}

	/// <summary>
	/// Never answers its lookups when <paramref name="holdsLookups" />, or its creations otherwise, and registers on such a call's token, once the test allows it, a handler that blocks until the test releases it; other calls go to <paramref name="inner" />.
	/// </summary>
	private sealed class CancellationHoldingStore(ITlsSessionStore inner, bool holdsLookups) : ForwardingStore(inner)
	{
		private readonly TaskCompletionSource _allowed = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource _registered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource _canceled = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);

		/// <summary>Completes once a held call registered its handler.</summary>
		public Task Registered => _registered.Task;

		/// <summary>Completes once the token of a held call was canceled, whose handler then blocks.</summary>
		public Task Canceled => _canceled.Task;

		/// <summary>Lets the held calls register their handlers.</summary>
		public void AllowRegistration()
		{
			_allowed.TrySetResult();
		}

		/// <summary>Lets the handlers go on.</summary>
		public void Release()
		{
			_released.TrySetResult();
		}

		public override ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			return holdsLookups ? HoldLookupAsync(cancellationToken) : base.GetAsync(key, cancellationToken);
		}

		public override ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return holdsLookups ? base.CreateAsync(key, record, expiresAt, cancellationToken) : new ValueTask(HoldAsync(cancellationToken));
		}

		private async ValueTask<ReadOnlyMemory<byte>?> HoldLookupAsync(CancellationToken cancellationToken)
		{
			await HoldAsync(cancellationToken);
			return null;
		}

		private async Task HoldAsync(CancellationToken cancellationToken)
		{
			await _allowed.Task;
			cancellationToken.Register(() =>
			{
				_canceled.TrySetResult();
				_released.Task.Wait(TimeSpan.FromSeconds(30));
			});
			_registered.TrySetResult();
			await new TaskCompletionSource().Task;
		}
	}

	/// <summary>Answers each lookup with what <paramref name="get" /> returns and each creation with what <paramref name="create" /> does, and takes every other write at once.</summary>
	private sealed class CallbackStore(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>?>> get, Func<ValueTask>? create = null) : ITlsSessionStore
	{
		public ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			return get(key, cancellationToken);
		}

		public ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return create?.Invoke() ?? ValueTask.CompletedTask;
		}

		public ValueTask InvalidateAsync(ReadOnlyMemory<byte> key, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return ValueTask.CompletedTask;
		}
	}

	/// <summary>Answers each lookup with <paramref name="answer" />, a task that it does not own, such as one that lookups of one key share, and completes <paramref name="entered" /> as a lookup comes.</summary>
	private sealed class SharedAnswerStore(Task<ReadOnlyMemory<byte>?> answer, TaskCompletionSource entered) : ITlsSessionStore
	{
		public ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			entered.TrySetResult();
			return new ValueTask<ReadOnlyMemory<byte>?>(answer);
		}

		public ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return ValueTask.CompletedTask;
		}

		public ValueTask InvalidateAsync(ReadOnlyMemory<byte> key, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return ValueTask.CompletedTask;
		}
	}

	/// <summary>Answers each lookup with a task that the test completes, completing its continuations on the test's thread, and takes every write at once.</summary>
	private sealed class PendingStore : ITlsSessionStore
	{
		/// <summary>Completes once a lookup has come.</summary>
		public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

		public TaskCompletionSource<ReadOnlyMemory<byte>?> Answer { get; } = new();

		public ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			Entered.TrySetResult();
			return new ValueTask<ReadOnlyMemory<byte>?>(Answer.Task);
		}

		public ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return ValueTask.CompletedTask;
		}

		public ValueTask InvalidateAsync(ReadOnlyMemory<byte> key, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return ValueTask.CompletedTask;
		}
	}

	private sealed class FailingStore : ITlsSessionStore
	{
		public ValueTask<ReadOnlyMemory<byte>?> GetAsync(ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
		{
			return ValueTask.FromException<ReadOnlyMemory<byte>?>(new InvalidOperationException("The store is down."));
		}

		public ValueTask CreateAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> record, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return ValueTask.FromException(new InvalidOperationException("The store is down."));
		}

		public ValueTask InvalidateAsync(ReadOnlyMemory<byte> key, DateTimeOffset expiresAt, CancellationToken cancellationToken)
		{
			return ValueTask.FromException(new InvalidOperationException("The store is down."));
		}
	}
}
