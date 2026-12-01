using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>
/// TLS and DTLS 1.2 resumption by session ID (RFC 5246, Sections 7.3 and 7.4.1.2): a server caches the sessions of clients that take no ticket, and a client resumes by the session ID of a server that issues none.
/// </summary>
public class SessionIdResumptionTests : DtlsTestBase
{
	[Test]
	[Covers("5246-7.4.1.2-1")]
	[Covers("7925-7-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerWithoutTickets_GivesASessionId_ThatResumesTheSession(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), WithoutTickets());
		List<(HandshakeType Type, byte[] Body)> first;
		using (ProtocolPeers firstPeers = endpoints.CreatePeers())
		{
			first = HandshakeEdits.RecordMessages(firstPeers.Server);
			firstPeers.Handshake();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(peers.Server);
		peers.Handshake();
		byte[] given = ServerHello.Parse(HandshakeEdits.Single(first, HandshakeType.ServerHello)).SessionId;

		// The abbreviated handshake echoes the session ID issued by the full handshake (RFC 5246, Section 7.4.1.3).
		await Assert.That(given.Length).IsEqualTo(SessionCache.SessionIdLength);
		await Assert.That(first).DoesNotContain(static message => message.Type is HandshakeType.NewSessionTicket);
		await Assert.That(LastClientHello(protocol, offered).SessionId).IsEquivalentTo(given, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(ServerHello.Parse(HandshakeEdits.Single(answered, HandshakeType.ServerHello)).SessionId).IsEquivalentTo(given, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(answered).DoesNotContain(static message => message.Type is HandshakeType.Certificate or HandshakeType.NewSessionTicket);
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		// The resumed session reports the certificate its original handshake validated.
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9147-5.3-2")]
	[Covers("9846-4.2.2-8")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SessionId_GoesBesideAnOfferOf13(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), WithoutTickets());
		byte[] given;
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(first.Server);
			first.Handshake();
			given = ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello)).SessionId;
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(peers.Client);
		peers.Handshake();
		ClientHello hello = LastClientHello(protocol, offered);

		// A ClientHello that also offers 1.3 carries the session ID cached from a 1.2 server, which resumes by it (RFC 9846, Section 4.2.2, and RFC 9147, Section 5.3).
		// In TLS the cached ID takes precedence over the random middlebox compatibility ID.
		await Assert.That(hello.FindExtension(ExtensionType.SupportedVersions)).IsNotNull();
		await Assert.That(hello.SessionId.Length).IsEqualTo(SessionCache.SessionIdLength);
		await Assert.That(hello.SessionId).IsEquivalentTo(given, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
	}

	[Test]
	[Covers("9147-5-1")]
	public async Task SessionIdOfADtls12Server_IsNotEchoedByADtls13Server()
	{
		using DtlsConfiguration clientContext = ClientContext();
		using (DtlsConfiguration dtls12 = DtlsConfiguration.CreateServer(WithoutTickets()))
		{
			ResumeOnce(clientContext, dtls12);
		}

		// The server behind the name moved to DTLS 1.3, which has no session IDs.
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls13);
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(client);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server).Handshake();

		// A DTLS 1.3 server must not echo the legacy session ID (RFC 9147, Section 5), so the handshake is a full one.
		await Assert.That(LastClientHello(offered).SessionId.Length).IsEqualTo(SessionCache.SessionIdLength);
		await Assert.That(ServerHello.Parse(answered.Last(static message => message.Type is HandshakeType.ServerHello).Body).SessionId.Length).IsEqualTo(0);
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(DtlsProtocols.Dtls13);
		await Assert.That(client.IsResumed).IsFalse();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("5246-7.4.1.2-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task SessionResumedBySessionId_ResumesAgain(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), WithoutTickets());
		List<bool> resumed = [];
		for (int i = 0; i < 3; ++i)
		{
			using ProtocolPeers peers = endpoints.Connect();
			resumed.Add(peers.Client.IsResumed && peers.Server.IsResumed);
		}

		// Repeated resumption requires the server to retain the session and the client to cache it again.
		await Assert.That(string.Join(",", resumed)).IsEqualTo("False,True,True");
	}

	[Test]
	public async Task SessionOfTheCache_ExpiresAfterTheTicketLifetime()
	{
		ManualTimeProvider time = new();
		DtlsServerOptions serverOptions = WithoutTickets();
		serverOptions.TicketLifetime = TimeSpan.FromMinutes(1);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		ResumeOnce(clientContext, serverContext, time);
		time.Advance(TimeSpan.FromSeconds(61));
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { TimeProvider = time });
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(client);
		new SessionPump(client, server) { Time = time }.Handshake();

		// Only the server's entry expires, so the client still offers the session.
		await Assert.That(LastClientHello(offered).SessionId.Length).IsEqualTo(SessionCache.SessionIdLength);
		await Assert.That(client.IsResumed).IsFalse();
		await Assert.That(server.IsResumed).IsFalse();
	}

	[Test]
	public async Task ClientKeepsASessionWithoutTicket_ForADay()
	{
		ManualTimeProvider time = new();
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned(TimeSpan.FromDays(30));
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(certificate)], EnabledProtocols = DtlsProtocols.Dtls12, TicketsPerHandshake = 0, TicketLifetime = TimeSpan.FromDays(7) };
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", CertificateValidator = Trusting(certificate), EnabledProtocols = DtlsProtocols.Dtls12 };
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		ResumeOnce(clientContext, serverContext, time);
		time.Advance(TimeSpan.FromHours(23));
		bool beforeADay = ResumeOnce(clientContext, serverContext, time);
		time.Advance(TimeSpan.FromHours(2));
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { TimeProvider = time });
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(client);
		new SessionPump(client, server) { Time = time }.Handshake();

		// RFC 5246, Appendix F.1.4: "An upper limit of 24 hours is suggested for session ID lifetimes".
		// Without a server lifetime hint, the client counts one day from the original handshake even when the server allows a week.
		await Assert.That(beforeADay).IsTrue();
		await Assert.That(LastClientHello(offered).SessionId.Length).IsEqualTo(0);
		await Assert.That(client.IsResumed).IsFalse();
	}

	[Test]
	public async Task FullSessionCache_LetsTheOldestSessionGo()
	{
		DtlsServerOptions serverOptions = WithoutTickets();
		serverOptions.SessionCacheSize = 1;
		using DtlsConfiguration first = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration second = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		ResumeOnce(first, serverContext);
		ResumeOnce(second, serverContext);

		// A resumption adds no session, so the second resumes before the full handshake of the first takes the cache.
		bool secondResumed = ResumeOnce(second, serverContext);
		bool firstResumed = ResumeOnce(first, serverContext);

		// A one-entry cache evicts the older session.
		await Assert.That(secondResumed).IsTrue();
		await Assert.That(firstResumed).IsFalse();
	}

	[Test]
	public async Task ServerWithoutSessionCache_GivesNoSessionId()
	{
		DtlsServerOptions serverOptions = WithoutTickets();
		serverOptions.SessionCacheSize = 0;
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server).Handshake();

		bool resumed = ResumeOnce(clientContext, serverContext);

		// With neither tickets nor a session cache, the client has nothing to keep.
		await Assert.That(ServerHello.Parse(HandshakeEdits.Single(answered, HandshakeType.ServerHello)).SessionId.Length).IsEqualTo(0);
		await Assert.That(resumed).IsFalse();
		await Assert.That(ResumptionTests.CachedTickets(clientContext)).IsEqualTo(0);
	}

	[Test]
	public async Task ClientThatTakesTickets_GetsATicketAndNoSessionId()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls12);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server).Handshake();

		// A server issuing a ticket should leave its ServerHello session ID empty (RFC 5077, Section 3.4).
		await Assert.That(ServerHello.Parse(HandshakeEdits.Single(answered, HandshakeType.ServerHello)).SessionId.Length).IsEqualTo(0);
		await Assert.That(answered).Any(static message => message.Type is HandshakeType.NewSessionTicket);
	}

	[Test]
	[Covers("5077-3.4-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientThatPresentsATicket_IsNotResumedBySessionId(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), WithoutTickets());
		endpoints.Connect().Dispose();
		// The client's session carries a ticket the server cannot open, beside a session ID the server's cache holds.
		ReplaceCachedSession(endpoints.ClientConfiguration, static session => Copy(session, ticket: RandomNumberGenerator.GetBytes(64)));

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(peers.Client);
		peers.Handshake();
		ClientHello hello = LastClientHello(protocol, offered);

		// RFC 5077, Section 3.4: "If a ticket is presented by the client, the server MUST NOT attempt to use the Session ID in the ClientHello for stateful session resumption".
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)?.Length).IsEqualTo(64);
		await Assert.That(hello.SessionId.Length).IsEqualTo(SessionCache.SessionIdLength);
		await Assert.That(peers.Client.IsResumed || peers.Server.IsResumed).IsFalse();
	}

	[Test]
	[Covers("6066-3-14")]
	public async Task SessionOfAnotherServerName_IsNotResumed()
	{
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned("CN=localhost", static names =>
		{
			names.AddDnsName("localhost");
			names.AddDnsName("other.example");
		});
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(certificate)], EnabledProtocols = DtlsProtocols.Dtls12, TicketsPerHandshake = 0 };
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsConfiguration localhost = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(certificate), EnabledProtocols = DtlsProtocols.Dtls12 });
		using DtlsConfiguration other = DtlsConfiguration.CreateClient(new DtlsClientOptions { TargetHost = "other.example", CertificateValidator = Trusting(certificate), EnabledProtocols = DtlsProtocols.Dtls12 });
		ResumeOnce(localhost, serverContext);
		ClientTicket session = TakeCachedSession(localhost, "localhost");
		AddCachedSession(other, "other.example", session);

		bool resumed = ResumeOnce(other, serverContext);

		// RFC 6066, Section 3: "A server that implements this extension MUST NOT accept the request to resume the session if the server_name extension contains a different name".
		await Assert.That(resumed).IsFalse();
	}

	[Test]
	[Covers("5246-7.2-1")]
	[Covers("5246-7.2.2-2")]
	public async Task SessionEndedByAFatalAlert_LeavesTheSessionCache()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(WithoutTickets());
		using (DtlsEngine firstClient = new(clientContext))
		using (DtlsEngine firstServer = new(serverContext))
		{
			new SessionPump(firstClient, firstServer).Handshake();
			// Only the server observes the fatal alert, so the client still offers the session.
			byte[] alert = firstClient.Core.ProtectRecord(ContentType.Alert, [2, (byte)TlsAlertDescription.InternalError]);
			await Assert.That(() => firstServer.Read(alert, new byte[64], out _, out _)).Throws<TlsException>();
		}

		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(client);
		new SessionPump(client, server).Handshake();

		// A fatal alert invalidates the server's cached session ID (RFC 5246, Section 7.2).
		await Assert.That(LastClientHello(offered).SessionId.Length).IsEqualTo(SessionCache.SessionIdLength);
		await Assert.That(client.IsResumed).IsFalse();
		await Assert.That(server.IsResumed).IsFalse();
	}

	/// <summary>
	/// How an abbreviated TLS or DTLS 1.2 handshake ends while the server awaits the client's Finished.
	/// </summary>
	public enum AbbreviatedHandshakeEnd
	{
		/// <summary>The server gives the handshake up, with user_canceled and close_notify: its engine's Shutdown, or its transport's canceled handshake.</summary>
		ServerGivesUp,

		/// <summary>The server's transport is disposed during the handshake.</summary>
		ServerDisposed,

		/// <summary>The inner transport under the server ends, as when the network goes away, and the server's transport is disposed after.</summary>
		ServerTransportEnds,

		/// <summary>The client gives the handshake up before it read the server's flight, whose close_notify the server reads during the handshake.</summary>
		ClientGivesUp,

		/// <summary>The handshake of DTLS times out, which sends no alert.</summary>
		TimesOut,

		/// <summary>The client's Finished does not verify, which the server refuses with decrypt_error.</summary>
		ServerSendsFatalAlert,

		/// <summary>The server's Finished does not verify, which the client refuses with decrypt_error, which the server reads.</summary>
		ServerReceivesFatalAlert
	}

	[Test]
	[Covers("5246-7.2-1")]
	[Covers("5246-7.2.2-1")]
	[Covers("5246-7.2.2-2")]
	[Arguments(TestProtocol.Tls12, AbbreviatedHandshakeEnd.ServerGivesUp)]
	[Arguments(TestProtocol.Dtls12, AbbreviatedHandshakeEnd.ServerGivesUp)]
	[Arguments(TestProtocol.Tls12, AbbreviatedHandshakeEnd.ClientGivesUp)]
	[Arguments(TestProtocol.Dtls12, AbbreviatedHandshakeEnd.ClientGivesUp)]
	[Arguments(TestProtocol.Dtls12, AbbreviatedHandshakeEnd.TimesOut)]
	[Arguments(TestProtocol.Tls12, AbbreviatedHandshakeEnd.ServerSendsFatalAlert)]
	[Arguments(TestProtocol.Dtls12, AbbreviatedHandshakeEnd.ServerSendsFatalAlert)]
	[Arguments(TestProtocol.Tls12, AbbreviatedHandshakeEnd.ServerReceivesFatalAlert)]
	[Arguments(TestProtocol.Dtls12, AbbreviatedHandshakeEnd.ServerReceivesFatalAlert)]
	public async Task SessionOfAnAbbreviatedHandshakeThatEnds_IsInvalidatedByAFatalAlertAlone(TestProtocol protocol, AbbreviatedHandshakeEnd end)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), WithoutTickets());
		ClientTicket session = KeepCopyOfTheSession(endpoints);
		ManualTimeProvider time = new();
		bool ended;
		// TLS has no handshake timeout.
		DtlsEngineOptions serverOptions = protocol.IsStream ? new() { TimeProvider = time } : new() { TimeProvider = time, HandshakeTimeout = TimeSpan.FromSeconds(10) };
		using (ProtocolPeers peers = endpoints.CreatePeers(null, serverOptions))
		{
			if (end is AbbreviatedHandshakeEnd.ServerSendsFatalAlert or AbbreviatedHandshakeEnd.ServerReceivesFatalAlert)
			{
				TlsEngineBase breaking = end is AbbreviatedHandshakeEnd.ServerSendsFatalAlert ? peers.Client : peers.Server;
				breaking.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.Finished ? Broken(body) : body;
			}

			List<byte[]> flight = RunToTheServersFlight(peers);
			_ = ProtocolTransports.Capture(() =>
			{
				switch (end)
				{
					case AbbreviatedHandshakeEnd.ServerGivesUp:
						_ = peers.Server.Shutdown();
						break;
					case AbbreviatedHandshakeEnd.ClientGivesUp:
						_ = peers.DeliverTo(peers.Server, [peers.Client.Shutdown()]);
						break;
					case AbbreviatedHandshakeEnd.TimesOut:
						time.Advance(TimeSpan.FromSeconds(10));
						((DtlsEngine)peers.Server).HandleTimeout();
						break;
					case AbbreviatedHandshakeEnd.ServerSendsFatalAlert:
						_ = peers.DeliverTo(peers.Server, peers.DeliverTo(peers.Client, flight));
						break;
					case AbbreviatedHandshakeEnd.ServerReceivesFatalAlert:
						_ = ProtocolTransports.Capture(() => peers.DeliverTo(peers.Client, flight));
						_ = peers.DeliverTo(peers.Server, peers.Drain(peers.Client));
						break;
					default:
						throw new UnreachableException();
				}
			});
			ended = peers.Server.Core.IsFaulted;
		}

		(ClientHello offered, bool resumed) = ResumeWith(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration, session);

		// A fatal alert sent or received invalidates the session ID (RFC 5246, Sections 7.2 and 7.2.2).
		// A handshake given up by either side with user_canceled and close_notify, or timed out, leaves the session to resume, as a connection not closed properly does (RFC 5246, Section 7.2.1).
		bool fatal = end is AbbreviatedHandshakeEnd.ServerSendsFatalAlert or AbbreviatedHandshakeEnd.ServerReceivesFatalAlert;
		await Assert.That(ended).IsTrue();
		await Assert.That(offered.SessionId).IsEquivalentTo(session.SessionId, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(resumed).IsEqualTo(!fatal);
	}

	[Test]
	[Covers("5246-7.2-1")]
	[Covers("5246-7.2.2-1")]
	[Covers("5246-7.2.2-2")]
	[MatrixDataSource]
	public async Task SessionOfAnAbbreviatedHandshakeOverATransport_IsInvalidatedByAFatalAlertAlone(
		[Matrix(TestProtocol.Tls12, TestProtocol.TlsPipe12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix(AbbreviatedHandshakeEnd.ServerGivesUp, AbbreviatedHandshakeEnd.ServerDisposed, AbbreviatedHandshakeEnd.ServerTransportEnds, AbbreviatedHandshakeEnd.ServerSendsFatalAlert, AbbreviatedHandshakeEnd.ServerReceivesFatalAlert)] AbbreviatedHandshakeEnd end,
		CancellationToken cancellationToken)
	{
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverContext = ProtocolPeers.CreateServerConfiguration(protocol, WithoutTickets());
		await using (ProtocolTransports first = new(protocol, clientContext, serverContext))
		{
			await first.HandshakeAsync(cancellationToken);
		}

		ClientTicket session = TakeCachedSession(clientContext, "localhost");
		AddCachedSession(clientContext, "localhost", Copy(session));
		Exception? ending;
		await using (ProtocolTransports transports = new(protocol, clientContext, serverContext))
		{
			bool fatal = end is AbbreviatedHandshakeEnd.ServerSendsFatalAlert or AbbreviatedHandshakeEnd.ServerReceivesFatalAlert;
			TaskCompletionSource answering = new(TaskCreationOptions.RunContinuationsAsynchronously);
			transports.Client.WithCore(core => core.OutgoingMessageFilter = (type, body) =>
			{
				if (type is HandshakeType.Finished && !fatal)
				{
					// The client's Finished never reaches the server, which still awaits it when the handshake or transport ends.
					if (end is AbbreviatedHandshakeEnd.ServerTransportEnds)
					{
						transports.Server.EndInnerTransport();
					}
					else
					{
						transports.Client.HangSends();
					}

					answering.TrySetResult();
				}

				return end is AbbreviatedHandshakeEnd.ServerSendsFatalAlert && type is HandshakeType.Finished ? Broken(body) : body;
			});
			if (end is AbbreviatedHandshakeEnd.ServerReceivesFatalAlert)
			{
				transports.Server.WithCore(static core => core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.Finished ? Broken(body) : body);
			}

			using CancellationTokenSource serverToken = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
			Task<Exception?> server = ProtocolTransports.CaptureAsync(transports.Server.HandshakeAsync(serverToken.Token));
			Task<Exception?> client = ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(cancellationToken));
			if (!fatal)
			{
				await answering.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			}

			switch (end)
			{
				case AbbreviatedHandshakeEnd.ServerGivesUp:
					await serverToken.CancelAsync();
					break;
				case AbbreviatedHandshakeEnd.ServerDisposed:
					await transports.Server.DisposeAsync();
					break;
			}

			ending = await server.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			// In ServerGivesUp and ServerDisposed the client's last flight hangs in its send, and only disposing the client ends its handshake; in the other cases it has ended already.
			await transports.Server.DisposeAsync();
			await transports.Client.DisposeAsync();
			_ = await client.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		}

		(ClientHello offered, bool resumed) = ResumeWith(protocol, clientContext, serverContext, session);

		// The transports, as the engines, invalidate the session only when a fatal alert ends the connection (RFC 5246, Sections 7.2 and 7.2.2).
		await Assert.That(ending).IsNotNull();
		await Assert.That(offered.SessionId).IsEquivalentTo(session.SessionId, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(resumed).IsEqualTo(end is not (AbbreviatedHandshakeEnd.ServerSendsFatalAlert or AbbreviatedHandshakeEnd.ServerReceivesFatalAlert));
	}

	[Test]
	public async Task SessionResumedBySessionId_KeepsTheClientCertificate()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.TicketsPerHandshake = 0;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls12));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		ResumeOnce(clientContext, serverContext);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		new SessionPump(client, server).Handshake();

		// Resumption restores the cached client certificate without validating it again.
		await Assert.That(server.IsResumed).IsTrue();
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
	}

	[Test]
	public async Task NegativeSessionCacheSize_IsRejected()
	{
		DtlsServerOptions options = ServerOptions();
		options.SessionCacheSize = -1;

		await Assert.That(() => DtlsConfiguration.CreateServer(options)).Throws<ArgumentOutOfRangeException>().WithParameterName(nameof(DtlsServerOptions.SessionCacheSize));
	}

	/// <summary>Server options for 1.2 that issue no tickets, so sessions resume by session ID.</summary>
	private DtlsServerOptions WithoutTickets()
	{
		DtlsServerOptions options = ServerOptions(DtlsProtocols.Dtls12);
		options.TicketsPerHandshake = 0;
		return options;
	}

	/// <summary>Runs one handshake and returns whether both sides resumed.</summary>
	private static bool ResumeOnce(DtlsConfiguration clientContext, DtlsConfiguration serverContext, ManualTimeProvider? time = null)
	{
		DtlsEngineOptions options = new() { TimeProvider = time ?? TimeProvider.System };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		new SessionPump(client, server) { Time = time }.Handshake();
		return client.IsResumed && server.IsResumed;
	}

	private static ClientHello LastClientHello(List<(HandshakeType Type, byte[] Body)> messages)
	{
		return LastClientHello(TestProtocol.Dtls, messages);
	}

	/// <summary>Parses the last ClientHello using the wire format for <paramref name="protocol" />.</summary>
	private static ClientHello LastClientHello(TestProtocol protocol, List<(HandshakeType Type, byte[] Body)> messages)
	{
		return ClientHello.Parse(messages.Last(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);
	}

	private static ClientTicket TakeCachedSession(TlsConfigurationBase clientContext, string serverName)
	{
		ContextSettings settings = clientContext.AcquireSettings();
		try
		{
			return settings.ClientTickets?.Take(serverName, DateTimeOffset.UtcNow) ?? throw new InvalidOperationException("No cached session.");
		}
		finally
		{
			settings.Release();
		}
	}

	private static void AddCachedSession(TlsConfigurationBase clientContext, string serverName, ClientTicket session)
	{
		ContextSettings settings = clientContext.AcquireSettings();
		try
		{
			(settings.ClientTickets ?? throw new InvalidOperationException("No ticket cache.")).Add(serverName, session, TimeProvider.System);
		}
		finally
		{
			settings.Release();
		}
	}

	private static void ReplaceCachedSession(TlsConfigurationBase clientContext, Func<ClientTicket, ClientTicket> replace)
	{
		AddCachedSession(clientContext, "localhost", replace(TakeCachedSession(clientContext, "localhost")));
	}

	/// <summary>
	/// Runs a full handshake and returns its session, leaving a copy in the client's cache, for <see cref="ResumeWith" /> to offer whatever becomes of the cached one.
	/// </summary>
	private static ClientTicket KeepCopyOfTheSession(ProtocolEndpoints endpoints)
	{
		endpoints.Connect().Dispose();
		ClientTicket session = TakeCachedSession(endpoints.ClientConfiguration, "localhost");
		AddCachedSession(endpoints.ClientConfiguration, "localhost", Copy(session));
		return session;
	}

	/// <summary>
	/// Returns the undelivered ServerHello flight after any cookie exchange, leaving the resuming server waiting for the client's Finished.
	/// </summary>
	private static List<byte[]> RunToTheServersFlight(ProtocolPeers peers)
	{
		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Start());
		while (!ConformanceHandshake.PlaintextMessages(peers.Protocol, answer).Any(static message => message.Type is HandshakeType.ServerHello))
		{
			answer = peers.DeliverTo(peers.Server, peers.DeliverTo(peers.Client, answer));
		}

		return answer;
	}

	/// <summary>
	/// Offers only a copy of <paramref name="session" /> and returns the ClientHello and the server's resumption decision.
	/// </summary>
	private static (ClientHello Offered, bool Resumed) ResumeWith(TestProtocol protocol, TlsConfigurationBase clientContext, TlsConfigurationBase serverContext, ClientTicket session)
	{
		RemoveCachedSessions(clientContext, "localhost");
		AddCachedSession(clientContext, "localhost", Copy(session));
		using ProtocolPeers peers = new(protocol.IsStream ? TestProtocol.Tls12 : TestProtocol.Dtls12, clientContext, serverContext);
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(peers.Client);
		peers.Handshake();
		return (LastClientHello(protocol, offered), peers.Server.IsResumed);
	}

	private static byte[] Broken(byte[] finished)
	{
		byte[] broken = [.. finished];
		broken[^1] ^= 1;
		return broken;
	}

	/// <summary>Takes every session that the client keeps for <paramref name="serverName" /> out of its cache, and clears their secrets.</summary>
	private static void RemoveCachedSessions(TlsConfigurationBase clientContext, string serverName)
	{
		ContextSettings settings = clientContext.AcquireSettings();
		try
		{
			while (settings.ClientTickets?.Take(serverName, DateTimeOffset.UtcNow) is { } session)
			{
				CryptographicOperations.ZeroMemory(session.Secret);
			}
		}
		finally
		{
			settings.Release();
		}
	}

	/// <summary>
	/// Copies the session with an independently owned secret and an optional replacement <paramref name="ticket" />.
	/// </summary>
	private static ClientTicket Copy(ClientTicket session, byte[]? ticket = null)
	{
		return new ClientTicket
		{
			Protocol = session.Protocol,
			Suite = session.Suite,
			Ticket = ticket ?? session.Ticket,
			SessionId = session.SessionId,
			Secret = [.. session.Secret],
			AgeAdd = session.AgeAdd,
			MaxFragmentLength = session.MaxFragmentLength,
			ReceivedAt = session.ReceivedAt,
			AuthenticatedAt = session.AuthenticatedAt,
			ExpiresAt = session.ExpiresAt,
			PeerChain = session.PeerChain,
			PeerCertificateType = session.PeerCertificateType,
			RoundTrip = session.RoundTrip
		};
	}
}
