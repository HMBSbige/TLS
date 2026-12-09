using CryptoBase.X509;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>
/// How the library takes in the application's clock: it reads and checks the frequency once, as an engine, a transport, a listener or a ClientHello assembler is created, and takes that frequency for every deadline and duration from then on.
/// What the clock throws, as what the application's ConnectionIdGenerator throws, is the application's, which the engine keeps as it is, whatever its type.
/// </summary>
public class ApplicationClockTests : DtlsTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls13, 0L)]
	[Arguments(TestProtocol.Tls13, -1L)]
	[Arguments(TestProtocol.Dtls13, 0L)]
	[Arguments(TestProtocol.Dtls13, -1L)]
	public async Task EngineWhoseClockHasNoPositiveFrequency_IsRefusedAsItIsCreated(TestProtocol protocol, long frequency)
	{
		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));

		ArgumentException? refusal = await Assert.That(() => CreateEngine(protocol, configuration, new FrequencyClock(frequency)).Dispose()).Throws<ArgumentException>();

		// TimeProvider.GetElapsedTime refuses such a frequency at every deadline and duration, so the engine refuses it at once.
		await Assert.That(refusal?.ParamName).IsEqualTo(nameof(DtlsEngineOptions.TimeProvider));
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task EngineWhoseClockThrowsAsItsFrequencyIsRead_ThrowsThatAsItIsCreated(TestProtocol protocol)
	{
		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		FailingClock time = new() { FailsFrequency = true };

		await Assert.That(() => CreateEngine(protocol, configuration, time).Dispose()).Throws<ClockFailure>();
	}

	[Test]
	public async Task ClientHelloAssemblerWhoseClockHasNoPositiveFrequency_IsRefusedAsItIsCreated()
	{
		ArgumentException? refusal = await Assert.That(() => new DtlsClientHelloAssembler(new FrequencyClock(0))).Throws<ArgumentException>();

		await Assert.That(refusal?.ParamName).IsEqualTo("timeProvider");
	}

	[Test]
	public async Task HandshakeAndItsTimers_ReadTheFrequencyOfTheClockNoMore_OnceTheEnginesWereCreated()
	{
		FailingClock time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls13, options);
		time.FailsFrequency = true;

		// Dropping the first flight exercises the retransmission timer before both ACK timers.
		Exception? failure = null;
		try
		{
			client.Handshake([], out _);
			SessionPump.Drain(client);
			time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
			client.HandleTimeout();
			new SessionPump(client, server).Handshake();
			SessionPump.Receive(server, [SessionPump.Write(client, "data"u8)]);
			if (server.Core.AckTimeout is { } ackTimeout)
			{
				time.Advance(ackTimeout);
				server.HandleTimeout();
			}
		}
		catch (Exception exception)
		{
			failure = exception;
		}
		finally
		{
			time.FailsFrequency = false;
		}

		await Assert.That(failure).IsNull();
		await Assert.That(client.IsHandshakeComplete && server.IsHandshakeComplete).IsTrue();
	}

	[Test]
	public async Task EnginesGivenOneClock_EachReadItsFrequencyOnce_AsTheyAreCreated()
	{
		CountingClock time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		int afterFirst = time.FrequencyReadings;
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls13, options);
		int afterSecond = time.FrequencyReadings;
		new SessionPump(client, server).Handshake();

		await Assert.That(afterFirst).IsEqualTo(1);
		await Assert.That(afterSecond).IsEqualTo(2);
		await Assert.That(time.FrequencyReadings).IsEqualTo(2);
	}

	[Test]
	public async Task TimerOfACacheThatTheClocksOfOneTimeProviderSchedule_StaysOneTimer()
	{
		CountingClock time = new();
		ApplicationClock first = ApplicationClock.Of(time, nameof(time));
		ApplicationClock second = ApplicationClock.Of(time, nameof(time));
		using ExpiryTimer<object> timer = new(new object(), new Lock(), static (_, _, _) => { });

		timer.Schedule(first, TimeSpan.FromHours(1));
		timer.Schedule(second, TimeSpan.FromHours(2));

		// Distinct clock wrappers over the same TimeProvider reuse one cache timer.
		await Assert.That(first).IsNotSameReferenceAs(second);
		await Assert.That(time.TimersCreated).IsEqualTo(1);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Transports_ReadTheFrequencyOfTheClockNoMore_OnceTheirEnginesWereCreated(TestProtocol protocol, CancellationToken cancellationToken)
	{
		FailingClock time = new();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken, new DtlsEngineOptions { TimeProvider = time });
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		time.FailsFrequency = true;

		Exception? failure = await ProtocolTransports.CaptureAsync(RoundTripAsync(transports, timeout.Token));
		time.FailsFrequency = false;

		await Assert.That(failure).IsNull();
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task InputHandledWhileTheClockThrowsAnExceptionOfAKindThatTheEngineThrows_FailsTheSessionWithThatExceptionAsItIs(TestProtocol protocol)
	{
		FailingClock time = new();
		CryptographicException failure = new("The clock failed.");
		time.Failure = () => failure;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false), new DtlsEngineOptions { TimeProvider = time });
		// The loop leaves undelivered what the server sends once its handshake completes: the tickets, whose time of receipt the client reads, and in DTLS the ACK of the client's Finished, whose round trip the client times.
		List<byte[]> input = peers.Start();
		TlsEngineBase receiver = peers.Server;
		while (!peers.Client.IsHandshakeComplete || !peers.Server.IsHandshakeComplete)
		{
			input = peers.DeliverTo(receiver, input);
			receiver = receiver == peers.Server ? peers.Client : peers.Server;
		}

		peers.Client.DequeueAlerts();
		time.Fails = true;

		Exception? thrown = ProtocolTransports.Capture(() => peers.DeliverTo(peers.Client, input));
		Exception? reading = ProtocolTransports.Capture(() => peers.Client.Read("data"u8, new byte[TlsEngineBase.MaxPlaintextRecordSize], out _, out _));
		time.Fails = false;

		// The clock's exception is of a type that the engine throws of its own as well, and the session fails with it as it is, with internal_error, as for any exception of the application's.
		await Assert.That(thrown).IsSameReferenceAs(failure);
		await Assert.That(peers.Client.Core.Failure).IsSameReferenceAs(failure);
		await Assert.That(reading).IsSameReferenceAs(failure);
		await Assert.That(DequeuedAlerts(peers.Client)).IsEqualTo("InternalError:False");
	}

	[Test]
	[Covers("9846-4.2.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWhoseClockThrowsAsItsHandshakeStarts_FailsWithThatExceptionAsItIs_AndSendsNoAlertAheadOfItsClientHello(TestProtocol protocol)
	{
		FailingClock time = new();
		ClockFailure failure = new();
		time.Failure = () => failure;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions(), new DtlsEngineOptions { TimeProvider = time });
		time.Fails = true;

		Exception? thrown = ProtocolTransports.Capture(() => peers.Client.Handshake([], out _));
		Exception? again = ProtocolTransports.Capture(() => peers.Client.Handshake([], out _));
		time.Fails = false;

		// A client's first record carries its ClientHello (RFC 9846, Section 4.2.2), and the clock threw before the client wrote one.
		// So the session fails with the clock's exception as it is, which every later call throws, and with no alert, as the server has not heard of the client.
		await Assert.That(thrown).IsSameReferenceAs(failure);
		await Assert.That(again).IsSameReferenceAs(failure);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(peers.Client.HasPendingOutput).IsFalse();
		await Assert.That(peers.Client.DequeueAlerts() ?? []).IsEmpty();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClockThatThrowsAnExceptionWhoseMessageThrows_FailsTheSessionWithThatExceptionAsItIs(TestProtocol protocol)
	{
		FailingClock time = new();
		UnreadableClockFailure failure = new();
		time.Failure = () => failure;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions(), new DtlsEngineOptions { TimeProvider = time });
		time.Fails = true;

		Exception? thrown = ProtocolTransports.Capture(() => peers.Client.Handshake([], out _));
		time.Fails = false;

		// The engine never reads the exception's message, and fails the session with the exception as it is.
		await Assert.That(thrown).IsSameReferenceAs(failure);
		await Assert.That(peers.Client.Core.Failure).IsSameReferenceAs(failure);
	}

	[Test]
	[Covers("9846-4.2.2-1")]
	public async Task ClientWhoseClockThrowsAsItsFirstFlightGoesOut_SendsNoAlertAheadOfItsClientHello()
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		// The first reading starts the handshake and the next fails before the ClientHello leaves the engine.
		time.FailAfter(1);

		await Assert.That(() => client.Handshake([], out _)).ThrowsExactly<ClockFailure>();
		time.Fails = false;

		await Assert.That(client.Core.IsFaulted).IsTrue();
		await Assert.That(client.HasPendingOutput).IsFalse();
	}

	[Test]
	[Covers("9846-4.2.2-1")]
	public async Task ClientWhoseClockThrowsBeforeItsClientHelloWasDrained_SendsNothing()
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		bool queued = client.HasPendingOutput;
		time.Fails = true;

		await Assert.That(client.HandleTimeout).ThrowsExactly<ClockFailure>();
		time.Fails = false;

		// A queued ClientHello has not reached the peer, so the failure discards it and suppresses the alert (RFC 9846, Section 4.2.2).
		await Assert.That(queued).IsTrue();
		await Assert.That(client.Core.IsFaulted).IsTrue();
		await Assert.That(client.HasPendingOutput).IsFalse();
		await Assert.That(client.DequeueAlerts() ?? []).IsEmpty();
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerWhoseClockThrowsAsItsHandshakeStartsOnTheClientHello_AnswersItWithInternalError(TestProtocol protocol)
	{
		FailingClock time = new();
		ClockFailure failure = new();
		time.Failure = () => failure;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false), new DtlsEngineOptions { TimeProvider = time });
		List<byte[]> hello = peers.Start();
		time.Fails = true;

		Exception? thrown = ProtocolTransports.Capture(() => peers.DeliverTo(peers.Server, hello));
		List<byte[]> answer = peers.Drain(peers.Server);
		time.Fails = false;

		// A server has sent nothing as its handshake starts, but it answers the ClientHello it took in with internal_error as its first record, rather than leave the client waiting.
		await Assert.That(thrown).IsSameReferenceAs(failure);
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(DequeuedAlerts(peers.Server)).IsEqualTo("InternalError:False");
		await Assert.That(answer).HasSingleItem();
	}

	[Test]
	[Covers("9846-6.1-6")]
	public async Task TimersHandledAfterTheCloseNotifyWhileTheClockThrowsATlsExceptionThatNamesAnAlert_FailTheSessionWithThatExceptionAsItIs()
	{
		FailingClock time = new();
		TlsException failure = new(TlsError.InternalError, TlsAlertDescription.InternalError, "The clock failed.");
		time.Failure = () => failure;
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls13, options);
		new SessionPump(client, server).Handshake();
		client.Shutdown(new byte[64], out _);
		SessionPump.Drain(client);
		time.Fails = true;

		Exception? first = ProtocolTransports.Capture(client.HandleTimeout);
		Exception? second = ProtocolTransports.Capture(client.HandleTimeout);
		time.Fails = false;

		// The engine retains the clock exception but cannot send internal_error after close_notify (RFC 9846, Section 6.1).
		await Assert.That(first).IsSameReferenceAs(failure);
		await Assert.That(second).IsSameReferenceAs(failure);
		await Assert.That(failure.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(SessionPump.Drain(client)).IsEmpty();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task PeersCloseNotify_ClosesATlsConnectionWithoutReadingTheClock(TestProtocol protocol)
	{
		FailingClock time = new();
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions(), new DtlsEngineOptions { TimeProvider = time });
		peers.Handshake();
		byte[] closeNotify = peers.Client.Shutdown();
		time.Fails = true;

		(TlsEngineStatus status, _) = peers.Receive(peers.Server, closeNotify);
		time.Fails = false;

		await Assert.That(status).IsEqualTo(TlsEngineStatus.Closed);
		await Assert.That(peers.Server.Core.IsFaulted).IsFalse();
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task GeneratorThatThrowsAnExceptionOfAKindThatTheEngineThrows_FailsTheSessionWithThatExceptionAsItIs()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		CryptographicException failure = new("The generator failed.");
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { SpareConnectionIdCount = 0 });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { ConnectionId = new byte[] { 0xA0, 0xA1, 0xA2, 0xA3 }, ConnectionIdGenerator = _ => throw failure });
		new SessionPump(client, server).Handshake();
		server.DequeueAlerts();
		client.Core.SendPostHandshakeMessage(HandshakeType.RequestConnectionId, [1]);

		Exception? thrown = ProtocolTransports.Capture(() => SessionPump.Receive(server, SessionPump.Drain(client)));

		await Assert.That(thrown).IsSameReferenceAs(failure);
		await Assert.That(server.Core.Failure).IsSameReferenceAs(failure);
		await Assert.That(DequeuedAlerts(server)).IsEqualTo("InternalError:False");
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task RequestWhoseClockThrowsAnExceptionOfAKindThatTheEngineThrows_FailsTheSessionWithThatExceptionAsItIs()
	{
		FailingClock time = new();
		CryptographicException failure = new("The clock failed.");
		time.Failure = () => failure;
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(Cert, DtlsProtocols.Dtls13), options);
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(Cert, required: false), options);
		new SessionPump(client, server).Handshake();
		server.DequeueAlerts();
		time.Fails = true;

		Exception? thrown = ProtocolTransports.Capture(server.RequestClientCertificate);
		Exception? writing = ProtocolTransports.Capture(() => server.Write("data"u8, new byte[256], out _));
		time.Fails = false;

		// When the clock fails after request validation, subsequent calls rethrow the original exception and the server queues internal_error.
		await Assert.That(thrown).IsSameReferenceAs(failure);
		await Assert.That(writing).IsSameReferenceAs(failure);
		await Assert.That(server.Core.Failure).IsSameReferenceAs(failure);
		await Assert.That(DequeuedAlerts(server)).IsEqualTo("InternalError:False");
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task ValidationWhoseClockThrowsAnExceptionOfAKindThatTheEngineThrows_FailsTheSessionWithThatExceptionAsItIs()
	{
		FailingClock time = new();
		CryptographicException failure = new("The clock failed.");
		time.Failure = () => failure;
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls13, options);
		Exception? thrown = null;
		Exception? again = null;

		Exception? handshake = ProtocolTransports.Capture(() => new SessionPump(client, server)
		{
			Validate = session =>
			{
				// The validation reads the clock for its deadline, which throws.
				time.Fails = true;
				thrown = ProtocolTransports.Capture(() => session.AcceptWithDefaultValidation());
				again = ProtocolTransports.Capture(() => session.AcceptWithDefaultValidation());
				time.Fails = false;
				return null;
			}
		}.Handshake());

		// A clock failure during pause resolution queues internal_error and propagates to subsequent calls.
		await Assert.That(thrown).IsSameReferenceAs(failure);
		await Assert.That(again).IsSameReferenceAs(failure);
		await Assert.That(handshake).IsSameReferenceAs(failure);
		await Assert.That(client.Core.Failure).IsSameReferenceAs(failure);
		await Assert.That(string.Join(",", (client.DequeueAlerts() ?? []).Where(static alert => !alert.IsReceived).Select(static alert => alert.Description))).IsEqualTo("InternalError");
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ValidationWhoseClockThrowsAsTheLibrarysOwnValidatorReadsIt_FailsTheSessionWithThatExceptionAsItIs(TestProtocol protocol)
	{
		CryptographicException failure = new("The clock failed.");
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = null;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(), new DtlsEngineOptions { TimeProvider = new ValidatorClockFailure(failure) });

		Exception? handshake = ProtocolTransports.Capture(peers.Handshake);
		Exception? again = ProtocolTransports.Capture(() => peers.Client.Handshake([], out _));
		TlsException? atServer = await Assert.That(() => peers.DeliverTo(peers.Server, peers.Drain(peers.Client))).Throws<TlsException>();

		// Even inside the default validator, an exception from the application clock retains its identity.
		await Assert.That(handshake).IsSameReferenceAs(failure);
		await Assert.That(again).IsSameReferenceAs(failure);
		await Assert.That(peers.Client.Core.Failure).IsSameReferenceAs(failure);
		await Assert.That(atServer is { Error: TlsError.AlertReceived, Alert: TlsAlertDescription.InternalError }).IsTrue();
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TransportValidationWhoseClockThrowsAsTheLibrarysOwnValidatorReadsIt_FailsTheHandshakeWithThatExceptionAsItIs(TestProtocol protocol, CancellationToken cancellationToken)
	{
		CryptographicException failure = new("The clock failed.");
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = null;
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions(), new DtlsEngineOptions { TimeProvider = new ValidatorClockFailure(failure) });

		(Exception? client, Exception? server) = await transports.TryHandshakeAsync(cancellationToken);

		// The transport's thread-pool validation must preserve the clock exception and report internal_error to the peer.
		await Assert.That(client).IsSameReferenceAs(failure);
		await Assert.That(server is TlsException { Error: TlsError.AlertReceived, Alert: TlsAlertDescription.InternalError }).IsTrue();
	}

	[Test]
	[Covers("9846-6.2-2")]
	public async Task ExceptionThatTheClockOfAnotherSessionThrew_IsTakenFromAValidatorAsAnyOtherOfItsKind()
	{
		CryptographicException failure = new("The clock, and then the validator, failed.");
		FailingClock time = new() { Failure = () => failure };
		using DtlsEngine first = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		time.Fails = true;
		Exception? clock = ProtocolTransports.Capture(() => first.Handshake([], out _));
		time.Fails = false;
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.CertificateValidator = new TestValidators.Delegating(_ => throw failure);
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls13);

		TlsException? handshake = await Assert.That(() => new SessionPump(client, server).Handshake()).Throws<TlsException>();

		// The first session fails with what its clock threw, as it is.
		// The second session's validator throws the same exception, which that session takes as any failure of its validator, with internal_error and a TlsException that holds it.
		await Assert.That(clock).IsSameReferenceAs(failure);
		await Assert.That(first.Core.Failure).IsSameReferenceAs(failure);
		await Assert.That(handshake is { Error: TlsError.InternalError, Alert: TlsAlertDescription.InternalError }).IsTrue();
		await Assert.That(handshake?.InnerException).IsSameReferenceAs(failure);
		await Assert.That(client.Core.Failure).IsSameReferenceAs(handshake);
	}

	[Test]
	public async Task SettersOfTheEngineThatTheClockCallsWithinACall_AreRefused_AndChangeNothing()
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		int mtu = client.DatagramMtu;
		Exception? mtuWithin = null;
		Exception? pathWithin = null;
		// The handshake reads the clock as it starts, and the clock's code calls the setters within that call.
		time.BeforeNextReading = () =>
		{
			mtuWithin = ProtocolTransports.Capture(() => client.DatagramMtu = 1000);
			pathWithin = ProtocolTransports.Capture(() => client.IsPreferredPath = false);
		};

		client.Handshake([], out _);

		// The engine takes one call at a time, so each setter is refused before it reads or changes anything, and the call that ran the clock goes on as it was.
		await Assert.That(mtuWithin).IsTypeOf<InvalidOperationException>();
		await Assert.That(pathWithin).IsTypeOf<InvalidOperationException>();
		await Assert.That(client.DatagramMtu).IsEqualTo(mtu);
		await Assert.That(client.IsPreferredPath).IsTrue();
		await Assert.That(client.Core.IsFaulted).IsFalse();
	}

	[Test]
	public async Task QueryWhoseClockCallsTheEngine_HasTheCallsThatChangeItRefused_AndTakesTheQueriesWithin()
	{
		FailingClock time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		// The handshake starts, so that the client has a timer to report.
		client.Handshake([], out _);
		SessionPump.Drain(client);
		TimeSpan? nested = null;
		Exception? timersWithin = null;
		Exception? disposeWithin = null;
		// The query reads the clock, whose code calls the engine within it.
		time.BeforeNextReading = () =>
		{
			nested = client.GetNextTimeout();
			timersWithin = ProtocolTransports.Capture(client.HandleTimeout);
			disposeWithin = ProtocolTransports.Capture(client.Dispose);
		};

		TimeSpan? timeout = client.GetNextTimeout();

		// The outer query permits nested reads but rejects mutations and disposal.
		await Assert.That(nested).IsNotNull();
		await Assert.That(timersWithin).IsTypeOf<InvalidOperationException>();
		await Assert.That(disposeWithin).IsTypeOf<InvalidOperationException>();
		await Assert.That(timeout).IsNotNull();
		await Assert.That(ProtocolTransports.Capture(() => client.GetNextTimeout())).IsNull();
	}

	[Test]
	public async Task ValidationContextWhoseClockDisposesTheEngine_HasTheDisposalRefused_AndTheHandshakeGoesOn()
	{
		FailingClock time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls13, options);
		Exception? disposeWithin = null;
		CertificateValidationContext? created = null;

		Exception? handshake = ProtocolTransports.Capture(() => new SessionPump(client, server)
		{
			Validate = session =>
			{
				// The context reads the clock for the deadline of the validation, and the clock's code disposes the engine.
				time.BeforeNextReading = () => disposeWithin = ProtocolTransports.Capture(session.Dispose);
				created = session.CreateCertificateValidationContext();
				_ = session.AcceptWithDefaultValidation();
				return null;
			}
		}.Handshake());

		// Rejecting reentrant disposal preserves the validation context.
		await Assert.That(disposeWithin).IsTypeOf<InvalidOperationException>();
		await Assert.That(created?.PresentedCertificates.Count).IsEqualTo(1);
		await Assert.That(handshake).IsNull();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
	}

	private static string DequeuedAlerts(TlsEngineBase engine)
	{
		return string.Join(",", (engine.DequeueAlerts() ?? []).Select(static alert => $"{alert.Description}:{alert.IsReceived}"));
	}

	private static async Task RoundTripAsync(ProtocolTransports transports, CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[16];
		await transports.Client.SendAsync("ping"u8.ToArray(), cancellationToken);
		int received = await transports.Server.ReceiveAsync(buffer, cancellationToken);
		await transports.Server.SendAsync(buffer.AsMemory(0, received).ToArray(), cancellationToken);
		_ = await transports.Client.ReceiveAsync(buffer, cancellationToken);
		await transports.Client.ShutdownAsync(cancellationToken);
	}

	private static TlsEngineBase CreateEngine(TestProtocol protocol, TlsConfigurationBase configuration, TimeProvider time)
	{
		return protocol.IsStream ? new TlsEngine((TlsConfiguration)configuration, new TlsEngineOptions { TimeProvider = time }) : new DtlsEngine((DtlsConfiguration)configuration, new DtlsEngineOptions { TimeProvider = time });
	}

	private sealed class CountingClock : TimeProvider
	{
		private int _frequencyReadings;
		private int _timersCreated;

		public int FrequencyReadings => Volatile.Read(ref _frequencyReadings);

		public int TimersCreated => Volatile.Read(ref _timersCreated);

		public override long TimestampFrequency
		{
			get
			{
				Interlocked.Increment(ref _frequencyReadings);
				return base.TimestampFrequency;
			}
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			Interlocked.Increment(ref _timersCreated);
			return base.CreateTimer(callback, state, dueTime, period);
		}
	}

	/// <summary>Reading Message on this exception throws.</summary>
	private sealed class UnreadableClockFailure : Exception
	{
		public override string Message => throw new InvalidOperationException("The message of the clock's exception cannot be read.");
	}

	[Test]
	[Arguments(1L, 1.5, 20_000_000L)]
	[Arguments(3L, 0.3, 3_333_334L)]
	[Arguments(19L, 1.0, 10_000_000L)]
	public async Task HandshakeTimeoutOnACoarseClock_EndsTheHandshakeAtTheFirstTickPastIt_ForACallerThatWaitsAsTheEngineSays(long frequency, double seconds, long elapsedTicks)
	{
		CoarseClock time = new(frequency);
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time, HandshakeTimeout = TimeSpan.FromSeconds(seconds) });
		client.Handshake([], out _);
		SessionPump.Drain(client);
		TlsException? timeout = null;
		for (int waits = 0; timeout is null && waits < 8; ++waits)
		{
			time.Elapsed += client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed.");
			try
			{
				client.HandleTimeout();
				SessionPump.Drain(client);
			}
			catch (TlsException exception)
			{
				timeout = exception;
			}
		}

		// 1.5 seconds pass at no tick of 1 Hz, and at 3 Hz a third of a second and at 19 Hz a second's ticks are no whole number of TimeSpan ticks, so the engine has the caller wait until the first tick at which the timeout has passed, and ends the handshake there, neither a tick before nor after.
		await Assert.That(timeout?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await Assert.That(time.Elapsed).IsEqualTo(TimeSpan.FromTicks(elapsedTicks));
	}

	[Test]
	public async Task ValidationDeadlineOnACoarseClock_IsThatOfTheHandshake()
	{
		CoarseClock time = new(1);
		DtlsEngineOptions options = new() { TimeProvider = time, HandshakeTimeout = TimeSpan.FromSeconds(1.5) };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls13, options);
		CertificateValidationContext? created = null;

		new SessionPump(client, server)
		{
			Validate = session =>
			{
				created = session.CreateCertificateValidationContext();
				_ = session.AcceptWithDefaultValidation();
				return null;
			}
		}.Handshake();

		// On a clock of a tick a second, the handshake of 1.5 seconds times out at the second tick, as no tick before has 1.5 seconds passed, and the validation may wait as long.
		await Assert.That(created?.Deadline).IsEqualTo(time.GetUtcNow() + TimeSpan.FromSeconds(2));
	}

	[Test]
	[Arguments(TimeSpan.TicksPerSecond, null)]
	[Arguments(1_000_000_000L, (long.MaxValue / 2 + 99) / 100)]
	public async Task LongestHandshakeTimeout_GivesTheValidationTheLatestDeadlineOfTheClock(long frequency, long? ticksAway)
	{
		CoarseClock time = new(frequency);
		DtlsEngineOptions options = new() { TimeProvider = time, HandshakeTimeout = TimeSpan.MaxValue };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		using DtlsEngine server = ServerEngine(DtlsProtocols.Dtls13, options);
		CertificateValidationContext? created = null;

		new SessionPump(client, server)
		{
			Validate = session =>
			{
				created = session.CreateCertificateValidationContext();
				_ = session.AcceptWithDefaultValidation();
				return null;
			}
		}.Handshake();

		// The engine keeps its deadlines within 2^62 ticks of the clock: past what DateTimeOffset holds at Windows' 10 MHz, but about 146 years ahead at the 1 GHz of Linux and macOS, where the handshake, and so its validation, ends.
		await Assert.That(created?.Deadline).IsEqualTo(ticksAway is { } ticks ? time.GetUtcNow() + TimeSpan.FromTicks(ticks) : DateTimeOffset.MaxValue);
	}

	/// <summary>A clock of <paramref name="frequency" /> ticks a second, which counts the whole ticks of the time that the test lets pass.</summary>
	private sealed class CoarseClock(long frequency) : TimeProvider
	{
		private readonly DateTimeOffset _start = DateTimeOffset.UtcNow;

		public TimeSpan Elapsed { get; set; }

		public override long TimestampFrequency => frequency;

		public override long GetTimestamp()
		{
			return Elapsed.Ticks * frequency / TimeSpan.TicksPerSecond;
		}

		public override DateTimeOffset GetUtcNow()
		{
			return _start + Elapsed;
		}
	}

	/// <summary>Supplies a configurable timestamp frequency.</summary>
	private sealed class FrequencyClock(long frequency) : TimeProvider
	{
		public override long TimestampFrequency => frequency;
	}

	/// <summary>
	/// Throws on UTC reads from the CryptoBase.X509 validator while allowing handshake and deadline reads.
	/// </summary>
	private sealed class ValidatorClockFailure(Exception failure) : TimeProvider
	{
		public override DateTimeOffset GetUtcNow()
		{
			return Environment.StackTrace.Contains("at CryptoBase.X509.", StringComparison.Ordinal) ? throw failure : base.GetUtcNow();
		}
	}
}
