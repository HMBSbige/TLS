using Microsoft.Extensions.Logging;
using System.Security.Cryptography;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// Servers sharing a <see cref="TlsResumptionKeyRing" /> resume each other's tickets, also after a restart, within the issuing scope and the times of the sealing key (RFC 5077, Section 5.5, and RFC 9325, Section 3.4).
/// </summary>
public class SharedResumptionKeyTests : DtlsTestBase
{
	private static readonly byte[] Scope = "tests-v1"u8.ToArray();

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task TicketOfOneServer_ResumesOnAnotherThatSharesItsKeys(DtlsProtocols protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = new([KeyFrom(time, TimeSpan.Zero)], time);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		DtlsServerOptions firstOptions = Sharing(ring);
		byte[] scope = Scope.ToArray();
		firstOptions.ResumptionScope = scope;
		using (DtlsConfiguration first = DtlsConfiguration.CreateServer(firstOptions))
		{
			// The configuration must have taken its own copy before the caller reuses the buffer.
			scope.AsSpan().Clear();
			Handshake(clientContext, first, options);
		}

		// The first server is gone, as after a restart or on another machine; one with the same keys and scope resumes its ticket.
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = ServerEngine(Sharing(ring), options);
		new SessionPump(client, server).Handshake();

		await Assert.That(client.IsResumed).IsTrue();
		await Assert.That(server.IsResumed).IsTrue();
		await Assert.That(client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task TicketOfAnotherScope_DoesNotResume(DtlsProtocols protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = new([KeyFrom(time, TimeSpan.Zero)], time);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration first = DtlsConfiguration.CreateServer(Sharing(ring));
		DtlsServerOptions otherOptions = Sharing(ring);
		otherOptions.ResumptionScope = "tests-v2"u8.ToArray();
		using DtlsConfiguration other = DtlsConfiguration.CreateServer(otherOptions);
		Handshake(clientContext, first, options);

		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(other, options);
		new SessionPump(client, server).Handshake();

		// The scope is authenticated with the ticket, so shared keys alone cannot resume it under another scope.
		await Assert.That(client.IsResumed).IsFalse();
		await Assert.That(server.IsResumed).IsFalse();
	}

	[Test]
	[MatrixDataSource]
	public async Task TicketWithoutTheClientCredentialThatTheServerRequires_DoesNotResume([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool withRawPublicKey)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using TlsResumptionKeyRing ring = new([KeyFrom(time, TimeSpan.Zero)], time);
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(Cert, protocol);
		clientOptions.ClientRawPublicKeys = [TestCredentials.Key(key)];
		using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		DtlsServerOptions issuingOptions = Sharing(ring);
		if (withRawPublicKey)
		{
			issuingOptions.ClientCertificateRequired = true;
			issuingOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
			issuingOptions.RawPublicKeyValidationCallback = static (_, _) => true;
		}

		using TlsConfigurationBase issuing = ProtocolPeers.CreateServerConfiguration(protocol, issuingOptions);
		DtlsServerOptions requiringOptions = Sharing(ring);
		requiringOptions.ClientCertificateRequired = true;
		requiringOptions.CertificateValidator = Trusting(Cert);
		using TlsConfigurationBase requiring = ProtocolPeers.CreateServerConfiguration(protocol, requiringOptions);
		Handshake(protocol, client, issuing, options);

		using ProtocolPeers peers = new(protocol, client, requiring, options);
		peers.Handshake();

		// The scope should have changed with client authentication, and names both servers here all the same.
		// A resumption asks for no certificate, so a server that requires one still takes only a session whose client gave one of a type that it takes.
		await Assert.That(peers.Server.IsResumed).IsFalse();
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
	}

	[Test]
	[Covers("9325-3.4-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task NextKey_SealsFromItsEncryptFrom_WhileTheEarlierStillOpens(DtlsProtocols protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		DateTimeOffset start = time.GetUtcNow();
		TlsResumptionKey current = TlsResumptionKey.Generate(start - TimeSpan.FromHours(1), start + TimeSpan.FromHours(1), start + TimeSpan.FromHours(4));
		TlsResumptionKey next = TlsResumptionKey.Generate(start + TimeSpan.FromHours(1), start + TimeSpan.FromHours(2), start + TimeSpan.FromHours(5));
		using TlsResumptionKeyRing ring = new([current, next], time);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Sharing(ring));
		List<(HandshakeType Type, byte[] Body)> firstIssued;
		using (DtlsEngine firstClient = new(clientContext, options))
		using (DtlsEngine firstServer = new(serverContext, options))
		{
			firstIssued = HandshakeEdits.RecordMessages(firstServer);
			new SessionPump(firstClient, firstServer).Handshake();
		}

		// RFC 9325, Section 3.4: the keys change regularly.
		// The next key, which the ring holds ahead of time, seals once its EncryptFrom passes, while the earlier one still opens what it sealed.
		time.Advance(TimeSpan.FromMinutes(61));
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		List<(HandshakeType Type, byte[] Body)> issued = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server).Handshake();

		await Assert.That(KeyNames(firstIssued, protocol).Single()).IsEqualTo(Convert.ToHexString(current.Name.Span));
		await Assert.That(client.IsResumed).IsTrue();
		await Assert.That(KeyNames(issued, protocol).Single()).IsEqualTo(Convert.ToHexString(next.Name.Span));
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task RingWithoutASealingKey_IssuesNoTickets_AndWarnsOnce(DtlsProtocols protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using CapturingLoggerProvider logs = new();
		using ILoggerFactory loggerFactory = logs.CreateFactory();
		using TlsResumptionKeyRing ring = new([KeyFrom(time, TimeSpan.FromHours(1))], time);
		DtlsServerOptions serverOptions = Sharing(ring);
		serverOptions.LoggerFactory = loggerFactory;
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		List<(HandshakeType Type, byte[] Body)> first = Handshake(clientContext, serverContext, options);
		List<(HandshakeType Type, byte[] Body)> second = Handshake(clientContext, serverContext, options);
		int warnings = logs.WithId(13).Count;

		// The only key seals from an hour from now: until then the server seals with no key the others might lack.
		// DTLS 1.2 sends the empty ticket it promised in the ServerHello (RFC 5077, Section 3.3), and DTLS 1.3 no NewSessionTicket; the warning comes once, not with every handshake.
		await Assert.That(KeyNames(first, protocol)).IsEmpty();
		await Assert.That(KeyNames(second, protocol)).IsEmpty();
		await Assert.That(first.Count(static message => message.Type is HandshakeType.NewSessionTicket)).IsEqualTo(protocol is DtlsProtocols.Dtls12 ? 1 : 0);
		await Assert.That(warnings).IsEqualTo(1);
		await Assert.That(logs.WithId(13)[0].Level).IsEqualTo(LogLevel.Warning);

		time.Advance(TimeSpan.FromHours(1));
		List<(HandshakeType Type, byte[] Body)> later = Handshake(clientContext, serverContext, options);

		await Assert.That(KeyNames(later, protocol)).IsNotEmpty();
	}

	[Test]
	[Covers("9325-3.4-4")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task KeyPastItsDecryptUntil_IsDestroyedWithoutAHandshake(DtlsProtocols protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions serverSessionOptions = new() { TimeProvider = time };
		DateTimeOffset start = time.GetUtcNow();
		using TlsResumptionKeyRing ring = new([TlsResumptionKey.Generate(start, start + TimeSpan.FromHours(1), start + TimeSpan.FromHours(3))], time);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Sharing(ring));
		Handshake(clientContext, serverContext, serverSessionOptions, clientClock: false);
		int held = ring.Count;

		// RFC 9325, Section 3.4: "Old ticket-encryption keys MUST be destroyed at the end of the validity period", here by the ring's timer, with no handshake to look for them.
		// Only the server's clock moves, so the client still offers the ticket, which no longer opens.
		time.Advance(TimeSpan.FromHours(3));
		int afterExpiry = ring.Count;
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext, serverSessionOptions);
		new SessionPump(client, server).Handshake();

		await Assert.That(held).IsEqualTo(1);
		await Assert.That(afterExpiry).IsEqualTo(0);
		await Assert.That(server.IsResumed).IsFalse();
	}

	[Test]
	[Covers("9325-3.4-4")]
	public async Task KeyPastItsDecryptUntil_WhoseTimerMeetsAClockThatThrows_IsDestroyedOnceTheClockReadsAgain()
	{
		FailingClock time = new();
		DateTimeOffset start = time.GetUtcNow();
		using TlsResumptionKeyRing ring = new([TlsResumptionKey.Generate(start, start + TimeSpan.FromHours(1), start + TimeSpan.FromHours(2))], time);
		time.Fails = true;

		// What the clock throws stays in the timer's callback, where it would end the process; the ring keeps the key and looks again a second later, when it destroys it (RFC 9325, Section 3.4).
		// The timers of the clock fire on the thread that moves it, as those of a clock that the system's timers drive fire on a thread of their own.
		await Assert.That(() => time.Advance(TimeSpan.FromHours(2))).ThrowsNothing();
		await Assert.That(ring.Count).IsEqualTo(1);
		time.Fails = false;
		time.Advance(TimeSpan.FromSeconds(1));
		await Assert.That(ring.Count).IsEqualTo(0);
	}

	[Test]
	public async Task ClockThatWaitsForAThreadThatUsesTheRing_AsAnUpdateReadsIt_HoldsThatThreadNotUp()
	{
		FailingClock time = new();
		DateTimeOffset start = time.GetUtcNow();
		using TlsResumptionKeyRing ring = new(time);
		// The clock hands its reading to a thread of its own, which reads how many keys the ring holds, and waits for it.
		Task<bool> countedInTime = time.WaitAtTheNextReadingFor(() => _ = ring.Count);
		ring.Update([TlsResumptionKey.Generate(start, start + TimeSpan.FromHours(1), start + TimeSpan.FromHours(2))]);

		// The update reads the application's clock before taking the ring's lock, which every handshake takes, so a clock that waits for another thread using the ring cannot deadlock with it.
		await Assert.That(await countedInTime.WaitAsync(TimeSpan.FromSeconds(10))).IsTrue();
		await Assert.That(ring.Count).IsEqualTo(1);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task ClockThatWaitsForAThreadThatUsesTheRing_AsAServerSealsOrOpensATicket_HoldsThatThreadNotUp(DtlsProtocols protocol, bool opening)
	{
		// The ring has a clock of its own, which nothing but the ring reads, and the engines another, which starts at the same time.
		FailingClock time = new();
		DtlsEngineOptions options = new() { TimeProvider = new ManualTimeProvider() };
		DateTimeOffset start = time.GetUtcNow();
		using TlsResumptionKeyRing ring = new([TlsResumptionKey.Generate(start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2))], time);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Sharing(ring));
		if (opening)
		{
			// The client gets a ticket, which the server opens as the client resumes: the first reading of the ring's clock in that handshake.
			Handshake(clientContext, serverContext, options);
		}

		Task<bool> countedInTime = time.WaitAtTheNextReadingFor(() => _ = ring.Count);
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		new SessionPump(client, server).Handshake();

		// The server reads the ring's clock before taking the keys' lock, which every handshake takes to seal and open, so a clock that waits for another thread using the ring cannot deadlock with it.
		await Assert.That(await countedInTime.WaitAsync(TimeSpan.FromSeconds(10))).IsTrue();
		await Assert.That(server.IsResumed).IsEqualTo(opening);
	}

	[Test]
	public async Task ClockThatWaitsForAThreadThatUsesTheRing_AsItsTimerDestroysAKey_HoldsThatThreadNotUp()
	{
		FailingClock time = new();
		DateTimeOffset start = time.GetUtcNow();
		using TlsResumptionKeyRing ring = new([TlsResumptionKey.Generate(start, start + TimeSpan.FromHours(1), start + TimeSpan.FromHours(2))], time);
		Task<bool> countedInTime = time.WaitAtTheNextReadingFor(() => _ = ring.Count);
		// The timers of the clock fire on the thread that moves it.
		time.Advance(TimeSpan.FromHours(2));

		// The timer reads the clock before the lock of the ring, which it takes to destroy the key by what the clock read (RFC 9325, Section 3.4).
		await Assert.That(await countedInTime.WaitAsync(TimeSpan.FromSeconds(10))).IsTrue();
		await Assert.That(ring.Count).IsEqualTo(0);
	}

	[Test]
	public async Task DisposedRing_WhoseTimerFailsToStop_DestroysItsKeys_AndThenThrowsWhatTheClockThrew()
	{
		// The ring sets its timer for the DecryptUntil of its key.
		FailingClock time = new();
		DateTimeOffset start = time.GetUtcNow();
		TlsResumptionKeyRing ring = new([TlsResumptionKey.Generate(start, start + TimeSpan.FromHours(1), start + TimeSpan.FromHours(2))], time);
		time.FailsToStopTimers = true;

		// The keys are destroyed before what the clock threw reaches the caller, as the ring reads as disposed from the first call and a second does nothing.
		await Assert.That(ring.Dispose).Throws<ClockFailure>();
		await Assert.That(ring.Count).IsEqualTo(0);
		await Assert.That(() => ring.Dispose()).ThrowsNothing();
		await Assert.That(() => ring.Update([])).Throws<ObjectDisposedException>();
	}

	[Test]
	[Covers("9325-3.4-4")]
	[Arguments(DtlsProtocols.Dtls12, "creates")]
	[Arguments(DtlsProtocols.Dtls12, "sets")]
	[Arguments(DtlsProtocols.Dtls13, "creates")]
	[Arguments(DtlsProtocols.Dtls13, "sets")]
	public async Task UpdateWhoseClockFailsAsItSetsTheTimer_LeavesTheRingAsItWas_AndTakesEffectOnceTheClockWorks(DtlsProtocols protocol, string timer)
	{
		// A ring without keys creates its timer for the first key that an update gives it; one with keys sets its timer for the key that expires first.
		FailingClock time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		DateTimeOffset start = time.GetUtcNow();
		TlsResumptionKey held = TlsResumptionKey.Generate(start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2));
		TlsResumptionKey given = timer is "creates" ? held : TlsResumptionKey.Generate(start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2));
		using TlsResumptionKeyRing ring = timer is "creates" ? new(time) : new([held], time);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Sharing(ring));
		Handshake(clientContext, serverContext, options);
		int countBefore = ring.Count;
		Fail(true);
		await Assert.That(() => ring.Update([given])).Throws<ClockFailure>();
		Fail(false);
		int countAfter = ring.Count;
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		List<(HandshakeType Type, byte[] Body)> issued = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server).Handshake();
		ring.Update([given]);
		List<(HandshakeType Type, byte[] Body)> issuedOnceItWorks = Handshake(clientContext, serverContext, options);
		time.Advance(TimeSpan.FromDays(2));

		// A timer setup failure must leave the existing keys usable and reject any replacement whose destruction cannot be scheduled (RFC 9325, Section 3.4).
		// Once the clock works, the update takes effect, and the timer destroys the key in time.
		await Assert.That(countAfter).IsEqualTo(countBefore);
		await Assert.That(server.IsResumed).IsEqualTo(timer is "sets");
		string[] expected = timer is "sets" ? [Convert.ToHexString(held.Name.Span)] : [];
		await Assert.That(KeyNames(issued, protocol)).IsSequenceEqualTo(expected);
		await Assert.That(KeyNames(issuedOnceItWorks, protocol).Single()).IsEqualTo(Convert.ToHexString(given.Name.Span));
		await Assert.That(ring.Count).IsEqualTo(0);

		void Fail(bool fails)
		{
			if (timer is "creates")
			{
				time.FailsToCreateTimers = fails;
			}
			else
			{
				time.FailsToSetTimers = fails;
			}
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task KeyLeftOutOfAnUpdate_NoLongerOpens(DtlsProtocols protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		TlsResumptionKey replaced = KeyFrom(time, TimeSpan.Zero);
		TlsResumptionKey replacement = KeyFrom(time, TimeSpan.Zero);
		using TlsResumptionKeyRing ring = new([replaced], time);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Sharing(ring));
		Handshake(clientContext, serverContext, options);

		// An application that withdraws a key, as after a leak, leaves it out of the next update: the ring destroys it at once.
		ring.Update([replacement]);
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		List<(HandshakeType Type, byte[] Body)> issued = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server).Handshake();

		await Assert.That(server.IsResumed).IsFalse();
		await Assert.That(ring.Count).IsEqualTo(1);
		await Assert.That(KeyNames(issued, protocol).Single()).IsEqualTo(Convert.ToHexString(replacement.Name.Span));
	}

	[Test]
	[Covers("9325-3.4-4")]
	public async Task ClockSetBack_DoesNotReviveAnExpiredKey()
	{
		ManualTimeProvider time = new();
		DateTimeOffset start = time.GetUtcNow();
		TlsResumptionKey key = TlsResumptionKey.Generate(start, start + TimeSpan.FromHours(1), start + TimeSpan.FromHours(2));
		using TlsResumptionKeyRing ring = new([key], time);
		time.Advance(TimeSpan.FromHours(2));
		time.Advance(-TimeSpan.FromHours(1));
		ring.Update([key]);

		// The clock went back to within the key's times, but the ring keeps the latest time it saw, so the expired key stays destroyed.
		await Assert.That(time.GetUtcNow()).IsLessThan(key.DecryptUntil);
		await Assert.That(ring.Count).IsEqualTo(0);
	}

	[Test]
	[Covers("9325-3.4-5")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task Ticket_ExpiresWithTheKeyThatSealedIt(DtlsProtocols protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		DateTimeOffset start = time.GetUtcNow();
		using TlsResumptionKeyRing ring = new([TlsResumptionKey.Generate(start, start + TimeSpan.FromMinutes(10), start + TimeSpan.FromMinutes(30))], time);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Sharing(ring));
		List<(HandshakeType Type, byte[] Body)> issued = Handshake(clientContext, serverContext, options);

		// The key's remaining 30-minute decryption lifetime caps the configured two-hour ticket lifetime.
		uint[] lifetimes = [.. Tickets(issued, protocol).Select(static ticket => ticket.LifetimeSeconds)];
		await Assert.That(lifetimes).IsNotEmpty();
		await Assert.That(lifetimes).All(static lifetime => lifetime is > 0 and <= 30 * 60);
	}

	[Test]
	[Covers("9325-3.4-6")]
	public async Task ResumptionOnAServerWithALongerLifetime_KeepsTheEndThatTheFirstServerSet()
	{
		ManualTimeProvider serverTime = new();
		DtlsEngineOptions serverSessionOptions = new() { TimeProvider = serverTime };
		using TlsResumptionKeyRing ring = new([KeyFrom(serverTime, TimeSpan.Zero)], serverTime);
		DtlsServerOptions shortOptions = Sharing(ring);
		shortOptions.TicketLifetime = TimeSpan.FromMinutes(1);
		DtlsServerOptions longOptions = Sharing(ring);
		longOptions.TicketLifetime = TimeSpan.FromHours(1);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration shortServer = DtlsConfiguration.CreateServer(shortOptions);
		using DtlsConfiguration longServer = DtlsConfiguration.CreateServer(longOptions);
		Handshake(clientContext, shortServer, serverSessionOptions, clientClock: false);

		// RFC 9325, Section 3.4: a DTLS 1.2 chain of resumptions, which keeps its master secret, ends two lifetimes of the server that authenticated the client after its handshake, here two minutes.
		// The server with an hour of lifetime resumes the session but extends nothing: its ticket lives the ninety seconds left.
		serverTime.Advance(TimeSpan.FromSeconds(30));
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(longServer, serverSessionOptions);
		List<(HandshakeType Type, byte[] Body)> issued = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server).Handshake();
		uint[] lifetimes = [.. Tickets(issued, DtlsProtocols.Dtls12).Select(static ticket => ticket.LifetimeSeconds)];

		await Assert.That(server.IsResumed).IsTrue();
		await Assert.That(lifetimes).HasSingleItem();
		await Assert.That(lifetimes[0]).IsLessThanOrEqualTo(90u);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task SelectedContextWithoutResumption_IssuesNoTicketsOrSessionIds(DtlsProtocols protocol)
	{
		DtlsServerOptions selectedOptions = ServerOptions();
		selectedOptions.AllowResumption = false;
		using DtlsConfiguration selected = DtlsConfiguration.CreateServer(selectedOptions);
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine(new DtlsServerOptions());
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server) { SelectedConfiguration = selected }.Handshake();

		// The routing context holds the keys and the cache, but the context for the server name resumes nothing: no ticket, promised or sent, and in DTLS 1.2 no session ID either.
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.NewSessionTicket);
		if (protocol is DtlsProtocols.Dtls12)
		{
			ServerHello hello = ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello));
			await Assert.That(hello.SessionId).IsEmpty();
			await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)).IsNull();
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task SelectedContextWithoutResumption_DoesNotResumeATicketOfItsName(DtlsProtocols protocol)
	{
		using DtlsConfiguration resuming = ServerContext();
		DtlsServerOptions refusingOptions = ServerOptions();
		refusingOptions.AllowResumption = false;
		using DtlsConfiguration refusing = DtlsConfiguration.CreateServer(refusingOptions);
		using DtlsConfiguration routingContext = DtlsConfiguration.CreateServer(new DtlsServerOptions());
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using (DtlsEngine firstClient = new(clientContext))
		using (DtlsEngine firstServer = new(routingContext))
		{
			new SessionPump(firstClient, firstServer) { SelectedConfiguration = resuming }.Handshake();
		}

		// The ticket opens with the routing context's key, but the context now selected for the name resumes nothing, so the handshake is full.
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(routingContext);
		new SessionPump(client, server) { SelectedConfiguration = refusing }.Handshake();

		await Assert.That(client.IsResumed).IsFalse();
		await Assert.That(server.IsResumed).IsFalse();
	}

	[Test]
	[Covers("9325-3.4-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Ticket_IsSealedWithAes256GcmUnderAKeyDerivedFromTheSharedMaterial(TestProtocol protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		byte[] name = RandomNumberGenerator.GetBytes(TlsResumptionKey.NameLength);
		byte[] material = RandomNumberGenerator.GetBytes(TlsResumptionKey.KeyLength);
		DateTimeOffset start = time.GetUtcNow();
		using TlsResumptionKeyRing ring = new([new TlsResumptionKey(name, material, start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2))], time);
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), Sharing(ring));
		byte[] ticket = Tickets(Handshake(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration, options), protocol.Versions)[0].Ticket;

		// RFC 9325, Section 3.4: "A strong cipher MUST be used when encrypting the ticket".
		// A ticket of known key material opens outside the library with AES-256-GCM under the HKDF-SHA256 ticket key: the marker and key name, then the nonce, the state and the tag, with the marker, key name and scope authenticated.
		byte[] key = HKDF.Expand(HashAlgorithmName.SHA256, HKDF.Extract(HashAlgorithmName.SHA256, material, []), 32, "dtls resumption ticket"u8.ToArray());
		byte[] associatedData = [.. ticket.AsSpan(0, 18), (byte)Scope.Length, .. Scope, 0];
		byte[] state = new byte[ticket.Length - 18 - 12 - 16];
		using AesGcm gcm = new(key, 16);
		gcm.Decrypt(ticket.AsSpan(18, 12), ticket.AsSpan(30, state.Length), ticket.AsSpan(30 + state.Length), state, associatedData);

		await Assert.That(ticket.AsMemory(2, 16)).IsSequenceEqualTo(name);
		// The first byte identifies the ticket state format.
		await Assert.That(state[0]).IsEqualTo((byte)8);
	}

	[Test]
	[Covers("5077-4-C1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task KeyNames_AreRandom_AndTheTicketsCarryThem(TestProtocol protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		TlsResumptionKey generated = KeyFrom(time, TimeSpan.Zero);
		TlsResumptionKey other = KeyFrom(time, TimeSpan.Zero);
		using TlsResumptionKeyRing ring = new([generated], time);
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase shared = ProtocolPeers.CreateServerConfiguration(protocol, Sharing(ring));
		using TlsConfigurationBase ownFirst = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		using TlsConfigurationBase ownSecond = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		string sharedName = KeyNames(Handshake(protocol, clientContext, shared, options), protocol.Versions).Single();
		string firstOwnName = KeyNames(Handshake(protocol, clientContext, ownFirst, options), protocol.Versions).Single();
		string secondOwnName = KeyNames(Handshake(protocol, clientContext, ownSecond, options), protocol.Versions).Single();

		// RFC 5077, Section 4: "The key_name should be randomly generated to avoid collisions between servers", both for generated keys and for the keys that contexts make for themselves.
		await Assert.That(generated.Name.Length).IsEqualTo(16);
		await Assert.That(generated.Name.Span.SequenceEqual(other.Name.Span)).IsFalse();
		await Assert.That(sharedName).IsEqualTo(Convert.ToHexString(generated.Name.Span));
		await Assert.That(firstOwnName).IsNotEqualTo(secondOwnName);
	}

	[Test]
	[Covers("9325-3.4-3")]
	public async Task Key_SealsAtMostAWeek_AndOpensAtMostAWeekLonger()
	{
		DateTimeOffset start = DateTimeOffset.UtcNow;
		byte[] name = new byte[TlsResumptionKey.NameLength];
		byte[] material = new byte[TlsResumptionKey.KeyLength];

		// RFC 9325, Section 3.4: "Ticket-encryption keys MUST be changed regularly, e.g., once every week".
		await Assert.That(() => new TlsResumptionKey(name, material, start, start + TimeSpan.FromDays(7) + TimeSpan.FromSeconds(1), start + TimeSpan.FromDays(8))).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => new TlsResumptionKey(name, material, start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(8) + TimeSpan.FromSeconds(1))).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => new TlsResumptionKey(name, material, start, start, start + TimeSpan.FromDays(1))).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => new TlsResumptionKey(name, material, start, start + TimeSpan.FromDays(1), start)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => new TlsResumptionKey(name.AsSpan(1), material, start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2))).Throws<ArgumentException>();
		await Assert.That(() => new TlsResumptionKey(name, material.AsSpan(1), start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2))).Throws<ArgumentException>();
		await Assert.That(new TlsResumptionKey(name, material, start, start + TimeSpan.FromDays(7), start + TimeSpan.FromDays(14)).DecryptUntil).IsEqualTo(start + TimeSpan.FromDays(14));
	}

	[Test]
	public async Task Update_ThatGivesAHeldNameOtherMaterialOrLongerTimes_ChangesNothing()
	{
		ManualTimeProvider time = new();
		DateTimeOffset start = time.GetUtcNow();
		TlsResumptionKey held = TlsResumptionKey.Generate(start, start + TimeSpan.FromHours(1), start + TimeSpan.FromHours(2));
		TlsResumptionKey added = KeyFrom(time, TimeSpan.Zero);
		using TlsResumptionKeyRing ring = new([held], time);
		TlsResumptionKey otherMaterial = new(held.Name.Span, RandomNumberGenerator.GetBytes(TlsResumptionKey.KeyLength), held.EncryptFrom, held.EncryptUntil, held.DecryptUntil);
		TlsResumptionKey longer = new(held.Name.Span, held.Key.Span, held.EncryptFrom, held.EncryptUntil + TimeSpan.FromHours(1), held.DecryptUntil + TimeSpan.FromHours(1));
		TlsResumptionKey shorter = new(held.Name.Span, held.Key.Span, held.EncryptFrom, held.EncryptUntil - TimeSpan.FromMinutes(30), held.DecryptUntil - TimeSpan.FromMinutes(30));

		// A key that the servers share keeps its material and may only shrink its times; an update that breaks that, or names two keys alike, fails whole, and the key it would have added stays out.
		await Assert.That(() => ring.Update([added, otherMaterial])).Throws<ArgumentException>();
		await Assert.That(() => ring.Update([added, longer])).Throws<ArgumentException>();
		await Assert.That(() => ring.Update([added, added])).Throws<ArgumentException>();
		await Assert.That(ring.Count).IsEqualTo(1);
		ring.Update([shorter, added]);
		await Assert.That(ring.Count).IsEqualTo(2);
	}

	[Test]
	public async Task ResumptionKeys_NeedAScopeOfAtMost255Bytes()
	{
		using TlsResumptionKeyRing ring = new();
		DtlsServerOptions withoutScope = ServerOptions();
		withoutScope.ResumptionKeys = ring;
		DtlsServerOptions longScope = Sharing(ring);
		longScope.ResumptionScope = new byte[256];

		await Assert.That(() => DtlsConfiguration.CreateServer(withoutScope)).Throws<ArgumentException>().WithParameterName(nameof(DtlsServerOptions.ResumptionScope));
		await Assert.That(() => DtlsConfiguration.CreateServer(longScope)).Throws<ArgumentOutOfRangeException>().WithParameterName(nameof(DtlsServerOptions.ResumptionScope));
	}

	/// <summary>A key that seals for a day from <paramref name="offset" /> on the clock, and opens a day longer.</summary>
	private static TlsResumptionKey KeyFrom(ManualTimeProvider time, TimeSpan offset)
	{
		DateTimeOffset from = time.GetUtcNow() + offset;
		return TlsResumptionKey.Generate(from, from + TimeSpan.FromDays(1), from + TimeSpan.FromDays(2));
	}

	private DtlsServerOptions Sharing(TlsResumptionKeyRing ring)
	{
		DtlsServerOptions options = ServerOptions();
		options.ResumptionKeys = ring;
		options.ResumptionScope = Scope;
		return options;
	}

	/// <summary>Runs a handshake and returns what the server sent; with <paramref name="clientClock" /> false the client keeps the system clock.</summary>
	private static List<(HandshakeType Type, byte[] Body)> Handshake(DtlsConfiguration clientContext, DtlsConfiguration serverContext, DtlsEngineOptions options, bool clientClock = true)
	{
		using DtlsEngine client = clientClock ? new(clientContext, options) : new(clientContext);
		using DtlsEngine server = new(serverContext, options);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server).Handshake();
		return sent;
	}

	/// <summary>Runs a handshake of either protocol between new engines of the configurations and returns what the server sent.</summary>
	private static List<(HandshakeType Type, byte[] Body)> Handshake(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, DtlsEngineOptions options)
	{
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration, options);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		peers.Handshake();
		return sent;
	}

	/// <summary>The NewSessionTickets that carry a ticket.</summary>
	private static NewSessionTicketMessage[] Tickets(List<(HandshakeType Type, byte[] Body)> sent, DtlsProtocols protocol)
	{
		return
		[
			.. sent.Where(static message => message.Type is HandshakeType.NewSessionTicket)
				.Select(message => protocol is DtlsProtocols.Dtls12 ? NewSessionTicketMessage.Parse12(message.Body) : NewSessionTicketMessage.Parse13(message.Body))
				.Where(static ticket => ticket.Ticket.Length is not 0)
		];
	}

	/// <summary>The distinct names of the keys that sealed the tickets sent, after their two bytes of marker.</summary>
	private static string[] KeyNames(List<(HandshakeType Type, byte[] Body)> sent, DtlsProtocols protocol)
	{
		return [.. Tickets(sent, protocol).Select(static ticket => Convert.ToHexString(ticket.Ticket, 2, TlsResumptionKey.NameLength)).Distinct()];
	}
}
