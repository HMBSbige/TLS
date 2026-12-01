using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Protocol;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

/// <summary>The return routability check (RFC 9853).</summary>
public class ReturnRoutabilityTests : DtlsTestBase
{
	private static readonly byte[] ServerId = [0x51, 0x52, 0x53, 0x54];

	/// <summary>HandshakeRecordsShrunk, which the session logs as its handshake records shrink to 548 bytes.</summary>
	private const int HandshakeRecordsShrunk = 12;

	/// <summary>SendOfOwnAccordFailed, which the transport logs for a datagram of its own accord that did not go out.</summary>
	private const int SendOfOwnAccordFailed = 112;

	[Test]
	[Covers("9853-5.4-2")]
	public async Task PathChallengeAfterTheCloseNotify_GetsNoAnswer()
	{
		(DtlsEngine client, DtlsEngine server) = Connect(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ServerId });
		using (client)
		using (server)
		{
			client.Shutdown(new byte[256], out _);
			byte[] challenge = new byte[64];
			server.WritePathChallenge(challenge, out int written);

			client.Read(challenge.AsSpan(0, written), new byte[64], out _, out _);

			// RFC 9846, Section 6.1: after its close_notify the client sends no more messages.
			await Assert.That(client.HasPendingOutput).IsFalse();
			await Assert.That(client.PathChallenged).IsFalse();
		}
	}

	[Test]
	[Covers("6347-4.1-5")]
	[Covers("9853-4-1")]
	public async Task Dtls12PathChallengeBeforeTheServerFinished_IsDropped()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { ConnectionId = ServerId });
		client.Handshake([], out _);
		List<byte[]> toClient = [];
		while (!server.IsHandshakeComplete)
		{
			SessionPump.Receive(client, toClient);
			SessionPump.Receive(server, SessionPump.Drain(client));
			toClient = SessionPump.Drain(server);
		}

		// The server's ChangeCipherSpec and Finished are still on their way when its challenge, under the same keys, overtakes them.
		byte[] challenge = new byte[64];
		server.WritePathChallenge(challenge, out int written);
		client.Handshake(challenge.AsSpan(0, written), out _);
		SessionPump.Receive(client, toClient);

		// RFC 6347, Section 4.1: a record under the new keys may come before the handshake completes, and is dropped rather than fatal.
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("5246-6.2.1-5")]
	[Covers("9853-4-1")]
	[Covers("9853-4-2")]
	[Covers("9853-5.2-1")]
	[Covers("9853-5.4-1")]
	[Covers("9853-5.4-2")]
	[MatrixDataSource]
	public async Task PathChallenge_IsAnsweredWithItsCookie([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(false, true)] bool newPath)
	{
		(DtlsEngine client, DtlsEngine server) = Connect(protocol, new DtlsEngineOptions { ConnectionId = ServerId });
		using (client)
		using (server)
		{
			byte[] challenge = new byte[64];
			int written;
			if (newPath)
			{
				server.WriteNewPathChallenge(challenge, out written);
			}
			else
			{
				server.WritePathChallenge(challenge, out written);
			}

			client.Read(challenge.AsSpan(0, written), new byte[64], out _, out _);
			bool challenged = client.PathChallenged;
			List<byte[]> response = SessionPump.Drain(client);
			server.Read(response.Single(), new byte[64], out _, out _);

			// RFC 9853, Section 5.1: the client echoes the cookie at once, and the server takes the answer as proof that the client receives: at the address that a challenge for a new path went to, or on the current path, which the answer tells about rather than about where its datagram came from (Section 5.2).
			await Assert.That(server.CanCheckReturnRoutability).IsTrue();
			await Assert.That(client.CanCheckReturnRoutability).IsTrue();
			await Assert.That(challenged).IsTrue();
			await Assert.That(server.PathResponded).IsTrue();
			await Assert.That(server.PathAnswerForNewPath).IsEqualTo(newPath);
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task PathChallenges_AreAnsweredInTheArraysTheyAreSealedIn_AndTheAnswersReadWithoutAllocating(DtlsProtocols protocol)
	{
		const int challengeCount = 1024;
		(DtlsEngine client, DtlsEngine server) = Connect(protocol, new DtlsEngineOptions { ConnectionId = ServerId });
		using (client)
		using (server)
		{
			List<byte[]> challenges = [];
			byte[] buffer = new byte[64];
			for (int challenge = 0; challenge <= challengeCount; ++challenge)
			{
				server.WritePathChallenge(buffer, out int written);
				challenges.Add(buffer.AsSpan(0, written).ToArray());
			}

			byte[] plaintext = new byte[64];
			byte[][] answers = [.. challenges.Select(static _ => new byte[256])];
			int[] answerLengths = new int[answers.Length];
			// The first answer fills the queues of the engine, whose room the others take again.
			Answer(0);
			long before = GC.GetAllocatedBytesForCurrentThread();
			for (int challenge = 1; challenge <= challengeCount; ++challenge)
			{
				Answer(challenge);
			}

			long answering = GC.GetAllocatedBytesForCurrentThread() - before;
			server.Read(answers[0].AsSpan(0, answerLengths[0]), plaintext, out _, out _);
			before = GC.GetAllocatedBytesForCurrentThread();
			for (int answer = 1; answer <= challengeCount; ++answer)
			{
				server.Read(answers[answer].AsSpan(0, answerLengths[answer]), plaintext, out _, out _);
			}

			long reading = GC.GetAllocatedBytesForCurrentThread() - before;

			// An ACK, an alert or a path_response that the engine sends of its own accord waits to go out in the exact-sized array it was sealed in, not in a copy.
			// Each answer allocates that array and nothing more, and reading the answers allocates nothing; the server keeps the challenges of the last eight.
			long answerArray = 24 + ((answerLengths[0] + 7) & ~7);
			await Assert.That(answering).IsLessThan((challengeCount * answerArray) + AllocationMeasurement.CollectionSlack);
			await Assert.That(reading).IsLessThan(AllocationMeasurement.CollectionSlack);

			void Answer(int challenge)
			{
				client.Read(challenges[challenge], plaintext, out _, out _);
				client.DrainPendingOutput(answers[challenge], out answerLengths[challenge]);
			}
		}
	}

	[Test]
	[Covers("9853-4-2")]
	[Covers("9853-5.2-2")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task PathChallengeOverAPathNoLongerPreferred_IsAnsweredWithPathDrop(DtlsProtocols protocol)
	{
		(DtlsEngine client, DtlsEngine server) = Connect(protocol, new DtlsEngineOptions { ConnectionId = ServerId });
		using (client)
		using (server)
		{
			byte[] challenge = new byte[64];
			server.WritePathChallenge(challenge, out int written);

			// The client moved to another path on its own, and the challenge comes over the old one.
			client.IsPreferredPath = false;
			client.Read(challenge.AsSpan(0, written), new byte[64], out _, out _);
			bool challenged = client.PathChallenged;
			server.Read(SessionPump.Drain(client).Single(), new byte[64], out _, out _);

			// RFC 9853, Section 5.2: path_drop with the cookie, which tells the server to check the client's new address instead.
			await Assert.That(challenged).IsTrue();
			await Assert.That(server.PathDropped).IsTrue();
			await Assert.That(server.PathResponded).IsFalse();
		}
	}

	[Test]
	[Covers("9853-5.4-4")]
	public async Task AnswerAfterTheChallengesWereCanceled_IsDiscarded()
	{
		(DtlsEngine client, DtlsEngine server) = Connect(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ServerId });
		using (client)
		using (server)
		{
			byte[] challenge = new byte[64];
			server.WriteNewPathChallenge(challenge, out int written);
			client.Read(challenge.AsSpan(0, written), new byte[64], out _, out _);

			// The check ended, as when its timer T ran out, before the answer came.
			server.CancelPathChallenges();
			server.Read(SessionPump.Drain(client).Single(), new byte[64], out _, out _);

			// RFC 9853, Section 5.1: an answer has to carry "the sent cookie" of a running check, and "If T expires, the peer address binding is not updated".
			await Assert.That(server.PathResponded).IsFalse();
			await Assert.That(server.PathDropped).IsFalse();
			await AssertRoundTripAsync(client, server);
		}
	}

	[Test]
	[Covers("9853-4-2")]
	[Covers("9853-4-3")]
	[Covers("9853-5.4-4")]
	public async Task AnswerToNoChallenge_IsDiscarded()
	{
		(DtlsEngine client, DtlsEngine server) = Connect(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ServerId });
		using (client)
		using (server)
		{
			byte[] challenge = new byte[64];
			server.WritePathChallenge(challenge, out _);

			// A path_response and a path_drop with a cookie the server never sent, then a message type from the future.
			server.Read(client.Core.ProtectRecord(ContentType.ReturnRoutabilityCheck, [1, 1, 2, 3, 4, 5, 6, 7, 8]), new byte[64], out _, out _);
			bool responded = server.PathResponded;
			server.Read(client.Core.ProtectRecord(ContentType.ReturnRoutabilityCheck, [2, 1, 2, 3, 4, 5, 6, 7, 8]), new byte[64], out _, out _);
			bool dropped = server.PathDropped;
			server.Read(client.Core.ProtectRecord(ContentType.ReturnRoutabilityCheck, [9, 1, 2, 3, 4, 5, 6, 7, 8]), new byte[64], out _, out _);

			// RFC 9853, Sections 4 and 5.4: invalid answers are discarded silently, unknown types ignored.
			await Assert.That(responded).IsFalse();
			await Assert.That(dropped).IsFalse();
			await Assert.That(server.HasPendingOutput).IsFalse();
			await AssertRoundTripAsync(client, server);
		}
	}

	[Test]
	[Covers("9853-5.4-4")]
	public async Task MalformedAnswer_IsDiscardedButAMalformedChallengeIsFatal()
	{
		(DtlsEngine client, DtlsEngine server) = Connect(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ServerId });
		using (client)
		using (server)
		{
			server.WritePathChallenge(new byte[64], out _);

			// A path_response one byte short and a path_drop one byte too long, while the server's challenge is outstanding.
			server.Read(client.Core.ProtectRecord(ContentType.ReturnRoutabilityCheck, [1, 1, 2, 3, 4, 5, 6, 7]), new byte[64], out _, out _);
			server.Read(client.Core.ProtectRecord(ContentType.ReturnRoutabilityCheck, [2, 1, 2, 3, 4, 5, 6, 7, 8, 9]), new byte[64], out _, out _);
			bool answered = server.PathResponded || server.PathDropped;
			await AssertRoundTripAsync(client, server);
			TlsException? failure = await Assert.That(() => client.Read(server.Core.ProtectRecord(ContentType.ReturnRoutabilityCheck, [0, 1, 2, 3, 4, 5, 6, 7]), new byte[64], out _, out _)).Throws<TlsException>();

			// RFC 9853, Section 5.4: the initiator discards invalid answers silently; a challenge that cannot be answered is a decoding error.
			await Assert.That(answered).IsFalse();
			await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.DecodeError);
		}
	}

	[Test]
	[Covers("5246-6-2")]
	[Covers("9846-5-5")]
	[Covers("9846-5-6")]
	[Covers("9853-3-4")]
	public async Task WithoutNegotiation_ReturnRoutabilityCheckMessagesAreRefused()
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.AllowReturnRoutabilityCheck = false;
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { ConnectionId = ServerId });
		new SessionPump(client, server).Handshake();

		// RFC 9853, Section 3: neither side uses the check unless both negotiated it.
		await Assert.That(client.CanCheckReturnRoutability).IsFalse();
		await Assert.That(() => client.WritePathChallenge(new byte[64], out _)).Throws<InvalidOperationException>();
		TlsException? failure = await Assert.That(() => server.Read(client.Core.ProtectRecord(ContentType.ReturnRoutabilityCheck, [0, 1, 2, 3, 4, 5, 6, 7, 8]), new byte[64], out _, out _)).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9853-5.4-3")]
	public async Task AnswerTooBigForTheChallengersPath_LeavesTheConnectionUp(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		SocketAddress clientAddress = new IPEndPoint(IPAddress.Loopback, 50001).Serialize();
		SocketAddress serverAddress = new IPEndPoint(IPAddress.Loopback, 50002).Serialize();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		TrackingTransport clientSide = new(clientInner, serverAddress);
		TrackingTransport serverSide = new(serverInner, clientAddress);
		await using DtlsTransport client = new(new AddressedPath(clientSide), clientContext, null);
		await using DtlsTransport server = new(new AddressedPath(serverSide), serverContext, SpareIdServer());
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		// The new client address refuses what is sent there before anything can come from it, and what follows the handshake is over, once the client has the spare connection IDs it asked for: otherwise a challenge for a record of it from the new address could get through.
		SocketAddress movedClient = new IPEndPoint(IPAddress.Loopback, 50003).Serialize();
		serverSide.RefusedDestination = movedClient;
		bool settled = await WaitForAsync(() => SpareCount(client) is 2, cancellationToken);

		// The server seems to move, so the client sends a path_challenge to the new address (RFC 9853, Section 5.1).
		// It reaches the server from a new client address too, so the answer goes there (Section 5.4), where the path refuses it as too big; so is any challenge the server sends there itself, as when another record arrives from that address first.
		clientSide.NextSender = new IPEndPoint(IPAddress.Loopback, 50004).Serialize();
		serverSide.NextSender = movedClient;
		byte[] buffer = new byte[64];
		await server.SendAsync("moved"u8.ToArray(), cancellationToken);
		await client.ReceiveAsync(buffer, cancellationToken);

		// RFC 9147, Section 4.4: the datagram is lost like any other that is too big, and the connection carries on.
		await client.SendAsync("still here"u8.ToArray(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		int received = await server.ReceiveAsync(buffer, timeout.Token);
		await Assert.That(settled).IsTrue();
		await Assert.That(buffer.AsMemory(0, received)).IsEquivalentTo("still here"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	/// <summary>What the server sends to another address than the client's, which the path to that address refuses as too big.</summary>
	public enum DatagramForAnotherAddress
	{
		/// <summary>The answer to a path_challenge of the client's that comes from there (RFC 9853, Section 5.4).</summary>
		Answer,

		/// <summary>A path_challenge of the server's own check of that address, which a record of the client's from there starts (RFC 9853, Section 5.1).</summary>
		Challenge
	}

	[Test]
	[Covers("9147-4.4-8")]
	[Covers("9147-4.4-13")]
	[Arguments(DatagramForAnotherAddress.Answer)]
	[Arguments(DatagramForAnotherAddress.Challenge)]
	public async Task DatagramTooBigForAnotherAddress_IsLostAlone_AndLeavesTheRecordsForThePeerAsTheyAre(DatagramForAnotherAddress datagram, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		DtlsServerOptions logged = ServerOptions();
		logged.LoggerFactory = serverFactory;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(logged);
		// Freezing the server clock isolates MTU changes caused by the send failure from those triggered by unanswered retransmissions.
		(DtlsTransport client, DtlsTransport server, TrackingTransport clientSide, TrackingTransport serverSide) = await ConnectAddressedAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			bool settled = await WaitForAsync(() => SpareCount(client) is 2, cancellationToken);

			// What reaches the server comes from a new address of the client's, whose path refuses what the server sends there as too big.
			// The path to the client's address takes whatever the handshake sends.
			SocketAddress movedClient = new IPEndPoint(IPAddress.Loopback, 50003).Serialize();
			serverSide.RefusedDestination = movedClient;
			serverSide.NextSender = movedClient;
			await SendFromAnotherAddressAsync(client, clientSide, datagram, cancellationToken);

			// The refusal is either lost and logged as a datagram of the connection's own accord, or taken for the path to the peer, whose handshake records shrink.
			bool met = await WaitForAsync(() => serverLog.WithId(SendOfOwnAccordFailed).Count + serverLog.WithId(HandshakeRecordsShrunk).Count is not 0, cancellationToken, attempts: 500);

			// RFC 9147, Section 4.4: the datagram is lost, as any that is too big, and logged so, and the path to another address tells nothing of the path to the peer, which the handshake records go on: they keep their size.
			await Assert.That(settled).IsTrue();
			await Assert.That(met).IsTrue();
			await Assert.That(serverLog.WithId(HandshakeRecordsShrunk)).IsEmpty();
			await Assert.That(serverLog.WithId(SendOfOwnAccordFailed)).All(static entry => entry.Exception is SocketException { SocketErrorCode: SocketError.MessageSize });
		}
	}

	[Test]
	[Covers("9853-5.4-3")]
	[Arguments(DatagramForAnotherAddress.Answer)]
	[Arguments(DatagramForAnotherAddress.Challenge)]
	public async Task DatagramThatTheSystemRefusesToSendToAnotherAddress_IsLostAlone_AndTheConnectionGoesOn(DatagramForAnotherAddress datagram, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		DtlsServerOptions logged = ServerOptions();
		logged.LoggerFactory = serverFactory;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(logged);
		(DtlsTransport client, DtlsTransport server, TrackingTransport clientSide, TrackingTransport serverSide) = await ConnectAddressedAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			bool settled = await WaitForAsync(() => SpareCount(client) is 2, cancellationToken);

			// The injected record comes from an address that the system refuses to send to with EINVAL, as Linux refuses port 0, which an injected copy of a client record may name.
			// Neither the path_response to a challenge from there nor the server's own path_challenge to that address goes out.
			SocketAddress injected = new IPEndPoint(IPAddress.Loopback, 50003).Serialize();
			serverSide.RefusedDestination = injected;
			serverSide.Refusal = SocketError.InvalidArgument;
			serverSide.NextSender = injected;
			await SendFromAnotherAddressAsync(client, clientSide, datagram, cancellationToken);
			if (datagram is DatagramForAnotherAddress.Challenge)
			{
				// The record's data arrives as any other.
				await server.ReceiveAsync(new byte[64], cancellationToken);
			}

			bool refused = await WaitForAsync(() => serverLog.WithId(SendOfOwnAccordFailed).Count is not 0, cancellationToken, attempts: 500);
			serverSide.NextSender = serverSide.Peer;

			// The datagram is lost alone, as the address tells nothing of the path to the peer, with which the connection goes on.
			await Assert.That(settled).IsTrue();
			await Assert.That(refused).IsTrue();
			await Assert.That(serverLog.WithId(SendOfOwnAccordFailed)).All(static entry => entry.Exception is SocketException { SocketErrorCode: SocketError.InvalidArgument });
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[Covers("9853-3.1-1")]
	[Covers("9853-5.4-3")]
	[Arguments("127.0.0.1", 0)]
	[Arguments("0.0.0.0", 50003)]
	[Arguments("224.0.0.1", 50003)]
	[Arguments("255.255.255.255", 50003)]
	[Arguments("::", 50003)]
	[Arguments("ff02::1", 50003)]
	[Arguments("::ffff:255.255.255.255", 50003)]
	[Arguments("::1", 0)]
	public async Task RecordsFromAnAddressThatNoPeerCanHave_StartNoCheck_AndTheirChallengeGetsNoAnswerThere(string address, int port, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		(DtlsTransport client, DtlsTransport server, TrackingTransport clientSide, TrackingTransport serverSide) = await ConnectAddressedAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			bool settled = await WaitForAsync(() => SpareCount(client) is 2, cancellationToken);

			// A path_challenge, then a newer record, from an address that only an injected datagram can name: port 0, or an unspecified, multicast or broadcast address.
			// A send there fails, or reaches others than the peer.
			SocketAddress injected = new IPEndPoint(IPAddress.Parse(address), port).Serialize();
			serverSide.RefusedDestination = injected;
			serverSide.NextSender = injected;
			await SendFromAnotherAddressAsync(client, clientSide, DatagramForAnotherAddress.Answer, cancellationToken);
			await SendFromAnotherAddressAsync(client, clientSide, DatagramForAnotherAddress.Challenge, cancellationToken);
			byte[] buffer = new byte[64];
			int received = await server.ReceiveAsync(buffer, cancellationToken);
			serverSide.NextSender = serverSide.Peer;
			// What the server sends next goes after what it took for the address.
			await AssertRoundTripAsync(client, server, cancellationToken);

			// The record's data arrives, but nothing goes to the address: no answer, and no challenge of a check, which no record from there starts.
			await Assert.That(settled).IsTrue();
			await Assert.That(buffer.AsMemory(0, received)).IsEquivalentTo("moved"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
			await Assert.That(serverSide.Refused).IsEqualTo(0);
			await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo("127.0.0.1:50001");
		}
	}

	/// <summary>
	/// The options of a client whose clock stands still, as its server's does.
	/// That server acknowledges copies of the client's last flight only on its ACK timer, which never fires.
	/// A client whose timer resent the flight twice before the ACK of the first copy came, as on a busy machine, would no longer know the records the ACK lists, so the flight, and the spare connection IDs that wait for its ACK, would never complete.
	/// </summary>
	private static DtlsEngineOptions StillClient()
	{
		return new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() };
	}

	/// <summary>
	/// A client and a server over <see cref="AddressedPath" />s, which see where datagrams come from, after their handshake; the server hands out spare connection IDs.
	/// </summary>
	private static async Task<(DtlsTransport Client, DtlsTransport Server, TrackingTransport ClientSide, TrackingTransport ServerSide)> ConnectAddressedAsync(DtlsConfiguration clientContext, DtlsConfiguration serverContext, CancellationToken cancellationToken)
	{
		SocketAddress clientAddress = new IPEndPoint(IPAddress.Loopback, 50001).Serialize();
		SocketAddress serverAddress = new IPEndPoint(IPAddress.Loopback, 50002).Serialize();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		TrackingTransport clientSide = new(clientInner, serverAddress);
		TrackingTransport serverSide = new(serverInner, clientAddress);
		DtlsTransport client = new(new AddressedPath(clientSide), clientContext, StillClient());
		// The fixed server clock prevents timer T from expiring during the test.
		DtlsTransport server = new(new AddressedPath(serverSide), serverContext, SpareIdServer(new ManualTimeProvider()));
		try
		{
			await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
			return (client, server, clientSide, serverSide);
		}
		catch
		{
			await client.DisposeAsync();
			await server.DisposeAsync();
			throw;
		}
	}

	/// <summary>Options of a server that hands out spare connection IDs, on <paramref name="time" /> when given.</summary>
	private static DtlsEngineOptions SpareIdServer(TimeProvider? time = null)
	{
		return new DtlsEngineOptions
		{
			ConnectionId = ServerId,
			ConnectionIdGenerator = static id =>
			{
				RandomNumberGenerator.Fill(id);
				return true;
			},
			TimeProvider = time ?? TimeProvider.System
		};
	}

	/// <summary>
	/// Sends what has the server send <paramref name="datagram" /> to the address that the server's side reports the client at: a path_challenge, or a record of data, which is newer than what came before, so that the server checks that address.
	/// </summary>
	private static async Task SendFromAnotherAddressAsync(DtlsTransport client, TrackingTransport clientSide, DatagramForAnotherAddress datagram, CancellationToken cancellationToken)
	{
		if (datagram is DatagramForAnotherAddress.Answer)
		{
			byte[] challenge = new byte[256];
			int written = 0;
			client.WithSession(session => session.WritePathChallenge(challenge, out written));
			await clientSide.SendAsync(challenge.AsMemory(0, written), cancellationToken);
		}
		else
		{
			await client.SendAsync("moved"u8.ToArray(), cancellationToken);
		}
	}

	[Test]
	[Covers("9147-4.4-13")]
	[Covers("9853-5.4-2")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task DatagramTooBigWhileTheAnswerToAChallengeWaits_SendsTheFlightsAgainSmaller_AndTheAnswerOnce(DtlsProtocols protocol)
	{
		(DtlsEngine client, DtlsEngine server) = Connect(protocol, new DtlsEngineOptions { ConnectionId = ServerId });
		using (client)
		using (server)
		{
			// DTLS 1.3: a ticket in two datagrams of 1200 bytes waits in the server's queue.
			// DTLS 1.2 sends no flight after the handshake, and keeps the last flight of its handshake, which nothing acknowledges, and which went out in datagrams of that size.
			if (protocol is DtlsProtocols.Dtls13)
			{
				server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[2100] }.Encode13());
			}

			// A path_challenge of the client's from the address that the server knows, whose answer waits for the peer behind the ticket.
			byte[] challenge = new byte[64];
			client.WritePathChallenge(challenge, out int written);
			server.Read(challenge.AsSpan(0, written), new byte[64], out _, out _);
			bool challenged = server.PathChallenged;
			// The path refuses the first datagram of the ticket as too big, or in DTLS 1.2 the last flight of the handshake, which went out before: it takes no more than 548 bytes.
			if (protocol is DtlsProtocols.Dtls13)
			{
				server.DrainPendingOutput(new byte[server.DatagramMtu], out _);
			}

			server.HandleDatagramTooBig();
			List<byte[]> sent = SessionPump.Drain(server);
			int answers = AnswersRead(client, sent);

			// RFC 9147, Section 4.4: the flights go out again at once in smaller records, and the datagrams of theirs that waited, packed for the old size, go.
			// RFC 9853, Section 5.4: the answer goes out once for its challenge, at once, so it stays in its place, in a datagram of its own that the smaller size takes, as no flight sends it again.
			await Assert.That(challenged).IsTrue();
			await Assert.That(answers).IsEqualTo(1);
			await Assert.That(sent.Max(static datagram => datagram.Length)).IsLessThanOrEqualTo(548);
		}
	}

	/// <summary>Has <paramref name="client" /> read <paramref name="datagrams" />, and returns how many of them answered its path_challenge.</summary>
	private static int AnswersRead(DtlsEngine client, List<byte[]> datagrams)
	{
		int answers = 0;
		foreach (byte[] datagram in datagrams)
		{
			client.Read(datagram, new byte[64], out _, out _);
			answers += client.PathResponded ? 1 : 0;
		}

		return answers;
	}

	[Test]
	[Covers("9853-5.4-2")]
	public async Task DatagramTooBigForTheAnswerToAChallenge_SendsTheAnswerNoMore()
	{
		(DtlsEngine client, DtlsEngine server) = Connect(DtlsProtocols.Dtls13, new DtlsEngineOptions { ConnectionId = ServerId });
		using (client)
		using (server)
		{
			// A ticket in two datagrams of 1200 bytes, and the answer to a path_challenge of the client's after it, all of which go out; the path refuses the answer as too big, as one that takes even less than the size that the handshake records shrink to.
			server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[2100] }.Encode13());
			byte[] challenge = new byte[64];
			client.WritePathChallenge(challenge, out int written);
			server.Read(challenge.AsSpan(0, written), new byte[64], out _, out _);
			int first = SessionPump.Drain(server).Count;

			server.HandleDatagramTooBig();
			List<byte[]> sent = SessionPump.Drain(server);
			int answers = AnswersRead(client, sent);

			// RFC 9147, Section 4.4: the ticket goes out again in smaller records.
			// RFC 9853, Section 5.4: the answer, which went out once, goes out no more, as the session sends exactly one for each challenge, which the path lost as it loses any datagram too big for it; the client may send its challenge again (Section 5.3).
			await Assert.That(first).IsEqualTo(3);
			await Assert.That(sent).IsNotEmpty();
			await Assert.That(answers).IsEqualTo(0);
		}
	}

	[Test]
	[Covers("9147-4.4-13")]
	[Covers("9853-5.4-2")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task DatagramTooBig_ForADatagramThatWaitedWithTheAnswerToAChallenge_DropsTheFlightThatWaited_AndSendsTheAnswer(bool fromAnotherAddress, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		SocketAddress clientAddress = new IPEndPoint(IPAddress.Loopback, 50001).Serialize();
		SocketAddress serverAddress = new IPEndPoint(IPAddress.Loopback, 50002).Serialize();
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		TrackingTransport clientSide = new(clientInner, serverAddress);
		TrackingTransport serverTracking = new(serverInner, clientAddress);
		RefusingTracker serverSide = new(serverTracking);
		await using DtlsTransport client = new(new AddressedPath(clientSide), clientContext, null);
		await using DtlsTransport server = new(new AddressedPath(serverSide), serverContext, SpareIdServer());
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		bool settled = await WaitForAsync(() => SpareCount(client) is 2, cancellationToken);

		// A path_challenge of the client's, from the address that the server knows or from another, whose answer goes where it came from (RFC 9853, Section 5.4).
		// Once it arrives, before the server reads it, the path takes no more than 548 bytes, and a ticket in two datagrams of the size that the handshake took is queued, whose first datagram is too big: the answer may wait behind the ticket, in the session's queue or in the connection's.
		byte[] challenge = new byte[256];
		int written = 0;
		client.WithSession(session => session.WritePathChallenge(challenge, out written));
		ReadOnlyMemory<byte> challenged = challenge.AsMemory(0, written);
		TaskCompletionSource arrived = new(TaskCreationOptions.RunContinuationsAsynchronously);
		// The client's session tells that a Read took the answer until its next Read, so it is looked at after each record that the client reads.
		TaskCompletionSource answered = new(TaskCreationOptions.RunContinuationsAsynchronously);
		client.RecordRead = session =>
		{
			if (session.PathResponded)
			{
				answered.TrySetResult();
			}
		};
		serverSide.Received = datagram =>
		{
			if (!datagram.Span.SequenceEqual(challenged.Span))
			{
				return false;
			}

			serverSide.PathMtu = 548;
			server.WithSession(static session => session.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 60, Nonce = [1], Ticket = new byte[2100] }.Encode13()));
			arrived.TrySetResult();
			return true;
		};
		if (fromAnotherAddress)
		{
			serverTracking.NextSender = new IPEndPoint(IPAddress.Loopback, 50003).Serialize();
		}

		await clientSide.SendAsync(challenged, cancellationToken);
		await arrived.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		bool acknowledged = await WaitForAsync(() => UnacknowledgedTicketRecords(server) is 0, cancellationToken);
		bool responded = await Task.WhenAny(answered.Task, Task.Delay(TimeSpan.FromSeconds(5), cancellationToken)) == answered.Task;

		// Repacking the ticket for the smaller MTU replaces both queued datagrams, including the second one waiting beside the response.
		// The client acknowledges the smaller records, and the second datagram does not go out after the response, too big again.
		// The answer stayed in its place, for the address of its challenge, and reached the client, as the server sends one for each challenge, at once, and no flight sends it again.
		await Assert.That(settled).IsTrue();
		await Assert.That(acknowledged).IsTrue();
		await Assert.That(serverSide.Refused).IsEqualTo(1);
		await Assert.That(responded).IsTrue();
	}

	/// <summary>How many records of the ticket that the server sent wait for an ACK.</summary>
	private static int UnacknowledgedTicketRecords(DtlsTransport server)
	{
		int count = 0;
		server.WithSession(session => count = session.Core.GetUnacknowledgedRecords(FlightCategory.NewSessionTicket).Length);
		return count;
	}

	/// <summary>
	/// The address tracker of a server, which refuses the datagrams longer than <see cref="PathMtu" /> once it is set, whatever their address, as a socket does, with MessageSize, and counts them.
	/// </summary>
	private sealed class RefusingTracker(TrackingTransport tracking) : IAddressedTransport
	{
		private int _refused;
		private volatile int _pathMtu = int.MaxValue;

		public int PathMtu
		{
			set => _pathMtu = value;
		}

		/// <summary>Runs for each datagram received, before the receive returns it, until it returns true.</summary>
		public Func<ReadOnlyMemory<byte>, bool>? Received { get; set; }

		public int Refused => Volatile.Read(ref _refused);

		public SocketAddress Peer => tracking.Peer;

		public SocketAddress? LastSender => tracking.LastSender;

		public void Adopt(SocketAddress address)
		{
			tracking.Adopt(address);
		}

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			int length = await tracking.ReceiveAsync(buffer, cancellationToken);
			if (length > 0 && Received is { } received && received(buffer.Slice(0, length)))
			{
				Received = null;
			}

			return length;
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			return SendToAsync(datagram, Peer, cancellationToken);
		}

		public ValueTask SendToAsync(ReadOnlyMemory<byte> datagram, SocketAddress address, CancellationToken cancellationToken)
		{
			if (datagram.Length > _pathMtu)
			{
				Interlocked.Increment(ref _refused);
				throw new SocketException((int)SocketError.MessageSize);
			}

			return tracking.SendToAsync(datagram, address, cancellationToken);
		}
	}
}
