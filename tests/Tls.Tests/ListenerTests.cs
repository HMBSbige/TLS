using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Connections;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests;

// Real sockets and timers: a stalled exchange fails instead of hanging the run.
[Timeout(30_000)]
public class ListenerTests : DtlsTestBase
{
	[Test]
	[Covers("6347-4.1.1-C1")]
	[Covers("9147-5.1-2")]
	public async Task Listener_AcceptsSeveralClients(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration client12Context = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration client13Context = ClientContext(DtlsProtocols.Dtls13);
		using UdpClient udp12 = new(AnyPort);
		using UdpClient udp13 = new(AnyPort);
		await using DtlsTransport client12 = new(new UdpDatagramTransport(udp12, listener.LocalEndPoint), client12Context);
		await using DtlsTransport client13 = new(new UdpDatagramTransport(udp13, listener.LocalEndPoint), client13Context);

		await Task.WhenAll(client12.HandshakeAsync(cancellationToken).AsTask(), client13.HandshakeAsync(cancellationToken).AsTask());
		await using DtlsTransport first = await listener.AcceptAsync(cancellationToken);
		await using DtlsTransport second = await listener.AcceptAsync(cancellationToken);
		DtlsTransport server12 = first.ConnectionInfo?.Protocol is DtlsProtocols.Dtls12 ? first : second;
		DtlsTransport server13 = first.ConnectionInfo?.Protocol is DtlsProtocols.Dtls13 ? first : second;

		await Assert.That(server12.ConnectionInfo?.Protocol).IsEqualTo(DtlsProtocols.Dtls12);
		await Assert.That(server13.ConnectionInfo?.Protocol).IsEqualTo(DtlsProtocols.Dtls13);
		await AssertRoundTripAsync(client12, server12, cancellationToken);
		await AssertRoundTripAsync(client13, server13, cancellationToken);
	}

	[Test]
	public async Task Listener_KeepsNothingOfTheAmbientStateOfWhatCreatedIt(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		(DtlsListener listener, WeakReference request) = ListenWithinARequest(serverContext);
		await using (listener)
		{
			// The receive loop lives as long as the listener, past the request that created it.
			await CollectAsync(() => request.IsAlive, cancellationToken);
			await Assert.That(request.IsAlive).IsFalse();
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ConnectAsync_ReachesTheListener(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(protocol);

		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		await Assert.That(client.ConnectionInfo?.Protocol).IsEqualTo(protocol);
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	public async Task ConnectionsThatSendAtOnce_OverTheSocketTheyShare_EachGoOn(CancellationToken cancellationToken)
	{
		const int connections = 8;
		const int roundTrips = 2000;
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		List<DtlsTransport> transports = [];
		try
		{
			List<Task> exchanges = [];
			for (int index = 0; index < connections; ++index)
			{
				// One client at a time, so that the connection accepted next is its own.
				DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
				transports.Add(client);
				DtlsTransport server = await listener.AcceptAsync(cancellationToken);
				transports.Add(server);
				exchanges.Add(EchoAsync(client, server, index, roundTrips, cancellationToken));
			}

			await Task.WhenAll(exchanges);
		}
		finally
		{
			foreach (DtlsTransport transport in transports)
			{
				await transport.DisposeAsync();
			}
		}
	}

	/// <summary>Checks each round trip and resends a request if UDP loses it or its answer.</summary>
	private static async Task EchoAsync(DtlsTransport client, DtlsTransport server, int connection, int roundTrips, CancellationToken cancellationToken)
	{
		const int attempts = 5;
		byte[] message = new byte[64];
		byte[] buffer = new byte[2048];
		BinaryPrimitives.WriteInt32LittleEndian(message.AsSpan(sizeof(int)), connection);
		for (int sequence = 0; sequence < roundTrips; ++sequence)
		{
			BinaryPrimitives.WriteInt32LittleEndian(message, sequence);
			for (int attempt = 1; ; ++attempt)
			{
				using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(1), cancellationToken);
				try
				{
					await client.SendAsync(message, timeout.Token);
					await ReceiveEchoAsync(server, message, buffer, sequence, timeout.Token);
					await server.SendAsync(buffer.AsMemory(0, message.Length), timeout.Token);
					await ReceiveEchoAsync(client, message, buffer, sequence, timeout.Token);
					break;
				}
				catch (OperationCanceledException exception) when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
				{
					if (attempt is attempts)
					{
						throw new TimeoutException($"Connection {connection} did not complete round trip {sequence} after {attempts} attempts.", exception);
					}
				}
			}
		}
	}

	private static async Task ReceiveEchoAsync(DtlsTransport end, byte[] message, byte[] buffer, int sequence, CancellationToken cancellationToken)
	{
		while (true)
		{
			int length = await end.ReceiveAsync(buffer, cancellationToken);
			if (length != message.Length || !buffer.AsSpan(sizeof(int), length - sizeof(int)).SequenceEqual(message.AsSpan(sizeof(int))))
			{
				throw new InvalidDataException($"An invalid echo frame arrived during round trip {sequence}.");
			}

			int received = BinaryPrimitives.ReadInt32LittleEndian(buffer);
			if (received == sequence)
			{
				return;
			}

			if (received < 0 || received > sequence)
			{
				throw new InvalidDataException($"Echo frame {received} arrived during round trip {sequence}.");
			}
			// A delayed copy of a retried frame can arrive after its round trip finished.
		}
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task AcceptedConnection_GivesTheClientHelloThatPassedTheCookieCheck(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		// The last ClientHello that the client sends, the one with the cookie.
		byte[] sent = [];
		client.WithSession(session => session.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? sent = body : body);

		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		ReadOnlyMemory<byte> received = server.ConnectionInfo?.ClientHello ?? default;

		// The listener answers the first ClientHello without its connection, whose session reads the ClientHello that the listener reassembled and checked, as the client sent it.
		await Assert.That(received).IsSequenceEqualTo(sent);
	}

	[Test]
	[Covers("9147-9-11")]
	public async Task ConnectAsync_WithAConnectionId_HandsOutSpares(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		DtlsEngineOptions options = new() { ConnectionId = new byte[] { 0xC1, 0xC2, 0xC3, 0xC4 } };

		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, options, cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		// RFC 9147, Section 9: the connected socket takes any connection ID, so the client answers the server's request with random ones.
		await Assert.That(await WaitForAsync(() => SpareCount(server) is 2, cancellationToken)).IsTrue();
		await Assert.That(options.ConnectionIdGenerator).IsNull();
	}

	[Test]
	public async Task ShortDtls12Psk_ReachesTheListenerWithTheOption(CancellationToken cancellationToken)
	{
		byte[] key = "8bytekey"u8.ToArray();
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { PskKeyResolver = (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(key), AllowShortPskKey = true });
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(new DtlsClientOptions { PskIdentity = "device-1"u8.ToArray(), PskKey = key, AllowShortPskKey = true, EnabledProtocols = DtlsProtocols.Dtls12 });

		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		await Assert.That(server.ConnectionInfo?.Protocol).IsEqualTo(DtlsProtocols.Dtls12);
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task FailedHandshake_IsReportedWithTheClientsAddress_AndAcceptAsyncReturnsTheNextConnection(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(failures.Logging(ServerOptionsTrusting(clientCertificate, required: true)));
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, protocol));
		using DtlsConfiguration anonymousContext = ClientContext(protocol);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport anonymous = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), anonymousContext);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		// Waits from before the failure, which it does not return.
		Task<DtlsTransport> accepting = listener.AcceptAsync(timeout.Token).AsTask();

		Task rejected = anonymous.HandshakeAsync(timeout.Token).AsTask();
		HandshakeFailure failure = await failures.NextAsync(timeout.Token);
		// Only the server's verdict matters here; a DTLS 1.3 client completes before it arrives.
		await rejected.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
		bool waiting = !accepting.IsCompleted;

		// The failure comes with the client's address, and does not stop the listener: AcceptAsync returns the next connection.
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await accepting;
		await Assert.That(failure.Exception).IsTypeOf<AuthenticationException>();
		await Assert.That(failure.RemoteEndPoint.ToString()).IsEqualTo(udp.Client.LocalEndPoint?.ToString());
		await Assert.That(waiting).IsTrue();
		await Assert.That(server.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await Assert.That(failures.Count).IsEqualTo(0);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task AcceptCanceled_ThrowsTheCancellationOfTheToken_AndTakesNoConnection(bool canceledBefore, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using CancellationTokenSource caller = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		if (canceledBefore)
		{
			await caller.CancelAsync();
		}

		// The call waits for a connection, which none brings, until its caller cancels it, or finds its token canceled before.
		Task<DtlsTransport> accepting = listener.AcceptAsync(caller.Token).AsTask();
		bool waited = !accepting.IsCompleted;
		await caller.CancelAsync();
		Exception? error = await ProtocolTransports.CaptureAsync(accepting);
		// The connection that completes its handshake next goes to the next call.
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		await client.SendAsync("next"u8.ToArray(), cancellationToken);
		byte[] buffer = new byte[16];
		int length = await server.ReceiveAsync(buffer, cancellationToken);
		bool next = buffer.AsSpan(0, length).SequenceEqual("next"u8);

		// The call throws the cancellation of the caller's token, in a task that is canceled, before it waited or while it waited.
		// Either way the call took no connection, and the listener goes on, so that the next call returns the next one.
		await Assert.That(waited).IsEqualTo(!canceledBefore);
		await Assert.That(accepting.Status).IsEqualTo(TaskStatus.Canceled);
		OperationCanceledException? canceled = await Assert.That(error).IsAssignableTo<OperationCanceledException>();
		await Assert.That(canceled?.CancellationToken).IsEqualTo(caller.Token);
		await Assert.That(next).IsTrue();
	}

	[Test]
	public async Task HandshakeThatTheApplicationsCodeFails_IsReportedWithWhatThatThrew_EvenAnExceptionThatAcceptAsyncEndsOn(CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		// The validator of the first client uses an object that its owner disposed meanwhile, and that of the next one succeeds.
		ObjectDisposedException disposed = new("The trust store of the application.");
		int validations = 0;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = new TestValidators.Delegating(context => Interlocked.Increment(ref validations) is 1 ? throw disposed : TestValidators.TrustItself(context.PresentedCertificates[0]));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(failures.Logging(serverOptions));
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13));
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport refused = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		Task rejected = refused.HandshakeAsync(timeout.Token).AsTask();
		HandshakeFailure failure = await failures.NextAsync(timeout.Token);
		// A DTLS 1.3 client completes before the server's verdict arrives.
		await rejected.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: timeout.Token);
		await using DtlsTransport server = await listener.AcceptAsync(timeout.Token);

		// The server logs the validator's exception itself, with the address of its client, while AcceptAsync, which an ObjectDisposedException ends, never sees it and returns the next connection.
		await Assert.That(failure.Exception).IsSameReferenceAs(disposed);
		await Assert.That(failure.RemoteEndPoint.ToString()).IsEqualTo(udp.Client.LocalEndPoint?.ToString());
		await Assert.That(server.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		await AssertRoundTripAsync(client, server, timeout.Token);
	}

	[Test]
	[Covers("6347-4.2.8-1")]
	[Covers("6347-4.2.8-2")]
	[Covers("6347-4.2.8-3")]
	[Covers("9147-5.11-1")]
	[Covers("9147-5.11-2")]
	[Covers("9147-5.11-3")]
	[Covers("9846-6.1-9")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ClientStartingOverOnTheSamePort_GetsANewConnection(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using UdpClient udp = new(AnyPort);
		// The client loses its state without closing and starts over from the same port (RFC 9147, Section 5.11).
		await using DtlsTransport oldServer = await ConnectAndLoseTheClientAsync(listener, udp, clientContext, cancellationToken);
		await using DtlsTransport second = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await second.HandshakeAsync(timeout.Token);
		await using DtlsTransport newServer = await listener.AcceptAsync(timeout.Token);

		await AssertRoundTripAsync(second, newServer, timeout.Token);
		// The old association ends without a close_notify, so its end is no end of data (RFC 9846, Section 6.1).
		TlsException? replaced = await Assert.That(async () => await oldServer.ReceiveAsync(new byte[16], timeout.Token)).Throws<TlsException>();
		await Assert.That(replaced?.Error).IsEqualTo(TlsError.AssociationReplaced);
		// Nor does anything more of it reach the client, whose address the new connection holds.
		TlsException? sendReplaced = await Assert.That(async () => await oldServer.SendAsync("stale"u8.ToArray(), timeout.Token)).Throws<TlsException>();
		await Assert.That(sendReplaced?.Error).IsEqualTo(TlsError.AssociationReplaced);
	}

	[Test]
	[Covers("9147-5.11-3")]
	public async Task ConnectionThatTheListenerForgot_FollowsItsClientNowhere(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport oldServer = await ConnectAndLoseTheClientAsync(listener, udp, clientContext, cancellationToken);
		DatagramPath oldConnection = oldServer.Path;
		SocketAddress? oldAddress = oldConnection.Peer;

		// The client starts over from the same port, and the listener forgets the old connection once the cookie shows the client there.
		await using DtlsTransport second = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await second.HandshakeAsync(timeout.Token);
		await using DtlsTransport newServer = await listener.AcceptAsync(timeout.Token);

		// An address check of the old connection whose answer came before the listener forgot it ends now, as a step of the connection moves it to the address that passed.
		oldConnection.Adopt(new IPEndPoint(IPAddress.Loopback, 40001).Serialize());

		// The forgotten connection took no address back, where it would take the datagrams into a queue that nothing reads and keep new clients out.
		await Assert.That(listener.AddressCount).IsEqualTo(1);
		await Assert.That(oldConnection.Peer).IsEqualTo(oldAddress);
		await AssertRoundTripAsync(second, newServer, timeout.Token);
	}

	[Test]
	[Covers("9147-5.11-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ClientStartingOverWithAFirstFragmentTooShortForTheRandom_GetsANewConnection(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		// In DTLS 1.3 a key share the server takes, so that each ClientHello leaves the client whole, to be split.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		if (protocol is DtlsProtocols.Dtls13)
		{
			clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		}

		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport oldServer = await ConnectAndLoseTheClientAsync(listener, udp, clientContext, cancellationToken);

		// The client starts over with ClientHellos whose first fragment is too short to carry the random, so that no fragment shows that the ClientHello is not the connection's.
		await using DtlsTransport second = new(new ShortFirstFragmentTransport(new UdpDatagramTransport(udp, listener.LocalEndPoint)), clientContext);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		await second.HandshakeAsync(timeout.Token);
		await using DtlsTransport newServer = await listener.AcceptAsync(timeout.Token);

		// 9147-5.11-1: the fragments go to reassembly alone, as a candidate, as the old connection's handshake is over, and the whole ClientHello shows another random; the client then gets a new connection once its cookie proves the address, as one whose first fragment carries the random does.
		await AssertRoundTripAsync(second, newServer, timeout.Token);
		TlsException? replaced = await Assert.That(async () => await oldServer.ReceiveAsync(new byte[16], timeout.Token)).Throws<TlsException>();
		await Assert.That(replaced?.Error).IsEqualTo(TlsError.AssociationReplaced);
	}

	[Test]
	[Covers("6347-4.2.8-2")]
	[Covers("9147-5.11-2")]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task ForgedClientHelloFromTheClientsAddress_LeavesItsConnectionAlone(DtlsProtocols protocol, bool withTheClientsCookie, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		// An acceptable X25519 share keeps the cookie retry within one datagram in DTLS 1.3.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		if (protocol is DtlsProtocols.Dtls13)
		{
			clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		}

		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using UdpClient udp = new(AnyPort);
		IPEndPoint local = udp.Client.LocalEndPoint as IPEndPoint ?? throw new InvalidOperationException("The socket is not bound.");
		RecordingTransport recording = new(new UdpDatagramTransport(udp, listener.LocalEndPoint));
		await using DtlsTransport client = new(recording, clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		// Someone who can send from the client's address but not receive there starts over with another random: without a cookie, or with the one the client returned, which is bound to the client's random.
		// Retransmissions count as one ClientHello.
		List<byte[]> hellos = [];
		HashSet<string> seen = [];
		foreach (byte[] datagram in recording.Sent)
		{
			if (ClientHelloVerifier.TryParse(datagram) is { } hello && seen.Add(Convert.ToHexString(hello.Body)))
			{
				hellos.Add(datagram);
			}
		}

		byte[] forged = Conformance.HandshakeEdits.EditClientHello(withTheClientsCookie ? hellos[^1] : hellos[0], hello => Conformance.HandshakeEdits.With(hello, random: RandomNumberGenerator.GetBytes(32)));
		DtlsClientHelloStatus verdict = serverContext.VerifyClientHello(forged, local.Serialize(), new byte[1500], out _);
		await udp.SendAsync(forged, listener.LocalEndPoint, cancellationToken);

		// 9147-5.11-2 and 6347-4.2.8-2: the server "MUST NOT destroy the existing association until the client has demonstrated reachability", which this ClientHello does not; the connection still takes the datagrams that come after it from the same socket.
		// A cookie that fails verification ends a DTLS 1.3 handshake (RFC 9147, Section 5.1), and in DTLS 1.2 draws a request for another (RFC 6347, Section 4.2.1).
		await Assert.That(hellos).Count().IsEqualTo(2);
		await Assert.That(verdict).IsEqualTo(withTheClientsCookie && protocol is DtlsProtocols.Dtls13 ? DtlsClientHelloStatus.Rejected : DtlsClientHelloStatus.CookieRequested);
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	[Covers("9147-5.11-1")]
	public async Task RepeatedClientHelloOuters_LeaveAConnectionThatAcceptedEchAlone(CancellationToken cancellationToken)
	{
		// The connection goes on with the ClientHelloInner of the second ClientHelloOuter, whose random is not the one the ClientHelloOuters send.
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate("public.example", 7, maximumNameLength: 32);
		using TlsEncryptedClientHelloKeyRing keys = new([key]);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EncryptedClientHelloKeys = keys;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.EncryptedClientHelloConfigList = TlsEncryptedClientHelloKey.CreateConfigList([key]);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using UdpClient udp = new(AnyPort);
		RecordingTransport recording = new(new UdpDatagramTransport(udp, listener.LocalEndPoint));
		await using DtlsTransport client = new(recording, clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		// The ClientHelloOuters come again from the client's address while the cookie of the second one is valid.
		foreach (byte[] clientHello in recording.Sent.Where(static datagram => ClientHelloVerifier.TryReadFragment(datagram, out _, out _)))
		{
			await udp.SendAsync(clientHello, listener.LocalEndPoint, cancellationToken);
		}

		// 9147-5.11-1: a ClientHello starts a new association only with another random than the one that started the connection, as it arrived: the ClientHelloOuter's, which the repeats share, so they go to the connection, which drops them.
		await AssertRoundTripAsync(client, server, cancellationToken);
		await Assert.That(server.ConnectionInfo?.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Covers("9147-5.5-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task FragmentedClientHello_IsReassembledBeforeTheCookieCheck(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using UdpClient udp = new(AnyPort);
		// A 256-byte MTU splits every ClientHello across datagrams.
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext, new DtlsEngineOptions { DatagramMtu = 256 });

		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	[Covers("9147-5.5-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task FragmentedClientHelloOfTheLargestSizeReassembled_ReachesTheEngineOfItsConnection(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		// ClientHellos of the most that the listener reassembles, as much as one record holds whole, which span datagrams.
		client.WithSession(static session => session.Core.OutgoingMessageFilter = PadClientHello);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		await client.HandshakeAsync(timeout.Token);
		await using DtlsTransport server = await listener.AcceptAsync(timeout.Token);

		// RFC 9147, Section 5.5: the ClientHello that passed the cookie check reaches the new engine whole, in one record within the limit of 2^14 bytes that the engine holds every record to (RFC 6347, Section 4.1), and the engine answers it.
		await AssertRoundTripAsync(client, server, timeout.Token);
	}

	[Test]
	[Covers("9147-5.5-3")]
	[Arguments(DtlsProtocols.Dtls12, 16126)]
	[Arguments(DtlsProtocols.Dtls13, 16381)]
	public async Task ClientPaddedToTheLongestLength_ConnectsThroughTheListener(DtlsProtocols protocol, int paddedLength, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		DtlsClientOptions options = ClientOptions(protocol);
		options.ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = paddedLength };
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(options);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		// The longest padding that the options take: in DTLS 1.2 the ClientHello repeated after the HelloVerifyRequest adds the cookie to it, and in DTLS 1.3 the one after the HelloRetryRequest is padded anew; either way the listener reassembles it and the engine that the cookie makes takes it.
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: timeout.Token);
		await using DtlsTransport server = await listener.AcceptAsync(timeout.Token);

		await AssertRoundTripAsync(client, server, timeout.Token);
	}

	[Test]
	[Covers("9846-4.7.1-2")]
	public async Task ClientWithALongCertificate_ConnectsAgain(CancellationToken cancellationToken)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateLong(8000);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsTrusting(clientCertificate, required: true));
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls13));
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		List<int> tickets = [];

		for (int connection = 0; connection < 2; ++connection)
		{
			await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: timeout.Token);
			await using DtlsTransport server = await listener.AcceptAsync(timeout.Token);
			await AssertRoundTripAsync(client, server, timeout.Token);
			tickets.Add(ProtocolPeers.CachedTickets(clientContext));
		}

		// The ticket of the first connection holds the client's certificate, and with the GREASE ECH that is as long as a ClientHelloInner offering it (RFC 9849, Section 6.2.1) it would take the second ClientHello past what the listener takes before its cookie.
		// The client leaves it out and does a full handshake, rather than fail with the listener's illegal_parameter.
		await Assert.That(tickets).DoesNotContain(0);
	}

	[Test]
	[Covers("6347-4.1-C1")]
	public async Task ClientHelloLongerThanOneRecordHolds_FailsAtOnceWithIllegalParameter_WhateverTheLimitOfHandshakeMessages(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		// A limit of handshake messages far above the ClientHello, which the cookie exchange does not follow, as the engine that the cookie makes takes the ClientHello only whole in one record.
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { MaxHandshakeMessageSize = 1 << 20 } });
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.ApplicationProtocols = DtlsClientHelloAssemblerTests.LongApplicationProtocols();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(options);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		// The listener answers the first fragment of the ClientHello with illegal_parameter, and the client fails on it, long before its handshake would time out.
		TlsException? failure = await Assert.That(async () => await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: timeout.Token)).Throws<TlsException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9146-6-1")]
	[Covers("9853-3.1-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ConnectionId_FollowsTheClientToANewAddress(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		// Freezing the clock keeps timer T (three round trips, at least 100 ms) from ending the check before a slow client answers.
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
		{
			EngineOptions = new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }
		});
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using MovableUdpTransport inner = new(listener.LocalEndPoint);
		await using DtlsTransport client = new(inner, clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		await AssertRoundTripAsync(client, server, cancellationToken);

		// Rebind as a NAT would: the server finds the session by connection ID, and answers at the new address once it has checked it.
		inner.Move();
		await client.SendAsync("moved"u8.ToArray(), cancellationToken);
		await server.ReceiveAsync(new byte[16], cancellationToken);

		// RFC 9853, Section 5.1: a path_challenge to the new address, which the client answers from there.
		await Assert.That(await WaitForAsync(() => inner.LocalEndPoint.Equals(server.RemoteEndPoint), cancellationToken)).IsTrue();
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	[Covers("9147-9-9")]
	[Covers("9147-9-11")]
	[Covers("9147-11-8")]
	[Covers("9853-9-1")]
	public async Task ConnectionFollowingTheClient_WritesASpareConnectionIdOfTheClient_AndRoutesThoseItHandsOut(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		// Freezing the clock keeps timer T (three round trips, at least 100 ms) from expiring and triggering another check with the next spare ID.
		ManualTimeProvider serverTime = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
		{
			EngineOptions = new DtlsEngineOptions { TimeProvider = serverTime }
		});
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using MovableUdpTransport inner = new(listener.LocalEndPoint);
		byte[] clientId = [0xC1, 0xC2, 0xC3, 0xC4];
		ConcurrentBag<string> spares = [];
		DtlsEngineOptions options = new()
		{
			ConnectionId = clientId,
			ConnectionIdGenerator = id =>
			{
				RandomNumberGenerator.Fill(id);
				spares.Add(Convert.ToHexString(id));
				return true;
			}
		};
		await using DtlsTransport client = new(inner, clientContext, options);
		await client.HandshakeAsync(cancellationToken);
		DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		// After the handshake each side asks the other for two spares.
		bool stocked = await WaitForAsync(() => AreStocked(client, server, serverTime), cancellationToken);
		int routed = listener.ConnectionIdCount;

		// Rebind as a NAT would; the server follows once the new address answers its challenge.
		inner.Move();
		await client.SendAsync("moved"u8.ToArray(), cancellationToken);
		await server.ReceiveAsync(new byte[16], cancellationToken);
		bool followed = await WaitForAsync(() => inner.LocalEndPoint.Equals(server.RemoteEndPoint), cancellationToken);
		await AssertRoundTripAsync(client, server, cancellationToken);
		List<string> afterMove = [.. inner.ReceivedSinceMove.Select(datagram => DtlsEngine.TryGetConnectionId(datagram, clientId.Length, out ReadOnlySpan<byte> id) ? Convert.ToHexString(id) : "")];
		// The client takes a spare of the server's on its own, as after a change of its local address.
		bool switched = client.UseNewPeerConnectionId();
		await AssertRoundTripAsync(client, server, cancellationToken);
		await server.DisposeAsync();
		bool removed = await WaitForAsync(() => listener.ConnectionIdCount is 0, cancellationToken);

		// 9147-9-9: "SHOULD use a new CID whenever sending on a new path": the challenge to the new address and all that follows carry spares of the client's (9853-9-1); the listener routes the connection's own spares, and drops them all when the connection ends.
		await Assert.That(stocked).IsTrue();
		await Assert.That(routed).IsEqualTo(3);
		await Assert.That(followed).IsTrue();
		await Assert.That(afterMove).Count().IsGreaterThanOrEqualTo(2);
		await Assert.That(afterMove).All(spares.Contains).Because($"after the move: {string.Join(",", afterMove)}; spares: {string.Join(",", spares)}");
		await Assert.That(afterMove.Distinct()).HasSingleItem();
		await Assert.That(switched).IsTrue();
		await Assert.That(removed).IsTrue();
	}

	[Test]
	[Covers("9146-6-1")]
	[Covers("9147-11-6")]
	[Covers("9853-3-3")]
	[Covers("9853-5.2-5")]
	[Arguments(true, DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck, true)]
	[Arguments(false, DtlsPeerAddressValidation.ReturnRoutabilityCheck, false)]
	public async Task ClientAtANewAddress_IsFollowedOnlyOnceChecked(bool clientChecks, DtlsPeerAddressValidation validation, bool followed, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		ManualTimeProvider serverTime = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
		{
			PeerAddressValidation = validation,
			EngineOptions = new DtlsEngineOptions { TimeProvider = serverTime }
		});
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.AllowReturnRoutabilityCheck = clientChecks;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using MovableUdpTransport inner = new(listener.LocalEndPoint);
		await using DtlsTransport client = new(inner, clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		await AssertRoundTripAsync(client, server, cancellationToken);

		// The old socket is gone, so a check on the old path goes unanswered and the new address is checked next (RFC 9853, Section 5.2), once timer T ran out.
		inner.Move();
		await client.SendAsync("moved"u8.ToArray(), cancellationToken);
		await server.ReceiveAsync(new byte[16], cancellationToken);
		TimeSpan timer = TimeSpan.Zero;
		server.WithSession(session => timer = session.Core.PathValidationTimeout);
		serverTime.Advance(timer);

		// RFC 9146, Section 6 and RFC 9147, Section 11: a client that cannot be checked stays at its old address.
		await Assert.That(await WaitForAsync(() => inner.LocalEndPoint.Equals(server.RemoteEndPoint), cancellationToken)).IsEqualTo(followed);
	}

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task ClientAtANewAddress_IsLogged_WhetherFollowedOrNot(bool clientChecks, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		using DtlsConfiguration serverContext = ServerContext(loggerFactory);
		// Freezing the clock keeps timer T (three round trips, at least 100 ms) from expiring and allowing another record to trigger a second check.
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
		{
			EngineOptions = new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }
		});
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.AllowReturnRoutabilityCheck = clientChecks;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using MovableUdpTransport inner = new(listener.LocalEndPoint);
		await using DtlsTransport client = new(inner, clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		EndPoint? before = server.RemoteEndPoint;

		inner.Move();
		for (int message = 0; message < 3; ++message)
		{
			await client.SendAsync("moved"u8.ToArray(), cancellationToken);
			await server.ReceiveAsync(new byte[16], cancellationToken);
		}

		if (clientChecks)
		{
			// The move is Information once the new address answered (RFC 9853, Section 5.1), and names both addresses; the check that led to it is Debug, as copies of the client's records from elsewhere start one too.
			await Assert.That(await WaitForAsync(() => log.WithId(101).Count is not 0, cancellationToken)).IsTrue();
			LogEntry moved = await Assert.That(log.WithId(101)).HasSingleItem();
			await Assert.That(moved.Category).IsEqualTo("Tls.DtlsTransport");
			await Assert.That(moved.Level).IsEqualTo(LogLevel.Information);
			await Assert.That(moved["RemoteEndPoint"]?.ToString()).IsEqualTo(before?.ToString());
			await Assert.That(moved["NewEndPoint"]?.ToString()).IsEqualTo(inner.LocalEndPoint.ToString());
			await Assert.That(log.WithId(100)).HasSingleItem();
		}
		else
		{
			// RFC 9146, Section 6: the client stays at its old address.
			// Every record from the new one is turned away, but the reason once.
			LogEntry kept = await Assert.That(log.WithId(102)).HasSingleItem();
			await Assert.That(kept.Level).IsEqualTo(LogLevel.Debug);
			await Assert.That(kept["Candidate"]?.ToString()).IsEqualTo(inner.LocalEndPoint.ToString());
			await Assert.That(log.WithId(101)).IsEmpty();
		}
	}

	[Test]
	[Covers("9147-11-6")]
	[Covers("9853-5.2-1")]
	[Covers("9853-5.2-3")]
	[Arguments(DtlsPeerAddressValidation.ReturnRoutabilityCheck)]
	[Arguments(DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck)]
	public async Task DatagramRacedFromAnotherAddress_DoesNotMoveTheConnection(DtlsPeerAddressValidation validation, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		// The fixed clock keeps timer T active until the response arrives on the old path.
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
		{
			PeerAddressValidation = validation,
			EngineOptions = new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }
		});
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using RacedUdpTransport inner = new(listener.LocalEndPoint);
		await using DtlsTransport client = new(inner, clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		EndPoint? before = server.RemoteEndPoint;

		// An off-path attacker forwards a copy of the client's next record from its own address, ahead of the original, which the server would then discard as a replay (RFC 9853, Section 8.1.2).
		// The test seals the record itself, as SendAsync first sends what the client has queued, such as its RequestConnectionId after the handshake.
		// The client's own datagrams wait until the server has taken the copy: each is newer, and over the old path ahead of the copy it would leave the copy no newer record whose address to check (RFC 9146, Section 6).
		inner.Hold();
		byte[] copy = [];
		client.WithSession(session => copy = session.Core.ProtectRecord(ContentType.ApplicationData, "raced"u8));
		await inner.Attacker.SendAsync(copy, listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[16], cancellationToken);
		inner.Release();
		bool attackerChallenged = await UdpReceiver.TryReceiveFromAsync(inner.Attacker, listener.LocalEndPoint, TimeSpan.FromSeconds(3), cancellationToken) is not null;

		// The basic check challenges the attacker's address, which cannot answer; the enhanced one asks the client on the old path, which answers there, and sends nothing to the attacker, as no datagram of the listener's at the attacker's socket shows, whatever comes there from elsewhere.
		await Assert.That(attackerChallenged).IsEqualTo(validation is DtlsPeerAddressValidation.ReturnRoutabilityCheck);
		await Assert.That(server.RemoteEndPoint?.ToString()).IsEqualTo(before?.ToString());
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	public async Task DatagramRacedFromAnAddressThatTheSystemRefusesToSendTo_IsLostAlone_AndTheConnectionGoesOn(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		// The fixed clock keeps timer T active until the challenge goes out.
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
		{
			EngineOptions = new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }
		});
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using RacedUdpTransport inner = new(listener.LocalEndPoint);
		await using DtlsTransport client = new(inner, clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		await AssertRoundTripAsync(client, server, cancellationToken);

		// The send to the attacker's address fails with EINVAL, as Linux refuses destination port 0, which a copy injected with source port 0 names.
		// A test cannot send from port 0 without raw sockets.
		int attackerPort = (inner.Attacker.Client.LocalEndPoint as IPEndPoint)?.Port ?? 0;
		int refused = 0;
		listener.Sending = to =>
		{
			if (SocketAddresses.ToEndPoint(to).Port == attackerPort)
			{
				Interlocked.Increment(ref refused);
				throw new SocketException((int)SocketError.InvalidArgument);
			}
		};

		// An attacker on the side of the path sends a copy of the client's next record ahead of the original, as in DatagramRacedFromAnotherAddress_DoesNotMoveTheConnection, and the basic check challenges the attacker's address.
		inner.Hold();
		byte[] copy = [];
		client.WithSession(session => copy = session.Core.ProtectRecord(ContentType.ApplicationData, "raced"u8));
		await inner.Attacker.SendAsync(copy, listener.LocalEndPoint, cancellationToken);
		await server.ReceiveAsync(new byte[16], cancellationToken);
		inner.Release();
		bool challenged = await WaitForAsync(() => Volatile.Read(ref refused) is not 0, cancellationToken);

		// The challenge that the system refused is lost alone, and the connection goes on with the client: one injected datagram does not end it.
		await Assert.That(challenged).IsTrue();
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	public async Task WithoutConnectionId_ANewAddressIsAStranger(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { ConnectionIdLength = 0 });
		using DtlsConfiguration clientContext = ClientContext();
		using MovableUdpTransport inner = new(listener.LocalEndPoint);
		await using DtlsTransport client = new(inner, clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		inner.Move();
		await client.SendAsync("lost"u8.ToArray(), cancellationToken);
		using CancellationTokenSource timeout = Within(TimeSpan.FromMilliseconds(500), cancellationToken);

		await Assert.That(async () => await server.ReceiveAsync(new byte[16], timeout.Token)).Throws<OperationCanceledException>();
	}

	/// <summary>
	/// A client socket that can hold back the client's datagrams, and the socket of an off-path attacker beside it; the client receives what comes from <paramref name="remote" /> alone (<see cref="UdpReceiver.ReceiveFromAsync" />).
	/// </summary>
	private sealed class RacedUdpTransport(IPEndPoint remote) : IDatagramTransport, IDisposable
	{
		private readonly UdpClient _udp = new(AnyPort);

		private TaskCompletionSource? _held;

		/// <summary>When and on which thread the test disposed the transport, or null; the receive tells it with a receive aborted unasked.</summary>
		private volatile string? _disposed;

		public UdpClient Attacker { get; } = new(AnyPort);

		/// <summary>Holds back the datagrams the client sends from now on until <see cref="Release" />.</summary>
		public void Hold()
		{
			_held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
		}

		/// <summary>Sends the held datagrams, in the order the client sent them, and those after them at once.</summary>
		public void Release()
		{
			_held?.TrySetResult();
		}

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			UdpReceiveResult result = await UdpReceiver.ReceiveFromAsync(_udp, remote, cancellationToken, () => _disposed is { } disposed ? $"the test disposed the transport at {disposed}" : "the test had not disposed the transport");
			result.Buffer.CopyTo(buffer);
			return result.Buffer.Length;
		}

		public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			// The transport sends one datagram at a time, so those held go out in order.
			if (_held is { } held)
			{
				await held.Task.WaitAsync(cancellationToken);
			}

			await _udp.SendAsync(datagram, remote, cancellationToken);
		}

		public void Dispose()
		{
			_disposed = $"{DateTime.Now:HH:mm:ss.fff} on thread {Environment.CurrentManagedThreadId}";
			_udp.Dispose();
			Attacker.Dispose();
		}
	}

	[Test]
	public async Task Listen_RefusesAClientContext(CancellationToken _)
	{
		using DtlsConfiguration clientContext = ClientContext();

		// A client context cannot answer a ClientHello, so the listener would accept nobody.
		await Assert.That(() => DtlsListener.Listen(AnyPort, clientContext)).Throws<ArgumentException>();
	}

	[Test]
	public async Task DatagramThatCannotBeRouted_DoesNotStopTheListener(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		// The cookie exchange of a new client's ClientHello throws, as it does under a context that cannot answer it.
		ContextField(listener) = clientContext;
		using DtlsEngine stranger = new(clientContext);
		stranger.Handshake([], out _);
		using UdpClient strangerSocket = new(AnyPort);
		foreach (byte[] datagram in SessionPump.Drain(stranger))
		{
			await strangerSocket.SendAsync(datagram, listener.LocalEndPoint, cancellationToken);
		}

		// The datagram is lost like any other, and the listener goes on routing those that come after it.
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(5), cancellationToken);
		await AssertRoundTripAsync(client, server, timeout.Token);
	}

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_context")]
	private static extern ref DtlsConfiguration ContextField(DtlsListener listener);

	[Test]
	public async Task AcceptAsync_ThrowsObjectDisposedExceptionNamingTheTypeInFull_WhetherDisposingEndedItOrCameBeforeIt(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		Task<DtlsTransport> accepting = listener.AcceptAsync(cancellationToken).AsTask();
		await listener.DisposeAsync();
		Exception? ended = await ProtocolTransports.CaptureAsync(accepting).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		Exception? after = await ProtocolTransports.CaptureAsync(listener.AcceptAsync(cancellationToken).AsTask());

		// Both exceptions use the fully qualified type name as ObjectName.
		await Assert.That(ended?.GetType()).IsEqualTo(typeof(ObjectDisposedException));
		await Assert.That(after?.GetType()).IsEqualTo(typeof(ObjectDisposedException));
		await Assert.That((ended as ObjectDisposedException)?.ObjectName).IsEqualTo(typeof(DtlsListener).FullName);
		await Assert.That((after as ObjectDisposedException)?.ObjectName).IsEqualTo(typeof(DtlsListener).FullName);
	}

	[Test]
	public async Task SocketThatFails_EndsAcceptAsyncAndTheConnections(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		using UdpClient other = new(AnyPort);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(5), cancellationToken);
		// Started once the binds are made, any of which the system may refuse, and bounded by its token rather than given up by a wait, so that a test that runs again after such a refusal, or fails at its bound, leaves no accept behind to fail unobserved as the listener is disposed.
		Task<DtlsTransport> accepting = listener.AcceptAsync(timeout.Token).AsTask();

		await FailTheSocketAsync(listener, other, cancellationToken);

		// AcceptAsync throws why nothing more arrives, and so does every call after it, at once, so that a loop of accepts ends rather than wait or spin; the connections see the end of their datagrams, and DisposeAsync does not throw again.
		SocketException? error = await Assert.That(async () => await accepting).Throws<SocketException>();
		SocketException? again = await Assert.That(async () => await listener.AcceptAsync(timeout.Token)).Throws<SocketException>();
		await Assert.That(error?.SocketErrorCode).IsEqualTo(SocketError.Shutdown);
		await Assert.That(again).IsSameReferenceAs(error);
		await Assert.That(async () => await server.ReceiveAsync(new byte[16], timeout.Token)).Throws<IOException>();
		await listener.DisposeAsync();
	}

	[Test]
	public async Task SocketThatFails_EndsTheHandshakesInProgress_WithTheListenersEnd(CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		using DtlsConfiguration serverContext = ServerContext(failures: failures);
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using UdpClient udp = new(AnyPort);
		UdpDatagramTransport path = new(udp, listener.LocalEndPoint);
		using DtlsEngine client = ClientEngine();
		// The ClientHello with the cookie starts a connection, whose handshake sends its flight and waits for the client's next one, which never comes.
		await SendClientHellosAsync(client, path, cancellationToken);

		_ = await TransportLifecycleTests.ReceiveAsync(path, cancellationToken);
		using UdpClient other = new(AnyPort);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		Task<DtlsTransport> accepting = listener.AcceptAsync(timeout.Token).AsTask();

		// The end of the receive loop ends the handshake with its connection.
		await FailTheSocketAsync(listener, other, cancellationToken);
		SocketException? error = await Assert.That(async () => await accepting).Throws<SocketException>();
		HandshakeFailure failure = await failures.NextAsync(timeout.Token);
		await listener.DisposeAsync();

		// The handshake failed with the listener's end, which AcceptAsync throws, rather than with its client, and the server logs it so.
		await Assert.That(error?.SocketErrorCode).IsEqualTo(SocketError.Shutdown);
		await Assert.That(failure.Exception).IsTypeOf<IOException>();
		await Assert.That(failure.Exception.InnerException).IsSameReferenceAs(error);
		await Assert.That(failures.Count).IsEqualTo(0);
	}

	[Test]
	[Covers("6347-4.1.1.1-6")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task SocketThatFailsToSendAConnectionsFlight_FailsThatHandshakeWithTheSocketsException_AndTheListenerGoesOn(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		HandshakeFailures handshakeFailures = new();
		using DtlsConfiguration serverContext = ServerContext(failures: handshakeFailures);
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(protocol);
		// The socket fails the first send of a connection, its first flight, as one that can no longer send from its address does, while the listener's own answers, those of the cookie exchange, go out.
		SocketException refusal = new((int)SocketError.AddressNotAvailable);
		int failures = 1;
		listener.Sending = _ =>
		{
			if (Interlocked.Exchange(ref failures, 0) is 1)
			{
				throw refusal;
			}
		};
		using UdpClient failedUdp = new(AnyPort);
		// The client's clock stands, so that it sends its ClientHello again for the cookie alone, and not once more after the failure, which would start another connection.
		await using DtlsTransport failed = new(new UdpDatagramTransport(failedUdp, listener.LocalEndPoint), clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		Task<Exception?> failedHandshake = ProtocolTransports.CaptureAsync(failed.HandshakeAsync(cancellationToken).AsTask());

		// The socket's failure fails that handshake alone, which the server logs as a failure of the transport with the socket's exception inside, as the socket of ConnectAsync fails its own, while AcceptAsync, which a SocketException ends, never sees it.
		HandshakeFailure failure = await handshakeFailures.NextAsync(cancellationToken);
		await Assert.That(failure.Exception).IsTypeOf<IOException>();
		await Assert.That(failure.Exception?.InnerException).IsSameReferenceAs(refusal);
		await Assert.That(failure.RemoteEndPoint.ToString()).IsEqualTo(failedUdp.Client.LocalEndPoint?.ToString());
		await failed.DisposeAsync();
		await failedHandshake;

		// The listener goes on accepting, and a send of the application's that the socket fails throws the same way.
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		await AssertRoundTripAsync(client, server, cancellationToken);
		listener.Sending = _ => throw refusal;
		IOException? sent = await Assert.That(async () => await server.SendAsync("pong"u8.ToArray(), cancellationToken)).Throws<IOException>();
		listener.Sending = null;
		await Assert.That(sent?.InnerException).IsSameReferenceAs(refusal);
	}

	[Test]
	[Covers("9846-6.1-9")]
	public async Task Disposing_ClosesTheConnectionsItHolds(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using MovableUdpTransport acceptedInner = new(listener.LocalEndPoint);
		await using DtlsTransport acceptedClient = new(acceptedInner, clientContext);
		await acceptedClient.HandshakeAsync(cancellationToken);
		await using DtlsTransport acceptedServer = await listener.AcceptAsync(cancellationToken);
		// A DTLS 1.2 client completes after the server's Finished, so this connection is complete on both sides, waiting in the backlog.
		using MovableUdpTransport waitingInner = new(listener.LocalEndPoint);
		await using DtlsTransport waitingClient = new(waitingInner, clientContext);
		await waitingClient.HandshakeAsync(cancellationToken);
		await Task.Delay(100, cancellationToken);

		await listener.DisposeAsync();

		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(5), cancellationToken);
		// RFC 9846, Section 6.1: the connection nobody accepted closes with close_notify while the socket can still carry it.
		await Assert.That(await waitingClient.ReceiveAsync(new byte[16], timeout.Token)).IsEqualTo(-1);
		// The accepted one ends rather than wait for datagrams the closed socket cannot bring, and without a close_notify it is no end of data.
		await Assert.That(async () => await acceptedServer.ReceiveAsync(new byte[16], timeout.Token)).Throws<IOException>();
		// Sending fails alike, rather than succeed without a socket to carry the datagram.
		await Assert.That(async () => await acceptedServer.SendAsync("lost"u8.ToArray(), timeout.Token)).Throws<IOException>();
	}

	[Test]
	public async Task DatagramsWaitingForAPausedHandshake_HoldNoMoreThanAMebibyteOfBuffers_AndTheRestAreDropped(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		TaskCompletionSource selecting = new(TaskCreationOptions.RunContinuationsAsynchronously);
		using DtlsConfiguration routing = PausingServerContext(selecting, loggerFactory);
		CheckingPool pool = new();
		IPEndPoint loopback = Socket.OSSupportsIPv6 ? new(IPAddress.IPv6Loopback, 0) : AnyPort;
		await using DtlsListener listener = DtlsListener.Listen(loopback, routing);
		listener.DatagramPool = pool;
		try
		{
			using UdpClient udp = new(loopback);
			UdpDatagramTransport path = new(udp, listener.LocalEndPoint);
			using DtlsEngine client = ClientEngine();
			// The ClientHello with the cookie starts a connection, whose handshake waits for the selector, during which its transport reads nothing.
			await SendClientHellosAsync(client, path, cancellationToken);

			await selecting.Task.WaitAsync(cancellationToken);
			long heldBefore = pool.HeldBytes;
			// Measure on the receive loop after it returned the rejected buffer, before it can rent the next.
			TaskCompletionSource<long> dropped = new(TaskCreationOptions.RunContinuationsAsynchronously);
			log.Logged = entry =>
			{
				if (entry.EventId is 219)
				{
					dropped.TrySetResult(pool.HeldBytes - heldBefore);
				}
			};

			// macOS refuses a datagram larger than the socket's send buffer, 9216 bytes by default.
			udp.Client.SendBufferSize = 64 * 1024;

			// Datagrams of 60,000 bytes from the client's address, as anyone may send from there, reach the byte limit far below the 256-datagram limit.
			// A bounded wait after each send allows for UDP loss.
			byte[] datagram = new byte[60_000];
			datagram[0] = 23;
			datagram[1] = 0xFE;
			datagram[2] = 0xFD;
			for (byte sent = 0; sent < 64 && !dropped.Task.IsCompleted; ++sent)
			{
				datagram[10] = sent;
				int rented = pool.Rented;
				await path.SendAsync(datagram, cancellationToken);
				await WaitForAsync(() => pool.Rented > rented, cancellationToken, attempts: 25);
			}

			// The queue holds up to a mebibyte of them, and drops the rest, as the network may, each logged at Debug.
			long held = await dropped.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
			await Assert.That(held).IsLessThanOrEqualTo(1 << 20);
			await Assert.That(log.WithId(219)[0].Level).IsEqualTo(LogLevel.Debug);
		}
		finally
		{
			await listener.DisposeAsync();
		}

		await Assert.That(await WaitForAsync(() => pool.Rented == pool.Returned, cancellationToken)).IsTrue();
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ConnectionThatStoppedReading_DropsWhatComesForIt_RatherThanHoldIt(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		using DtlsConfiguration serverContext = ServerContext(loggerFactory);
		// The server's clock moves only when the test says, so that a DTLS 1.3 connection stops reading once the test moves it past the reading after the peer's close_notify, and not before.
		ManualTimeProvider time = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
		{
			EngineOptions = new DtlsEngineOptions { TimeProvider = time }
		});
		CheckingPool pool = new();
		listener.DatagramPool = pool;
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		await AssertRoundTripAsync(client, server, cancellationToken);

		// The client closes, and the server, which the application keeps for what it may still send, reads the end of the data and then stops reading: a DTLS 1.2 connection at once, as it answers with its own close_notify, and one of DTLS 1.3 after reading on for what came before the close_notify.
		await client.ShutdownAsync(cancellationToken);
		int end = await server.ReceiveAsync(new byte[16], cancellationToken);
		for (int minute = 0; minute < 5 && !server.IsReadingStopped; ++minute)
		{
			time.Advance(TimeSpan.FromMinutes(1));
			await WaitForAsync(() => server.IsReadingStopped, cancellationToken, attempts: 10);
		}

		bool stopped = server.IsReadingStopped;
		await Task.Delay(200, cancellationToken);
		int heldBefore = pool.Rented - pool.Returned;
		int droppedBefore = log.WithId(215).Count;

		// Datagrams from the client's address, as anyone who sends from there may send.
		for (int count = 0; count < 8; ++count)
		{
			await udp.SendAsync(ForgedRecord(count), listener.LocalEndPoint, cancellationToken);
		}

		// Each is logged at Debug once its buffer went back, as the path copies a datagram before it looks whether to take it.
		bool dropped = await WaitForAsync(() => log.WithId(215).Count - droppedBefore >= 8, cancellationToken);
		bool returned = await WaitForAsync(() => pool.Rented - pool.Returned <= heldBefore, cancellationToken);

		// Nothing reads them, so the path drops them rather than hold them until the application disposes the connection.
		await Assert.That(end).IsEqualTo(-1);
		await Assert.That(stopped).IsTrue();
		await Assert.That(dropped).IsTrue();
		await Assert.That(returned).IsTrue().Because($"{pool.Rented - pool.Returned - heldBefore} datagrams are held");
	}

	[Test]
	public async Task ConnectionReleasedWithDatagramsWaiting_ReturnsTheirBuffersToThePool(CancellationToken cancellationToken)
	{
		TaskCompletionSource selecting = new(TaskCreationOptions.RunContinuationsAsynchronously);
		using DtlsConfiguration routing = PausingServerContext(selecting);
		CheckingPool pool = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, routing);
		listener.DatagramPool = pool;
		try
		{
			using UdpClient udp = new(AnyPort);
			UdpDatagramTransport path = new(udp, listener.LocalEndPoint);
			using DtlsEngine client = ClientEngine();
			// The ClientHello with the cookie starts a connection, whose handshake waits for the selector.
			await SendClientHellosAsync(client, path, cancellationToken);

			await selecting.Task.WaitAsync(cancellationToken);

			// Meanwhile the transport of the connection reads nothing, and what comes from the client's address waits for it, each in a buffer of the pool.
			int held = pool.Rented - pool.Returned;
			for (int count = 0; count < 8; ++count)
			{
				await path.SendAsync(ForgedRecord(count), cancellationToken);
			}

			await Assert.That(await WaitForAsync(() => pool.Rented - pool.Returned >= held + 8, cancellationToken)).IsTrue();
		}
		finally
		{
			// Disposing the listener stops the handshake and releases its transport.
			await listener.DisposeAsync();
		}

		// The datagrams that never reached the transport go back to the pool with it, rather than stay in a queue that nobody reads.
		await Assert.That(await WaitForAsync(() => pool.Rented == pool.Returned, cancellationToken)).IsTrue();
		await Assert.That(pool.HeldBytes).IsEqualTo(0L);
	}

	[Test]
	[Covers("9846-6.1-7")]
	public async Task Disposing_TellsTheClientsOfHandshakesInProgress_AndReportsNoFailureOfThem(CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		using DtlsConfiguration serverContext = ServerContext(failures: failures);
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using SemaphoreSlim release = new(0);
		TaskCompletionSource validating = new(TaskCreationOptions.RunContinuationsAsynchronously);
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls12);
		// Holds the client while the server waits for its second flight.
		clientOptions.CertificateValidator = new TestValidators.Wrapping(Trusting(Cert), (_, result) =>
		{
			validating.TrySetResult();
			release.Wait(TimeSpan.FromSeconds(20));
			return result;
		});
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext, new DtlsEngineOptions { HandshakeTimeout = TimeSpan.FromSeconds(15) });
		Task handshake = client.HandshakeAsync(cancellationToken).AsTask();
		await validating.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);

		await listener.DisposeAsync();
		release.Release();

		// RFC 9846, Section 6.1: the server's user_canceled and close_notify leave before the socket closes, so the client stops at once.
		// The handshake given up failed with the listener rather than with its client, and DisposeAsync, which waited for it, left no failure logged.
		TlsException? error = await Assert.That(async () => await handshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken)).Throws<TlsException>();
		await Assert.That(error?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
		await Assert.That(failures.Count).IsEqualTo(0);
	}

	[Test]
	[Covers("6347-4.2.7-1")]
	[Covers("9147-5.10-1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task FailedConnection_AnswersTheRepeatedFlightAfterItWasReleased(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(protocol, failures);
		using (clientContext)
		using (serverContext)
		{
			// The server's clock moves only when the test says, so that the deadline of the answers stays ahead however slow the machine.
			ManualTimeProvider time = new();
			await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
			{
				EngineOptions = new DtlsEngineOptions { TimeProvider = time }
			});
			using UdpClient udp = new(AnyPort);
			UdpDatagramTransport inner = new(udp, listener.LocalEndPoint);
			using DtlsEngine client = new(clientContext);
			List<byte[]> offending = await TransportLifecycleTests.FailAgainstAsync(client, inner, cancellationToken);
			await Assert.That((await failures.NextAsync(cancellationToken)).Exception).IsTypeOf<TlsException>();

			// After releasing the transport, the listener retains the alert so it can answer a retransmitted flight (RFC 9147, Section 5.10 and RFC 6347, Section 4.2.7).
			await Assert.That(await WaitForAsync(() => listener.LingeringCount is 1, cancellationToken)).IsTrue();
			time.Advance(TimeSpan.FromMilliseconds(150));
			byte[] answer = await RepeatUntilAnsweredAsync(inner, offending, cancellationToken);

			await Assert.That(TransportLifecycleTests.IsPlaintextAlert(answer, TlsAlertDescription.NoApplicationProtocol)).IsTrue();
			// The failed connection answered, rather than a new handshake that fails again, whose failure the server would log.
			using CancellationTokenSource quiet = Within(TimeSpan.FromMilliseconds(500), cancellationToken);
			await Assert.That(async () => await listener.AcceptAsync(quiet.Token)).Throws<OperationCanceledException>();
			await Assert.That(failures.Count).IsEqualTo(0);
		}
	}

	[Test]
	public async Task FailedHandshakes_WhileNobodyAccepts_TakeNeitherTheBacklogNorTheSlotOfAClientThatConnectsAfterThem(CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		(DtlsConfiguration failingContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(DtlsProtocols.Dtls13, failures);
		using (failingContext)
		using (serverContext)
		{
			// Room for one connection in the backlog and two handshakes at a time, and nobody accepts while three clients fail their handshakes, one after the other.
			await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
			{
				AcceptBacklog = 1,
				MaxPendingHandshakes = 2
			});
			for (int index = 0; index < 3; ++index)
			{
				using UdpClient udp = new(AnyPort);
				using DtlsEngine failing = new(failingContext);
				await TransportLifecycleTests.FailAgainstAsync(failing, new UdpDatagramTransport(udp, listener.LocalEndPoint), cancellationToken, retransmits: true);
				HandshakeFailure failure = await failures.NextAsync(cancellationToken);
				await Assert.That((failure.Exception as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
			}

			DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
			options.ApplicationProtocols = [new SslApplicationProtocol("b")];
			using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(options);
			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
			await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: timeout.Token);
			await using DtlsTransport server = await listener.AcceptAsync(timeout.Token);

			// The failures left the backlog and the slots to the client that came after them, whose connection AcceptAsync returns first.
			// Had each failure waited in the backlog, or for room in it, until AcceptAsync took it, the two slots would have been held, and the client's ClientHello dropped.
			await AssertRoundTripAsync(client, server, timeout.Token);
		}
	}

	[Test]
	public async Task FailedConnection_DoesNotHoldBackAClientThatStartsOver(CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(DtlsProtocols.Dtls12, failures);
		using (clientContext)
		using (serverContext)
		{
			// Freezing the clock forces the new handshake to replace the lingering failed connection.
			await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
			{
				EngineOptions = new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }
			});
			using UdpClient udp = new(AnyPort);
			using DtlsEngine client = new(clientContext);
			await TransportLifecycleTests.FailAgainstAsync(client, new UdpDatagramTransport(udp, listener.LocalEndPoint), cancellationToken);
			await Assert.That((await failures.NextAsync(cancellationToken)).Exception).IsTypeOf<TlsException>();
			await Assert.That(await WaitForAsync(() => listener.LingeringCount is 1, cancellationToken)).IsTrue();

			// From the same port, while the failed connection lingers there: a new association (RFC 9147, Section 5.11).
			DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls12);
			options.ApplicationProtocols = [new SslApplicationProtocol("b")];
			using DtlsConfiguration fixedContext = DtlsConfiguration.CreateClient(options);
			await using DtlsTransport restarted = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), fixedContext);
			// The frozen clock keeps the failed connection there, so this bound only keeps a broken listener from hanging the test.
			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
			await restarted.HandshakeAsync(timeout.Token);
			await using DtlsTransport accepted = await listener.AcceptAsync(timeout.Token);

			await AssertRoundTripAsync(restarted, accepted, timeout.Token);
		}
	}

	[Test]
	public async Task ClientThatStartsOver_WhereTheTimerOfTheFailedConnectionThrowsAsItStops_GetsTheSlotBackForTheClientHelloItSendsAgain(CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(DtlsProtocols.Dtls12, failures);
		using (clientContext)
		using (serverContext)
		{
			// The server's clock does not move, so the failed connection answers with its alert until the client starts over; one handshake at a time, so that a slot that the start over kept would turn the client away.
			TimerRefusingClock time = new();
			await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
			{
				MaxPendingHandshakes = 1,
				EngineOptions = new DtlsEngineOptions { TimeProvider = time }
			});
			using UdpClient udp = new(AnyPort);
			using DtlsEngine client = new(clientContext);
			await TransportLifecycleTests.FailAgainstAsync(client, new UdpDatagramTransport(udp, listener.LocalEndPoint), cancellationToken);
			await Assert.That((await failures.NextAsync(cancellationToken)).Exception).IsTypeOf<TlsException>();
			// The server logs the failure before it hands the connection over to linger.
			bool lingering = await WaitForAsync(() => listener.LingeringCount is 1, cancellationToken);

			// From the same port: the cookie of the new ClientHello ends the failed connection, whose timer the application's clock then fails to stop.
			// Only timers made before FailsToStopEarlierTimers is set throw as they stop, so the new connection, which starts while the test waits, stops its timers as usual.
			DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls12);
			options.ApplicationProtocols = [new SslApplicationProtocol("b")];
			using DtlsConfiguration fixedContext = DtlsConfiguration.CreateClient(options);
			await using DtlsTransport restarted = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), fixedContext);
			using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(15), cancellationToken);
			Task<Exception?> handshake;
			bool forgotten;
			time.FailsToStopEarlierTimers = true;
			try
			{
				handshake = ProtocolTransports.CaptureAsync(restarted.HandshakeAsync(timeout.Token).AsTask());
				forgotten = await WaitForAsync(() => listener.LingeringCount is 0, cancellationToken);
			}
			finally
			{
				time.FailsToStopEarlierTimers = false;
			}

			// The failed connection is forgotten all the same, its timer having thrown as it stopped, and the ClientHello that the client sends again a second later starts the new connection in the slot that the start over took and gave back.
			await Assert.That(await handshake.WaitAsync(timeout.Token)).IsNull();
			await using DtlsTransport accepted = await listener.AcceptAsync(timeout.Token);
			await Assert.That(lingering).IsTrue();
			await Assert.That(forgotten).IsTrue();
			await Assert.That(time.Refused).IsGreaterThan(0);
			await AssertRoundTripAsync(restarted, accepted, timeout.Token);
		}
	}

	[Test]
	[Covers("6347-4.2.7-1")]
	[Covers("9147-5.10-1")]
	public async Task FailedConnections_AnswerWithTheirAlertInPlaceOfTheirTransports_NoMoreAtOnceThanHandshakesMayRun(CancellationToken cancellationToken)
	{
		HandshakeFailures failures = new();
		(DtlsConfiguration clientContext, DtlsConfiguration serverContext) = MismatchedApplicationProtocols(DtlsProtocols.Dtls12, failures);
		using (clientContext)
		using (serverContext)
		{
			// Freezing the server clock keeps every failed connection available for alert retransmission.
			ManualTimeProvider time = new();
			await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
			{
				MaxPendingHandshakes = 2,
				EngineOptions = new DtlsEngineOptions { TimeProvider = time }
			});
			List<UdpClient> sockets = [];
			try
			{
				List<(UdpDatagramTransport Inner, List<byte[]> Offending)> clients = [];
				for (int index = 0; index < 3; ++index)
				{
					UdpClient udp = new(AnyPort);
					sockets.Add(udp);
					UdpDatagramTransport inner = new(udp, listener.LocalEndPoint);
					using DtlsEngine client = new(clientContext);
					clients.Add((inner, await TransportLifecycleTests.FailAgainstAsync(client, inner, cancellationToken, retransmits: true)));
					await Assert.That((await failures.NextAsync(cancellationToken)).Exception).IsTypeOf<TlsException>();
					// The session logs its failure before the listener releases its transport, which then answers in its place, or is forgotten.
					int answering = Math.Min(index + 1, 2);
					await Assert.That(await WaitForAsync(() => (listener.LingeringCount, listener.AddressCount) == (answering, answering), cancellationToken)).IsTrue();
				}

				// Each transport went at once, with its session and the datagrams that waited for it.
				// The first two connections answer with their alert in its place, and the third, beyond the limit of two, left nothing behind.
				// The limit bounds the state that clients failing on purpose could otherwise keep.
				await Assert.That(listener.LingeringCount).IsEqualTo(2);
				await Assert.That(listener.AddressCount).IsEqualTo(2);

				// RFC 6347, Section 4.2.7 recommends sending a new alert for a repeated offending record.
				// The listener limits these alerts to one per 100 ms.
				time.Advance(TimeSpan.FromMilliseconds(150));
				byte[] first = await RepeatUntilAnsweredAsync(clients[0].Inner, clients[0].Offending, cancellationToken);
				byte[] second = await RepeatUntilAnsweredAsync(clients[1].Inner, clients[1].Offending, cancellationToken);
				// At the deadline, three retransmission timeouts after the failure, the listener forgets them.
				time.Advance(TimeSpan.FromMinutes(1));

				await Assert.That(TransportLifecycleTests.IsPlaintextAlert(first, TlsAlertDescription.NoApplicationProtocol)).IsTrue();
				await Assert.That(TransportLifecycleTests.IsPlaintextAlert(second, TlsAlertDescription.NoApplicationProtocol)).IsTrue();
				await Assert.That(listener.LingeringCount).IsEqualTo(0);
				await Assert.That(listener.AddressCount).IsEqualTo(0);
			}
			finally
			{
				foreach (UdpClient udp in sockets)
				{
					udp.Dispose();
				}
			}
		}
	}

	[Test]
	public async Task AcceptedConnectionsThatFailed_AnswerWithTheirAlertOnceDisposed_NoMoreAtOnceThanHandshakesMayRun(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		// The fixed clock keeps the failed connection available for alert retransmission.
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions
		{
			MaxPendingHandshakes = 1,
			EngineOptions = new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() }
		});
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		await using DtlsTransport firstClient = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport firstServer = await listener.AcceptAsync(cancellationToken);
		await using DtlsTransport secondClient = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport secondServer = await listener.AcceptAsync(cancellationToken);

		// Both sessions fail with an alert, as when a record of the client breaks the rules, and the application disposes their connections.
		foreach (DtlsTransport server in (DtlsTransport[])[firstServer, secondServer])
		{
			FailSession(server);
			await server.DisposeAsync();
		}

		// The single lingering slot retains only the first connection's alert.
		await Assert.That(listener.LingeringCount).IsEqualTo(1);
		await Assert.That(listener.AddressCount).IsEqualTo(1);
	}

	[Test]
	public async Task DisposingTheListener_ForgetsEveryConnectionThatAnswersWithItsAlert_AndGivesTheirPlacesBack_WhateverStoppingTheirTimersThrew(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		TimerRefusingClock time = new();
		DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { TimeProvider = time } });
		int lingering;
		Exception? disposing;
		try
		{
			using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
			await using DtlsTransport firstClient = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
			await using DtlsTransport firstServer = await listener.AcceptAsync(cancellationToken);
			await using DtlsTransport secondClient = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
			await using DtlsTransport secondServer = await listener.AcceptAsync(cancellationToken);
			// Both connections retain their alerts after transport release.
			// Their expiry timers throw when disposed.
			foreach (DtlsTransport server in (DtlsTransport[])[firstServer, secondServer])
			{
				FailSession(server);
				await server.DisposeAsync();
			}

			lingering = listener.LingeringCount;
			time.FailsToStopTimers = true;
			disposing = await ProtocolTransports.CaptureAsync(listener.DisposeAsync().AsTask());
		}
		finally
		{
			time.FailsToStopTimers = false;
			await listener.DisposeAsync();
		}

		// Listener disposal logs the timer failures and frees both lingering slots.
		await Assert.That(lingering).IsEqualTo(2);
		await Assert.That(disposing).IsNull();
		await Assert.That(listener.LingeringCount).IsEqualTo(0);
		await Assert.That(listener.AddressCount).IsEqualTo(0);
		await Assert.That(listener.ConnectionIdCount).IsEqualTo(0);
	}

	[Test]
	public async Task FailedConnectionWhoseTimerThrowsAsItStopsAtTheDeadlineOfItsAlert_IsForgottenAllTheSame_AndTheTimerLogsWhatTheClockThrew(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		using DtlsConfiguration serverContext = ServerContext(loggerFactory);
		TimerRefusingClock time = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { TimeProvider = time } });
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		// The clock throws when the lingering alert's timer is disposed at its deadline.
		EndPoint? peer = server.RemoteEndPoint;
		FailSession(server);
		await server.DisposeAsync();
		int lingering = listener.LingeringCount;
		time.FailsToStopTimers = true;
		Exception? advancing = null;
		try
		{
			// Advancing the manual clock runs due callbacks on the calling thread.
			time.Advance(TimeSpan.FromMinutes(1));
		}
		catch (Exception exception)
		{
			advancing = exception;
		}
		finally
		{
			time.FailsToStopTimers = false;
		}

		// The callback logs the disposal exception and frees the slot.
		// An exception escaping a system timer callback could terminate the process.
		await Assert.That(lingering).IsEqualTo(1);
		await Assert.That(advancing).IsNull();
		await Assert.That((listener.AddressCount, listener.ConnectionIdCount, listener.LingeringCount)).IsEqualTo((0, 0, 0));
		List<LogEntry> logged = log.WithId(216);
		await Assert.That(logged.Count).IsEqualTo(1);
		await Assert.That(logged[0].Level).IsEqualTo(LogLevel.Warning);
		await Assert.That(logged[0].Exception?.Message).IsEqualTo(TimerRefusingClock.Refusal);
		await Assert.That(logged[0]["RemoteEndPoint"]?.ToString()).IsEqualTo(peer?.ToString());
	}

	[Test]
	public async Task FailedConnectionWhoseAlertTimerFiresAsItIsMade_IsForgotten_AndGivesItsPlaceBack(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		HastyClock time = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { TimeProvider = time } });
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		// The alert deadline fires during timer creation, before the transport hands the alert to the listener.
		FailSession(server);
		time.FiresTimersAtOnce = true;
		try
		{
			await server.DisposeAsync();
		}
		finally
		{
			time.FiresTimersAtOnce = false;
		}

		await Assert.That((listener.AddressCount, listener.ConnectionIdCount, listener.LingeringCount)).IsEqualTo((0, 0, 0));
	}

	[Test]
	public async Task FailedConnectionWhoseClockThrowsAsItAnswersDatagramsWithItsAlert_LogsWhatTheClockThrew_TheFirstAtWarning_AndTheRestAtDebug(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		using DtlsConfiguration serverContext = ServerContext(loggerFactory);
		FailingClock time = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { TimeProvider = time } });
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using UdpClient udp = new(AnyPort);
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		// Each datagram from the failed client's address triggers a clock read that throws a distinct exception.
		EndPoint? peer = server.RemoteEndPoint;
		FailSession(server);
		await server.DisposeAsync();
		int lingering = listener.LingeringCount;
		ConcurrentQueue<Exception> thrown = [];
		time.Failure = () =>
		{
			ClockFailure failure = new();
			thrown.Enqueue(failure);
			return failure;
		};
		time.Fails = true;
		const int datagrams = 5;
		bool logged;
		try
		{
			for (int sent = 0; sent < datagrams; ++sent)
			{
				await udp.SendAsync(new byte[] { 0 }, listener.LocalEndPoint, cancellationToken);
			}

			logged = await WaitForAsync(() => log.WithId(218).Count >= datagrams || log.WithId(209).Count is not 0, cancellationToken);
		}
		finally
		{
			time.Fails = false;
		}

		// A failed clock read suppresses that datagram's alert response while preserving the lingering connection and routing loop.
		// A per-connection flag independent of the clock limits warnings to one.
		// Subsequent failures log at Debug, as anyone may send from that address.
		List<LogEntry> answered = log.WithId(218);
		await Assert.That(lingering).IsEqualTo(1);
		await Assert.That(logged).IsTrue();
		await Assert.That(log.WithId(209)).IsEmpty();
		for (int index = 0; index < answered.Count; ++index)
		{
			await Assert.That(answered[index].Level).IsEqualTo(index is 0 ? LogLevel.Warning : LogLevel.Debug);
			await Assert.That(answered[index].Exception is { } exception && thrown.Contains(exception)).IsTrue();
			await Assert.That(answered[index]["RemoteEndPoint"]?.ToString()).IsEqualTo(peer?.ToString());
		}

		await Assert.That(listener.LingeringCount).IsEqualTo(1);
	}

	[Test]
	public async Task DatagramsThatCannotBeRoutedWhileTheClockThrows_LogTheFirstAtWarning_AndTheRestAtDebug(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		using DtlsConfiguration serverContext = ServerContext(loggerFactory);
		FailingClock time = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { TimeProvider = time } });
		// Reassembling the first ClientHello fragment requires a clock read.
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { DatagramMtu = 256 });
		client.Handshake([], out _);
		byte[] fragment = SessionPump.Drain(client)[0];
		using UdpClient udp = new(AnyPort);
		time.Fails = true;
		const int datagrams = 5;
		bool logged;
		try
		{
			for (int sent = 0; sent < datagrams; ++sent)
			{
				await udp.SendAsync(fragment, listener.LocalEndPoint, cancellationToken);
			}

			logged = await WaitForAsync(() => log.WithId(209).Count >= datagrams, cancellationToken);
		}
		finally
		{
			time.Fails = false;
		}

		// Each unauthenticated fragment triggers a failing clock read.
		// A clock-independent flag limits routing warnings to one and logs subsequent failures at Debug.
		List<LogEntry> failed = log.WithId(209);
		await Assert.That(logged).IsTrue();
		await Assert.That(failed).All(static entry => entry.Exception is ClockFailure);
		await Assert.That(failed.Count(static entry => entry.Level is LogLevel.Warning)).IsEqualTo(1);
		await Assert.That(failed[0].Level).IsEqualTo(LogLevel.Warning);
		await Assert.That(failed.Skip(1)).All(static entry => entry.Level is LogLevel.Debug);
	}

	[Test]
	public async Task ExceptionThatFailedTheRoutingOfADatagram_IsNotKeptOnceTheRoutingEnded(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		FailingClock time = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { TimeProvider = time } });
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { DatagramMtu = 256 });
		client.Handshake([], out _);
		byte[] fragment = SessionPump.Drain(client)[0];

		TaskCompletionSource<WeakReference> routed = new(TaskCreationOptions.RunContinuationsAsynchronously);
		time.Failure = () =>
		{
			time.Fails = false;
			ClockFailure failure = new();
			WeakReference reference = new(failure);
			// The next receive starts only after EndRouting has cleared the failure.
			listener.Receiving = () => routed.TrySetResult(reference);
			return failure;
		};

		using UdpClient udp = new(AnyPort);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);
		time.Fails = true;
		await udp.SendAsync(fragment, listener.LocalEndPoint, timeout.Token);
		WeakReference thrown = await routed.Task.WaitAsync(timeout.Token);

		// The receive loop may still have the exception on its stack.
		await CollectAsync(() => thrown.IsAlive, cancellationToken);
		await Assert.That(thrown.IsAlive).IsFalse();
	}

	[Test]
	public async Task FailedConnectionWhoseClockCannotStartTheTimerOfItsAlert_IsReleasedAllTheSame(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		TimerRefusingClock time = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { TimeProvider = time } });
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		// The clock refuses to create the linger timer after the session fails with an alert.
		FailSession(server);
		time.RefusesTimers = true;
		Exception? disposing;
		try
		{
			disposing = await ProtocolTransports.CaptureAsync(server.DisposeAsync().AsTask());
		}
		finally
		{
			time.RefusesTimers = false;
		}

		// Failure to create the timer releases the session, transport, listener entry and lingering slot.
		await Assert.That(disposing).IsNull();
		await Assert.That((listener.LingeringCount, listener.AddressCount, listener.ConnectionIdCount)).IsEqualTo((0, 0, 0));
	}

	[Test]
	public async Task FailedConnectionWhoseClockThrowsAsItsAlertIsHandedOver_IsReleasedWithoutAnsweringAgain_AndDisposingThrowsNothing(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		FailingClock time = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { TimeProvider = time } });
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		// The clock throws during transfer of the failed session's alert to the listener.
		FailSession(server);
		time.Failure = static () => new ClockFailure();
		time.Fails = true;
		Exception? disposing;
		try
		{
			disposing = await ProtocolTransports.CaptureAsync(server.DisposeAsync().AsTask());
		}
		finally
		{
			time.Fails = false;
		}

		// A failed handoff leaves no alert to resend.
		// Disposal completes and releases the transport, session and listener entry.
		await Assert.That(disposing).IsNull();
		await Assert.That((listener.LingeringCount, listener.AddressCount, listener.ConnectionIdCount)).IsEqualTo((0, 0, 0));
	}

	[Test]
	public async Task ConnectAsync_WhoseClockStopsAsTheFailedTransportIsReleased_ThrowsTheFailureOfTheHandshake(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		// The client rejects the server certificate with certificate_unknown.
		// The clock permits the session's failure timestamp, then throws during transport release when the listener takes over alert retransmission.
		StoppingClock time = new();
		using ILoggerFactory factory = LoggerFactory.Create(builder => builder.AddProvider(new ClockStoppingLoggerProvider(time)).SetMinimumLevel(LogLevel.Trace));
		DtlsClientOptions clientOptions = ClientOptions();
		clientOptions.CertificateValidator = new TestValidators.Delegating(static _ => CertificateValidationResult.Invalid(CertificateValidationError.Unspecified));
		clientOptions.LoggerFactory = factory;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(10), cancellationToken);

		Exception? error = await ProtocolTransports.CaptureAsync(DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, new DtlsEngineOptions { TimeProvider = time }, timeout.Token).AsTask());

		// ConnectAsync preserves the handshake exception when the subsequent transport cleanup also fails.
		await Assert.That(time.Stops).IsGreaterThan(0);
		await Assert.That(error).IsTypeOf<AuthenticationException>();
		await Assert.That((error?.InnerException as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.CertificateUnknown);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task EndedListener_ForgetsItsConnections_ThoseThatAnswerWithTheirAlertIncluded(bool socketFails, CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		// Manual time controls how long the failed connection answers with its alert.
		ManualTimeProvider time = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext, new DtlsListenerOptions { EngineOptions = new DtlsEngineOptions { TimeProvider = time } });
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		await using DtlsTransport failedClient = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport failedServer = await listener.AcceptAsync(cancellationToken);
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		FailSession(failedServer);
		await failedServer.DisposeAsync();
		bool lingered = listener.LingeringCount is 1;
		using UdpClient other = new(AnyPort);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(5), cancellationToken);

		if (socketFails)
		{
			Task<DtlsTransport> accepting = listener.AcceptAsync(timeout.Token).AsTask();
			await FailTheSocketAsync(listener, other, cancellationToken);
			await Assert.That(async () => await accepting).Throws<SocketException>();
		}
		else
		{
			await listener.DisposeAsync();
		}

		(int Addresses, int ConnectionIds, int Lingering) ended = (listener.AddressCount, listener.ConnectionIdCount, listener.LingeringCount);
		time.Advance(TimeSpan.FromMinutes(2));

		// Nothing more reaches the connections, so none keeps an entry that a client could take, neither before the deadline of the alert nor after it, when nothing is left to remove them; the one held sees the end of its datagrams.
		await Assert.That(lingered).IsTrue();
		await Assert.That(ended).IsEqualTo((0, 0, 0));
		await Assert.That((listener.AddressCount, listener.ConnectionIdCount, listener.LingeringCount)).IsEqualTo((0, 0, 0));
		await Assert.That(async () => await server.ReceiveAsync(new byte[16], timeout.Token)).Throws<IOException>();
	}

	[Test]
	public async Task DatagramThatFindsTheQueueOfItsConnectionFull_IsDropped_AndLoggedForThat(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		TaskCompletionSource selecting = new(TaskCreationOptions.RunContinuationsAsynchronously);
		using DtlsConfiguration routing = PausingServerContext(selecting, loggerFactory);
		CheckingPool pool = new();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, routing, new DtlsListenerOptions { ReceiveQueueCapacity = 1 });
		listener.DatagramPool = pool;
		try
		{
			using UdpClient udp = new(AnyPort);
			UdpDatagramTransport path = new(udp, listener.LocalEndPoint);
			using DtlsEngine client = ClientEngine();
			// The ClientHello with the cookie starts a connection whose handshake blocks in the selector, so its transport reads nothing.
			await SendClientHellosAsync(client, path, cancellationToken);

			await selecting.Task.WaitAsync(cancellationToken);
			int held = pool.Rented - pool.Returned;

			// Only the first of three datagrams fits in the single-entry queue.
			for (int count = 0; count < 3; ++count)
			{
				await path.SendAsync(ForgedRecord(count), cancellationToken);
			}

			// Each dropped datagram logs at Debug and returns its buffer once.
			// The pool throws for a buffer that comes back twice, which would log a datagram that could not be routed.
			await Assert.That(await WaitForAsync(() => log.WithId(207).Count is 2, cancellationToken)).IsTrue();
			LogEntry dropped = log.WithId(207)[0];
			await Assert.That(dropped.Level).IsEqualTo(LogLevel.Debug);
			await Assert.That(dropped["RemoteEndPoint"]?.ToString()).IsEqualTo(udp.Client.LocalEndPoint?.ToString());
			await Assert.That(dropped["Capacity"]).IsEqualTo(1);
			await Assert.That(pool.Rented - pool.Returned).IsEqualTo(held + 1);
			await Assert.That(log.WithId(209)).IsEmpty();
			await Assert.That(log.WithId(215)).IsEmpty();
		}
		finally
		{
			await listener.DisposeAsync();
		}

		await Assert.That(await WaitForAsync(() => pool.Rented == pool.Returned, cancellationToken)).IsTrue();
	}

	[Test]
	public async Task ClientGivenTheAddressOfAStaleConnection_MovesThereOnceItIsFree(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		// The server retains the connection after its client disappears.
		using MovableUdpTransport staleInner = new(listener.LocalEndPoint);
		await using DtlsTransport staleClient = new(staleInner, clientContext);
		await staleClient.HandshakeAsync(cancellationToken);
		await using DtlsTransport staleServer = await listener.AcceptAsync(cancellationToken);
		await staleClient.DisposeAsync();
		// Keeping both ports bound throughout the transfer prevents other sockets from acquiring either one.
		using UdpClient staleSocket = staleInner.GiveUpSocket();

		// The NAT assigns the stale connection's port to another client.
		using MovableUdpTransport inner = new(listener.LocalEndPoint);
		await using DtlsTransport client = new(inner, clientContext);
		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		using UdpClient firstSocket = inner.MoveTo(staleSocket);
		await client.SendAsync("moved"u8.ToArray(), cancellationToken);
		await server.ReceiveAsync(new byte[16], cancellationToken);
		// The return routability check of the new address finishes while the stale connection still holds it, which the server cannot show from outside.
		await Task.Delay(500, cancellationToken);

		// After the stale connection releases the address, the next client messages can complete migration.
		// Each message can start another check after the previous one expires.
		await staleServer.DisposeAsync();
		for (int attempt = 0; attempt < 20 && !inner.LocalEndPoint.Equals(server.RemoteEndPoint); ++attempt)
		{
			await client.SendAsync("again"u8.ToArray(), cancellationToken);
			await server.ReceiveAsync(new byte[16], cancellationToken);
			await Task.Delay(200, cancellationToken);
		}

		await Assert.That(inner.LocalEndPoint.Equals(server.RemoteEndPoint)).IsTrue();

		// No mapping is left at the first address, so a new client from there connects.
		using MovableUdpTransport newcomerInner = new(listener.LocalEndPoint, firstSocket);
		await using DtlsTransport newcomer = new(newcomerInner, clientContext);
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(5), cancellationToken);
		await newcomer.HandshakeAsync(timeout.Token);
		await using DtlsTransport newcomerServer = await listener.AcceptAsync(timeout.Token);
		await AssertRoundTripAsync(newcomer, newcomerServer, cancellationToken);
	}

	/// <summary>A fixed clock whose timers fire synchronously at creation when <see cref="FiresTimersAtOnce" /> is set, as a real timer may fire before its creator goes on.</summary>
	private sealed class HastyClock : TimeProvider
	{
		private readonly ManualTimeProvider _time = new();

		public bool FiresTimersAtOnce
		{
			get => Volatile.Read(ref field);
			set => Volatile.Write(ref field, value);
		}

		public override long TimestampFrequency => _time.TimestampFrequency;

		public override long GetTimestamp()
		{
			return _time.GetTimestamp();
		}

		public override DateTimeOffset GetUtcNow()
		{
			return _time.GetUtcNow();
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			ITimer timer = _time.CreateTimer(callback, state, dueTime, period);
			if (FiresTimersAtOnce)
			{
				callback(state);
			}

			return timer;
		}
	}

	/// <summary>
	/// An application clock that can refuse timer creation, fail disposal for all timers, or fail disposal only for timers created before the fault.
	/// </summary>
	private sealed class TimerRefusingClock : TimeProvider
	{
		public const string Refusal = "The timer service stopped.";

		private readonly ManualTimeProvider _time = new();

		/// <summary>The creation count assigns each timer a monotonically increasing ID.</summary>
		private long _made;

		/// <summary>The number of the last timer made before <see cref="FailsToStopEarlierTimers" /> was set.</summary>
		private long _lastEarlier;

		private int _refused;

		public bool RefusesTimers { get; set; }

		public bool FailsToStopTimers
		{
			get => Volatile.Read(ref field);
			set => Volatile.Write(ref field, value);
		}

		/// <summary>
		/// Only timers created before the flag is set fail on disposal, isolating existing connections from new ones.
		/// </summary>
		public bool FailsToStopEarlierTimers
		{
			get => Volatile.Read(ref field);
			set
			{
				Volatile.Write(ref _lastEarlier, Interlocked.Read(ref _made));
				Volatile.Write(ref field, value);
			}
		}

		/// <summary>How many timers threw as they were stopped.</summary>
		public int Refused => Volatile.Read(ref _refused);

		public override long TimestampFrequency => _time.TimestampFrequency;

		public override long GetTimestamp()
		{
			return _time.GetTimestamp();
		}

		public override DateTimeOffset GetUtcNow()
		{
			return _time.GetUtcNow();
		}

		/// <summary>Moves the clock, firing on this thread the timers that come due on the way.</summary>
		public void Advance(TimeSpan delta)
		{
			_time.Advance(delta);
		}

		public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
		{
			return RefusesTimers ? throw new InvalidOperationException(Refusal) : new RefusingTimer(this, Interlocked.Increment(ref _made), _time.CreateTimer(callback, state, dueTime, period));
		}

		/// <summary>Applies the configured disposal failure to timer <paramref name="number" />.</summary>
		private void Stopped(long number)
		{
			if (FailsToStopTimers || FailsToStopEarlierTimers && number <= Volatile.Read(ref _lastEarlier))
			{
				Interlocked.Increment(ref _refused);
				throw new InvalidOperationException(Refusal);
			}
		}

		private sealed class RefusingTimer(TimerRefusingClock clock, long number, ITimer inner) : ITimer
		{
			public bool Change(TimeSpan dueTime, TimeSpan period)
			{
				return inner.Change(dueTime, period);
			}

			public void Dispose()
			{
				inner.Dispose();
				clock.Stopped(number);
			}

			public ValueTask DisposeAsync()
			{
				Dispose();
				return ValueTask.CompletedTask;
			}
		}
	}

	/// <summary>
	/// After <see cref="Stop" />, one system-clock reading succeeds and subsequent readings throw.
	/// </summary>
	private sealed class StoppingClock : TimeProvider
	{
		public const string Stopped = "The clock stopped.";

		private int _stopped;

		/// <summary>The readings since <see cref="Stop" /> was called, the first of which went through.</summary>
		private int _readings;

		/// <summary>How many readings threw.</summary>
		public int Stops => Math.Max(Volatile.Read(ref _readings) - 1, 0);

		public override long TimestampFrequency => TimeProvider.System.TimestampFrequency;

		/// <summary>Lets the next reading through, and has every one after it throw.</summary>
		public void Stop()
		{
			Volatile.Write(ref _stopped, 1);
		}

		public override long GetTimestamp()
		{
			if (Volatile.Read(ref _stopped) is 1 && Interlocked.Increment(ref _readings) > 1)
			{
				throw new InvalidOperationException(Stopped);
			}

			return TimeProvider.System.GetTimestamp();
		}
	}

	/// <summary>Stops <paramref name="clock" /> when the session logs handshake failure, before the session timestamps that failure.</summary>
	private sealed class ClockStoppingLoggerProvider(StoppingClock clock) : ILoggerProvider
	{
		private const int HandshakeFailed = 3;

		public ILogger CreateLogger(string categoryName)
		{
			return new StoppingLogger(clock);
		}

		public void Dispose()
		{
		}

		private sealed class StoppingLogger(StoppingClock clock) : ILogger
		{
			public IDisposable? BeginScope<TState>(TState state) where TState : notnull
			{
				return null;
			}

			public bool IsEnabled(LogLevel logLevel)
			{
				return true;
			}

			public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
			{
				if (eventId.Id is HandshakeFailed)
				{
					clock.Stop();
				}
			}
		}
	}

	/// <summary>
	/// Invokes <see cref="Logging" /> synchronously for every category, event ID and level, allowing tests to pause the listener's receive loop at a logged event.
	/// </summary>
	private sealed class HookingLoggerProvider : ILoggerProvider
	{
		public Action<string, int>? Logging
		{
			get => Volatile.Read(ref field);
			set => Volatile.Write(ref field, value);
		}

		public ILogger CreateLogger(string categoryName)
		{
			return new HookingLogger(this, categoryName);
		}

		public void Dispose()
		{
		}

		private sealed class HookingLogger(HookingLoggerProvider provider, string category) : ILogger
		{
			public IDisposable? BeginScope<TState>(TState state) where TState : notnull
			{
				return null;
			}

			public bool IsEnabled(LogLevel logLevel)
			{
				return true;
			}

			public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
			{
				provider.Logging?.Invoke(category, eventId.Id);
			}
		}
	}

	/// <summary>
	/// Simulates NAT rebinding or transfer of a still-bound port between clients without making the port available to another socket.
	/// Each binding accepts datagrams only from the remote peer (<see cref="UdpReceiver.ReceiveFromAsync" />).
	/// <paramref name="udp" /> is a bound socket to take over, as one that another transport gave up (<see cref="GiveUpSocket" />, <see cref="MoveTo" />).
	/// </summary>
	private sealed class MovableUdpTransport(IPEndPoint remote, UdpClient udp) : IDatagramTransport, IDisposable
	{
		private readonly IPEndPoint _remote = remote;

		private volatile Binding _binding = new(udp);

		private Binding? _moved;

		/// <summary>Whether the transport gave up its socket to another (<see cref="GiveUpSocket" />), which disposing then leaves open.</summary>
		private bool _gaveUp;

		/// <summary>When the test disposed the transport, or null; a receive aborted unasked tells it.</summary>
		private volatile string? _disposed;

		/// <summary>When and to which port the transport last moved, or null; a receive aborted unasked tells it.</summary>
		private volatile string? _lastMove;

		public MovableUdpTransport(IPEndPoint remote)
			: this(remote, new UdpClient(AnyPort))
		{
		}

		/// <summary>The datagrams received on the socket of the last <see cref="Move" /> or <see cref="MoveTo" />.</summary>
		public ConcurrentQueue<byte[]> ReceivedSinceMove { get; private set; } = new();

		public EndPoint LocalEndPoint => _binding.Udp.Client.LocalEndPoint ?? throw new InvalidOperationException("The socket is not bound.");

		/// <summary>Rebinds to a new port, as a NAT hands out a new mapping.</summary>
		public void Move()
		{
			MoveTo(new UdpClient(AnyPort)).Dispose();
		}

		/// <summary>
		/// Takes ownership of the bound <paramref name="udp" />, cancels the previous socket's receive, and returns that socket still bound for transfer or disposal.
		/// </summary>
		public UdpClient MoveTo(UdpClient udp)
		{
			Binding previous = _binding;
			ReceivedSinceMove = new ConcurrentQueue<byte[]>();
			Binding next = new(udp);
			_moved = next;
			_binding = next;
			_lastMove = $"{DateTime.Now:HH:mm:ss.fff} to {udp.Client.LocalEndPoint}";
			previous.Moved.Cancel();
			return previous.Udp;
		}

		/// <summary>Gives up the socket, still bound, for another transport to take over once nothing receives on it; disposing then leaves it open.</summary>
		public UdpClient GiveUpSocket()
		{
			_gaveUp = true;
			return _binding.Udp;
		}

		public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			while (true)
			{
				Binding binding = _binding;
				using CancellationTokenSource receive = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, binding.Moved.Token);
				try
				{
					UdpReceiveResult result = await UdpReceiver.ReceiveFromAsync(binding.Udp, _remote, receive.Token, Describe);
					if (binding == _moved)
					{
						ReceivedSinceMove.Enqueue(result.Buffer);
					}

					result.Buffer.CopyTo(buffer);
					return result.Buffer.Length;
				}
				catch (Exception exception) when (exception is ObjectDisposedException or SocketException or IOException or OperationCanceledException && binding != _binding)
				{
					// Rebinding cancels the receive on the old socket.
					// Retrying on the new socket observes concurrent caller cancellation and prevents a socket-disposal error from terminating the DtlsTransport receive loop.
				}

				string Describe()
				{
					string disposed = _disposed is { } at ? $"the test disposed the transport at {at}" : "the test had not disposed the transport";
					string moved = _lastMove is { } move ? $"it last moved at {move}" : "it had not moved";
					return $"{disposed}, {moved}, and the receive was on {(binding == _binding ? "the current socket" : "a socket it had moved from")}";
				}
			}
		}

		public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			Binding binding = _binding;
			try
			{
				await binding.Udp.SendAsync(datagram, _remote, cancellationToken);
			}
			catch (Exception exception) when (exception is ObjectDisposedException or SocketException && binding != _binding)
			{
				// The socket moved meanwhile, so the datagram is lost, as one a NAT drops while it rebinds.
			}
		}

		public void Dispose()
		{
			_disposed = $"{DateTime.Now:HH:mm:ss.fff} on thread {Environment.CurrentManagedThreadId}";
			if (!_gaveUp)
			{
				_binding.Udp.Dispose();
			}
		}

		/// <summary>A socket of the transport, and what ends the receive on it once the transport moves from it.</summary>
		private sealed class Binding(UdpClient udp)
		{
			public UdpClient Udp { get; } = udp;

			public CancellationTokenSource Moved { get; } = new();
		}
	}

	/// <summary>
	/// Whether the client and the server of a connection hold two spares each; until then, moves the server's clock to its ACK timer once the timer is armed, as a clock that runs reaches it.
	/// </summary>
	/// <remarks>
	/// The client asks for its spares once the server acknowledged its Finished.
	/// If the client retransmits Finished twice before the first ACK arrives, that ACK names a record outside the last two transmission rounds the client tracks.
	/// Advancing the server clock lets its ACK timer acknowledge the retransmissions.
	/// </remarks>
	private static bool AreStocked(DtlsTransport client, DtlsTransport server, ManualTimeProvider serverTime)
	{
		if (SpareCount(client) is 2 && SpareCount(server) is 2)
		{
			return true;
		}

		TimeSpan? ack = null;
		server.WithSession(session => ack = session.Core.AckTimeout);
		if (ack is { } due && serverTime.IsArmedFor(due))
		{
			serverTime.Advance(due);
		}

		return false;
	}

	/// <summary>
	/// Connects over <paramref name="udp" />, exchanges data in both directions, and returns the server connection after silently dropping the client state so the next client can reuse the port.
	/// </summary>
	/// <remarks>
	/// Exchanging data drains earlier handshake retransmissions, including a repeated DTLS 1.2 final flight, before the next client takes the socket.
	/// The client's inner transport then sends nothing more, not even the close_notify of disposing.
	/// Keeping the socket bound reserves the client's port throughout the restart.
	/// </remarks>
	private static async Task<DtlsTransport> ConnectAndLoseTheClientAsync(DtlsListener listener, UdpClient udp, DtlsConfiguration clientContext, CancellationToken cancellationToken)
	{
		EndableTransport inner = new(new UdpDatagramTransport(udp, listener.LocalEndPoint));
		await using DtlsTransport client = new(inner, clientContext);
		await client.HandshakeAsync(cancellationToken);
		DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		await AssertRoundTripAsync(client, server, cancellationToken);
		inner.DropSends();
		return server;
	}

	/// <summary>Sends the ClientHello of <paramref name="client" /> over <paramref name="path" />, and then the one with the cookie of the listener's answer.</summary>
	private static async Task SendClientHellosAsync(DtlsEngine client, UdpDatagramTransport path, CancellationToken cancellationToken)
	{
		client.Handshake([], out _);
		foreach (byte[] datagram in SessionPump.Drain(client))
		{
			await path.SendAsync(datagram, cancellationToken);
		}

		SessionPump.Receive(client, [await TransportLifecycleTests.ReceiveAsync(path, cancellationToken)]);
		foreach (byte[] datagram in SessionPump.Drain(client))
		{
			await path.SendAsync(datagram, cancellationToken);
		}
	}

	/// <summary>Sends <paramref name="flight" /> until a datagram answers it, as a client does, and returns that datagram.</summary>
	/// <remarks><see cref="DtlsListener.LingeringCount" /> counts a failed connection a moment before its path has the alert to answer with, and the listener drops what comes in that moment.</remarks>
	private static async Task<byte[]> RepeatUntilAnsweredAsync(UdpDatagramTransport path, List<byte[]> flight, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = Within(TimeSpan.FromSeconds(20), cancellationToken);
		while (true)
		{
			foreach (byte[] datagram in flight)
			{
				await path.SendAsync(datagram, timeout.Token);
			}

			try
			{
				return await TransportLifecycleTests.ReceiveAsync(path, timeout.Token);
			}
			catch (TimeoutException)
			{
				// The flight goes out again.
			}
		}
	}

	/// <summary>Signals <paramref name="selecting" /> when server configuration selection begins, then waits for cancellation.</summary>
	private static DtlsConfiguration PausingServerContext(TaskCompletionSource selecting, ILoggerFactory? loggerFactory = null)
	{
		return DtlsConfiguration.CreateServer(new DtlsServerOptions
		{
			ServerConfigurationSelector = async (_, token) =>
			{
				selecting.TrySetResult();
				await Task.Delay(Timeout.Infinite, token);
				return null;
			},
			LoggerFactory = loggerFactory ?? NullLoggerFactory.Instance
		});
	}

	/// <summary>An application data record of epoch 1 numbered <paramref name="sequence" />, which does not authenticate, as anyone may send.</summary>
	private static byte[] ForgedRecord(int sequence)
	{
		return [23, 0xFE, 0xFD, 0, 1, 0, 0, 0, 0, 0, (byte)sequence, 0, 1, 0];
	}

	/// <summary>
	/// Has the socket of <paramref name="listener" /> fail as that of a socket shut down for receiving fails on Windows, with SocketError.Shutdown, which no datagram explains: the receive in progress takes one more datagram, which <paramref name="other" /> sends, and the next one fails.
	/// </summary>
	private static async Task FailTheSocketAsync(DtlsListener listener, UdpClient other, CancellationToken cancellationToken)
	{
		listener.Receiving = static () => throw new SocketException((int)SocketError.Shutdown);
		await other.SendAsync(new byte[] { 0 }, listener.LocalEndPoint, cancellationToken);
	}

	private static IPEndPoint AnyPort => new(IPAddress.Loopback, 0);

	/// <summary>Injects an internal_error into the server session.</summary>
	private static void FailSession(DtlsTransport server)
	{
		server.WithSession(static session => session.Core.FailWith(new InvalidOperationException("The test fails the connection."), TlsAlertDescription.InternalError));
	}

	/// <summary>Creates a listener with request state in an AsyncLocal.</summary>
	/// <remarks>Returning from this method releases the request's stack reference before collection.</remarks>
	[MethodImpl(MethodImplOptions.NoInlining)]
	private static (DtlsListener Listener, WeakReference Request) ListenWithinARequest(DtlsConfiguration serverContext)
	{
		AsyncLocal<object?> ambient = new();
		object request = new();
		ambient.Value = request;
		DtlsListener listener = DtlsListener.Listen(AnyPort, serverContext);
		ambient.Value = null;
		return (listener, new WeakReference(request));
	}
}
