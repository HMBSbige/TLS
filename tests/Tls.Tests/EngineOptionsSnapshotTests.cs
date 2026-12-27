using CryptoBase.X509;
using System.Net;
using System.Net.Sockets;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Tests;

/// <summary>
/// The options of an engine, a transport or a listener are taken as they stand when it is created: an application that keeps one options object for its connections, and changes it for the next, changes none that came before.
/// </summary>
public class EngineOptionsSnapshotTests : DtlsTestBase
{
	[Test]
	public async Task Engine_KeepsTheHandshakeTimeoutItWasCreatedWith()
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using DtlsEngine client = ClientEngine(options: options);
		client.Handshake([], out _);

		// Meant for the connections to come; the engine counts the 40 seconds it was created with.
		options.HandshakeTimeout = TimeSpan.FromSeconds(1);
		time.Advance(TimeSpan.FromSeconds(2));

		await Assert.That(() => client.HandleTimeout()).ThrowsNothing();
		await Assert.That(client.GetNextTimeout()).IsNotNull();
	}

	[Test]
	public async Task Engine_AsksForTheRetryTrustAnchorIdItWasCreatedWith()
	{
		TrustAnchorId id = TrustAnchorId.Parse("32473.1");
		DtlsEngineOptions options = new() { RetryTrustAnchorId = id };
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);

		// The connections to come retry nothing.
		options.RetryTrustAnchorId = null;
		byte[]? extension = Conformance.ConformanceHandshake.FirstClientHello(client).FindExtension(ExtensionType.TrustAnchors);

		await Assert.That(extension).IsSequenceEqualTo(ExtensionCodec.WriteTrustAnchorIds([id]));
	}

	[Test]
	[CoversIndirectly("9147-11-3")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ServerEngine_ChecksTheCookieAgainstTheAddressItWasCreatedWith(bool changedInPlace)
	{
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		SocketAddress address = new IPEndPoint(IPAddress.Loopback, 5684).Serialize();
		byte[] buffer = new byte[4096];
		byte[] response = new byte[4096];
		client.Handshake([], out _);
		client.DrainPendingOutput(buffer, out int length);
		serverContext.VerifyClientHello(buffer.AsSpan(0, length), address, response, out int written);
		client.Handshake(response.AsSpan(0, written), out _);
		client.DrainPendingOutput(buffer, out length);
		DtlsEngineOptions options = new() { RemoteAddress = address };
		using DtlsEngine server = new(serverContext, options);

		// The application moves on to the next client, by a new address or by reusing the object of this one.
		if (changedInPlace)
		{
			new IPEndPoint(IPAddress.Loopback, 5685).Serialize().Buffer.CopyTo(address.Buffer);
		}
		else
		{
			options.RemoteAddress = new IPEndPoint(IPAddress.Loopback, 5685).Serialize();
		}

		server.Handshake(buffer.AsSpan(0, length), out _);
		server.DrainPendingOutput(response, out written);
		HandshakeType answer = (HandshakeType)response[RecordProtection.Dtls12HeaderSize];
		SessionPump.Receive(client, [response.AsSpan(0, written).ToArray()]);
		new SessionPump(client, server).Exchange();

		// The cookie is bound to the address the engine was created with, which the engine still checks it against: it takes the cookie and goes on with its ServerHello, rather than answer with a fresh cookie of its own.
		await Assert.That(answer).IsEqualTo(HandshakeType.ServerHello);
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	public async Task Engine_TakesTheDatagramMtuSetOnIt()
	{
		DtlsEngineOptions options = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, options);
		options.DatagramMtu = 256;

		// The engine tracks path MTU independently of later changes to the options.
		await Assert.That(client.DatagramMtu).IsEqualTo(1200);
		client.DatagramMtu = 300;
		client.Handshake([], out _);
		byte[] datagram = new byte[2048];
		List<int> lengths = [];
		while (client.HasPendingOutput)
		{
			client.DrainPendingOutput(datagram, out int length);
			lengths.Add(length);
		}

		await Assert.That(lengths.Count).IsGreaterThan(1);
		await Assert.That(lengths).All(static length => length is > 0 and <= 300);
	}

	[Test]
	[CoversIndirectly("9147-5.10-3")]
	public async Task Transport_KeepsTheHandshakeTimeoutItWasCreatedWith(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext();
		using DtlsConfiguration serverContext = ServerContext();
		DtlsEngineOptions options = new();
		(IDatagramTransport clientTransport, IDatagramTransport serverTransport) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport client = new(clientTransport, clientContext, options);
		await using DtlsTransport server = new(serverTransport, serverContext, options);

		// A deadline that no handshake meets, meant for the connections to come.
		options.HandshakeTimeout = TimeSpan.FromTicks(1);

		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		await AssertRoundTripAsync(client, server, cancellationToken);
	}

	[Test]
	public async Task Listener_KeepsTheOptionsItWasStartedWith(CancellationToken cancellationToken)
	{
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsConfiguration clientContext = ClientContext();
		DtlsListenerOptions options = new();
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, options);

		// Options that Listen would refuse, and a deadline that no handshake meets: the listener checked those it was started with, and keeps them.
		options.EngineOptions.HandshakeTimeout = TimeSpan.FromTicks(1);
		options.EngineOptions.DatagramMtu = 1;
		options.ConnectionIdLength = 300;
		using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
		await using DtlsTransport client = new(new UdpDatagramTransport(udp, listener.LocalEndPoint), clientContext);

		await client.HandshakeAsync(cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		await AssertRoundTripAsync(client, server, cancellationToken);
		int connectionIdLength = -1;
		server.WithSession(session => connectionIdLength = session.LocalConnectionId.Length);
		await Assert.That(connectionIdLength).IsEqualTo(8);
	}
}
