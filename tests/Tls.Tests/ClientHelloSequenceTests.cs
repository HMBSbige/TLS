using System.Net;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Tests;

/// <summary>The message_seq at which a server takes a ClientHello (RFC 9147, Section 5.2; RFC 6347, Section 4.2.2).</summary>
public class ClientHelloSequenceTests : DtlsTestBase
{
	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	[Covers("9147-5.2-C1")]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	public async Task ClientHelloAheadOfTheInitialOne_IsDropped(DtlsProtocols protocol, bool cookieRequired)
	{
		ClientHelloVerifier.InitialHello hello = FirstClientHello(protocol);
		DtlsServerOptions options = ServerOptions();
		options.CookieRequired = cookieRequired;
		using DtlsEngine server = ServerEngine(options);
		// Both fragments share one record, with the out-of-order ClientHello before the initial ClientHello.
		byte[] fragment = Fragment(hello.Body, 7);
		byte[] datagram = new byte[RecordProtection.Dtls12HeaderSize + 2 * fragment.Length];
		RecordProtection.WriteDtls12Header(datagram, ContentType.Handshake, ProtocolVersion.Dtls12, hello.RecordSequence, 2 * fragment.Length);
		fragment.CopyTo(datagram, RecordProtection.Dtls12HeaderSize);
		Fragment(hello.Body, 0).CopyTo(datagram, RecordProtection.Dtls12HeaderSize + fragment.Length);

		server.Handshake(datagram, out _);

		// The answer, a HelloVerifyRequest, HelloRetryRequest or ServerHello, mirrors the initial ClientHello, which has message_seq 0.
		await Assert.That(MessageSequence(SessionPump.Drain(server)[0])).IsEqualTo((ushort)0);
	}

	[Test]
	[Covers("9147-5.2-3")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task LaterClientHelloWithoutACookie_IsDroppedUntilTheInitialOneArrives(DtlsProtocols protocol)
	{
		ClientHelloVerifier.InitialHello hello = FirstClientHello(protocol);
		using DtlsEngine server = ServerEngine();

		// Only a ClientHello that answers a HelloVerifyRequest or HelloRetryRequest follows message_seq 0, and it carries the cookie.
		server.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, 3, hello.Body, hello.RecordSequence), out _);
		bool answered = server.HasPendingOutput;
		server.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, 0, hello.Body, hello.RecordSequence + 1), out _);

		await Assert.That(answered).IsFalse();
		await Assert.That(MessageSequence(SessionPump.Drain(server)[0])).IsEqualTo((ushort)0);
	}

	[Test]
	public async Task Dtls12ClientHelloWithAForgedCookie_IsNotTakenByAServerWithoutCookies()
	{
		ClientHelloVerifier.InitialHello hello = FirstClientHello(DtlsProtocols.Dtls12);
		DtlsServerOptions options = ServerOptions();
		options.CookieRequired = false;
		using DtlsEngine server = ServerEngine(options);
		ClientHello forged = hello.Hello;
		forged.Cookie = [1, 2, 3, 4];

		server.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, 5, forged.Encode(), hello.RecordSequence), out _);
		byte[] answer = SessionPump.Drain(server).Single();

		// A ClientHello after message_seq 0 is taken only with a valid cookie, and one without is answered with a HelloVerifyRequest rather than the server's flight (RFC 6347, Section 4.2.1).
		await Assert.That((HandshakeType)answer[RecordProtection.Dtls12HeaderSize]).IsEqualTo(HandshakeType.HelloVerifyRequest);
	}

	[Test]
	public async Task Dtls13ClientHelloThatDropsTheCookieOfTheHelloRetryRequest_IsRefusedWithIllegalParameter()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		ClientHelloVerifier.InitialHello second = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");
		ClientHello stripped = new()
		{
			Random = second.Hello.Random,
			CipherSuites = second.Hello.CipherSuites,
			Extensions = [.. second.Hello.Extensions.Where(static extension => extension.Type is not (ushort)ExtensionType.Cookie)]
		};

		TlsException? failure = await Assert.That(() => server.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, second.MessageSequence, stripped.Encode(), second.RecordSequence), out _)).Throws<TlsException>();

		// message_seq 1 answers the HelloRetryRequest, so the ClientHello must carry its cookie to be taken.
		await Assert.That(second.MessageSequence).IsEqualTo((ushort)1);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-5.2-C1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ClientHelloWithTheCookieOfVerifyClientHello_IsTakenAtItsSequence(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(clientOptions);
		SocketAddress address = new IPEndPoint(IPAddress.Loopback, 5684).Serialize();
		byte[] response = new byte[4096];
		client.Handshake([], out _);
		serverContext.VerifyClientHello(SessionPump.Drain(client).Single(), address, response, out int written);
		SessionPump.Receive(client, [response.AsSpan(0, written).ToArray()]);
		byte[] second = SessionPump.Drain(client).Single();
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { RemoteAddress = address });

		DtlsClientHelloStatus status = serverContext.VerifyClientHello(second, address, response, out _);
		server.Handshake(second, out _);
		List<byte[]> flight = SessionPump.Drain(server);
		SessionPump.Receive(client, flight);
		new SessionPump(client, server).Exchange();

		// The session never saw the first ClientHello; the cookie shows that this one, at message_seq 1, answers the stateless retry.
		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Accepted);
		await Assert.That(MessageSequence(flight[0])).IsEqualTo((ushort)1);
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	/// <summary>The first ClientHello for <paramref name="protocol" /> in one record, with a P-256 key share in DTLS 1.3.</summary>
	private ClientHelloVerifier.InitialHello FirstClientHello(DtlsProtocols protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsEngine client = ClientEngine(options);
		client.Handshake([], out _);
		return ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");
	}

	private static byte[] Fragment(byte[] body, ushort sequence)
	{
		byte[] fragment = new byte[HandshakeMessage.HeaderSize + body.Length];
		HandshakeMessage.WriteHeader(fragment, HandshakeType.ClientHello, body.Length, sequence, 0, body.Length);
		body.CopyTo(fragment, HandshakeMessage.HeaderSize);
		return fragment;
	}

	/// <summary>The message_seq of the first handshake fragment in a datagram that starts with an unprotected record.</summary>
	private static ushort MessageSequence(byte[] datagram)
	{
		BufferReader reader = new(datagram.AsSpan(RecordProtection.Dtls12HeaderSize));
		return HandshakeMessage.ReadHeader(ref reader).Sequence;
	}
}
