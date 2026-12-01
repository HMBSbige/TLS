using System.Buffers.Binary;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Engine;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>The session tickets of TLS 1.2 and DTLS 1.2 (RFC 5077, Sections 3.3, 3.4, 4 and 5.7).</summary>
public class Rfc5077SessionTicketTests : DtlsTestBase
{
	[Test]
	[Covers("5077-3.3-4")]
	[Covers("5077-3.3-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task TicketBeforeAForgedServerFinished_IsNotKept(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			// The NewSessionTicket goes ahead of the ChangeCipherSpec and the Finished, which fails to verify.
			first.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.Finished ? [.. body.AsSpan(0, body.Length - 1), (byte)(body[^1] ^ 1)] : body;
			await Assert.That(Refusal(first, first.Client)).IsEqualTo(TlsAlertDescription.DecryptError);
			await Assert.That(PlaintextMessages(protocol, first.ServerSent).Select(static message => message.Type)).Contains(HandshakeType.NewSessionTicket);
		}

		ClientHello hello = ClientHelloIn(protocol, ProtocolPeers.FirstFlight(endpoints.ClientConfiguration));

		// 5077-3.3-4: "The client MUST NOT treat the ticket as valid until it has verified the server's Finished message", so it has none to offer.
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)).IsNotNull().And.IsEmpty();
	}

	[Test]
	[Covers("5077-3.3-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task EarlierTicket_StillResumesAfterTheServerIssuedANewOne(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		byte[] firstTicket;
		using (ProtocolPeers first = endpoints.Connect())
		{
			firstTicket = Ticket(LastMessage(protocol, first.ServerSent, HandshakeType.NewSessionTicket));
		}

		// A handshake takes the session it offers from the client's cache, so the second and third connections each need one.
		DuplicateSession(endpoints.ClientConfiguration);
		using (ProtocolPeers second = endpoints.CreatePeers())
		{
			// The resuming server sends its new ticket and waits for the client's Finished, after a cookie exchange in DTLS (RFC 6347, Section 4.2.1).
			List<byte[]> flight = second.DeliverTo(second.Server, second.Start());
			if (PlaintextMessages(protocol, flight) is [{ Type: HandshakeType.HelloVerifyRequest }])
			{
				flight = second.DeliverTo(second.Server, second.DeliverTo(second.Client, flight));
			}

			await Assert.That(PlaintextMessages(protocol, flight).Select(static message => message.Type)).Contains(HandshakeType.NewSessionTicket);
			await Assert.That(second.Server.IsHandshakeComplete).IsFalse();
			await Assert.That(Convert.ToHexString(Ticket(LastMessage(protocol, flight, HandshakeType.NewSessionTicket)))).IsNotEqualTo(Convert.ToHexString(firstTicket));

			// 5077-3.3-6: "The server MUST NOT assume that the client actually received the updated ticket until it successfully verifies the client's Finished message", so the ticket it replaces still resumes, as a client that lost the new one offers it.
			using (ProtocolPeers third = OfferingTicket(endpoints, firstTicket))
			{
				third.Handshake();
				await Assert.That(third.Server.IsResumed).IsTrue();
				await Assert.That(third.Client.IsResumed).IsTrue();
			}

			second.DeliverTo(second.Server, second.DeliverTo(second.Client, flight));
			await Assert.That(second.Server.IsResumed).IsTrue();
		}

		using ProtocolPeers peers = OfferingTicket(endpoints, firstTicket);
		peers.Handshake();

		// This server keeps no record of issued tickets, so the ticket it replaced still resumes even after it verified the client's Finished.
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5077-3.4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task FullHandshakePromisingATicket_HasAnEmptySessionId(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);

		ServerHello hello = ServerHello.Parse(LastMessage(protocol, peers.ServerSent, HandshakeType.ServerHello));

		// 5077-3.4-1: "If a server is planning on issuing a session ticket to a client that does not present one, it SHOULD include an empty Session ID in the ServerHello."
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)).IsNotNull().And.IsEmpty();
		await Assert.That(hello.SessionId).IsEmpty();
		await Assert.That(PlaintextMessages(protocol, peers.ServerSent).Select(static message => message.Type)).Contains(HandshakeType.NewSessionTicket);
	}

	[Test]
	[Covers("5077-3.4-5")]
	[Covers("7925-7-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task TicketThatDoesNotOpen_IsNotReplacedByTheSessionId(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();

		using ProtocolPeers peers = endpoints.CreatePeers();
		byte[] sessionId = [];
		// A damaged ticket beside the session ID that comes with it (RFC 5077, Section 3.4).
		peers.Client.Core.OutgoingMessageFilter = EditClientHello(hello =>
		{
			sessionId = hello.SessionId;
			byte[] ticket = hello.FindExtension(ExtensionType.SessionTicket) ?? [];
			return With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.SessionTicket, [.. ticket.AsSpan(0, ticket.Length - 1), (byte)(ticket[^1] ^ 1)])));
		}, protocol.IsStream);
		peers.Handshake();

		ServerHello serverHello = ServerHello.Parse(LastMessage(protocol, peers.ServerSent, HandshakeType.ServerHello));

		// 5077-3.4-5: "If a ticket is presented by the client, the server MUST NOT attempt to use the Session ID in the ClientHello for stateful session resumption": a full handshake, whose ServerHello does not echo the session ID.
		await Assert.That(sessionId).IsNotEmpty();
		await Assert.That(peers.Server.IsResumed).IsFalse();
		await Assert.That(Convert.ToHexString(serverHello.SessionId)).IsNotEqualTo(Convert.ToHexString(sessionId));
		await Assert.That(PlaintextMessages(protocol, peers.ServerSent).Select(static message => message.Type)).Contains(HandshakeType.Certificate);
	}

	[Test]
	[Covers("5077-4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task TicketOfAnotherFormat_IsKeptAndSentAsIs(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		// Bytes in no format of RFC 5077, Section 4, lifetime hint one hour.
		byte[] opaque = Encoding.ASCII.GetBytes("any server's own ticket format");
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			first.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.NewSessionTicket ? [0, 0, 0x0e, 0x10, (byte)(opaque.Length >> 8), (byte)opaque.Length, .. opaque] : body;
			first.Handshake();
		}

		ClientHello hello = ClientHelloIn(protocol, ProtocolPeers.FirstFlight(endpoints.ClientConfiguration));

		// 5077-4-1: "Clients MUST NOT examine the ticket under the assumption that it complies with this document."
		await Assert.That(Hex(hello.FindExtension(ExtensionType.SessionTicket))).IsEqualTo(Convert.ToHexString(opaque));
	}

	[Test]
	[Covers("5077-5.7-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Ticket_DoesNotCarryTheSessionStateInTheClear(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		peers.Handshake();

		byte[] ticket = Ticket(LastMessage(protocol, peers.ServerSent, HandshakeType.NewSessionTicket));

		// 5077-5.7-1 requires confidentiality for the master secret, server name and client certificate in the ticket.
		// The ticket itself needs encryption because TLS 1.2 sends NewSessionTicket before ChangeCipherSpec.
		await Assert.That(ticket.AsSpan().IndexOf("localhost"u8)).IsEqualTo(-1);
		await Assert.That(ticket.AsSpan().IndexOf(clientCertificate.RawData.AsSpan(clientCertificate.RawData.Length - 32))).IsEqualTo(-1);
		await Assert.That(ticket.Length).IsGreaterThan(clientCertificate.RawData.Length);
	}

	/// <summary>The ticket of a NewSessionTicket of 1.2: lifetime_hint, then opaque ticket&lt;0..2^16-1&gt; (RFC 5077, Section 3.3).</summary>
	private static byte[] Ticket(byte[] body)
	{
		return body.AsSpan(6, BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(4))).ToArray();
	}

	/// <summary>Adds beside the session that the client keeps a copy with a secret of its own, which the next handshake takes first.</summary>
	private static void DuplicateSession(TlsConfigurationBase clientConfiguration)
	{
		ContextSettings settings = clientConfiguration.AcquireSettings();
		try
		{
			ResumptionCache cache = settings.ClientTickets ?? throw new InvalidOperationException("No ticket cache.");
			ClientTicket session = cache.Take("localhost", DateTimeOffset.UtcNow) ?? throw new InvalidOperationException("No session.");
			cache.Add("localhost", session, TimeProvider.System);
			cache.Add("localhost", new ClientTicket
			{
				Protocol = session.Protocol,
				Suite = session.Suite,
				Ticket = session.Ticket,
				SessionId = session.SessionId,
				Secret = [.. session.Secret],
				MaxFragmentLength = session.MaxFragmentLength,
				ReceivedAt = session.ReceivedAt,
				AuthenticatedAt = session.AuthenticatedAt,
				ExpiresAt = session.ExpiresAt,
				PeerChain = session.PeerChain,
				PeerCertificateType = session.PeerCertificateType
			}, TimeProvider.System);
		}
		finally
		{
			settings.Release();
		}
	}

	/// <summary>New peers of <paramref name="endpoints" /> whose client offers <paramref name="ticket" /> in place of the ticket of the session it resumes.</summary>
	private static ProtocolPeers OfferingTicket(ProtocolEndpoints endpoints, byte[] ticket)
	{
		ProtocolPeers peers = endpoints.CreatePeers();
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.SessionTicket, ticket)), endpoints.Protocol.IsStream);
		return peers;
	}
}
