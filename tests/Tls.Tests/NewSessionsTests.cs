using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// <see cref="EngineCore.NewSessions" /> counts sessions kept for resumption.
/// For a client with a target host, <see cref="EngineCore.NewSessionNotifications" /> also counts discarded zero-lifetime tickets in version 1.3.
/// </summary>
public class NewSessionsTests : ProtocolTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Client_CountsEachTicketItKeeps_InAFullHandshakeAndInAResumption(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using ProtocolPeers first = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> firstTickets = HandshakeEdits.RecordMessages(first.Server);
		first.Handshake();
		using ProtocolPeers second = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> secondTickets = HandshakeEdits.RecordMessages(second.Server);
		second.Handshake();

		// The client keeps each ticket the server sends, of a full handshake as of a resumption; the server keeps nothing, as the tickets hold the sessions.
		await Assert.That(second.Client.IsResumed).IsTrue();
		await Assert.That(firstTickets.Count(static message => message.Type is HandshakeType.NewSessionTicket)).IsGreaterThan(0);
		await Assert.That(first.Client.Core.NewSessions).IsEqualTo(firstTickets.Count(static message => message.Type is HandshakeType.NewSessionTicket));
		await Assert.That(second.Client.Core.NewSessions).IsEqualTo(secondTickets.Count(static message => message.Type is HandshakeType.NewSessionTicket));
		await Assert.That(first.Server.Core.NewSessions).IsEqualTo(0);
		await Assert.That(second.Server.Core.NewSessions).IsEqualTo(0);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task SessionId_CountsForBothSides_ButNotWhenAResumptionPutsTheSessionBack(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketsPerHandshake = 0;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);

		using ProtocolPeers first = endpoints.Connect();
		using ProtocolPeers second = endpoints.Connect();

		// A full handshake without a ticket gives the session an ID, under which the client and the server keep it.
		// The resumption by that ID keeps no new session, though the client puts the one it resumed back for the next.
		await Assert.That(first.Client.Core.NewSessions).IsEqualTo(1);
		await Assert.That(first.Server.Core.NewSessions).IsEqualTo(1);
		await Assert.That(second.Client.IsResumed).IsTrue();
		await Assert.That(second.Client.Core.NewSessions).IsEqualTo(0);
		await Assert.That(second.Server.Core.NewSessions).IsEqualTo(0);
		await Assert.That(endpoints.CachedTickets).IsEqualTo(1);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithoutATargetHost_KeepsNoTicket(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.TargetHost = null;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, ServerOptions());

		using ProtocolPeers peers = endpoints.Connect();

		// Tickets go per server name (RFC 9846, Appendix C.4), so a client without one keeps none of those that the server sends, and learns of none.
		await Assert.That(peers.Client.Core.NewSessions).IsEqualTo(0);
		await Assert.That(peers.Client.Core.NewSessionNotifications).IsEqualTo(0);
		await Assert.That(endpoints.CachedTickets).IsEqualTo(0);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketOfLifetimeZero_IsDropped_ButCountsAsANewSessionThatTheServerGave(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using ProtocolPeers peers = endpoints.CreatePeers();
		int tickets = 0;
		// Each ticket says a lifetime of 0, in its first four bytes.
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.NewSessionTicket)
			{
				return body;
			}

			++tickets;
			return [0, 0, 0, 0, .. body.AsSpan(4)];
		};
		peers.Handshake();
		peers.DeliverPending();

		// A zero lifetime discards the ticket immediately (RFC 9846, Section 4.7.1), so the client keeps none.
		// It still reports a new session for each.
		await Assert.That(tickets).IsGreaterThan(0);
		await Assert.That(peers.Client.Core.NewSessions).IsEqualTo(0);
		await Assert.That(endpoints.CachedTickets).IsEqualTo(0);
		await Assert.That(peers.Client.Core.NewSessionNotifications).IsEqualTo(tickets);
	}
}
