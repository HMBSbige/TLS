using Tls.Protocol;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>Tests the version policy for connection IDs in <see cref="DtlsEngineOptions.ConnectionIdProtocols" /> (RFC 9146, Section 8).</summary>
public class Rfc9146ConnectionIdRefusalTests : DtlsTestBase
{
	private static readonly byte[] ClientId = [0xC1, 0xC2, 0xC3, 0xC4];
	private static readonly byte[] ServerId = [0x51, 0x52, 0x53, 0x54];

	[Test]
	[Covers("9146-8-1")]
	[Covers("9146-8-2")]
	[Covers("9853-3-1")]
	[Covers("9853-9-2")]
	[Arguments(AllProtocols, AllProtocols, AllProtocols, true)]
	[Arguments(DtlsProtocols.Dtls12, AllProtocols, AllProtocols, true)]
	[Arguments(AllProtocols, DtlsProtocols.Dtls13, AllProtocols, false)]
	[Arguments(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13, AllProtocols, false)]
	[Arguments(DtlsProtocols.Dtls13, DtlsProtocols.Dtls13, AllProtocols, true)]
	[Arguments(DtlsProtocols.Dtls13, DtlsProtocols.None, AllProtocols, false)]
	public async Task Client_OffersConnectionIdOnlyWhereNoOfferedVersionRefusesIt(DtlsProtocols offered, DtlsProtocols clientAllows, DtlsProtocols serverAllows, bool offeredId)
	{
		(ClientHello hello, DtlsEngine client, DtlsEngine server) = Connect(offered, clientAllows, serverAllows);
		using (client)
		using (server)
		{
			byte[] toServer = SessionPump.Write(client, "ping"u8);
			byte[] toClient = SessionPump.Write(server, "pong"u8);

			// 9146-8-1 and 9146-8-2 allow deployments concerned about multihoming to refuse CIDs for DTLS 1.2 or entirely.
			// The client omits connection_id and its dependent rrc extension whenever negotiation could select a refused version.
			await Assert.That(hello.FindExtension(ExtensionType.ConnectionId) is not null).IsEqualTo(offeredId);
			await Assert.That(hello.FindExtension(ExtensionType.ReturnRoutabilityCheck) is not null).IsEqualTo(offeredId);
			await Assert.That(DtlsEngine.TryGetConnectionId(toServer, ServerId.Length, out _)).IsEqualTo(offeredId);
			await Assert.That(DtlsEngine.TryGetConnectionId(toClient, ClientId.Length, out _)).IsEqualTo(offeredId);
			await Assert.That(server.LocalConnectionId.IsEmpty).IsEqualTo(!offeredId);
			await Assert.That(SessionPump.Read(server, toServer)).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
			await Assert.That(SessionPump.Read(client, toClient)).IsEquivalentTo("pong"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		}
	}

	[Test]
	[Covers("9146-8-1")]
	[Covers("9146-8-2")]
	[Covers("9853-9-2")]
	[Arguments(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls13, DtlsProtocols.Dtls13, true)]
	[Arguments(DtlsProtocols.Dtls12, AllProtocols, true)]
	[Arguments(DtlsProtocols.Dtls13, DtlsProtocols.None, false)]
	public async Task Server_AnswersConnectionIdOnlyUnderAnAllowedVersion(DtlsProtocols negotiated, DtlsProtocols serverAllows, bool answered)
	{
		(ClientHello hello, DtlsEngine client, DtlsEngine server) = Connect(negotiated, AllProtocols, serverAllows, serverProtocols: negotiated);
		using (client)
		using (server)
		{
			byte[] toServer = SessionPump.Write(client, "ping"u8);

			// 9146-8-1 and 9146-8-2: the client offers connection_id, and a server that refuses it under the version it picked does not answer, so neither side writes a connection ID.
			await Assert.That(hello.FindExtension(ExtensionType.ConnectionId) is not null).IsTrue();
			await Assert.That(client.NegotiatedProtocol).IsEqualTo(negotiated);
			await Assert.That(client.PeerConnectionId.IsEmpty).IsEqualTo(!answered);
			await Assert.That(server.PeerConnectionId.IsEmpty).IsEqualTo(!answered);
			await Assert.That(DtlsEngine.TryGetConnectionId(toServer, ServerId.Length, out _)).IsEqualTo(answered);
			await Assert.That(server.CanCheckReturnRoutability).IsEqualTo(answered);
			await Assert.That(SessionPump.Read(server, toServer)).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		}
	}

	/// <summary>Completes a handshake in which both sides ask for a connection ID, and returns the client's first ClientHello.</summary>
	private (ClientHello Hello, DtlsEngine Client, DtlsEngine Server) Connect(DtlsProtocols offered, DtlsProtocols clientAllows, DtlsProtocols serverAllows, DtlsProtocols serverProtocols = AllProtocols)
	{
		DtlsEngine client = ClientEngine(offered, new DtlsEngineOptions { ConnectionId = ClientId, ConnectionIdProtocols = clientAllows });
		DtlsEngine server = ServerEngine(serverProtocols, new DtlsEngineOptions { ConnectionId = ServerId, ConnectionIdProtocols = serverAllows });
		List<(HandshakeType Type, byte[] Body)> fromClient = RecordMessages(client);
		new SessionPump(client, server).Handshake();
		return (ClientHello.Parse(fromClient.First(static message => message.Type is HandshakeType.ClientHello).Body), client, server);
	}
}
