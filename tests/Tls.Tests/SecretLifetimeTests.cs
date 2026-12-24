using CryptoBase.X509;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Net.Security;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>Secrets go once all that derives from them is computed (RFC 9846, Section 7.1), in TLS as in DTLS.</summary>
public class SecretLifetimeTests : DtlsTestBase
{
	[Test]
	[Covers("9846-7.1-1")]
	[Arguments(TestProtocol.Tls, null)]
	[Arguments(TestProtocol.Tls, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Tls, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls, null)]
	[Arguments(TestProtocol.Dtls, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	public async Task ServerPsk_GoesOnceTheKeysDeriveFromIt(TestProtocol protocol, TlsCipherSuite? suite)
	{
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, suite), PskServerOptions(suite));
		peers.Handshake();

		// Under 1.3 only the early secret derives from the PSK, under 1.2 only the master secret.
		await Assert.That(peers.Server.Core.HoldsPreSharedKey).IsFalse();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-7.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResumptionPsk_GoesOnceTheEarlySecretIsDerived(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using (endpoints.Connect())
		{
		}

		using ProtocolPeers peers = endpoints.Connect();

		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(peers.Server.Core.HoldsPreSharedKey).IsFalse();
	}

	[Test]
	[Covers("9846-7.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SharedSecretOf13_IsZeroedOnceTheHandshakeSecretDerivesFromIt(TestProtocol protocol)
	{
		// In a buffer of its own, as the handshake passes it to the derivation.
		byte[] sharedSecret = [.. Enumerable.Range(1, 32).Select(static value => (byte)value)];
		using HandshakeContext context = new(isServer: true) { IsStream = protocol.IsStream, NegotiatedSuite = CipherSuiteInfo.Find((ushort)TlsCipherSuite.TLS_AES_128_GCM_SHA256) };

		(RecordProtection write, RecordProtection read) = context.DeriveHandshakeKeys13(sharedSecret, null);
		write.Dispose();
		read.Dispose();

		await Assert.That(sharedSecret).All(static value => value is 0);
	}

	[Test]
	[Covers("9846-7.1-1")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task ClientKeyShareOf13_GoesOnceTheServerHelloGivesTheSharedSecret(TestProtocol protocol, bool twoKeyShares)
	{
		// With two key shares the server takes the later one, X25519, and the hybrid one goes unused.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.InitialKeyShareGroups = twoKeyShares ? [TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.X25519] : null;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = twoKeyShares ? [TlsKeyExchangeGroup.X25519] : null;
		(bool HoldsEphemeralKey, TlsKeyExchangeGroup? Group)? atValidation = null;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions)
		{
			Validate = peer =>
			{
				if (!peer.IsServer)
				{
					atValidation ??= (peer.Core.HoldsEphemeralKey, peer.Core.KeyExchangeGroup);
				}

				peer.AcceptWithDefaultValidation();
				return null;
			}
		};

		peers.Handshake();

		// The client validates the server's certificate, well after the ServerHello.
		await Assert.That(atValidation).IsNotNull();
		await Assert.That(atValidation?.Group).IsEqualTo(twoKeyShares ? TlsKeyExchangeGroup.X25519 : TlsKeyExchangeGroup.X25519MLKEM768);
		await Assert.That(atValidation?.HoldsEphemeralKey).IsFalse();
	}

	[Test]
	[Covers("9846-7.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientKeyShareOf12_GoesOnceTheServerKeyExchangeGivesTheSharedSecret(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);
		List<byte[]> flight = peers.Start();
		for (int round = 0; round < 4 && !sent.Exists(static message => message.Type is HandshakeType.ClientKeyExchange); ++round)
		{
			flight = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, flight));
		}

		// The client has sent its ClientKeyExchange and waits for the server's Finished.
		await Assert.That(peers.Client.IsHandshakeComplete).IsFalse();
		await Assert.That(flight).IsNotEmpty();
		await Assert.That(peers.Client.Core.HoldsEphemeralKey).IsFalse();
	}

	[Test]
	[Covers("9846-7.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerKeyShareOf12_GoesOnceTheClientKeyExchangeGivesTheSharedSecret(TestProtocol protocol)
	{
		const TlsCipherSuite suite = TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256;
		DtlsServerOptions serverOptions = PskServerOptions(suite);
		TlsPskKeyResolver resolve = serverOptions.PskKeyResolver ?? throw new InvalidOperationException("No PSK resolver.");
		ProtocolPeers? running = null;
		bool? heldAtTheLookup = null;
		// The ClientKeyExchange names the PSK, which the server looks up after it has the ECDHE shared secret.
		serverOptions.PskKeyResolver = (identity, cancellationToken) =>
		{
			heldAtTheLookup ??= running?.Server.Core.HoldsEphemeralKey;
			return resolve(identity, cancellationToken);
		};
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, suite), serverOptions);
		running = peers;

		peers.Handshake();

		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(heldAtTheLookup).IsFalse();
	}

	[Test]
	[Covers("9846-F.1.4-1")]
	[Covers("9846-F.1.4-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExporterSecrets_GoOnceTheExportIsComplete(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		bool heldAfterTheHandshake = peers.Client.Core.HoldsExporterSecret;
		byte[] clientKeys = new byte[60];
		byte[] serverKeys = new byte[60];
		peers.Client.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, clientKeys);

		// DTLS-SRTP exports once after the handshake, and then has no more use for the exporter; an application of TLS may do the same.
		peers.Client.CompleteKeyingMaterialExport();
		peers.Client.CompleteKeyingMaterialExport();
		peers.Server.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, serverKeys);

		// 9846-F.1.4-1: "because these secrets can be used to compute any exporter value, they SHOULD be erased as soon as possible": the exporter secret under 1.3, the master secret under 1.2 (RFC 5705, Section 4), once the application says it exports no more.
		// Further exports fail rather than give wrong keys, and the connection goes on; the peer keeps its own exporter.
		await Assert.That(heldAfterTheHandshake).IsTrue();
		await Assert.That(peers.Client.Core.HoldsExporterSecret).IsFalse();
		await Assert.That(peers.Client.IsKeyingMaterialExportComplete).IsTrue();
		await Assert.That(peers.Server.IsKeyingMaterialExportComplete).IsFalse();
		await Assert.That(clientKeys.AsSpan().ContainsAnyExcept((byte)0)).IsTrue();
		await Assert.That(clientKeys).IsSequenceEqualTo(serverKeys);
		await Assert.That(() => peers.Client.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, new byte[60])).Throws<InvalidOperationException>();
		await Assert.That(() => peers.Client.ExportKeyingMaterial("EXTRACTOR-dtls_srtp"u8, "context"u8, new byte[60])).Throws<InvalidOperationException>();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-F.1.4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompletedExport_LeavesTheTicketsToResumeFrom(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			// Each side completes its export as soon as its handshake completes, before the server of 1.3 sends its ticket and the client takes it.
			List<byte[]> flight = first.Start();
			for (int round = 0; round < 8 && !first.Client.IsHandshakeComplete; ++round)
			{
				flight = first.DeliverTo(first.Client, first.DeliverTo(first.Server, flight));
			}

			first.Client.CompleteKeyingMaterialExport();
			List<byte[]> tickets = first.DeliverTo(first.Server, flight);
			first.Server.CompleteKeyingMaterialExport();
			first.DeliverTo(first.Client, tickets);
		}

		using ProtocolPeers peers = endpoints.Connect();
		byte[] clientKeys = new byte[32];
		byte[] serverKeys = new byte[32];
		peers.Client.ExportKeyingMaterial("EXPORTER-test"u8, clientKeys);
		peers.Server.ExportKeyingMaterial("EXPORTER-test"u8, serverKeys);

		// A ticket of 1.2 carries a copy of the master secret, sealed or cached before the handshake completes (RFC 5077, Section 3.1), and one of 1.3 derives from the resumption master secret: erasing the exporter's secrets takes neither, and the resumed session has an exporter of its own.
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(peers.Client.IsKeyingMaterialExportComplete).IsFalse();
		await Assert.That(clientKeys.AsSpan().ContainsAnyExcept((byte)0)).IsTrue();
		await Assert.That(clientKeys).IsSequenceEqualTo(serverKeys);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-7.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HandshakeWriteKeys_GoOverTlsOnceTheFinishedIsSent(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false));
		List<byte[]> serverFlight = FlightWithTheServersFinished(peers);
		List<ulong> serverAfterItsFinished = WriteKeyEpochs(peers.Server);
		List<byte[]> clientFlight = peers.DeliverTo(peers.Client, serverFlight);
		List<ulong> clientAfterItsFinished = WriteKeyEpochs(peers.Client);
		peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, clientFlight));
		peers.DeliverPending();

		// 9846-7.2-1 has the keys of a secret deleted once the next ones are computed.
		// Each side writes under its handshake keys (epoch 2) up to its Finished, and then under its application keys (epoch 3), alerts included (RFC 9846, Section 6).
		// TLS resends nothing, so it disposes of the handshake write keys as soon as its Finished has gone out, the server's before the client answers it.
		// DTLS retains them for retransmission until the peer acknowledges the flight (RFC 9147, Section 4.2.1).
		ulong[] expected = protocol.IsStream ? [3] : [2, 3];
		await Assert.That(peers.Server.IsHandshakeComplete).IsTrue();
		await Assert.That(serverAfterItsFinished).IsSequenceEqualTo(expected);
		await Assert.That(clientAfterItsFinished).IsSequenceEqualTo(expected);
		await Assert.That(WriteKeyEpochs(peers.Client)).IsSequenceEqualTo([3UL]);
		await Assert.That(WriteKeyEpochs(peers.Server)).IsSequenceEqualTo([3UL]);
		// Data and alerts go on under the application keys.
		await AssertRoundTripAsync(peers);
		(TlsEngineStatus closed, _) = peers.Receive(peers.Server, peers.Client.Shutdown());
		await Assert.That(closed).IsEqualTo(TlsEngineStatus.Closed);
	}

	[Test]
	[Covers("9846-7.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AlertOfTheServerAfterItsFinished_GoesUnderItsApplicationKeys(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false));
		// A client whose Finished the server does not verify, which it answers with decrypt_error (RFC 9846, Section 4.5.3).
		peers.Client.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.Finished ? [(byte)(body[0] ^ 1), .. body.AsSpan(1)] : body;
		List<byte[]> clientFlight = peers.DeliverTo(peers.Client, FlightWithTheServersFinished(peers));

		TlsAlertDescription? refusal = Refusal(() => peers.DeliverTo(peers.Server, clientFlight));
		byte[] alert = peers.Drain(peers.Server).Single();

		// The server has sent its Finished and moved to its application keys, under which it writes the alert, and the client, whose handshake is complete, reads it there, with the handshake write keys of the server gone over TLS (HandshakeWriteKeys_GoOverTlsOnceTheFinishedIsSent).
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.DecryptError);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
		TlsException? received = await Assert.That(() => peers.Receive(peers.Client, alert)).Throws<TlsException>();
		await Assert.That(received?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("9846-7.2-1")]
	[Covers("9147-4.2.1-5")]
	[Covers("9147-7-5")]
	public async Task HandshakeWriteKeysOfDtls_GoOnceTheFinalFlightIsAcknowledged()
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		List<byte[]> finalFlight = ClientsFinalFlight(client, server);
		List<ulong> serverBeforeTheFinished = WriteKeyEpochs(server);
		List<ulong> clientBeforeTheAck = WriteKeyEpochs(client);
		SessionPump.Receive(server, finalFlight);
		List<ulong> serverAfterTheFinished = WriteKeyEpochs(server);
		List<byte[]> answer = SessionPump.Drain(server);
		SessionPump.Receive(client, answer);
		List<ulong> clientAfterTheAck = WriteKeyEpochs(client);
		int tickets = ResumptionTests.CachedTickets(clientContext);
		time.Advance(client.Core.AckTimeout ?? throw new InvalidOperationException("The client acknowledges no ticket."));
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));

		// Each side holds its handshake keys (epoch 2) while its flight with the Finished waits for an acknowledgement, which it may resend under them (RFC 9147, Section 4.2.1).
		// The client's Finished acknowledges the server's flight before the handshake completes on the server (Section 7.2): once its application keys are in place, the handshake keys go, ahead of the ACK and the tickets that follow, which go under the application keys (Section 7: "an epoch which is equal to or higher than the record which is being acknowledged").
		// The client's go once that ACK arrives.
		await Assert.That(serverBeforeTheFinished).IsSequenceEqualTo([2UL, 3UL]);
		await Assert.That(clientBeforeTheAck).IsSequenceEqualTo([2UL, 3UL]);
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await Assert.That(serverAfterTheFinished).IsSequenceEqualTo([3UL]);
		await Assert.That(answer).IsNotEmpty();
		await Assert.That(RecordEpochs(answer)).IsSequenceEqualTo([3UL]);
		await Assert.That(clientAfterTheAck).IsSequenceEqualTo([3UL]);
		await Assert.That(tickets).IsGreaterThan(0);
		await Assert.That(WriteKeyEpochs(server)).IsSequenceEqualTo([3UL]);
		await Assert.That(server.HasPendingOutput).IsFalse();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-7.2-1")]
	public async Task HandshakeWriteKeysOfTheDtlsServer_GoWithNoFlightAfterTheHandshake()
	{
		// With no tickets the server sends no flight after the handshake whose acknowledgement could release the handshake keys later.
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketsPerHandshake = 0;
		ManualTimeProvider time = new();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		new SessionPump(client, server).Handshake();
		time.Advance(TimeSpan.FromMinutes(5));
		client.HandleTimeout();
		server.HandleTimeout();
		await AssertRoundTripAsync(client, server);

		// The keys go when the handshake completes, not when the engine is disposed.
		await Assert.That(ResumptionTests.CachedTickets(clientContext)).IsEqualTo(0);
		await Assert.That(WriteKeyEpochs(server)).IsSequenceEqualTo([3UL]);
		await Assert.That(WriteKeyEpochs(client)).IsSequenceEqualTo([3UL]);
	}

	[Test]
	[Covers("9846-7.2-1")]
	[Covers("9147-4.2.1-5")]
	[Covers("9147-5.8.1-2")]
	public async Task HandshakeWriteKeysOfTheDtlsClient_StayForItsRetransmissions_UntilTheServerAcknowledges()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		List<byte[]> finalFlight = ClientsFinalFlight(client, server);
		SessionPump.Receive(server, finalFlight);
		List<ulong> serverAfterTheFinished = WriteKeyEpochs(server);
		// The ACK of the final flight is lost, with the tickets that follow it.
		SessionPump.Drain(server);
		List<ulong> clientWithoutTheAck = WriteKeyEpochs(client);
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		client.HandleTimeout();
		List<byte[]> resent = SessionPump.Drain(client);
		SessionPump.Receive(server, resent);
		time.Advance(server.Core.AckTimeout ?? throw new InvalidOperationException("The server acknowledges nothing."));
		server.HandleTimeout();
		List<byte[]> acknowledgement = SessionPump.Drain(server);
		SessionPump.Receive(client, acknowledgement);

		// The client resends its flight under the handshake keys it was first sent under (RFC 9147, Section 4.2.1), and the server, which no longer holds its own, acknowledges it again under its application keys (Section 5.8.1); then the client lets go of its handshake keys.
		await Assert.That(serverAfterTheFinished).IsSequenceEqualTo([3UL]);
		await Assert.That(clientWithoutTheAck).IsSequenceEqualTo([2UL, 3UL]);
		await Assert.That(resent).IsNotEmpty();
		await Assert.That(RecordEpochs(resent)).IsSequenceEqualTo([2UL]);
		await Assert.That(acknowledgement).IsNotEmpty();
		await Assert.That(RecordEpochs(acknowledgement)).IsSequenceEqualTo([3UL]);
		await Assert.That(WriteKeyEpochs(client)).IsSequenceEqualTo([3UL]);
		await Assert.That(WriteKeyEpochs(server)).IsSequenceEqualTo([3UL]);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-7.2-1")]
	[Covers("9147-4.2.1-5")]
	public async Task LostFlightOfTheDtlsServer_IsResentUnderItsEpochs_WhoseKeysThenGo()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		List<byte[]> toServer = SessionPump.Drain(client);
		for (int round = 0; round < 4 && !WriteKeyEpochs(server).Contains(3UL); ++round)
		{
			SessionPump.Receive(server, toServer);
			if (!WriteKeyEpochs(server).Contains(3UL))
			{
				SessionPump.Receive(client, SessionPump.Drain(server));
				toServer = SessionPump.Drain(client);
			}
		}

		// The flight with the server's Finished is lost.
		List<byte[]> lost = SessionPump.Drain(server);
		List<ulong> serverWhileUnacknowledged = WriteKeyEpochs(server);
		time.Advance(server.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		server.HandleTimeout();
		List<byte[]> resent = SessionPump.Drain(server);
		SessionPump.Receive(client, resent);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<ulong> serverAfterTheFinished = WriteKeyEpochs(server);
		SessionPump.Receive(client, SessionPump.Drain(server));

		// The ServerHello goes again unprotected, and the rest under the handshake keys (RFC 9147, Section 4.2.1), which the server holds until the client's Finished acknowledges the flight and the handshake completes.
		await Assert.That(RecordEpochs(lost)).IsSequenceEqualTo([0UL, 2UL]);
		await Assert.That(serverWhileUnacknowledged).IsSequenceEqualTo([2UL, 3UL]);
		await Assert.That(RecordEpochs(resent)).IsSequenceEqualTo([0UL, 2UL]);
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await Assert.That(serverAfterTheFinished).IsSequenceEqualTo([3UL]);
		await Assert.That(WriteKeyEpochs(client)).IsSequenceEqualTo([3UL]);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-4.2.1-5")]
	public async Task FlightOfTheDtls12Client_IsResentUnderItsEpochs_AndOnlyTheApplicationKeysStay()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		List<byte[]> toServer = SessionPump.Drain(client);
		for (int round = 0; round < 4 && !server.IsHandshakeComplete; ++round)
		{
			SessionPump.Receive(server, toServer);
			if (!server.IsHandshakeComplete)
			{
				SessionPump.Receive(client, SessionPump.Drain(server));
				toServer = SessionPump.Drain(client);
			}
		}

		// The server's ChangeCipherSpec and Finished are lost, so the client resends its flight, which the server answers by resending its own (RFC 6347, Section 4.2.4).
		SessionPump.Drain(server);
		List<ulong> serverAfterItsFinished = WriteKeyEpochs(server);
		List<ulong> clientWhileUnanswered = WriteKeyEpochs(client);
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		client.HandleTimeout();
		List<byte[]> resent = SessionPump.Drain(client);
		SessionPump.Receive(server, resent);
		SessionPump.Receive(client, SessionPump.Drain(server));

		// The ClientKeyExchange and the ChangeCipherSpec go again unprotected and the Finished under epoch 1, as at first; DTLS 1.2 has no other write keys, as epoch 0 has none.
		await Assert.That(RecordEpochs(toServer)).IsSequenceEqualTo([0UL, 1UL]);
		await Assert.That(RecordEpochs(resent)).IsSequenceEqualTo([0UL, 1UL]);
		await Assert.That(serverAfterItsFinished).IsSequenceEqualTo([1UL]);
		await Assert.That(clientWhileUnanswered).IsSequenceEqualTo([1UL]);
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(WriteKeyEpochs(client)).IsSequenceEqualTo([1UL]);
		await Assert.That(WriteKeyEpochs(server)).IsSequenceEqualTo([1UL]);
		await AssertRoundTripAsync(client, server);
	}

	/// <summary>Runs a DTLS 1.3 handshake up to the client's final flight, which it returns without delivering it.</summary>
	private static List<byte[]> ClientsFinalFlight(DtlsEngine client, DtlsEngine server)
	{
		client.Handshake([], out _);
		List<byte[]> toServer = SessionPump.Drain(client);
		for (int round = 0; round < 4 && !client.IsHandshakeComplete; ++round)
		{
			SessionPump.Receive(server, toServer);
			SessionPump.Receive(client, SessionPump.Drain(server));
			toServer = SessionPump.Drain(client);
		}

		return client.IsHandshakeComplete ? toServer : throw new InvalidOperationException("The client did not complete its handshake.");
	}

	/// <summary>The epochs of the records in the datagrams, in order and once each: the low two bits of the epoch in a DTLS 1.3 unified header.</summary>
	private static IEnumerable<ulong> RecordEpochs(List<byte[]> datagrams)
	{
		return DtlsRecords(datagrams).Select(static record => record.Epoch).Distinct().Order();
	}

	/// <summary>Runs a handshake of 1.3 up to the server's flight with its Finished, past a HelloRetryRequest, and returns that flight.</summary>
	private static List<byte[]> FlightWithTheServersFinished(ProtocolPeers peers)
	{
		List<byte[]> toClient = peers.DeliverTo(peers.Server, peers.Start());
		for (int round = 0; round < 4 && !WriteKeyEpochs(peers.Server).Contains(3UL); ++round)
		{
			toClient = peers.DeliverTo(peers.Server, peers.DeliverTo(peers.Client, toClient));
		}

		return toClient;
	}

	[Test]
	public async Task CompletingTheExportBeforeTheHandshake_IsRefused()
	{
		using DtlsEngine client = ClientEngine();
		client.Handshake([], out _);

		// The exporter's secrets do not exist before the handshake completes, nor does anything to declare complete.
		await Assert.That(() => client.CompleteKeyingMaterialExport()).Throws<InvalidOperationException>();
		await Assert.That(client.IsKeyingMaterialExportComplete).IsFalse();
	}

	[Test]
	[Arguments(TestProtocol.Tls, nameof(DtlsClientOptions.TargetHost), false)]
	[Arguments(TestProtocol.Tls, nameof(DtlsClientOptions.ServerCertificateTypes), false)]
	[Arguments(TestProtocol.Tls13, nameof(DtlsClientOptions.TargetHost), true)]
	[Arguments(TestProtocol.Dtls, nameof(DtlsClientOptions.TargetHost), false)]
	[Arguments(TestProtocol.Dtls, nameof(DtlsClientOptions.ServerCertificateTypes), false)]
	[Arguments(TestProtocol.Dtls13, nameof(DtlsClientOptions.TargetHost), true)]
	public async Task ClientConfigurationThatFailsToBuild_LeavesNoCopyOfThePsk(TestProtocol protocol, string invalid, bool importer)
	{
		// A valid PSK, and an option that the factory checks later: a host name of no label, or no certificate type at all.
		DtlsClientOptions options = PskClientOptions(protocol);
		options.UsePskImporter = importer;
		if (invalid is nameof(DtlsClientOptions.TargetHost))
		{
			options.TargetHost = " ";
		}
		else
		{
			options.ServerCertificateTypes = [];
		}

		List<byte[]> made = [];

		ArgumentException? failure = await Assert.That(() => ContextSettings.ForClient(protocol.IsStream ? ProtocolPeers.ToTls(options) : options, made.Add)).Throws<ArgumentException>();

		// No configuration comes about whose disposal would erase the copy of the PSK, or the keys imported from it, so the failure erases them.
		await Assert.That(failure?.ParamName).IsEqualTo(invalid);
		await Assert.That(made).All(IsErased);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerConfigurationThatFailsToBuild_ErasesItsCookieKeys(TestProtocol protocol)
	{
		// The record_size_limit is checked after the cookie keys are made, which arm a timer to rotate on the clock given.
		ManualTimeProvider cookieTime = new();
		DtlsServerOptions options = ServerOptions();
		options.RecordSizeLimit = 10;

		await Assert.That(() => ContextSettings.ForServer(protocol.IsStream ? ProtocolPeers.ToTls(options) : options, cookieTime)).Throws<ArgumentOutOfRangeException>();

		// Disposing the cookie keys erases them and stops their rotation timer, so no armed timer shows that the failed configuration released them.
		await Assert.That(cookieTime.ArmedTimers).IsEqualTo(0);
	}

	[Test]
	[Arguments(TestProtocol.Tls, nameof(TlsEngine))]
	[Arguments(TestProtocol.Tls, nameof(TlsStream))]
	[Arguments(TestProtocol.Dtls, nameof(DtlsEngine))]
	[Arguments(TestProtocol.Dtls, nameof(DtlsTransport))]
	[Arguments(TestProtocol.Dtls, nameof(DtlsListener))]
	public async Task ClientConfigurationWhoseLoggerFactoryThrows_LeavesNoCopyOfThePsk(TestProtocol protocol, string failingCategory)
	{
		DtlsClientOptions options = PskClientOptions(protocol);
		options.LoggerFactory = new FailingLoggerFactory(failingCategory);
		List<byte[]> made = [];

		InvalidOperationException? failure = await Assert.That(() => protocol.IsStream ? (TlsConfigurationBase)TlsConfiguration.CreateClient(ProtocolPeers.ToTls(options), made.Add) : DtlsConfiguration.CreateClient(options, made.Add))
			.Throws<InvalidOperationException>();

		// Whichever logger fails, no configuration comes about whose disposal would erase the copy of the PSK.
		await Assert.That(failure?.Message).IsEqualTo(FailingLoggerFactory.Failure);
		await Assert.That(made).All(IsErased);
	}

	[Test]
	[Arguments(TestProtocol.Tls, nameof(TlsEngine))]
	[Arguments(TestProtocol.Tls, nameof(TlsStream))]
	[Arguments(TestProtocol.Dtls, nameof(DtlsEngine))]
	[Arguments(TestProtocol.Dtls, nameof(DtlsTransport))]
	[Arguments(TestProtocol.Dtls, nameof(DtlsListener))]
	public async Task ServerConfigurationWhoseLoggerFactoryThrows_LeavesNoCookieKeys(TestProtocol protocol, string failingCategory)
	{
		// The cookie keys schedule rotation on the supplied clock until disposal.
		ManualTimeProvider cookieTime = new();
		DtlsServerOptions options = ServerOptions();
		options.LoggerFactory = new FailingLoggerFactory(failingCategory);

		InvalidOperationException? failure = await Assert.That(() => protocol.IsStream ? (TlsConfigurationBase)TlsConfiguration.CreateServer(ProtocolPeers.ToTls(options), cookieTime) : DtlsConfiguration.CreateServer(options, cookieTime))
			.Throws<InvalidOperationException>();

		await Assert.That(failure?.Message).IsEqualTo(FailingLoggerFactory.Failure);
		await Assert.That(cookieTime.ArmedTimers).IsEqualTo(0);
	}

	[Test]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task ClientConfigurationWhoseTicketCacheFailsToStopItsTimer_StillErasesItsPsk_AndReadsAsDisposed(TestProtocol protocol, bool importer)
	{
		// A 1.2 session of an external PSK resumes, so the client keeps the ticket that the server sends it, in a cache whose timer runs on the engine's clock.
		// With the importer, the client imports the PSK for the 1.3 suites as well, and keeps it for the 1.2 ones, which the server alone enables.
		FailingClock time = new();
		DtlsClientOptions options = PskClientOptions(protocol);
		options.TargetHost = "device.example";
		if (importer)
		{
			options.UsePskImporter = true;
			options.EnabledProtocols = DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13;
		}

		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls12;
		List<byte[]> made = [];
		TlsConfigurationBase client = protocol.IsStream ? TlsConfiguration.CreateClient(ProtocolPeers.ToTls(options), made.Add) : DtlsConfiguration.CreateClient(options, made.Add);
		using (TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions))
		using (ProtocolPeers peers = new(protocol, client, server, new DtlsEngineOptions { TimeProvider = time }))
		{
			peers.Handshake();
		}

		int cached = ProtocolPeers.CachedTickets(client);
		time.FailsToStopTimers = true;

		// The configuration releases its settings last, as the engine let go of them before: what the application's clock throws as the timer of the ticket cache stops reaches the caller once the copy of the PSK is erased, rather than skip it, and the configuration reads as disposed all the same.
		await Assert.That(client.Dispose).Throws<ClockFailure>();
		await Assert.That(cached).IsEqualTo(1);
		await Assert.That(made.Count).IsEqualTo(importer ? 3 : 1);
		await Assert.That(made).All(IsErased);
		await Assert.That(() => ProtocolPeers.CachedTickets(client)).Throws<ObjectDisposedException>();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task EngineThatReleasesTwoConfigurationsLast_ReleasesTheOneItWasCreatedWith_WhateverReleasingTheSelectedOneThrows(TestProtocol protocol)
	{
		// The selected configuration keeps the 1.2 session of a handshake of its own in its session cache, whose timer runs on the engine's clock.
		// The one the server engine is created with routes by server name, with cookie keys whose timer runs on a clock of the test's, which stops once they are erased.
		FailingClock time = new();
		DtlsEngineOptions engineOptions = new() { TimeProvider = time };
		ManualTimeProvider cookieTime = new();
		DtlsServerOptions selectedOptions = ServerOptions();
		selectedOptions.TicketsPerHandshake = 0;
		TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, selectedOptions);
		TlsConfigurationBase routing = protocol.IsStream ? TlsConfiguration.CreateServer(ProtocolPeers.ToTls(new DtlsServerOptions()), cookieTime) : DtlsConfiguration.CreateServer(new DtlsServerOptions(), cookieTime);
		using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using (ProtocolPeers own = new(protocol, client, selected, engineOptions))
		{
			own.Handshake();
		}

		using ProtocolPeers routed = new(protocol, client, routing, engineOptions) { SelectedConfiguration = selected };
		routed.Handshake();
		selected.Dispose();
		routing.Dispose();
		routed.Client.Dispose();
		int armed = cookieTime.ArmedTimers;
		time.FailsToStopTimers = true;

		// The engine holds the last references to both settings: what the application's clock throws as the session cache of the selected configuration stops its timer reaches the caller once the routing configuration is released too, its cookie keys erased, rather than skip it.
		await Assert.That(routed.Server.Dispose).Throws<ClockFailure>();
		time.FailsToStopTimers = false;
		await Assert.That(armed).IsEqualTo(1);
		await Assert.That(cookieTime.ArmedTimers).IsEqualTo(0);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task EncodedSessionState_IsTheOnlyCopyOfItsSecret(DtlsProtocols protocol)
	{
		// The master secret of 1.2 or the resumption PSK of 1.3, beside a client certificate that makes up most of the state.
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateLong(4000);
		SessionTicketState state = new()
		{
			Protocol = (Versions)protocol,
			Suite = CipherSuiteInfo.Find((ushort)(protocol is DtlsProtocols.Dtls13 ? TlsCipherSuite.TLS_AES_256_GCM_SHA384 : TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)) ?? throw new InvalidOperationException("No such suite."),
			AuthenticatedAt = 1,
			ExpiresAt = 2,
			ResumableUntil = 3,
			Secret = [.. Enumerable.Range(1, 48).Select(static value => (byte)value)],
			Peer = new PeerAuthentication(new PeerIdentity([Certificate.Decode(clientCertificate.RawData)]), TlsSignatureScheme.EcdsaSecp256r1Sha256),
			PskIdentity = "device-1"u8.ToArray(),
			ResumptionIdentity = new byte[SessionTicketState.ResumptionIdentityLength]
		};
		_ = state.Encode();

		long before = GC.GetAllocatedBytesForCurrentThread();
		byte[] encoded = state.Encode();
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		// The state goes into one buffer of its exact length, which the sealing of a ticket or a stored session erases (TicketProtector.Seal): a writer that grew would leave the buffers it outgrew, and a copy of what it wrote one more, each with the secret, which nothing erases (RFC 5246, Section 7.2.2).
		// Less than twice the length leaves room for no second copy.
		await Assert.That(encoded.Length).IsEqualTo(state.EncodedLength);
		await Assert.That(allocated).IsLessThan(2L * encoded.Length);
		await Assert.That(SessionTicketState.Decode(encoded)?.Secret ?? []).IsSequenceEqualTo(state.Secret);
	}

	[Test]
	[RunsTls]
	[Covers("9846-6-4")]
	[Arguments("Next record")]
	[Arguments("Handshake complete")]
	[Arguments("ChangeCipherSpec")]
	public async Task ReadKeysThatAPartialHandshakeMessageRefuses_AreErased(string change)
	{
		// The start of a message's header, which the keys of the next record must not come after (RFC 9846, Section 5.1): the keys of 1.3 take over at once, or once the handshake completes; those of 1.2 at the ChangeCipherSpec.
		using StreamRecords records = new();
		records.AddHandshake([(byte)HandshakeType.Finished, 0, 0]);
		CipherSuiteInfo suite = CipherSuiteInfo.Find((ushort)(change is "ChangeCipherSpec" ? TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 : TlsCipherSuite.TLS_AES_128_GCM_SHA256)) ?? throw new InvalidOperationException("No such suite.");
		RecordProtection keys = RecordProtection.Create(suite, 2, new byte[16], [.. Enumerable.Repeat((byte)0xA5, suite.Protocol is Versions.V13 ? 12 : 4)], [], stream: true);
		byte[] iv = (byte[])(typeof(RecordProtection).GetField("_iv", BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(keys) ?? throw new InvalidOperationException("No IV."));
		void SwitchKeys()
		{
			records.InstallRead(keys, untilHandshakeCompletes: change is "Handshake complete");
			if (change is "Handshake complete")
			{
				records.ActivateDeferredRead();
			}
			else if (change is "ChangeCipherSpec")
			{
				records.ActivateAtChangeCipherSpec();
			}
		}

		AlertException? refusal = await Assert.That(() => SwitchKeys()).Throws<AlertException>();

		// 9846-6-4: "Servers and clients MUST forget the secret values and keys established in failed connections".
		// The keys refused belong to nothing that the failure releases, so the refusal disposes of them, which clears their IV.
		await Assert.That(refusal?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(IsErased(iv)).IsTrue();
	}

	[Test]
	[Covers("5246-7.2.2-1")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	public async Task ResumptionOf12ThatFails_ErasesTheMasterSecretItTook(TestProtocol protocol, bool byTicket)
	{
		// Without tickets, the client resumes by session ID from the server's session cache.
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		serverOptions.TicketsPerHandshake = byTicket ? 2 : 0;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		using (endpoints.Connect())
		{
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<byte[]> taken = [];
		peers.Server.Core.ResumptionSecretTaken = taken.Add;
		// A max_fragment_length of a code that RFC 6066, Section 4 does not define, without the record_size_limit that would take its place.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Insert(Without(extensions, ExtensionType.RecordSizeLimit), new Extension(ExtensionType.MaxFragmentLength, [9])), protocol.IsStream);

		TlsAlertDescription? refusal = Refusal(peers, peers.Server);

		// The server takes the session's master secret before it checks the max_fragment_length, which a resumption must repeat; the copy goes with the handshake that fails on the extension (RFC 5246, Section 7.2.2).
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.IllegalParameter);
		byte[] secret = await Assert.That(taken).HasSingleItem();
		await Assert.That(IsErased(secret)).IsTrue();
	}

	[Test]
	[Covers("5246-7.2.2-1")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task ResumptionOf12WhoseClockThrowsAsTheSessionIsChecked_ErasesTheMasterSecretItTook(TestProtocol protocol, bool stored)
	{
		// Without tickets, the client resumes by session ID: from the server's session cache, or from the session store that the server shares with others.
		FailingClock clock = new();
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		serverOptions.TicketsPerHandshake = 0;
		DateTimeOffset start = DateTimeOffset.UtcNow;
		using TlsResumptionKeyRing keys = new([TlsResumptionKey.Generate(start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2))]);
		if (stored)
		{
			serverOptions.ResumptionKeys = keys;
			serverOptions.ResumptionScope = "tests-v1"u8.ToArray();
			serverOptions.SessionStore = new TlsMemorySessionStore();
		}

		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		DtlsEngineOptions serverEngineOptions = new() { TimeProvider = clock };
		using (ProtocolPeers first = new(protocol, clientConfiguration, serverConfiguration, null, serverEngineOptions))
		{
			first.Handshake();
		}

		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration, null, serverEngineOptions);
		List<byte[]> taken = [];
		// The server's clock throws once the server took the copy of the session's master secret, as it checks whether the session still resumes.
		peers.Server.Core.ResumptionSecretTaken = secret =>
		{
			taken.Add(secret);
			clock.Fails = true;
		};

		await Assert.That(peers.Handshake).Throws<ClockFailure>();
		clock.Fails = false;
		peers.Server.Dispose();

		// 5246-7.2.2-1: the copy, which neither the context nor the record of the store held any more, goes with the check that threw, rather than stay where neither the failure of the session nor disposing reaches it.
		byte[] secret = await Assert.That(taken).HasSingleItem();
		await Assert.That(IsErased(secret)).IsTrue();
	}

	[Test]
	[Covers("9846-7.1-1")]
	[Arguments(TestProtocol.Tls13, "made")]
	[Arguments(TestProtocol.Tls13, "sealed")]
	[Arguments(TestProtocol.Dtls13, "made")]
	[Arguments(TestProtocol.Dtls13, "sealed")]
	public async Task SecretsThatTheTicketsOf13DeriveFrom_AreErased_WhenAClockThrowsAsTheirStateIsMadeOrSealed(TestProtocol protocol, string failing)
	{
		// The server issues its tickets after the client Finished, from the resumption master secret, which it takes from the context, and a PSK for each ticket.
		// The clock of the server throws as the state of the tickets is made, once the server took the resumption master secret, or the clock of the shared resumption keys throws as the first ticket is sealed, once the server derived its PSK.
		FailingClock clock = new();
		FailingClock keysClock = new();
		DateTimeOffset start = keysClock.GetUtcNow();
		using TlsResumptionKeyRing keys = new([TlsResumptionKey.Generate(start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2))], keysClock);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ResumptionKeys = keys;
		serverOptions.ResumptionScope = "tests-v1"u8.ToArray();
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration, null, new DtlsEngineOptions { TimeProvider = clock });
		List<byte[]> taken = [];
		peers.Server.Core.SessionSecretTaken = secret =>
		{
			taken.Add(secret);
			if (failing is "made")
			{
				clock.Fails = true;
			}
			else if (taken.Count is 2)
			{
				keysClock.Fails = true;
			}
		};

		await Assert.That(peers.Handshake).Throws<ClockFailure>();
		clock.Fails = false;
		keysClock.Fails = false;
		peers.Server.Dispose();

		// RFC 9846, Section 7.1: a secret goes once all that derives from it is computed, or no longer can be.
		// Out of the context, neither the failure of the session nor disposing reaches them, so the issuing erases them on every way out.
		await Assert.That(taken).Count().IsEqualTo(failing is "made" ? 1 : 2);
		await Assert.That(taken).All(IsErased);
	}

	[Test]
	[Covers("5246-7.2.2-1")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task MasterSecretThatTheSessionCacheOf12Keeps_IsErased_WhenTheClockThrowsAsTheSessionIsKept(TestProtocol protocol, bool asTheTimerIsCreated)
	{
		// Without tickets, the server keeps the session of a full handshake in its session cache as the handshake completes, with a copy of the master secret.
		// The clock of the server throws once the server copied the secret: as it is read, or as the cache creates the timer of the session's expiry.
		FailingClock clock = new();
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		serverOptions.TicketsPerHandshake = 0;
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration, null, new DtlsEngineOptions { TimeProvider = clock });
		List<byte[]> taken = [];
		peers.Server.Core.SessionSecretTaken = secret =>
		{
			taken.Add(secret);
			if (asTheTimerIsCreated)
			{
				clock.FailsToCreateTimers = true;
			}
			else
			{
				clock.Fails = true;
			}
		};

		await Assert.That(peers.Handshake).Throws<ClockFailure>();
		clock.Fails = false;
		clock.FailsToCreateTimers = false;
		peers.Server.Dispose();

		// The copy goes with the session that the server could not keep, whether the clock throws as the state of the session is made or as the cache keeps it, before the cache holds it or as it sets its timer, rather than stay in the cache, where no fatal alert would invalidate it, as the server took the session for refused.
		byte[] secret = await Assert.That(taken).HasSingleItem();
		await Assert.That(IsErased(secret)).IsTrue();
	}

	[Test]
	[Covers("5246-7.2.2-1")]
	[Covers("9846-6-4")]
	[Covers("9846-7.1-1")]
	[Arguments(TestProtocol.Tls13, "resumed")]
	[Arguments(TestProtocol.Dtls13, "resumed")]
	[Arguments(TestProtocol.Tls12, "under another server name")]
	[Arguments(TestProtocol.Tls13, "under another server name")]
	[Arguments(TestProtocol.Dtls12, "under another server name")]
	[Arguments(TestProtocol.Dtls13, "under another server name")]
	[Arguments(TestProtocol.Tls13, "with a binder that fails")]
	[Arguments(TestProtocol.Dtls13, "with a binder that fails")]
	[Arguments(TestProtocol.Tls12, "refused at NeedsConfiguration")]
	[Arguments(TestProtocol.Tls13, "refused at NeedsConfiguration")]
	[Arguments(TestProtocol.Dtls12, "refused at NeedsConfiguration")]
	[Arguments(TestProtocol.Dtls13, "refused at NeedsConfiguration")]
	[Arguments(TestProtocol.Tls12, "disposed at NeedsConfiguration")]
	[Arguments(TestProtocol.Tls13, "disposed at NeedsConfiguration")]
	[Arguments(TestProtocol.Dtls12, "disposed at NeedsConfiguration")]
	[Arguments(TestProtocol.Dtls13, "disposed at NeedsConfiguration")]
	public async Task TicketsThatAClientHelloOffers_AreErasedOnceTheServerDecidedOrFailed(TestProtocol protocol, string end)
	{
		// The server opens each ticket once and holds the sessions, with their secrets, across the NeedsConfiguration that a routing configuration brings, until it decides: the ticket it resumes gives the early secret its PSK, which then goes, and the others go at once; or the session fails, or is disposed, and they go with its secrets.
		// A 1.3 ClientHello offers its ticket twice here, so that one goes unused even when the other resumes.
		bool routed = end is "refused at NeedsConfiguration" or "disposed at NeedsConfiguration";
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		// Offering only secp256r1 and asking for no cookie avoids a HelloRetryRequest, whose transcript the binders would cover too.
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions selectedOptions = WithCookie(protocol, ServerOptions(), cookieRequired: false);
		selectedOptions.AllowUnrecognizedServerName = true;
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, routed ? WithCookie(protocol, new DtlsServerOptions(), cookieRequired: false) : selectedOptions);
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, selectedOptions);
		using (ProtocolPeers first = new(protocol, clientConfiguration, serverConfiguration) { SelectedConfiguration = selected })
		{
			first.Handshake();
		}

		ClientTicket ticket = ResumptionTests.NewestTicket(clientConfiguration);
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration)
		{
			SelectConfiguration = server => end switch
			{
				"refused at NeedsConfiguration" => null,
				"disposed at NeedsConfiguration" => throw Disposed(server),
				_ => selected
			}
		};
		List<byte[]> taken = [];
		peers.Server.Core.ResumptionSecretTaken = taken.Add;
		if (protocol.Versions is DtlsProtocols.Dtls13)
		{
			PskIdentity identity = new(ticket.Ticket, ticket.GetObfuscatedAge(DateTimeOffset.UtcNow));
			byte[] bindingKey = end is "with a binder that fails" ? new byte[ticket.Secret.Length] : ticket.Secret;
			Func<HandshakeType, byte[], byte[]> name = end is "under another server name" ? OtherServerName(protocol) : static (_, body) => body;
			peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? RebindPsk(name(type, body), [identity, identity], 0, bindingKey, PskKind.Resumption, ticket.Suite.Hash, protocol.IsStream) : body;
		}
		else if (end is "under another server name")
		{
			peers.Client.Core.OutgoingMessageFilter = OtherServerName(protocol);
		}

		Exception? failure = ProtocolTransports.Capture(peers.Handshake);

		await Assert.That(failure is null).IsEqualTo(end is "resumed" or "under another server name");
		await Assert.That(peers.Server.IsResumed).IsEqualTo(end is "resumed");
		await Assert.That(taken).Count().IsEqualTo(protocol.Versions is DtlsProtocols.Dtls13 ? 2 : 1);
		await Assert.That(taken).All(IsErased);

		static Func<HandshakeType, byte[], byte[]> OtherServerName(TestProtocol protocol)
		{
			return EditClientHelloExtensions(static extensions => Replace(extensions, new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName("other.example"))), protocol.IsStream);
		}

		static OperationCanceledException Disposed(TlsEngineBase server)
		{
			server.Dispose();
			return new OperationCanceledException("The server was disposed at NeedsConfiguration.");
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task ClientHelloState_GoesOnceTheHandshakeEnds([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix("completed", "failed", "disposed")] string end)
	{
		// A ticket that no longer resumes, as the server that takes it holds other keys: the client offers it beside GREASE ECH, with the certificate chain of its session, and the server goes on with a full handshake.
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();
		using TlsConfigurationBase otherServer = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		using ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, otherServer);
		List<byte[]> firstFlight = peers.Start();
		bool heldForTheServer = peers.Client.Core.HoldsClientHelloState;
		switch (end)
		{
			case "completed":
				Conformance.EncryptedClientHelloTestBase.Drive(peers, firstFlight);
				await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
				await Assert.That(peers.Client.IsResumed).IsFalse();
				break;
			case "failed":
				await Assert.That(() => peers.DeliverTo(peers.Client, [FatalAlert(protocol, TlsAlertDescription.HandshakeFailure)])).Throws<TlsException>();
				break;
			default:
				peers.Client.Dispose();
				break;
		}

		// The ClientHello, the PSKs offered with the ticket and its chain, and GREASE ECH serve the ClientHellos and the server's answer to them alone.
		await Assert.That(heldForTheServer).IsTrue();
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();
	}

	[Test]
	[Covers("9846-6-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.TlsPipe)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HandshakeWhoseTransportEnds_ForgetsItsSecretsAsItFails(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());
		ProtocolTransport client = transports.Client;
		Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken));
		bool sent = await WaitForAsync(() => client.Sent.Length is not 0, cancellationToken);
		(bool, bool) heldForTheServer = Held(client);
		client.EndInnerTransport();
		Exception? failure = await handshake;
		Exception? export = ProtocolTransports.Capture(() => client.ExportKeyingMaterial("EXPORTER-test"u8, new byte[16]));

		// RFC 9846, Section 6: the transport under the client ends once its first flight went out, and the client forgets the secrets of the failed handshake as it fails, before the application disposes of it.
		// The exporter still says only that the handshake is not complete.
		await Assert.That(sent).IsTrue();
		await Assert.That(heldForTheServer).IsEqualTo((true, true));
		await Assert.That(failure).IsTypeOf<IOException>();
		await Assert.That(Held(client)).IsEqualTo((false, false));
		await Assert.That(export).IsTypeOf<InvalidOperationException>();
		await Assert.That(export?.Message).IsEqualTo("The handshake is not complete.");

		static (bool EphemeralKey, bool HelloState) Held(ProtocolTransport end)
		{
			(bool, bool) held = default;
			end.WithCore(core => held = (core.HoldsEphemeralKey, core.HoldsClientHelloState));
			return held;
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExternalPsk_StaysWithTheConfiguration_AfterAHandshakeLetsGoOfIt(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, PskClientOptions(protocol), PskServerOptions());
		using (ProtocolPeers first = endpoints.Connect())
		{
			await Assert.That(first.Client.Core.HoldsClientHelloState).IsFalse();
		}

		// The handshake let go of the PSK that it offered, and erased nothing of it: the configuration, which other handshakes share, still holds it.
		using ProtocolPeers second = endpoints.Connect();
		await Assert.That(second.Server.Core.PskIdentity.Span.SequenceEqual("device-1"u8)).IsTrue();
		await AssertRoundTripAsync(second);
	}

	[Test]
	[MatrixDataSource]
	public async Task ServerHelloState_GoesOnceTheHandshakeEnds(
		[Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix("completed", "failed", "disposed", "shut down at NeedsConfiguration", "disposed at NeedsConfiguration")] string end)
	{
		// A client-facing server of ECH, whose session takes the keys of the ring for the first ClientHello, rejects the GREASE ECH of the client, and requests a certificate; it opens the ticket that the client offers from another server and does not resume it.
		// A routing server waits at NeedsConfiguration with the ClientHello for the configuration of its name, and is shut down or disposed meanwhile.
		// In DTLS no cookie exchange, so that the session answers the ClientHello itself.
		bool routing = end.EndsWith("at NeedsConfiguration", StringComparison.Ordinal);
		DtlsServerOptions serverOptions = WithCookie(protocol, routing ? new DtlsServerOptions() : ServerOptions(), cookieRequired: false);
		using TlsEncryptedClientHelloKeyRing ring = new([TlsEncryptedClientHelloKey.Generate("localhost", 1)]);
		serverOptions.EncryptedClientHelloKeys = ring;
		serverOptions.ClientCertificateRequested = !routing;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		bool heldAtThePause = false;
		using ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, server)
		{
			SelectConfiguration = engine =>
			{
				heldAtThePause = engine.Core.HoldsServerHelloState;
				if (end is "shut down at NeedsConfiguration")
				{
					_ = engine.Core.Shutdown(new byte[1024], out _);
				}
				else
				{
					engine.Dispose();
				}

				throw new OperationCanceledException($"The server was {end}.");
			}
		};
		List<byte[]> firstFlight = peers.Start();
		List<byte[]> serverFlight = [];
		if (routing)
		{
			await Assert.That(() => peers.DeliverTo(peers.Server, firstFlight)).Throws<OperationCanceledException>();
		}
		else
		{
			serverFlight = peers.DeliverTo(peers.Server, firstFlight);
		}

		bool heldForTheClient = routing ? heldAtThePause : peers.Server.Core.HoldsServerHelloState;
		switch (end)
		{
			case "completed":
				Conformance.EncryptedClientHelloTestBase.Drive(peers, peers.DeliverTo(peers.Client, serverFlight));
				await Assert.That(peers.Server.IsHandshakeComplete).IsTrue();
				await Assert.That(peers.Server.IsResumed).IsFalse();
				break;
			case "failed":
				await Assert.That(() => peers.DeliverTo(peers.Server, [FatalAlert(protocol, TlsAlertDescription.HandshakeFailure, sequence: 50)])).Throws<TlsException>();
				break;
			case "disposed":
				peers.Server.Dispose();
				break;
			case "shut down at NeedsConfiguration":
				await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
				break;
		}

		// The keys of the ring, the tickets of the ClientHello, what the client's certificate was to follow and the ClientHello that the pause would have gone on with serve the ClientHello and the server's answer to it alone.
		await Assert.That(heldForTheClient).IsTrue();
		await Assert.That(peers.Server.Core.HoldsServerHelloState).IsFalse();
	}

	/// <summary>
	/// A fatal alert in the clear, as a server sends it before its keys, and a client before it reads the ServerHello: a TLS record, or a DTLS 1.2 record of epoch 0 with <paramref name="sequence" />.
	/// </summary>
	private static byte[] FatalAlert(TestProtocol protocol, TlsAlertDescription description, ulong sequence = 0)
	{
		if (protocol.IsStream)
		{
			return [(byte)ContentType.Alert, 3, 3, 0, 2, 2, (byte)description];
		}

		byte[] alert = new byte[RecordProtection.Dtls12HeaderSize + 2];
		RecordProtection.WriteDtls12Header(alert, ContentType.Alert, ProtocolVersion.Dtls12, sequence, 2);
		alert[^2] = 2;
		alert[^1] = (byte)description;
		return alert;
	}

	private static bool IsErased(byte[] secret)
	{
		return !secret.AsSpan().ContainsAnyExcept((byte)0);
	}

	/// <summary>A logger factory that throws when asked for the logger of one type, and gives the null logger for the others.</summary>
	private sealed class FailingLoggerFactory(string failingCategory) : ILoggerFactory
	{
		public const string Failure = "The logger factory failed.";

		public ILogger CreateLogger(string categoryName)
		{
			return categoryName.EndsWith("." + failingCategory, StringComparison.Ordinal) ? throw new InvalidOperationException(Failure) : NullLogger.Instance;
		}

		public void AddProvider(ILoggerProvider provider)
		{
		}

		public void Dispose()
		{
		}
	}
}
