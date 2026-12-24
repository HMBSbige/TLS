using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.MLDsa;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>Drops each handshake datagram in turn and exercises recovery with only one peer's timer.</summary>
/// <remarks>
/// <para>
/// Each case drops one datagram in send order and advances one peer's clock.
/// The other peer processes incoming flights with its timers stopped.
/// The flights are those of the lossless run: the datagrams that one side sends before the other answers.
/// A case passes when both peers complete the handshake and resumed exactly when the scenario resumes, so a resumption that fell back to a full handshake fails rather than pass as one.
/// </para>
/// <para>
/// RFC 6347, Section 4.2.4 and RFC 9147, Section 5.8.1 determine which peer can recover on its own.
/// A side that waits for the next flight resends its own when its timer expires, and a side that reads that repeated flight resends its own answer, or in FINISHED its last flight.
/// The receiver can recover only while waiting with an active timer.
/// A stateless server has none before the first ClientHello or after a HelloVerifyRequest or HelloRetryRequest.
/// In DTLS 1.3 it recovers alone only when it got none of the flight, since any part of it implicitly acknowledges the flight it answers, which leaves the rest to the sender (RFC 9147, Section 7.2).
/// The sender of a lost flight recovers alone when it waits for an answer: not after a HelloVerifyRequest or HelloRetryRequest (RFC 9147, Section 3.1), nor after the last flight of DTLS 1.2.
/// </para>
/// </remarks>
public class LossMatrixTests : DtlsTestBase
{
	public enum Handshake
	{
		Full,
		Resumed,
		ClientAuthenticated,
		Stapled,

		/// <summary>A server flight that takes ten records with its ML-DSA-65 certificate and signature: a longer one would wait for ACKs, which are no flight of the matrix.</summary>
		MLDsa65
	}

	private enum Side
	{
		Client,
		Server
	}

	[Test]
	[Covers("6347-4.2.4-1")]
	[Covers("6347-4.2.4-C1")]
	[Covers("9147-3.1-C1")]
	[Covers("9147-5.8.1-2")]
	[Arguments(DtlsProtocols.Dtls12, Handshake.Full, 1200)]
	[Arguments(DtlsProtocols.Dtls12, Handshake.Full, 256)]
	[Arguments(DtlsProtocols.Dtls12, Handshake.Resumed, 1200)]
	[Arguments(DtlsProtocols.Dtls12, Handshake.Resumed, 256)]
	[Arguments(DtlsProtocols.Dtls12, Handshake.ClientAuthenticated, 256)]
	[Arguments(DtlsProtocols.Dtls12, Handshake.Stapled, 256)]
	[Arguments(DtlsProtocols.Dtls13, Handshake.Full, 1200)]
	[Arguments(DtlsProtocols.Dtls13, Handshake.Full, 256)]
	[Arguments(DtlsProtocols.Dtls13, Handshake.Resumed, 1200)]
	[Arguments(DtlsProtocols.Dtls13, Handshake.Resumed, 256)]
	[Arguments(DtlsProtocols.Dtls13, Handshake.ClientAuthenticated, 256)]
	[Arguments(DtlsProtocols.Dtls13, Handshake.Stapled, 256)]
	[Arguments(DtlsProtocols.Dtls13, Handshake.MLDsa65, 1200)]
	public async Task EverySingleLoss_IsRecoveredByEachSideThatMustRecoverItAlone(DtlsProtocols protocol, Handshake handshake, int mtu)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using TestStaplingChain stapling = new();
		using MLDsa65 key = MLDsa65.GenerateKey();
		TlsCertificateContext mlDsa65 = TlsCertificateContext.Create([TestCertificateFactory.CreateSelfSigned(key, SignatureAlgorithm.MLDsa65)], key);
		Scenario scenario = new(protocol, handshake, mtu, clientCertificate, stapling, mlDsa65);
		bool resumed = handshake is Handshake.Resumed;
		Run lossless = RunHandshake(scenario, lost: -1, Side.Client);
		List<Flight> flights = Flights(lossless.Sent);
		List<string> failures = [];
		int cases = 0;
		foreach (Flight flight in flights)
		{
			for (int index = flight.Start; index < flight.Start + flight.Count; ++index)
			{
				foreach (Side live in Enum.GetValues<Side>())
				{
					if (!MustRecoverAlone(protocol, flights, flight, live))
					{
						continue;
					}

					++cases;
					Run run = RunHandshake(scenario, index, live);
					if (!run.Completed || run.Resumed != (resumed, resumed))
					{
						failures.Add($"datagram {index} lost ({index - flight.Start + 1} of {flight.Count} of flight {flight.Number}, from the {flight.From}), only the {live} clock moving: {Outcome(run)} after {Describe(run.Sent)}");
					}
				}
			}
		}

		await Assert.That(lossless.Completed).IsTrue();
		await Assert.That(lossless.Resumed).IsEqualTo((resumed, resumed));
		await Assert.That(cases).IsGreaterThan(flights.Count);
		await Assert.That(failures).IsEmpty();
	}

	/// <summary>Whether <paramref name="live" />, the side whose clock alone moves, must recover the loss of a datagram of <paramref name="flight" />.</summary>
	private static bool MustRecoverAlone(DtlsProtocols protocol, List<Flight> flights, Flight flight, Side live)
	{
		// The server answers the first ClientHello with a cookie, and keeps no state until the second one brings it back.
		bool cookieExchange = flights is [_, { From: Side.Server }, { From: Side.Client } third, ..] && FlightTests.PlaintextRecords(third.Datagrams) is [[HandshakeType.ClientHello, ..], ..];
		bool cookie = cookieExchange && flight.Number is 2;
		if (live == flight.From)
		{
			return !cookie && !(protocol is DtlsProtocols.Dtls12 && flight.Number == flights.Count);
		}

		bool waits = flight.Number > 1 && !(cookieExchange && flight.Number is 3);
		return waits && (protocol is DtlsProtocols.Dtls12 || flight.Count is 1);
	}

	/// <summary>A handshake in which the datagram at <paramref name="lost" />, in the order sent, is lost, and only the clock of <paramref name="live" /> moves.</summary>
	private Run RunHandshake(Scenario scenario, int lost, Side live)
	{
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = scenario.Handshake switch
		{
			Handshake.ClientAuthenticated => (ClientOptionsWithCertificate(scenario.ClientCertificate, scenario.Protocol), ServerOptionsTrusting(scenario.ClientCertificate, required: true)),
			Handshake.Stapled => (StaplingClientOptions(scenario), new DtlsServerOptions { ServerCertificateContexts = [scenario.Stapling.Context(scenario.Stapling.Response())] }),
			Handshake.MLDsa65 => (new DtlsClientOptions { TargetHost = "localhost", EnabledProtocols = scenario.Protocol, CertificateValidator = TestValidators.AcceptAny }, new DtlsServerOptions { ServerCertificateContexts = [scenario.MLDsa65] }),
			_ => (ClientOptions(scenario.Protocol), ServerOptions())
		};
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		if (scenario.Handshake is Handshake.Resumed)
		{
			using DtlsEngine firstClient = new(clientContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
			using DtlsEngine firstServer = new(serverContext, new DtlsEngineOptions { TimeProvider = new ManualTimeProvider() });
			new SessionPump(firstClient, firstServer).Handshake();
		}

		ManualTimeProvider clientTime = new();
		ManualTimeProvider serverTime = new();
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { DatagramMtu = scenario.Mtu, TimeProvider = clientTime });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = scenario.Mtu, TimeProvider = serverTime });
		SessionPump pump = new(client, server);
		List<Sent> sent = [];
		Queue<byte[]> toServer = new();
		Queue<byte[]> toClient = new();
		try
		{
			client.Handshake([], out _);
			Send(Side.Client, SessionPump.Drain(client));
			for (int step = 0; step < 256 && !BothComplete(); ++step)
			{
				if (toServer.Count is 0 && toClient.Count is 0)
				{
					(DtlsEngine session, ManualTimeProvider time) = live is Side.Client ? (client, clientTime) : (server, serverTime);
					if (session.GetNextTimeout() is not { } delay)
					{
						break;
					}

					time.Advance(delay);
					session.HandleTimeout();
					Send(live, SessionPump.Drain(session));
					continue;
				}

				while (toServer.TryDequeue(out byte[]? datagram))
				{
					Send(Side.Server, pump.DeliverTo(server, [datagram]));
				}

				while (toClient.TryDequeue(out byte[]? datagram))
				{
					Send(Side.Client, pump.DeliverTo(client, [datagram]));
				}
			}
		}
		catch (TlsException exception)
		{
			return new Run(false, (client.IsResumed, server.IsResumed), sent, exception.Error.ToString());
		}

		return new Run(BothComplete(), (client.IsResumed, server.IsResumed), sent, null);

		bool BothComplete()
		{
			return client.IsHandshakeComplete && server.IsHandshakeComplete;
		}

		void Send(Side from, List<byte[]> datagrams)
		{
			foreach (byte[] datagram in datagrams)
			{
				if (sent.Count != lost)
				{
					(from is Side.Client ? toServer : toClient).Enqueue(datagram);
				}

				sent.Add(new Sent(from, datagram, BothComplete()));
			}
		}
	}

	/// <summary>
	/// Client options that require the stapled response of the scenario's chain: without it the leaf's status is unknown, so the handshake completes only when the response survives the loss.
	/// </summary>
	private DtlsClientOptions StaplingClientOptions(Scenario scenario)
	{
		DtlsClientOptions options = ClientOptions(scenario.Protocol);
		options.CertificateValidator = scenario.Stapling.Validator();
		return options;
	}

	/// <summary>The flights of a lossless run that belong to the handshake: the runs of datagrams from one side, before both sides completed.</summary>
	private static List<Flight> Flights(List<Sent> sent)
	{
		List<Flight> flights = [];
		for (int index = 0; index < sent.Count && !sent[index].AfterHandshake; ++index)
		{
			if (flights is [.., Flight last] && last.From == sent[index].From)
			{
				flights[^1] = last with { Count = last.Count + 1, Datagrams = [.. last.Datagrams, sent[index].Datagram] };
			}
			else
			{
				flights.Add(new Flight(flights.Count + 1, sent[index].From, index, 1, [sent[index].Datagram]));
			}
		}

		return flights;
	}

	private static string Outcome(Run run)
	{
		return run switch
		{
			{ Error: { } error } => error,
			{ Completed: false } => "stalled",
			{ Resumed: var (client, server) } => $"completed with the client {(client ? "" : "not ")}resumed and the server {(server ? "" : "not ")}resumed",
		};
	}

	/// <summary>Who sent each datagram, in order: C for the client, S for the server.</summary>
	private static string Describe(List<Sent> sent)
	{
		return string.Concat(sent.Select(static datagram => datagram.From is Side.Client ? 'C' : 'S'));
	}

	/// <summary>A handshake whose datagrams the matrix loses; <paramref name="Stapling" /> is the chain of a <see cref="Handshake.Stapled" /> one, whose server staples a good response for its leaf, and <paramref name="MLDsa65" /> the server certificate of a <see cref="Handshake.MLDsa65" /> one.</summary>
	private sealed record Scenario(DtlsProtocols Protocol, Handshake Handshake, int Mtu, X509Certificate2 ClientCertificate, TestStaplingChain Stapling, TlsCertificateContext MLDsa65);

	/// <summary>A datagram that one side sent; <paramref name="AfterHandshake" /> tells whether both sides had completed the handshake when it was sent, as with a NewSessionTicket of DTLS 1.3.</summary>
	private sealed record Sent(Side From, byte[] Datagram, bool AfterHandshake);

	/// <summary>The datagrams [<paramref name="Start" />, <paramref name="Start" /> + <paramref name="Count" />) of a lossless run, all from one side.</summary>
	private sealed record Flight(int Number, Side From, int Start, int Count, List<byte[]> Datagrams);

	/// <param name="Completed">Whether both sides completed the handshake.</param>
	/// <param name="Resumed">Whether the client and the server resumed a session, which only a completed handshake does.</param>
	/// <param name="Sent">Every datagram that either side sent, in order, the lost one included.</param>
	/// <param name="Error">The error that failed a session, if one did.</param>
	private sealed record Run(bool Completed, (bool Client, bool Server) Resumed, List<Sent> Sent, string? Error);
}
