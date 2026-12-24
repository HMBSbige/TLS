using CryptoBase.Abstractions.Signatures;
using CryptoBase.Signatures.MLDsa;
using CryptoBase.X509;
using Tls.Records;
using static Tls.Tests.Conformance.Rfc9849EchPaddingTests;

namespace Tls.Tests;

/// <summary>
/// Peers that each send an ML-DSA-87 certificate and that of its intermediate CA, 15 KB together: in DTLS, flights of more records than one transmission holds and, over the smallest MTU, than one ACK lists.
/// </summary>
public class LargeCredentialHandshakeTests : DtlsTestBase
{
	/// <summary>What the path, or the client, does to the datagrams that a peer sends at one time.</summary>
	public enum Disruption
	{
		/// <summary>They arrive last one first.</summary>
		Reversed,

		/// <summary>The first one of the server's flight, with the start of its ServerHello, is lost.</summary>
		ServerHelloLost,

		/// <summary>The first three ACKs of the client are lost.</summary>
		AcksLost,

		/// <summary>The client acknowledges no part of the server's flight, which RFC 9147, Section 7.3 leaves to it.</summary>
		NoPartialAcks
	}

	/// <summary>When a peer first resends a flight that nothing answers, by default.</summary>
	private static readonly TimeSpan RetransmissionTimeout = TimeSpan.FromSeconds(1);

	[Test]
	[Covers("9147-5.8.3-1")]
	[Covers("9147-7.1-3")]
	[Arguments(TestProtocol.Tls13, 1200)]
	[Arguments(TestProtocol.Dtls13, 1200)]
	[Arguments(TestProtocol.Dtls13, EngineCore.MinDatagramMtu)]
	public async Task Peers_AuthenticateInTheHandshakeAndAfterIt(TestProtocol protocol, int mtu)
	{
		using Chains chains = new();
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { DatagramMtu = mtu, TimeProvider = time };
		using ProtocolPeers mutual = new(protocol, chains.ClientOptions(protocol), chains.ServerOptions(required: true), options);
		using ProtocolPeers later = new(protocol, chains.ClientOptions(protocol), chains.ServerOptions(required: false), options);
		long start = time.GetTimestamp();

		mutual.Handshake();
		TimeSpan handshake = time.GetElapsedTime(start);
		later.Handshake();
		bool anonymous = later.Server.GetRemoteCertificate() is null;
		start = time.GetTimestamp();
		later.Server.RequestClientCertificate();
		later.DeliverPending();
		TimeSpan request = time.GetElapsedTime(start);

		await Assert.That(anonymous).IsTrue();
		foreach (ProtocolPeers peers in (ProtocolPeers[])[mutual, later])
		{
			await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(chains.Server.Thumbprint);
			await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(chains.Client.Thumbprint);
			await AssertRoundTripAsync(peers);
		}

		// ACKs bring each next part of a flight; the timer that resends it, no shorter than 100 ms here, would take longer than this for the ten parts that the smallest MTU makes of it.
		await Assert.That(handshake).IsLessThan(TimeSpan.FromSeconds(1));
		await Assert.That(request).IsLessThan(TimeSpan.FromSeconds(1));
	}

	[Test]
	[Covers("9147-5.8.1-1")]
	[Covers("9147-7.2-1")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task EverySingleLoss_IsRecovered(bool inHandshake)
	{
		using Chains chains = new();
		using DtlsConfiguration client = DtlsConfiguration.CreateClient(chains.ClientOptions(TestProtocol.Dtls13));
		using DtlsConfiguration server = DtlsConfiguration.CreateServer(chains.ServerOptions(required: inHandshake));
		int sent = 0;
		Authenticate(client, server, 1200, (_, _, datagrams) =>
		{
			sent += datagrams.Count;
			return datagrams;
		});
		List<string> failures = [];
		for (int lost = 0; lost < sent; ++lost)
		{
			int index = 0;
			try
			{
				TimeSpan elapsed = Authenticate(client, server, 1200, (_, _, datagrams) => datagrams.Where(_ => index++ != lost));
				if (elapsed >= 2 * RetransmissionTimeout)
				{
					failures.Add($"datagram {lost} of {sent}: took {elapsed}");
				}
			}
			catch (Exception exception) when (exception is TlsException or InvalidOperationException)
			{
				failures.Add($"datagram {lost} of {sent}: {exception.Message}");
			}
		}

		// The timer of the peer that waits runs out once, whichever datagram is lost.
		await Assert.That(failures).IsEmpty();
	}

	[Test]
	[Covers("9147-5.8.2-1")]
	[Covers("9147-5.8.3-1")]
	[Covers("9147-7.1-2")]
	[MatrixDataSource]
	public async Task LongServerHelloAndCertificateOverTheSmallestMtu_ArriveInTime([Matrix(TlsKeyExchangeGroup.SecP384r1MLKEM1024, TlsKeyExchangeGroup.MLKEM1024)] TlsKeyExchangeGroup group, [Matrix] Disruption disruption)
	{
		using Chains chains = new();
		DtlsClientOptions clientOptions = chains.ClientOptions(TestProtocol.Dtls13);
		clientOptions.KeyExchangeGroups = [group];
		DtlsServerOptions serverOptions = chains.ServerOptions(required: true);
		serverOptions.KeyExchangeGroups = [group];
		// As at an engine that DtlsListener makes once the cookie returned, no round trip shortens the timer.
		serverOptions.CookieRequired = false;
		using DtlsConfiguration client = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration server = DtlsConfiguration.CreateServer(serverOptions);
		int transmissions = 0;
		TimeSpan elapsed = Authenticate(client, server, EngineCore.MinDatagramMtu, (sender, fromClient, datagrams) => disruption switch
		{
			Disruption.Reversed => datagrams.AsEnumerable().Reverse(),
			Disruption.ServerHelloLost => !fromClient && transmissions++ is 0 ? datagrams.Skip(1) : datagrams,
			Disruption.AcksLost => fromClient && IsProtected(datagrams[0]) && transmissions++ < 3 ? [] : datagrams,
			_ => fromClient && IsProtected(datagrams[0]) && !sender.IsHandshakeComplete ? [] : datagrams
		});

		// The ServerHello takes eight of the ten records of a transmission (RFC 9147, Section 5.8.3), and the rest of the flight about ninety more.
		// An ACK brings the next part at once.
		// Without one it waits for the timer, which doubles for a retransmission (Section 5.8.2) but not for the next part, or the handshake would run into its time limit.
		// The client's flight takes another 1.3 seconds, as the server, which has measured no round trip, acknowledges a part of it after 250 ms (Section 7.1).
		await Assert.That(elapsed).IsLessThan(disruption switch
		{
			Disruption.Reversed => 2 * RetransmissionTimeout,
			Disruption.ServerHelloLost => 3 * RetransmissionTimeout,
			// Each lost ACK costs the wait for the next part, and may cost one more for a part that the server sends again as it knows no better.
			Disruption.AcksLost => 7 * RetransmissionTimeout,
			// The ServerHello goes out twice, so the flight takes eleven transmissions.
			_ => 12 * RetransmissionTimeout
		});
	}

	[Test]
	[Covers("9846-4.7.1-2")]
	[MatrixDataSource]
	public async Task SessionOfALargeClientCertificate_ResumesWhereItsTicketFits(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix] EchOffer ech,
		[Matrix(TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.MLKEM1024)] TlsKeyExchangeGroup group,
		[Matrix] bool retried)
	{
		using Chains chains = new();
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate("public.example", 7, maximumNameLength: 32);
		DtlsClientOptions clientOptions = chains.ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [group];
		clientOptions.InitialKeyShareGroups = retried ? [] : null;
		clientOptions.UseEncryptedClientHelloGrease = ech is EchOffer.Grease;
		clientOptions.EncryptedClientHelloConfigList = ech is EchOffer.Real ? TlsEncryptedClientHelloKey.CreateConfigList([key]) : null;
		DtlsServerOptions serverOptions = chains.ServerOptions(required: true);
		serverOptions.EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([key]);
		serverOptions.KeyExchangeGroups = [group];
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		DtlsEngineOptions options = new() { TimeProvider = new ManualTimeProvider() };
		endpoints.Connect(options).Dispose();
		using ProtocolPeers peers = endpoints.Connect(options);

		// The ticket holds the client's certificate, and a ClientHello with ECH, or GREASE of it, takes the ticket twice (RFC 9849, Sections 6.1.2 and 6.2): too much, beside the key share of MLKEM1024, for a DTLS server that keeps no state, so the client does a full handshake.
		await Assert.That(peers.Client.IsResumed).IsEqualTo(protocol.IsStream || ech is EchOffer.None || group is TlsKeyExchangeGroup.X25519);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(chains.Client.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	/// <summary>Runs a handshake and, unless the server has the client's certificate by then, a request for it, over a path that delivers of each transmission what <paramref name="path" /> returns.</summary>
	/// <param name="clientConfiguration">The client.</param>
	/// <param name="serverConfiguration">The server.</param>
	/// <param name="mtu">The largest datagram of both.</param>
	/// <param name="path">Takes the sender, whether it is the client, and the datagrams that it sends at one time.</param>
	/// <returns>The time it took on the clock of both peers.</returns>
	/// <exception cref="TlsException">A peer gave up.</exception>
	private static TimeSpan Authenticate(DtlsConfiguration clientConfiguration, DtlsConfiguration serverConfiguration, int mtu, Func<DtlsEngine, bool, List<byte[]>, IEnumerable<byte[]>> path)
	{
		ManualTimeProvider time = new();
		long start = time.GetTimestamp();
		DtlsEngineOptions options = new() { DatagramMtu = mtu, TimeProvider = time };
		using DtlsEngine client = new(clientConfiguration, options);
		using DtlsEngine server = new(serverConfiguration, options);
		SessionPump pump = new(client, server);
		Queue<(DtlsEngine Receiver, byte[] Datagram)> arriving = new();
		client.Handshake([], out _);
		Send(client, SessionPump.Drain(client));
		RunUntil(() => client.IsHandshakeComplete && server.IsHandshakeComplete);
		if (server.GetRemoteCertificate() is null)
		{
			server.RequestClientCertificate();
			Send(server, SessionPump.Drain(server));
			RunUntil(() => server.GetRemoteCertificate() is not null);
		}

		return time.GetElapsedTime(start);

		void RunUntil(Func<bool> done)
		{
			while (!done())
			{
				if (arriving.TryDequeue(out (DtlsEngine Receiver, byte[] Datagram) next))
				{
					Send(next.Receiver, pump.DeliverTo(next.Receiver, [next.Datagram]));
					continue;
				}

				time.Advance(((TimeSpan?[])[client.GetNextTimeout(), server.GetNextTimeout()]).Min() ?? throw new InvalidOperationException("Both peers wait for ever."));
				foreach (DtlsEngine engine in (DtlsEngine[])[client, server])
				{
					engine.HandleTimeout();
					Send(engine, SessionPump.Drain(engine));
				}
			}
		}

		void Send(DtlsEngine sender, List<byte[]> datagrams)
		{
			if (datagrams.Count is 0)
			{
				return;
			}

			foreach (byte[] datagram in path(sender, sender == client, datagrams))
			{
				arriving.Enqueue((sender == client ? server : client, datagram));
			}
		}
	}

	/// <summary>Whether a datagram of a DTLS 1.3 peer starts with a protected record; before its handshake completes, those of a client are ACKs.</summary>
	private static bool IsProtected(byte[] datagram)
	{
		return RecordFramer.TryRead(datagram, 0, out RawRecord record) && record.IsUnified;
	}

	/// <summary>An ML-DSA-87 root CA, an intermediate CA of it, and a certificate of the intermediate for each peer.</summary>
	private sealed class Chains : IDisposable
	{
		private const SignatureAlgorithm Algorithm = SignatureAlgorithm.MLDsa87;

		private readonly MLDsa87 _serverKey = MLDsa87.GenerateKey();
		private readonly MLDsa87 _clientKey = MLDsa87.GenerateKey();
		private readonly Certificate _intermediate;
		private readonly TrustAnchorCertificateValidator _validator;

		public Chains()
		{
			using MLDsa87 rootKey = MLDsa87.GenerateKey();
			using MLDsa87 intermediateKey = MLDsa87.GenerateKey();
			Certificate root = TestCertificateFactory.CreateRoot(rootKey, Algorithm);
			_intermediate = TestCertificateFactory.CreateIntermediate(root, rootKey, Algorithm, intermediateKey);
			_validator = TestValidators.TrustAnchor(root);
			Server = TestCertificateFactory.CreateLeaf(_intermediate, intermediateKey, Algorithm, _serverKey);
			Client = TestCertificateFactory.CreateLeaf(_intermediate, intermediateKey, Algorithm, _clientKey);
		}

		public Certificate Server { get; }

		public Certificate Client { get; }

		public DtlsClientOptions ClientOptions(TestProtocol protocol)
		{
			return new DtlsClientOptions { TargetHost = "localhost", EnabledProtocols = protocol.Versions, CertificateValidator = _validator, ClientCertificateContexts = [TlsCertificateContext.Create([Client, _intermediate], _clientKey)] };
		}

		public DtlsServerOptions ServerOptions(bool required)
		{
			return new DtlsServerOptions { EnabledProtocols = DtlsProtocols.Dtls13, CertificateValidator = _validator, ServerCertificateContexts = [TlsCertificateContext.Create([Server, _intermediate], _serverKey)], ClientCertificateRequired = required };
		}

		public void Dispose()
		{
			_serverKey.Dispose();
			_clientKey.Dispose();
			_validator.Dispose();
		}
	}
}
