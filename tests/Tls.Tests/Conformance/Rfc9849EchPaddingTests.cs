using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Tests.Conformance;

/// <summary>
/// The record layer padding of the handshake messages with sensitive-length fields that follow an Encrypted Client Hello (RFC 9849, Section 6.1.3): what an observer sees of their lengths.
/// DTLS pads the records of a flight to fill its datagrams.
/// TLS, which has no datagrams, pads each TLSInnerPlaintext to a multiple of 1024 bytes.
/// The tests of what both protocols share run over TLS too.
/// </summary>
/// <remarks>The suites negotiated here have 16-byte tags, so a record's DTLSInnerPlaintext or TLSInnerPlaintext is its ciphertext less 16 bytes.</remarks>
public class Rfc9849EchPaddingTests : EncryptedClientHelloTestBase
{
	/// <summary>The datagram size of the padded flights, small enough that a flight takes several datagrams.</summary>
	private const int Mtu = 512;

	private const int TagSize = 16;

	/// <summary>The datagrams that the spread server flights take, more than any of these flights fills at <see cref="Mtu" />.</summary>
	private const int SpreadDatagrams = 8;

	/// <summary>The group of the client's key share, so that no HelloRetryRequest comes first.</summary>
	private static List<TlsKeyExchangeGroup> Groups => [TlsKeyExchangeGroup.X25519];

	[Test]
	[Covers("9846-5.4-1")]
	public async Task ServerFlight_IsAsLongForEveryServerBehindThePublicName()
	{
		// Two servers behind public.example, which differ in the protocol they select and the length of their certificate.
		// They turn padding off, but the context with the ECH keys decides for all of them.
		using X509Certificate2 longCertificate = TestCertificateFactory.CreateEcdsaSelfSigned($"CN={SecretName}", static names =>
		{
			names.AddDnsName(SecretName);
			names.AddDnsName("alias-one.secret.example");
			names.AddDnsName("alias-two.secret.example");
		});
		using DtlsConfiguration shortServer = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)], ApplicationProtocols = [new("a")], UseEncryptedClientHelloPadding = false });
		using DtlsConfiguration longServer = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(longCertificate)], ApplicationProtocols = [new("a-much-longer-protocol")], UseEncryptedClientHelloPadding = false });

		List<byte[]> shortFlight = RoutedServerFlight(shortServer, padding: true);
		List<byte[]> longFlight = RoutedServerFlight(longServer, padding: true);
		List<byte[]> shortUnpadded = RoutedServerFlight(shortServer, padding: false);
		List<byte[]> longUnpadded = RoutedServerFlight(longServer, padding: false);

		// Unpadded, the lengths tell the two apart in as many datagrams; padded, every datagram is full, the last one included.
		await Assert.That(longUnpadded).Count().IsEqualTo(shortUnpadded.Count);
		await Assert.That(Lengths(longUnpadded)).IsNotEqualTo(Lengths(shortUnpadded));
		await Assert.That(shortFlight).Count().IsEqualTo(shortUnpadded.Count);
		await Assert.That(shortFlight).Count().IsGreaterThanOrEqualTo(2);
		await Assert.That(Lengths(longFlight)).IsEqualTo(Lengths(shortFlight));
		await Assert.That(shortFlight).All(static datagram => datagram.Length is Mtu);
	}

	[Test]
	[Covers("8449-4-1")]
	[Covers("9846-5.4-7")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task UnderARecordSizeLimit_RecordsArePaddedNoFurtherThanTheLimit(TestProtocol protocol)
	{
		const int limit = 256;
		DtlsClientOptions clientOptions = ClientOptions(ConfigList, protocol);
		clientOptions.RecordSizeLimit = limit;
		using ProtocolPeers peers = Peers(protocol, clientOptions, ServerOptions(protocol, cookieRequired: false, groups: Groups));

		List<byte[]> flight = peers.DeliverTo(peers.Server, peers.Start());

		// The padding counts towards the limit (RFC 8449, Section 4).
		// In DTLS a record holds as much as the limit allows, or as the rest of the datagram does; in TLS a record is padded to a multiple of 1024 bytes, or to the limit where that is less, as it is here.
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
		if (protocol.IsStream)
		{
			List<int> inner = ProtectedInnerLengths(flight);
			await Assert.That(inner).Count().IsGreaterThanOrEqualTo(2);
			await Assert.That(inner).All(static length => length is limit);
		}
		else
		{
			int mtu = ((DtlsEngine)peers.Client).DatagramMtu;
			List<(int Datagram, bool Last, int Inner)> records = ProtectedRecords(flight);
			await Assert.That(records.Count(static record => record.Inner is limit)).IsGreaterThanOrEqualTo(2);
			await Assert.That(records).All(record => record.Inner is limit || (record.Last && flight[record.Datagram].Length == mtu));
		}
	}

	[Test]
	[Covers("9846-5.4-1")]
	public async Task ServerFlight_IsAsLongForAnAcceptedEchAsForARejectedGreaseEch()
	{
		List<byte[]> accepted = SharedServerFlight(ConfigList, padding: true, out bool firstAccepted);
		List<byte[]> rejected = SharedServerFlight(default, padding: true, out bool secondAccepted);
		List<byte[]> acceptedUnpadded = SharedServerFlight(ConfigList, padding: false, out _);
		List<byte[]> rejectedUnpadded = SharedServerFlight(default, padding: false, out _);

		// Unpadded, the retry configs that answer GREASE ECH lengthen the EncryptedExtensions; padded, they do not show.
		await Assert.That(firstAccepted).IsTrue();
		await Assert.That(secondAccepted).IsFalse();
		await Assert.That(rejectedUnpadded).Count().IsEqualTo(acceptedUnpadded.Count);
		await Assert.That(Lengths(rejectedUnpadded)).IsNotEqualTo(Lengths(acceptedUnpadded));
		await Assert.That(Lengths(rejected)).IsEqualTo(Lengths(accepted));
		await Assert.That(accepted).All(static datagram => datagram.Length is Mtu);
	}

	[Test]
	[Covers("9846-5.4-1")]
	[MatrixDataSource]
	public async Task ResentRecords_ArePaddedAsTheFirstOnesWere([Matrix] Loss loss)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions(cookieRequired: false, groups: Groups));
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		// Small datagrams split the flight so the simulated loss still delivers the ServerHello.
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time });
		SessionPump pump = Pump(client, server);
		client.Handshake([], out _);
		List<byte[]> flight = pump.DeliverTo(server, SessionPump.Drain(client));
		List<byte[]> resent = Resent(pump, client, server, time, flight, loss);
		pump.DeliverTo(client, resent);

		await Assert.That(flight).Count().IsGreaterThanOrEqualTo(3);
		await Assert.That(resent).Count().IsEqualTo(loss is Loss.WholeFlight ? flight.Count : 1);
		await Assert.That(resent).All(static datagram => datagram.Length is EngineCore.MinDatagramMtu);
		await Assert.That(client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("9846-5.4-1")]
	public async Task PaddedFlightResentWithAnother_LeavesItTheRoomItWouldHaveHad()
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions(cookieRequired: false, groups: Groups));
		// The client's connection ID has the server ask for spares after the handshake, in a flight of its own.
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time, ConnectionId = new byte[] { 1, 2, 3, 4 } });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { TimeProvider = time, ConnectionId = new byte[] { 5, 6, 7, 8 } });
		SessionPump pump = Pump(client, server);
		client.Handshake([], out _);
		List<byte[]> finalFlight = pump.DeliverTo(client, pump.DeliverTo(server, SessionPump.Drain(client)));
		List<byte[]> afterHandshake = pump.DeliverTo(server, finalFlight);

		// Nothing reaches the client, and the timer resends the NewSessionTickets and the RequestConnectionId together.
		List<byte[]> resent = Expire(server, time);

		// The ACK, then the padded tickets and the request, each in a transmission of its own; resent together, the tickets' record leaves the request the room it fits in, and goes unpadded rather than push it into a datagram of its own.
		await Assert.That(Lengths(afterHandshake)).IsEqualTo($"{afterHandshake[0].Length},{client.DatagramMtu},{afterHandshake[2].Length}");
		await Assert.That(resent).HasSingleItem();
		await Assert.That(resent[0].Length).IsLessThan(server.DatagramMtu);
	}

	[Test]
	[Covers("9846-5.4-1")]
	[MatrixDataSource]
	public async Task ClientFlight_IsPaddedWithACertificateAndNotWithFinishedAlone(
		[Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix] bool grease,
		[Matrix] bool certificateRequested)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();

		List<byte[]> padded = ClientFinalFlight(protocol, grease, certificateRequested, clientCertificate, padding: true);
		List<byte[]> unpadded = ClientFinalFlight(protocol, grease, certificateRequested, clientCertificate, padding: false);

		// Real ECH and GREASE ECH pad alike.
		// A flight of Finished alone is not padded, which tells whether the server asked for a certificate.
		// In DTLS a padded flight fills its datagrams; in TLS each TLSInnerPlaintext of it takes a multiple of 1024 bytes.
		if (protocol.IsStream)
		{
			List<int> paddedInner = ProtectedInnerLengths(padded);
			List<int> unpaddedInner = ProtectedInnerLengths(unpadded);
			if (certificateRequested)
			{
				await Assert.That(paddedInner).Count().IsEqualTo(unpaddedInner.Count);
				await Assert.That(paddedInner).All(static length => length % StreamRecordWriter.PaddingBlock is 0);
				await Assert.That(unpaddedInner[^1] % StreamRecordWriter.PaddingBlock).IsNotEqualTo(0);
			}
			else
			{
				await Assert.That(Lengths(padded)).IsEqualTo(Lengths(unpadded));
				await Assert.That(paddedInner.Single()).IsLessThan(StreamRecordWriter.PaddingBlock);
			}
		}
		else if (certificateRequested)
		{
			await Assert.That(padded).Count().IsEqualTo(unpadded.Count);
			await Assert.That(padded).All(static datagram => datagram.Length is Mtu);
			await Assert.That(unpadded[^1].Length).IsLessThan(Mtu);
		}
		else
		{
			await Assert.That(Lengths(padded)).IsEqualTo(Lengths(unpadded));
			await Assert.That(padded.Single().Length).IsLessThan(Mtu);
		}
	}

	/// <summary>A server flight without padding is as long as its messages make it: the ServerHello's record and one record with the rest.</summary>
	[Test]
	[Arguments(TestProtocol.Tls, EchOffer.Real, true, false)]
	[Arguments(TestProtocol.Tls, EchOffer.None, true, true)]
	[Arguments(TestProtocol.Tls, EchOffer.Grease, false, true)]
	[Arguments(TestProtocol.Dtls, EchOffer.Real, true, false)]
	[Arguments(TestProtocol.Dtls, EchOffer.None, true, true)]
	[Arguments(TestProtocol.Dtls, EchOffer.Grease, false, true)]
	public async Task ServerFlight_IsNotPadded_WithoutTheOptionOrAnEchClientHello(TestProtocol protocol, EchOffer offer, bool serverKeys, bool padding)
	{
		DtlsClientOptions clientOptions = ClientOptions(offer is EchOffer.Real ? ConfigList : default, protocol);
		clientOptions.UseEncryptedClientHelloGrease = offer is EchOffer.Grease;
		// The message filter sees the Certificate uncompressed.
		clientOptions.CertificateDecompressionAlgorithms = [];
		DtlsServerOptions serverOptions = ProtocolTestBase.WithCookie(protocol, SharedServerOptions(Groups, serverKeys ? [Key] : null), cookieRequired: false);
		serverOptions.UseEncryptedClientHelloPadding = padding;
		using ProtocolPeers peers = Peers(protocol, clientOptions, serverOptions);
		List<int> bodies = [];
		peers.Server.Core.OutgoingMessageFilter = (_, body) =>
		{
			bodies.Add(body.Length);
			return body;
		};

		List<byte[]> flight = peers.DeliverTo(peers.Server, peers.Start());

		// A DTLS handshake message has a header of 12 bytes, a TLS one of 4.
		// A TLS server in middlebox compatibility mode sends a ChangeCipherSpec between the two records.
		int header = protocol.IsStream ? 4 : HandshakeMessage.HeaderSize;
		int fragments = bodies.Sum(body => header + body);
		int serverHello = header + bodies[0];
		if (protocol.IsStream)
		{
			List<TlsRecord> records = ConformanceHandshake.TlsRecords(flight);
			await Assert.That(records.Select(static record => record.Type)).IsSequenceEqualTo([ContentType.Handshake, ContentType.ChangeCipherSpec, ContentType.ApplicationData]);
			await Assert.That(records[0].Payload.Length).IsEqualTo(serverHello);
			await Assert.That(records[2].Payload.Length).IsEqualTo(fragments - serverHello + 1 + TagSize);
		}
		else
		{
			await Assert.That(flight.Single().Length).IsEqualTo(RecordProtection.Dtls12HeaderSize + serverHello + RecordProtection.Dtls13HeaderSize + fragments - serverHello + 1 + TagSize);
		}
	}

	[Test]
	[Covers("9846-5.4-1")]
	public async Task ServerFlightsOfDifferentLengths_TakeTheDatagramsTheRoutingContextAsks()
	{
		// Two servers behind public.example whose certificates differ so much that their flights fill different numbers of datagrams.
		using X509Certificate2 longCertificate = LongCertificate();
		using DtlsConfiguration shortServer = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)] });
		using DtlsConfiguration longServer = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(longCertificate)] });

		List<byte[]> shortFilled = RoutedServerFlight(shortServer, padding: true);
		List<byte[]> longFilled = RoutedServerFlight(longServer, padding: true);
		List<byte[]> shortSpread = RoutedServerFlight(shortServer, padding: true, spreadDatagrams: SpreadDatagrams);
		List<byte[]> longSpread = RoutedServerFlight(longServer, padding: true, spreadDatagrams: SpreadDatagrams);

		// Padded each to its end, the flights still differ in the number of datagrams; spread over the number that the context with the ECH keys asks, they take as many full datagrams.
		await Assert.That(longFilled).Count().IsGreaterThan(shortFilled.Count);
		await Assert.That(longFilled).Count().IsLessThan(SpreadDatagrams);
		await Assert.That(shortSpread).Count().IsEqualTo(SpreadDatagrams);
		await Assert.That(Lengths(longSpread)).IsEqualTo(Lengths(shortSpread));
		await Assert.That(shortSpread).All(static datagram => datagram.Length is Mtu);
	}

	[Test]
	[Covers("9846-5.4-1")]
	public async Task SpreadServerFlightOfTwoTransmissions_LooksTheSameWhateverItsLength()
	{
		// In the smallest datagrams a ServerHello with an ML-KEM-1024 ciphertext takes eight of the ten records of a transmission, so the timer sends most of the spread flight.
		using X509Certificate2 longCertificate = TestCertificateFactory.CreateEcdsaSelfSigned($"CN={SecretName}", static names =>
		{
			names.AddDnsName(SecretName);
			for (int i = 0; i < 20; ++i)
			{
				names.AddDnsName($"alias-{i}.secret.example");
			}
		});

		List<byte[]> shortRest = SecondTransmission(SecretCertificate);
		List<byte[]> longRest = SecondTransmission(longCertificate);

		// Whether the ServerHello comes again beside it depends on the datagrams that are left, not on the length that they hide.
		await Assert.That(shortRest).Count().IsEqualTo(SpreadDatagrams - 2);
		await Assert.That(Lengths(longRest)).IsEqualTo(Lengths(shortRest));

		List<byte[]> SecondTransmission(X509Certificate2 certificate)
		{
			ManualTimeProvider time = new();
			DtlsClientOptions clientOptions = ClientOptions(ConfigList, DtlsProtocols.Dtls13);
			clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.MLKEM1024];
			using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
			using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(new DtlsServerOptions
			{
				ServerCertificateContexts = [TestCredentials.Context(certificate)],
				EnabledProtocols = DtlsProtocols.Dtls13,
				KeyExchangeGroups = [TlsKeyExchangeGroup.MLKEM1024],
				CookieRequired = false,
				EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([Key]),
				EncryptedClientHelloPaddedDatagramCount = SpreadDatagrams
			});
			using DtlsEngine client = new(clientContext);
			using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu, TimeProvider = time });
			client.Handshake([], out _);
			SessionPump.Receive(server, SessionPump.Drain(client));
			SessionPump.Drain(server);
			return Expire(server, time);
		}
	}

	[Test]
	public async Task FlightThatFillsMoreDatagramsThanAsked_KeepsThem()
	{
		using X509Certificate2 longCertificate = LongCertificate();
		using DtlsConfiguration longServer = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(longCertificate)] });

		List<byte[]> filled = RoutedServerFlight(longServer, padding: true);
		List<byte[]> spread = RoutedServerFlight(longServer, padding: true, spreadDatagrams: 2);

		// The number is the least the flight takes: one that fills more keeps its datagrams, each full.
		await Assert.That(filled).Count().IsGreaterThan(2);
		await Assert.That(Lengths(spread)).IsEqualTo(Lengths(filled));
	}

	[Test]
	public async Task SpreadServerFlight_CompletesTheHandshake()
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		DtlsServerOptions serverOptions = ServerOptions(cookieRequired: false, groups: Groups);
		serverOptions.EncryptedClientHelloPaddedDatagramCount = SpreadDatagrams;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = Mtu });
		SessionPump pump = Pump(client, server);
		client.Handshake([], out _);
		List<byte[]> flight = pump.DeliverTo(server, SessionPump.Drain(client));
		pump.DeliverTo(server, pump.DeliverTo(client, flight));

		// The client takes the small fragments of the spread flight as it takes any others (RFC 9147, Section 5.5).
		await Assert.That(flight).Count().IsEqualTo(SpreadDatagrams);
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(client.IsEncryptedClientHelloAccepted).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Arguments(Loss.LastDatagram)]
	[Arguments(Loss.WholeFlight)]
	public async Task ResentSpreadFlight_TakesItsShareOfTheDatagrams(Loss loss)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		DtlsServerOptions serverOptions = ServerOptions(cookieRequired: false, groups: Groups);
		serverOptions.EncryptedClientHelloPaddedDatagramCount = SpreadDatagrams;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = Mtu, TimeProvider = time });
		SessionPump pump = Pump(client, server);
		client.Handshake([], out _);
		List<byte[]> flight = pump.DeliverTo(server, SessionPump.Drain(client));
		List<byte[]> resent = Resent(pump, client, server, time, flight, loss);
		pump.DeliverTo(client, resent);

		await Assert.That(flight).Count().IsEqualTo(SpreadDatagrams);
		await Assert.That(resent).Count().IsEqualTo(loss is Loss.WholeFlight ? SpreadDatagrams : 1);
		await Assert.That(resent).All(static datagram => datagram.Length is Mtu);
		await Assert.That(client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	public async Task ResumedServerFlight_IsNotSpread()
	{
		// The cleartext ServerHello identifies PSK selection by its selected_identity index, so the shortened resumption flight is already distinguishable (RFC 9846, Section 4.3.11).
		DtlsServerOptions serverOptions = ServerOptions(cookieRequired: false, groups: Groups);
		serverOptions.EncryptedClientHelloPaddedDatagramCount = SpreadDatagrams;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		ManualTimeProvider time = new();
		DtlsEngineOptions clientSessionOptions = new() { TimeProvider = time };
		DtlsEngineOptions serverSessionOptions = new() { TimeProvider = time, DatagramMtu = Mtu };
		List<byte[]> full;
		using (DtlsEngine first = new(clientContext, clientSessionOptions))
		using (DtlsEngine firstServer = new(serverContext, serverSessionOptions))
		{
			SessionPump firstPump = new(first, firstServer) { SelectConfiguration = Select, Time = time };
			first.Handshake([], out _);
			full = firstPump.DeliverTo(firstServer, SessionPump.Drain(first));
			// The client's Finished brings the tickets, which the client keeps.
			firstPump.DeliverTo(first, firstPump.DeliverTo(firstServer, firstPump.DeliverTo(first, full)));
		}

		using DtlsEngine client = new(clientContext, clientSessionOptions);
		using DtlsEngine server = new(serverContext, serverSessionOptions);
		SessionPump pump = new(client, server) { SelectConfiguration = Select, Time = time };
		client.Handshake([], out _);
		List<byte[]> resumed = pump.DeliverTo(server, SessionPump.Drain(client));
		pump.DeliverTo(server, pump.DeliverTo(client, resumed));

		await Assert.That(client.IsResumed).IsTrue();
		await Assert.That(full).Count().IsEqualTo(SpreadDatagrams);
		await Assert.That(resumed).Count().IsLessThan(SpreadDatagrams);
	}

	[Test]
	[Arguments(0)]
	[Arguments(9)]
	public async Task PaddedDatagramCountOutOfRange_IsRefused(int count)
	{
		DtlsServerOptions options = ServerOptions();
		options.EncryptedClientHelloPaddedDatagramCount = count;

		await Assert.That(() => DtlsConfiguration.CreateServer(options)).Throws<ArgumentOutOfRangeException>().WithParameterName(nameof(DtlsServerOptions.EncryptedClientHelloPaddedDatagramCount));
	}

	[Test]
	public async Task PaddedDatagramCountWithoutPadding_IsRefused()
	{
		DtlsServerOptions options = ServerOptions();
		options.UseEncryptedClientHelloPadding = false;
		options.EncryptedClientHelloPaddedDatagramCount = 2;

		await Assert.That(() => DtlsConfiguration.CreateServer(options)).Throws<ArgumentException>().WithParameterName(nameof(DtlsServerOptions.EncryptedClientHelloPaddedDatagramCount));
	}

	[Test]
	public async Task ServerFlightWithoutACookie_GrowsByLessThanADatagram()
	{
		// A server that sends its flight without a cookie exchange sends it to an address it has not verified.
		using DtlsConfiguration secretServer = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)] });

		List<byte[]> padded = RoutedServerFlight(secretServer, padding: true);
		List<byte[]> unpadded = RoutedServerFlight(secretServer, padding: false);

		await Assert.That(padded).Count().IsEqualTo(unpadded.Count);
		await Assert.That(padded.Sum(static datagram => datagram.Length) - unpadded.Sum(static datagram => datagram.Length)).IsLessThanOrEqualTo(Mtu);
	}

	[Test]
	[Covers("9849-6.1-14")]
	[Covers("9849-6.1.2-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task TicketsForNamesOfDifferentLengths_AreAsLongAndSoAreTheirGreaseIdentities(TestProtocol protocol)
	{
		const string shortName = "a.example";
		const string longName = "a-name-of-many-more-letters.example";
		using X509Certificate2 certificate = TestCertificateFactory.CreateEcdsaSelfSigned("CN=ECH Ticket Names", static names =>
		{
			names.AddDnsName(shortName);
			names.AddDnsName(longName);
		});
		using TlsConfigurationBase named = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] });
		// Without padding, so that the tickets' own lengths show.
		DtlsServerOptions serverOptions = ServerOptions(protocol, cookieRequired: false, groups: Groups);
		serverOptions.UseEncryptedClientHelloPadding = false;
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);

		(List<byte[]> shortTickets, PskIdentity shortIdentity) = TicketsAndGreaseIdentity(protocol, shortName, certificate, serverConfiguration, named);
		(List<byte[]> longTickets, PskIdentity longIdentity) = TicketsAndGreaseIdentity(protocol, longName, certificate, serverConfiguration, named);

		// What answers the client's Finished, the NewSessionTickets and in DTLS the ACK before them, is as long for either name, and so is the random identity that stands for the ticket in the ClientHelloOuter, which goes in the clear.
		await Assert.That(shortTickets).IsNotEmpty();
		await Assert.That(Lengths(longTickets)).IsEqualTo(Lengths(shortTickets));
		await Assert.That(longIdentity.Identity.Length).IsEqualTo(shortIdentity.Identity.Length);
	}

	public enum Loss
	{
		NextToLastDatagram,
		LastDatagram,
		WholeFlight
	}

	public enum EchOffer
	{
		None,
		Grease,
		Real
	}

	/// <summary>
	/// What the server resends of <paramref name="flight" /> once <paramref name="loss" /> lost part of it: the whole flight on its timer, or only what is lost once the client acknowledges the rest, at once after a gap or on its ACK timer (RFC 9147, Section 7.2).
	/// </summary>
	private static List<byte[]> Resent(SessionPump pump, DtlsEngine client, DtlsEngine server, ManualTimeProvider time, List<byte[]> flight, Loss loss)
	{
		if (loss is Loss.WholeFlight)
		{
			return Expire(server, time);
		}

		List<byte[]> ack = pump.DeliverTo(client, loss is Loss.NextToLastDatagram ? [.. flight.Take(flight.Count - 2), flight[^1]] : flight.Take(flight.Count - 1));
		return pump.DeliverTo(server, ack.Count is 0 ? Expire(client, time) : ack);
	}

	/// <summary>Runs the timer of <paramref name="engine" /> and returns what it sends.</summary>
	private static List<byte[]> Expire(DtlsEngine engine, ManualTimeProvider time)
	{
		time.Advance(engine.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		engine.HandleTimeout();
		return SessionPump.Drain(engine);
	}

	/// <summary>
	/// Connects a client of <paramref name="protocol" /> to <paramref name="name" /> with ECH, and returns what the server sends once it has the client's Finished, and the GREASE PSK identity of the ClientHelloOuter that offers the ticket it issued.
	/// </summary>
	private (List<byte[]> Tickets, PskIdentity GreaseIdentity) TicketsAndGreaseIdentity(TestProtocol protocol, string name, X509Certificate2 certificate, TlsConfigurationBase serverConfiguration, TlsConfigurationBase named)
	{
		DtlsClientOptions clientOptions = ClientOptions(ConfigList, protocol);
		clientOptions.TargetHost = name;
		clientOptions.CertificateValidator = TrustingAll(certificate);
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		List<byte[]> tickets;
		using (ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration) { SelectedConfiguration = named })
		{
			List<byte[]> finalFlight = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start()));
			tickets = peers.DeliverTo(peers.Server, finalFlight);
			peers.DeliverTo(peers.Client, tickets);
		}

		ClientHello outer = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(clientConfiguration)[0]).Hello;
		(List<PskIdentity> identities, _, _) = ExtensionCodec.ParseClientPreSharedKey(outer.FindExtension(ExtensionType.PreSharedKey) ?? throw new InvalidOperationException("No ticket is offered."));
		return (tickets, identities.Single());
	}

	/// <summary>
	/// The server's flight, in <see cref="Mtu" />-byte datagrams, from a routing server that accepts ECH and selects <paramref name="inner" /> for secret.example, and spreads it over <paramref name="spreadDatagrams" /> datagrams if given.
	/// </summary>
	private List<byte[]> RoutedServerFlight(DtlsConfiguration inner, bool padding, int? spreadDatagrams = null)
	{
		DtlsClientOptions clientOptions = ClientOptions(ConfigList);
		clientOptions.ApplicationProtocols = [new("a"), new("a-much-longer-protocol")];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		DtlsServerOptions serverOptions = ServerOptions(cookieRequired: false, groups: Groups);
		serverOptions.UseEncryptedClientHelloPadding = padding;
		serverOptions.EncryptedClientHelloPaddedDatagramCount = spreadDatagrams;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = Mtu });
		client.Handshake([], out _);
		List<byte[]> flight = new SessionPump(client, server) { SelectedConfiguration = inner }.DeliverTo(server, SessionPump.Drain(client));
		return server.IsEncryptedClientHelloAccepted ? flight : throw new InvalidOperationException("The server did not accept ECH.");
	}

	/// <summary>The server's flight, in <see cref="Mtu" />-byte datagrams, from a server with the ECH key and a certificate for both names.</summary>
	private List<byte[]> SharedServerFlight(ReadOnlyMemory<byte> configList, bool padding, out bool accepted)
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(configList));
		DtlsServerOptions serverOptions = SharedServerOptions(Groups, [Key]);
		serverOptions.CookieRequired = false;
		serverOptions.UseEncryptedClientHelloPadding = padding;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = Mtu });
		client.Handshake([], out _);
		List<byte[]> flight = Pump(client, server).DeliverTo(server, SessionPump.Drain(client));
		accepted = server.IsEncryptedClientHelloAccepted;
		return flight;
	}

	/// <summary>
	/// The client's final flight after it offered ECH, or GREASE ECH, to a server with the ECH key: in DTLS its <see cref="Mtu" />-byte datagrams, in TLS its bytes as one element.
	/// </summary>
	private List<byte[]> ClientFinalFlight(TestProtocol protocol, bool grease, bool certificateRequested, X509Certificate2 clientCertificate, bool padding)
	{
		DtlsClientOptions clientOptions = ClientOptions(grease ? default : ConfigList, protocol);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(clientCertificate)];
		clientOptions.UseEncryptedClientHelloPadding = padding;
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		DtlsServerOptions serverOptions = ProtocolTestBase.WithCookie(protocol, SharedServerOptions(Groups, [Key]), cookieRequired: false);
		serverOptions.ClientCertificateRequested = certificateRequested;
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration, protocol.IsStream ? null : new DtlsEngineOptions { DatagramMtu = Mtu }, null) { SelectConfiguration = Select };
		List<byte[]> flight = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start()));
		return peers.Client.IsHandshakeComplete && peers.Client.IsEncryptedClientHelloAccepted != grease ? flight : throw new InvalidOperationException("The handshake did not go as expected.");
	}

	/// <summary>
	/// A certificate with a 4096-bit RSA key, whose modulus and signature, and the signature of the CertificateVerify, make the flight that carries it fill more datagrams than one with <see cref="EncryptedClientHelloTestBase.SecretCertificate" />, compression or not, as none of them compresses.
	/// </summary>
	private static X509Certificate2 LongCertificate()
	{
		using RSA key = RSA.Create(4096);
		CertificateRequest request = new($"CN={SecretName}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
		SubjectAlternativeNameBuilder names = new();
		names.AddDnsName(SecretName);
		request.CertificateExtensions.Add(names.Build());
		return TestCertificateFactory.CreateSelfSigned(request, key, TimeSpan.FromDays(1));
	}

	private static string Lengths(List<byte[]> datagrams)
	{
		return string.Join(",", datagrams.Select(static datagram => datagram.Length));
	}

	/// <summary>The lengths of the TLSInnerPlaintexts of the protected records in what a peer of TLS sent.</summary>
	private static List<int> ProtectedInnerLengths(List<byte[]> sent)
	{
		return [.. ConformanceHandshake.TlsRecords(sent).Where(static record => record.Type is ContentType.ApplicationData).Select(static record => record.Payload.Length - TagSize)];
	}

	/// <summary>The protected records of the datagrams: the datagram of each, whether it ends it, and the length of its DTLSInnerPlaintext.</summary>
	private static List<(int Datagram, bool Last, int Inner)> ProtectedRecords(List<byte[]> datagrams)
	{
		List<(int, bool, int)> records = [];
		for (int index = 0; index < datagrams.Count; ++index)
		{
			for (ReadOnlySpan<byte> rest = datagrams[index]; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
			{
				if (record.IsUnified)
				{
					records.Add((index, rest.Length == record.Length, record.Payload.Length - TagSize));
				}
			}
		}

		return records;
	}
}
