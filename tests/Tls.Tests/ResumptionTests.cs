using CryptoBase.X509;
using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

public class ResumptionTests : DtlsTestBase
{
	private static readonly byte[] DeviceIdentity = "device-1"u8.ToArray();

	[Test]
	[Covers("5077-3.2-1")]
	[Covers("5077-3.2-3")]
	[Covers("5077-3.3-1")]
	[Covers("5077-3.3-3")]
	[Covers("5077-3.3-C1")]
	[Covers("5077-3.4-2")]
	[Covers("5077-3.4-3")]
	[Covers("5246-7.3-4")]
	[Covers("5246-7.4.1.2-5")]
	[Covers("5246-7.4.1.2-6")]
	[CoversIndirectly("5746-3.6-5")]
	[CoversIndirectly("6347-4.1-4")]
	[Covers("6347-4.2.1-18")]
	[Covers("6347-5-2")]
	[CoversIndirectly("7627-5.3-3")]
	[CoversIndirectly("7627-5.3-8")]
	[Covers("7925-7-1")]
	[Covers("7925-7-2")]
	[Covers("7925-7-3")]
	[Covers("7925-7-4")]
	[Covers("9147-5.1-11")]
	[CoversIndirectly("9846-4.3.11-4")]
	[Covers("9846-4.7.1-2")]
	[Covers("9846-4.7.1-4")]
	[Covers("9846-9.2-13")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SecondHandshake_ResumesFromTheTicket(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using ProtocolPeers first = endpoints.Connect();
		using ProtocolPeers peers = endpoints.Connect();

		await Assert.That(first.Client.IsResumed || first.Server.IsResumed).IsFalse();
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		// The resumed session reports the certificate its original handshake validated.
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await Assert.That(peers.Server.GetRemoteCertificate()).IsNull();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.1.3-C1")]
	[Covers("5246-7.4.1.3-C2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumptionOf12_GoesStraightToTheFinishedMessages_WithTheCipherSuiteOfTheSession(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using ProtocolPeers first = endpoints.Connect();
		using ProtocolPeers peers = endpoints.Connect();

		// RFC 5246, Section 7.4.1.3: after the cookie exchange of DTLS, no Certificate, ServerKeyExchange or ServerHelloDone, but ChangeCipherSpec and Finished.
		List<WireMessage> plaintext = ConformanceHandshake.PlaintextMessages(protocol, peers.ServerSent);
		await Assert.That(peers.Client.IsResumed).IsTrue();
		HandshakeType[] expected = protocol.IsStream
			? [HandshakeType.ServerHello, HandshakeType.NewSessionTicket]
			: [HandshakeType.HelloVerifyRequest, HandshakeType.ServerHello, HandshakeType.NewSessionTicket];
		await Assert.That(plaintext.Select(static message => message.Type)).IsSequenceEqualTo(expected);
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(first.Client.NegotiatedCipherSuite);
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(first.Server.NegotiatedCipherSuite);
	}

	[Test]
	[Covers("5077-3.2-3")]
	[Covers("5077-3.3-1")]
	[Covers("5077-3.3-5")]
	[Covers("9846-C.4-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResumedSession_IssuesTheNextTicket(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		List<bool> resumed = [];
		for (int i = 0; i < 3; ++i)
		{
			using ProtocolPeers peers = endpoints.Connect();
			resumed.Add(peers.Client.IsResumed && peers.Server.IsResumed);
		}

		await Assert.That(resumed).IsSequenceEqualTo([false, true, true]);
	}

	[Test]
	[Covers("5077-3.2-5")]
	[Covers("9846-C.4-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Ticket_ResumesOnlyOneHandshake(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketsPerHandshake = 1;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		endpoints.Connect().Dispose();

		using ProtocolPeers peers = endpoints.CreatePeers();
		using ProtocolPeers other = endpoints.CreatePeers();
		// Both start before either finishes, so they compete for the one ticket.
		peers.Client.Handshake([], out _);
		other.Client.Handshake([], out _);
		peers.Handshake();
		other.Handshake();

		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(other.Client.IsResumed).IsFalse();
	}

	[Test]
	[Covers("5077-3.3-8")]
	[Covers("9846-4.7.1-2")]
	[MatrixDataSource]
	public async Task TicketTheClientHelloHasNoRoomFor_IsNotOffered(
		[Matrix(TestProtocol.Tls, TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(ClientHelloPadding.None, ClientHelloPadding.PaddedLength)] ClientHelloPadding padding)
	{
		// A ticket may have up to 2^16-1 bytes (RFC 5077, Section 3.3; RFC 9846, Section 4.7.1): one of 65500 leaves session_ticket no room beside the rest, and pre_shared_key none at all.
		// A layout that pads sizes the padding from the length of the rest, which is too long to encode.
		ClientHello hello = await FirstClientHelloWithATicketOf(protocol, 65500, padding);

		// The client takes the ticket from the cache and drops it, rather than fail to encode its ClientHello.
		// A TLS 1.3 client still makes up the session ID of middlebox compatibility mode (RFC 9846, Appendix E.4), which has nothing to do with a ticket.
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)?.Length ?? 0).IsEqualTo(0);
		await Assert.That(hello.SessionId.Length).IsEqualTo(protocol.IsStream && protocol.Versions.HasFlag(DtlsProtocols.Dtls13) ? 32 : 0);
	}

	[Test]
	[Covers("9846-4.7.1-2")]
	[MatrixDataSource]
	public async Task TicketWhosePreSharedKeyHasNoRoomBesideTheRest_IsNotOffered(
		[Matrix(TestProtocol.Tls, TestProtocol.Tls13, TestProtocol.Dtls, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(ClientHelloPadding.None, ClientHelloPadding.PaddedLength)] ClientHelloPadding padding)
	{
		// pre_shared_key of a ticket of 65300 bytes fits in an extension, but not beside the others; nor does a GREASE ECH sized by a ClientHelloInner that would carry it (RFC 9849, Section 6.2.1), which goes back to the size of one without it.
		ClientHello hello = await FirstClientHelloWithATicketOf(protocol, 65300, padding);

		// The client drops the ticket rather than fail to encode its ClientHello, and offers a GREASE ECH of the usual size.
		await Assert.That(hello.FindExtension(ExtensionType.EncryptedClientHello)?.Length ?? 0).IsBetween(1, 1000);
	}

	[Test]
	[Covers("9846-4.7.1-2")]
	[Covers("9849-6.2.1-1")]
	[MatrixDataSource]
	public async Task TicketThatLeavesGreaseEchNoRoom_IsNotOffered(
		[Matrix(TestProtocol.Tls, TestProtocol.Tls13, TestProtocol.Dtls, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(EchRoom.ClientHelloInner, EchRoom.Payload, EchRoom.ClientHello)] EchRoom room)
	{
		// GREASE ECH is as long as the ClientHelloInner that the client would seal, its pre_shared_key included, padded (RFC 9849, Sections 6.1.3 and 6.2.1).
		// A ticket can leave no room for that ClientHelloInner, for the payload that seals it, or only for the ClientHello that carries it.
		ClientHello hello = await FirstClientHelloWithATicketOf(protocol, suite => EchRoomTicketLength(room, suite), ClientHelloPadding.None, options => options.EncryptedClientHelloLongestApplicationProtocols = EchRoomLongestApplicationProtocols(room));

		// The client drops the ticket and sizes GREASE ECH by a ClientHelloInner without it, rather than fail with internal_error.
		await Assert.That(EchClientHello.Parse(hello.FindExtension(ExtensionType.EncryptedClientHello) ?? []).Payload.Length).IsBetween(1, room is EchRoom.Payload ? 6000 : 2000);
	}

	/// <summary>
	/// The longest ALPN list of the application's profiles for a test of <paramref name="room" />, or null.
	/// For <see cref="EchRoom.Payload" />, about 4000 bytes, which pad the ECH payload by as much (RFC 9849, Section 6.1.3), so it overflows while the ClientHelloInner still fits beside the hybrid key share that a TLS client sends too.
	/// </summary>
	internal static List<SslApplicationProtocol>? EchRoomLongestApplicationProtocols(EchRoom room)
	{
		return room is EchRoom.Payload ? [.. "abcdefghijklmnop".Select(static letter => new SslApplicationProtocol(new string(letter, 250)))] : null;
	}

	/// <summary>The length of a ticket of <paramref name="suite" /> that leaves the ClientHello of ECH or GREASE ECH no room where <paramref name="room" /> says.</summary>
	internal static int EchRoomTicketLength(EchRoom room, CipherSuiteInfo suite)
	{
		return room switch
		{
			// The ticket fills pre_shared_key and leaves no room for other ClientHelloInner extensions.
			EchRoom.ClientHelloInner => ushort.MaxValue - Extension.HeaderSize - ExtensionCodec.GetClientPreSharedKeySize([new PskIdentity([], 0)], [HashFunctions.GetLength(suite.Hash)]),
			// The ClientHelloInner has room for it, but the payload, padded by about 4000 bytes for ALPN, has none.
			EchRoom.Payload => 62700,
			// The ClientHelloInner and the payload have room for it, but the ClientHello that carries both, the ticket and the payload, has none.
			_ => 40000
		};
	}

	[Test]
	[Covers("5077-3.3-8")]
	public async Task TicketThatJustFits_IsOffered_WhenTheLayoutPads()
	{
		int fitting = await LongestTicketOf12Async(TestProtocol.Tls12);
		ClientHello hello = await FirstClientHelloWithATicketOf(TestProtocol.Tls12, fitting, ClientHelloPadding.PaddedLength);
		ClientHello over = await FirstClientHelloWithATicketOf(TestProtocol.Tls12, fitting + 1, ClientHelloPadding.PaddedLength);

		// The empty padding that the layout holds a place with until the rest is measured takes no room, as a ClientHello that long needs no padding of PaddedLength; a byte more, and the ticket is not offered.
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)?.Length).IsEqualTo(fitting);
		await Assert.That(Extension.GetListSize(hello.Extensions)).IsEqualTo(ushort.MaxValue);
		await Assert.That(over.FindExtension(ExtensionType.SessionTicket)?.Length ?? 0).IsEqualTo(0);
	}

	[Test]
	[Covers("5077-3.3-8")]
	public async Task TicketThatFillsTheExtensions_IsNotOfferedInDtls_WhenTheLayoutPads()
	{
		ClientHello hello = await FirstClientHelloWithATicketOf(TestProtocol.Dtls12, await LongestTicketOf12Async(TestProtocol.Dtls12), ClientHelloPadding.PaddedLength);

		// The extensions would just fit, without the empty padding, but not in the one record that a DTLS server takes before its cookie; the client drops the ticket rather than fail to encode them with it.
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)?.Length ?? 0).IsEqualTo(0);
	}

	/// <summary>The length of the ticket that brings the extensions of a 1.2 ClientHello to 2^16-1 bytes, the most that extensions&lt;8..2^16-1&gt; holds.</summary>
	private async Task<int> LongestTicketOf12Async(TestProtocol protocol)
	{
		const int sample = 1000;
		ClientHello measured = await FirstClientHelloWithATicketOf(protocol, sample, ClientHelloPadding.None);
		await Assert.That(measured.FindExtension(ExtensionType.SessionTicket)?.Length).IsEqualTo(sample);
		return sample + ushort.MaxValue - Extension.GetListSize(measured.Extensions);
	}

	/// <summary>
	/// The first ClientHello of a handshake of <paramref name="protocol" /> whose cache holds a made-up ticket of <paramref name="ticketLength" /> bytes in place of the server's, which the server cannot resume, so the handshake completes without resuming, whether the client offers it or not.
	/// </summary>
	private Task<ClientHello> FirstClientHelloWithATicketOf(TestProtocol protocol, int ticketLength, ClientHelloPadding padding)
	{
		return FirstClientHelloWithATicketOf(protocol, _ => ticketLength, padding);
	}

	/// <summary>
	/// As <see cref="FirstClientHelloWithATicketOf(TestProtocol, int, ClientHelloPadding)" />, with a ticket whose length goes by the cipher suite of the one that the server issued, and options that <paramref name="configure" /> changes.
	/// </summary>
	private async Task<ClientHello> FirstClientHelloWithATicketOf(TestProtocol protocol, Func<CipherSuiteInfo, int> ticketLength, ClientHelloPadding padding, Action<DtlsClientOptions>? configure = null)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.ClientHelloLayout = ClientHelloPaddingTests.Layout(padding);
		configure?.Invoke(options);
		using ProtocolEndpoints endpoints = new(protocol, options, ServerOptions());
		endpoints.Connect().Dispose();

		ContextSettings settings = endpoints.ClientConfiguration.AcquireSettings();
		try
		{
			ResumptionCache cache = settings.ClientTickets ?? throw new InvalidOperationException("No ticket cache.");
			ClientTicket issued = cache.Take("localhost", DateTimeOffset.UtcNow) ?? throw new InvalidOperationException("No ticket.");
			cache.Add("localhost", new ClientTicket
			{
				Protocol = issued.Protocol,
				Suite = issued.Suite,
				Ticket = new byte[ticketLength(issued.Suite)],
				Secret = issued.Secret,
				AgeAdd = issued.AgeAdd,
				ReceivedAt = issued.ReceivedAt,
				AuthenticatedAt = issued.AuthenticatedAt,
				ExpiresAt = issued.ExpiresAt,
				Peer = issued.Peer
			}, TimeProvider.System);
		}
		finally
		{
			settings.Release();
		}

		// The server takes a ClientHello of more than the 64 KiB of MaxHandshakeMessageSize, which the longest ticket makes it.
		using ProtocolPeers peers = endpoints.CreatePeers(null, new DtlsEngineOptions { MaxHandshakeMessageSize = 128 * 1024 });
		ClientHello hello = HandshakeOfferingFirst(peers);

		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Client.IsResumed).IsFalse();
		await Assert.That(hello.FindExtension(ExtensionType.PreSharedKey)).IsNull();
		return hello;
	}

	[Test]
	[Covers("9846-4.4.2-8")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task CertificateChain_IsRestoredOnTheResumedClientWhole_AndOnTheServerAsItsLeafAlone(TestProtocol protocol, bool tickets)
	{
		using X509Certificate2 root = TestCertificateFactory.CreateEcdsaRoot();
		using ECDsa rootKey = TestCertificateFactory.PrivateEcdsaKey(root) ?? throw new InvalidOperationException("No ECDSA key.");
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(key), root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		using X509Certificate2 leaf = TestCertificateFactory.WithPrivateKey(issued, key);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(leaf, [root])];
		clientOptions.CertificateValidator = Trusting(root);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(leaf, [root])];
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = Trusting(root);
		// Without tickets the server keeps the sessions of 1.2 itself, by their session IDs.
		serverOptions.TicketsPerHandshake = tickets ? 2 : 0;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		int validated;
		using (ProtocolPeers first = endpoints.Connect())
		{
			validated = first.Server.GetRemoteCertificates()?.Count ?? 0;
		}

		using ProtocolPeers peers = endpoints.Connect();

		// The session state keeps the certificate that the client authenticated with, the leaf of the chain that the full handshake validated, which the resumption does not validate again.
		await Assert.That(validated).IsEqualTo(2);
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(peers.Server.GetRemoteCertificates()?.Count).IsEqualTo(1);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
		await Assert.That(peers.Client.GetRemoteCertificates()?.Count).IsEqualTo(2);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
	}

	[Test]
	[Covers("5077-3.3-1")]
	[Covers("9846-4.7.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientCertificateTooLongForATicket_LeavesTheTicketOut(TestProtocol protocol)
	{
		// The engines take handshake messages of up to 1 MiB, so a client certificate of 70 KB passes, but the ticket that would hold it cannot have more than 2^16-1 bytes (RFC 5077, Section 3.3; RFC 9846, Section 4.7.1).
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateLong(70_000);
		DtlsEngineOptions options = new() { MaxHandshakeMessageSize = 1024 * 1024 };
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true), options);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		peers.Handshake();

		// The server leaves the ticket out rather than fail to seal it: 1.2 sends the empty ticket it promised in the ServerHello (RFC 5077, Section 3.3), and 1.3 no NewSessionTicket.
		byte[][] tickets = [.. sent.Where(static message => message.Type is HandshakeType.NewSessionTicket).Select(static message => message.Body)];
		await Assert.That(clientCertificate.RawData.Length).IsGreaterThan(ushort.MaxValue);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCertificate.Thumbprint);
		if (protocol.Versions is DtlsProtocols.Dtls12)
		{
			await Assert.That(tickets).HasSingleItem();
			await Assert.That(NewSessionTicketMessage.Parse12(tickets[0]).Ticket.Length).IsEqualTo(0);
		}
		else
		{
			await Assert.That(tickets).IsEmpty();
		}
	}

	[Test]
	public async Task TicketServerName_TakesAFixedLengthAndComparesWithoutCase()
	{
		static SessionTicketState Issue(string? name)
		{
			return new SessionTicketState
			{
				Protocol = Versions.V13,
				Suite = CipherSuiteInfo.Find((ushort)TlsCipherSuite.TLS_AES_128_GCM_SHA256) ?? throw new InvalidOperationException("No suite."),
				AuthenticatedAt = 1,
				ExpiresAt = 2,
				ResumableUntil = 3,
				Secret = new byte[32],
				ServerNameHash = SessionTicketState.HashServerName(name),
				ResumptionIdentity = new byte[SessionTicketState.ResumptionIdentityLength]
			};
		}

		byte[] none = Issue(null).Encode();
		byte[] shortName = Issue("a.example").Encode();
		byte[] longName = Issue("A-Name-Of-Many-More-Letters.Example").Encode();
		SessionTicketState? decoded = SessionTicketState.Decode(longName);
		SessionTicketState? decodedNone = SessionTicketState.Decode(none);
		byte[] earlier = [7, .. shortName.AsSpan(1)];

		await Assert.That(shortName.Length).IsEqualTo(none.Length);
		await Assert.That(longName.Length).IsEqualTo(none.Length);
		await Assert.That(decoded?.ServerNameHash).IsSequenceEqualTo(SHA256.HashData("a-name-of-many-more-letters.example"u8));
		await Assert.That(decoded?.IsForServerName("A-Name-Of-Many-More-Letters.Example")).IsTrue();
		await Assert.That(decoded?.IsForServerName("a.example")).IsFalse();
		await Assert.That(decoded?.IsForServerName(null)).IsFalse();
		await Assert.That(decodedNone?.IsForServerName(null)).IsTrue();
		await Assert.That(decodedNone?.IsForServerName("")).IsFalse();
		await Assert.That(SessionTicketState.Decode(earlier)).IsNull();
	}

	[Test]
	public async Task TicketLength_IsKnownBeforeSealing()
	{
		using TicketProtector tickets = new(TimeSpan.FromHours(1));
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateLong(1000);
		SessionTicketState state = new()
		{
			Protocol = Versions.V13,
			Suite = CipherSuiteInfo.Find((ushort)TlsCipherSuite.TLS_AES_128_GCM_SHA256) ?? throw new InvalidOperationException("No suite."),
			AuthenticatedAt = 1,
			ExpiresAt = 2,
			ResumableUntil = 3,
			Secret = new byte[32],
			ServerNameHash = SessionTicketState.HashServerName("localhost"),
			Peer = new PeerAuthentication(new PeerIdentity([Certificate.Decode(clientCertificate.RawData)]), TlsSignatureScheme.EcdsaSecp256r1Sha256),
			ResumptionIdentity = new byte[SessionTicketState.ResumptionIdentityLength]
		};

		byte[] ticket = tickets.Seal(_ => state, out _) ?? throw new InvalidOperationException("No ticket sealed.");

		// The server leaves out a ticket that would be too long by this length, so it must be the sealed ticket's.
		await Assert.That(TicketProtector.GetTicketLength(state.EncodedLength)).IsEqualTo(ticket.Length);
	}

	[Test]
	[Covers("5077-3.2-2")]
	[Covers("5077-3.2-4")]
	[Covers("5077-3.3-2")]
	[Covers("9846-C.4-4")]
	[MatrixDataSource]
	public async Task AllowResumption_OnEitherSide_DisablesResumption([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool onClient)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AllowResumption = !onClient;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.AllowResumption = onClient;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);

		bool resumed = false;
		for (int i = 0; i < 2; ++i)
		{
			using ProtocolPeers peers = endpoints.Connect();
			resumed |= peers.Client.IsResumed || peers.Server.IsResumed;
		}

		await Assert.That(resumed).IsFalse();
	}

	[Test]
	[Covers("5077-3.3-7")]
	[Covers("5077-3.3-9")]
	[Covers("9325-3.4-5")]
	[Covers("9846-4.3.11.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExpiredTicket_LeavesTheCacheBeforeAnotherHandshake_WhichIsAFullOne(TestProtocol protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketLifetime = TimeSpan.FromMinutes(1);
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		endpoints.Connect(options).Dispose();
		int cached = endpoints.CachedTickets;

		time.Advance(TimeSpan.FromMinutes(2));
		int expired = endpoints.CachedTickets;
		using ProtocolPeers peers = endpoints.Connect(options);

		// Ticket expiry erases the ticket and its secret even without a subsequent handshake (RFC 5077, Section 3.3).
		await Assert.That(cached).IsEqualTo(protocol.Versions is DtlsProtocols.Dtls13 ? 2 : 1);
		await Assert.That(expired).IsEqualTo(0);
		await Assert.That(peers.Client.IsResumed).IsFalse();
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
	}

	[Test]
	[Covers("5077-3.3-8")]
	[Covers("5246-F.1.4-C1")]
	[Covers("9846-4.7.1-14")]
	[Covers("9846-4.7.1-21")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketPastTheServerCertificateExpiry_IsNotOffered(TestProtocol protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using X509Certificate2 serverCertificate = TestCertificateFactory.CreateEcdsaSelfSigned(TimeSpan.FromHours(1));
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(serverCertificate);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(serverCertificate)];
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		endpoints.Connect(options).Dispose();

		// RFC 9846, Section 4.7.1: resumption rests on the original authentication, which ends with the certificate, here before the ticket.
		time.Advance(TimeSpan.FromMinutes(90));
		using ProtocolPeers peers = endpoints.CreatePeers(options);
		ClientHello hello = HandshakeOfferingFirst(peers);

		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Client.IsResumed).IsFalse();
		await Assert.That(hello.FindExtension(ExtensionType.PreSharedKey)).IsNull();
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)?.Length ?? 0).IsEqualTo(0);
	}

	[Test]
	[Covers("5246-F.1.4-C1")]
	[Covers("9846-4.7.1-15")]
	[Covers("9846-4.7.1-21")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketPastTheClientCertificateExpiry_IsNotResumed(TestProtocol protocol)
	{
		ManualTimeProvider serverTime = new();
		DtlsEngineOptions serverEngineOptions = new() { TimeProvider = serverTime };
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned(TimeSpan.FromHours(1));
		using ProtocolEndpoints endpoints = new(protocol, ClientOptionsWithCertificate(clientCertificate, protocol), ServerOptionsTrusting(clientCertificate, required: true));
		endpoints.Connect(null, serverEngineOptions).Dispose();

		// Advancing only the server clock makes the client offer a ticket whose certificate has expired at the server.
		serverTime.Advance(TimeSpan.FromMinutes(90));
		using ProtocolPeers peers = endpoints.CreatePeers(null, serverEngineOptions);
		ClientHello hello = HandshakeOfferingFirst(peers);

		await Assert.That(hello.FindExtension(protocol.Versions is DtlsProtocols.Dtls13 ? ExtensionType.PreSharedKey : ExtensionType.SessionTicket)?.Length ?? 0).IsGreaterThan(0);
		await Assert.That(peers.Server.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsFalse();
	}

	[Test]
	[Covers("5077-5-C1")]
	[Covers("5077-5.2-1")]
	[Covers("5077-5.5-1")]
	[Covers("5077-5.7-2")]
	[Covers("5246-7.4.1.3-2")]
	[Covers("9325-3.4-1")]
	[Covers("9846-4.3.11-6")]
	[Covers("9846-4.7.1-17")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketFromAnotherServer_FallsBackToAFullHandshake(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using TlsConfigurationBase otherServer = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		endpoints.Connect().Dispose();

		// The other server cannot open the ticket, which its own key did not seal.
		using ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, otherServer);
		peers.Handshake();

		await Assert.That(peers.Client.IsResumed).IsFalse();
		await Assert.That(peers.Server.IsResumed).IsFalse();
	}

	[Test]
	[Covers("6066-3-13")]
	[Covers("9846-4.3.11-5")]
	[Covers("9846-4.7.1-7")]
	[Covers("9846-4.7.1-8")]
	[Covers("9846-C.4-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task AnotherTargetHost_DoesNotUseTheTicket(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();

		// A session for another host must leave the ticket alone.
		using (ProtocolPeers stranger = endpoints.CreatePeers())
		{
			stranger.Client.TargetHostName = "other.example";
			stranger.Client.Handshake([], out _);
		}

		using ProtocolPeers peers = endpoints.Connect();

		await Assert.That(peers.Client.IsResumed).IsTrue();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExternalPskSessionOf13_GetsNoTicket(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, PskClientKeepingSessions(protocol), PskServerOptions());
		List<(HandshakeType Type, byte[] Body)> sent;
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			sent = HandshakeEdits.RecordMessages(first.Server);
			first.Handshake();
		}

		using ProtocolPeers peers = endpoints.Connect();

		// The server sends no ticket, which RFC 9846, Section 4.7.1 makes a MAY, so that a post-handshake certificate never joins the external PSK (Appendix F.1), and the client, which keeps sessions, has none to resume.
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.NewSessionTicket);
		await Assert.That(endpoints.CachedTickets).IsEqualTo(0);
		await Assert.That(peers.Client.IsResumed || peers.Server.IsResumed).IsFalse();
		await Assert.That(peers.Server.Core.PskIdentity ?? default).IsSequenceEqualTo(DeviceIdentity);
	}

	[Test]
	[Covers("9846-F.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExternalPskSessionOf13_KeepsNoTicketThatTheServerSendsAllTheSame(TestProtocol protocol)
	{
		// The client has a certificate as well, so it offers post_handshake_auth, for the certificate handshake that it falls back to.
		DtlsClientOptions clientOptions = PskClientKeepingSessions(protocol);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(Cert)];
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, PskServerOptions());
		using ProtocolPeers peers = endpoints.Connect();
		int cachedBefore = endpoints.CachedTickets;

		// A server that sends a ticket after an external-PSK handshake, which the library's own server does not (ExternalPskSessionOf13_GetsNoTicket).
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, new NewSessionTicketMessage { LifetimeSeconds = 3600, AgeAdd = 1, Nonce = [1], Ticket = [1, 2, 3] }.Encode13());
		peers.DeliverPending();

		// RFC 9846, Appendix F.1: "implementations MUST NOT combine external PSKs with certificate-based authentication of either the client or server".
		// A session resumed from the ticket would be authenticated by the external PSK alone, and take a CertificateRequest after its handshake, as resumptions do (Section 4.4.2), so the client ignores the ticket, as a client that keeps no sessions does (Section 4.7.1), and goes on.
		await Assert.That(peers.Server.Core.PskIdentity ?? default).IsSequenceEqualTo(DeviceIdentity);
		await Assert.That(cachedBefore).IsEqualTo(0);
		await Assert.That(endpoints.CachedTickets).IsEqualTo(0);
		await Assert.That(peers.Client.Core.IsFaulted).IsFalse();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.3.11-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateSessionAfterARefusedExternalPsk_HasNoPskIdentity_NorItsTicketsOrResumptions(TestProtocol protocol)
	{
		byte[] material = RandomNumberGenerator.GetBytes(TlsResumptionKey.KeyLength);
		DateTimeOffset start = DateTimeOffset.UtcNow;
		using TlsResumptionKeyRing ring = new([new TlsResumptionKey(RandomNumberGenerator.GetBytes(TlsResumptionKey.NameLength), material, start, start + TimeSpan.FromDays(1), start + TimeSpan.FromDays(2))]);
		DtlsServerOptions serverOptions = Shared(ServerOptions(), ring);
		// The server knows no external PSK, so it refuses the one the client offers.
		serverOptions.PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.PskIdentity = "device-1"u8.ToArray();
		clientOptions.PskKey = PskKey;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent;
		using (ProtocolPeers peers = endpoints.CreatePeers())
		{
			sent = HandshakeEdits.RecordMessages(peers.Server);
			peers.Handshake();
			await Assert.That(peers.Client.IsResumed || peers.Server.IsResumed).IsFalse();
			await Assert.That(peers.Client.PskIdentity.HasValue || peers.Server.PskIdentity.HasValue).IsFalse();
		}

		NewSessionTicketMessage[] tickets = Tickets13(sent);
		await Assert.That(tickets).IsNotEmpty();
		await Assert.That(endpoints.CachedTickets).IsGreaterThan(0);

		// The key share takes the handshake to the certificate, and its tickets keep no identity of the PSK that the server refused.
		foreach (NewSessionTicketMessage ticket in tickets)
		{
			if (OpenShared(ticket.Ticket, material) is not { } decoded)
			{
				throw new InvalidOperationException("The ticket holds no state.");
			}

			await Assert.That(decoded.PskIdentity).IsEmpty();
		}

		// The client offers the external PSK beside the ticket again, and the PSK of the ticket, which authenticates the resumption, has no identity of its own.
		using ProtocolPeers resumed = endpoints.Connect();
		await Assert.That(resumed.Client.IsResumed && resumed.Server.IsResumed).IsTrue();
		await Assert.That(resumed.Client.PskIdentity.HasValue || resumed.Server.PskIdentity.HasValue).IsFalse();
	}

	[Test]
	[Covers("5077-3.2-1")]
	[Covers("7925-7-1")]
	[Covers("7925-7-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ExternalPskSessionOf12_ResumesFromTheTicket_WithTheIdentityOfItsHandshake(TestProtocol protocol)
	{
		int resolved = 0;
		using ProtocolEndpoints endpoints = new(protocol, PskClientKeepingSessions(protocol), CountingResolutions(PskServerOptions(), () => ++resolved));
		List<(HandshakeType Type, byte[] Body)> issued;
		TlsCipherSuite suite;
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			issued = HandshakeEdits.RecordMessages(first.Server);
			first.Handshake();
			suite = first.Client.NegotiatedCipherSuite;
		}

		// RFC 4279, Section 2 keeps the session resumption of TLS for the PSK suites: the full handshake issues a ticket, and the next two resume from the ticket the one before issued, with no ServerKeyExchange, which saves the client a round trip (RFC 7925, Section 7).
		await Assert.That(issued).Any(static message => message.Type is HandshakeType.NewSessionTicket);
		for (int i = 0; i < 2; ++i)
		{
			using ProtocolPeers peers = endpoints.CreatePeers();
			List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(peers.Server);
			peers.Handshake();

			await Assert.That(peers.Client.IsResumed).IsTrue();
			await Assert.That(peers.Server.IsResumed).IsTrue();
			await Assert.That(answered).DoesNotContain(static message => message.Type is HandshakeType.ServerKeyExchange or HandshakeType.ServerHelloDone);
			await Assert.That(answered).Any(static message => message.Type is HandshakeType.NewSessionTicket);
			await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
			// The resumed session reports the identity of its original handshake, which the server does not resolve again.
			await Assert.That(peers.Server.Core.PskIdentity ?? default).IsSequenceEqualTo(DeviceIdentity);
			await Assert.That(peers.Client.Core.PskIdentity ?? default).IsSequenceEqualTo(DeviceIdentity);
			await AssertRoundTripAsync(peers);
		}

		await Assert.That(resolved).IsEqualTo(1);
	}

	[Test]
	[Covers("5246-7.4.1.2-1")]
	[Covers("7925-7-1")]
	[Covers("7925-7-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ExternalPskSessionOf12_ResumesBySessionId(TestProtocol protocol)
	{
		int resolved = 0;
		DtlsServerOptions serverOptions = CountingResolutions(PskServerOptions(), () => ++resolved);
		serverOptions.TicketsPerHandshake = 0;
		using ProtocolEndpoints endpoints = new(protocol, PskClientKeepingSessions(protocol), serverOptions);
		List<(HandshakeType Type, byte[] Body)> first;
		using (ProtocolPeers firstPeers = endpoints.CreatePeers())
		{
			first = HandshakeEdits.RecordMessages(firstPeers.Server);
			firstPeers.Handshake();
		}

		byte[] given = ServerHello.Parse(HandshakeEdits.Single(first, HandshakeType.ServerHello)).SessionId;

		// RFC 4279, Section 2: the session ID keeps its usual meaning with the PSK suites.
		// A full handshake without a ticket names the session with a session ID, by which the next two resume it.
		await Assert.That(given.Length).IsEqualTo(SessionCache.SessionIdLength);
		await Assert.That(first).DoesNotContain(static message => message.Type is HandshakeType.NewSessionTicket);
		for (int i = 0; i < 2; ++i)
		{
			using ProtocolPeers peers = endpoints.CreatePeers();
			List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(peers.Server);
			peers.Handshake();

			await Assert.That(peers.Client.IsResumed).IsTrue();
			await Assert.That(peers.Server.IsResumed).IsTrue();
			await Assert.That(answered).DoesNotContain(static message => message.Type is HandshakeType.ServerKeyExchange or HandshakeType.ServerHelloDone or HandshakeType.NewSessionTicket);
			await Assert.That(ServerHello.Parse(HandshakeEdits.Single(answered, HandshakeType.ServerHello)).SessionId).IsSequenceEqualTo(given);
			await Assert.That(peers.Server.Core.PskIdentity ?? default).IsSequenceEqualTo(DeviceIdentity);
			await Assert.That(peers.Client.Core.PskIdentity ?? default).IsSequenceEqualTo(DeviceIdentity);
			await AssertRoundTripAsync(peers);
		}

		await Assert.That(resolved).IsEqualTo(1);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ExternalPskSessionOf12_Resumes_WhereCertificateHandshakesRequireAClientCertificate(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(Cert)];
		serverOptions.ClientCertificateRequired = true;
		using ProtocolEndpoints endpoints = new(protocol, PskClientKeepingSessions(protocol), serverOptions);
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.Connect();

		// A PSK suite asks for no client certificate, so the context takes the session of an external PSK without one, as it took its handshake.
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
	}

	[Test]
	[MatrixDataSource]
	public async Task ExternalPskSessionOf12_DoesNotResume_WhenEitherSideDisallowsResumption([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool onClient)
	{
		int resolved = 0;
		DtlsClientOptions clientOptions = PskClientKeepingSessions(protocol);
		DtlsServerOptions serverOptions = CountingResolutions(PskServerOptions(), () => ++resolved);
		clientOptions.AllowResumption = !onClient;
		serverOptions.AllowResumption = onClient;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.Connect();

		// Disabling resumption forces the resolver to authorize the PSK on every connection, including after the key is withdrawn.
		await Assert.That(peers.Client.IsResumed || peers.Server.IsResumed).IsFalse();
		await Assert.That(endpoints.CachedTickets).IsEqualTo(0);
		await Assert.That(resolved).IsEqualTo(2);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ExternalPskSessionOf12_ResumesOnlyOnAContextThatTakesExternalPsks(TestProtocol protocol)
	{
		using TlsResumptionKeyRing ring = new([TlsResumptionKey.Generate(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow + TimeSpan.FromDays(1), DateTimeOffset.UtcNow + TimeSpan.FromDays(2))]);
		DtlsServerOptions withPsk = Shared(PskServerOptions(), ring);
		// The second configuration shares the suites, certificate and keys but has no PskKeyResolver.
		DtlsServerOptions withoutPsk = Shared(ServerOptions(), ring);
		using ProtocolEndpoints endpoints = new(protocol, PskClientKeepingSessions(protocol), withPsk);
		using TlsConfigurationBase otherWithPsk = ProtocolPeers.CreateServerConfiguration(protocol, Shared(PskServerOptions(), ring));
		using TlsConfigurationBase otherWithoutPsk = ProtocolPeers.CreateServerConfiguration(protocol, withoutPsk);
		endpoints.Connect().Dispose();

		// A server of the same keys resumes the session of an external PSK when it takes external PSKs, and the client keeps the next ticket.
		using (ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, otherWithPsk))
		{
			peers.Handshake();
			await Assert.That(peers.Server.IsResumed).IsTrue();
		}

		// One that takes none opens the ticket but does not resume it, and the client, which offers only PSK suites, finds no common suite.
		using ProtocolPeers refused = new(protocol, endpoints.ClientConfiguration, otherWithoutPsk);
		TlsException? failure = await Assert.That(refused.Handshake).Throws<TlsException>();
		await Assert.That(refused.Server.IsResumed).IsFalse();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5246-7.3-5")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task Transport_ResumesOverTheChannel(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		(DtlsTransport firstClient, DtlsTransport firstServer) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (firstClient)
		await using (firstServer)
		{
			// The round trip delivers the post-handshake DTLS 1.3 ticket.
			await AssertRoundTripAsync(firstClient, firstServer, cancellationToken);
		}

		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(client.ConnectionInfo?.IsResumed).IsTrue();
			await Assert.That(server.ConnectionInfo?.IsResumed).IsTrue();
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[RunsTls]
	[Covers("5246-7.3-5")]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	public async Task TlsStream_ResumesOverTheConnection(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(ProtocolPeers.ToTls(ClientOptions((DtlsProtocols)(int)protocol)));
		using TlsConfiguration serverConfiguration = TlsConfiguration.CreateServer(ProtocolPeers.ToTls(ServerOptions()));
		(TlsStream firstClient, TlsStream firstServer) = await ConnectAsync(clientConfiguration, serverConfiguration, cancellationToken);
		await using (firstClient)
		await using (firstServer)
		{
			// The round trip lets the client read the post-handshake TLS 1.3 ticket.
			await AssertRoundTripAsync(firstClient, firstServer, cancellationToken);
		}

		(TlsStream client, TlsStream server) = await ConnectAsync(clientConfiguration, serverConfiguration, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(client.ConnectionInfo?.IsResumed).IsTrue();
			await Assert.That(server.ConnectionInfo?.IsResumed).IsTrue();
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[Covers("6347-4.2.4-1")]
	[Covers("6347-4.2.5-1")]
	public async Task Dtls12_LostFinalClientFlight_IsResentWhenTheServerRepeatsItself(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = ServerContext();
		(DtlsTransport firstClient, DtlsTransport firstServer) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await firstClient.DisposeAsync();
		await firstServer.DisposeAsync();

		// The client sends ClientHello, ClientHello with the cookie, then ChangeCipherSpec and Finished, which is dropped.
		DtlsEngineOptions options = new() { InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(100) };
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken, options, static inner => new DropNthSendTransport(inner, 2));
		await using (client)
		await using (server)
		{
			await Assert.That(server.ConnectionInfo?.IsResumed).IsTrue();
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[Covers("5077-3.4-4")]
	[Covers("5246-7.4.1.2-2")]
	[Covers("7925-7-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerOf12_ResumesATicketOfferedWithoutSessionId(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.CreatePeers();

		// RFC 5077, Section 3.4: the session ID beside a ticket is optional, so a client may send none: in TLS in its ClientHello, in DTLS in both of its ClientHellos.
		(byte[] hello, int removed) = WithoutSessionId(protocol, peers.Start());
		List<byte[]> answer = peers.DeliverTo(peers.Server, [hello]);
		if (!protocol.IsStream)
		{
			(hello, removed) = WithoutSessionId(protocol, peers.DeliverTo(peers.Client, answer));
			answer = peers.DeliverTo(peers.Server, [hello]);
		}

		List<WireMessage> messages = ConformanceHandshake.PlaintextMessages(protocol, answer);

		await Assert.That(removed).IsEqualTo(32);
		await Assert.That(messages[0].Type).IsEqualTo(HandshakeType.ServerHello);
		await Assert.That(ServerHello.Parse(messages[0].Body).SessionId.Length).IsEqualTo(0);
		// The abbreviated handshake follows the ServerHello with a NewSessionTicket instead of a Certificate.
		await Assert.That(messages[1].Type).IsEqualTo(HandshakeType.NewSessionTicket);
	}

	[Test]
	[Covers("5077-3.3-8")]
	[Covers("5246-7.2-1")]
	[Covers("5246-7.2.2-1")]
	[Covers("5246-7.2.2-2")]
	[Covers("5246-F.1.4-C1")]
	[Covers("9846-6.2-1")]
	[Covers("9846-6-5")]
	[MatrixDataSource]
	public async Task SessionEndedByAFatalAlert_IsNotResumed([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool sentByTheClient)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		TlsException? failure;
		using (ProtocolPeers first = endpoints.Connect())
		{
			// An internal_error alert of the server's, or an empty handshake record, which the client refuses with unexpected_message (RFC 9846, Section 5.4).
			byte[] record = sentByTheClient ? first.Server.Core.ProtectRecord(ContentType.Handshake, []) : first.Server.Core.ProtectRecord(ContentType.Alert, [2, (byte)TlsAlertDescription.InternalError]);
			failure = await Assert.That(() => first.Receive(first.Client, record)).Throws<TlsException>();
		}

		using ProtocolPeers peers = endpoints.Connect();

		// RFC 5246, Section 7.2.2: "any connection terminated with a fatal alert MUST NOT be resumed", the alert that this end sends as the one that it receives; RFC 9846, Section 6 drops the tickets of a failed connection too.
		await Assert.That(failure?.Error is TlsError.AlertReceived).IsEqualTo(!sentByTheClient);
		await Assert.That(failure?.Alert).IsEqualTo(sentByTheClient ? TlsAlertDescription.UnexpectedMessage : TlsAlertDescription.InternalError);
		await Assert.That(peers.Client.IsResumed).IsFalse();
	}

	[Test]
	[Arguments(TestProtocol.Dtls12, TlsError.ForgeryLimitReached)]
	[Arguments(TestProtocol.Dtls13, TlsError.ForgeryLimitReached)]
	[Arguments(TestProtocol.Dtls13, TlsError.AcknowledgementTimeout)]
	public async Task SessionThatEndsWithoutAFatalAlert_IsResumed(TestProtocol protocol, TlsError ending)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		DtlsServerOptions serverOptions = ServerOptions();
		// The CCM_8 failure limit used here is 2^7 records per key (RFC 9147, Appendix B.3).
		clientOptions.CipherSuites = [protocol.Versions is DtlsProtocols.Dtls13 ? TlsCipherSuite.TLS_AES_128_CCM_8_SHA256 : TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8];
		serverOptions.CipherSuites = clientOptions.CipherSuites;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		ManualTimeProvider time = new();
		TlsException? failure = null;
		using (ProtocolPeers first = endpoints.Connect(new DtlsEngineOptions { TimeProvider = time }))
		{
			DtlsEngine client = (DtlsEngine)first.Client;
			if (ending is TlsError.ForgeryLimitReached)
			{
				// Longer than the 16 bytes that DTLS 1.3 samples to encrypt the record number, so that breaking the tag keeps the number.
				byte[] record = first.Server.WriteRecord("a record never read"u8);
				record[^1] ^= 1;
				for (int copy = 0; copy < 128 && failure is null; ++copy)
				{
					failure = Failure(() =>
					{
						client.Read(record, new byte[64], out _, out _);
						// Halfway there, DTLS 1.3 asks the server for new keys, which it does not get in time.
						first.Drain(client);
					});
				}
			}
			else
			{
				// A KeyUpdate that the server never acknowledges, which the client sends again until the timeout.
				client.Core.UpdateKeys();
				for (int timer = 0; timer < 1000 && failure is null; ++timer)
				{
					first.Drain(client);
					time.Advance(client.GetNextTimeout() ?? TimeSpan.FromSeconds(1));
					failure = Failure(client.HandleTimeout);
				}
			}
		}

		using ProtocolPeers peers = endpoints.Connect();

		// RFC 5246, Section 7.2.2 has a fatal alert alone keep a connection from being resumed: one that ends otherwise, as at the forgery limit, which closes it without an alert (RFC 9147, Section 4.5.3), or as a peer that acknowledges nothing (Section 5.10), keeps its tickets, and the next connection resumes.
		await Assert.That(failure?.Error).IsEqualTo(ending);
		await Assert.That(failure?.Alert).IsNull();
		await Assert.That(peers.Client.IsResumed).IsTrue();

		static TlsException? Failure(Action action)
		{
			try
			{
				action();
				return null;
			}
			catch (TlsException exception)
			{
				return exception;
			}
		}
	}

	[Test]
	[Covers("5246-6.1-C1")]
	[Covers("6347-4.1-8")]
	[Covers("9147-4.5.3-1")]
	[Covers("9325-4.4-1")]
	[Covers("9846-5.5-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task SessionOf12WhoseWriteKeysRanOut_ClosesWithCloseNotify_AndResumesWithNewKeys(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		ulong limit;
		byte[] received;
		TlsException? failure;
		byte[] closing;
		TlsAlert closed;
		using (ProtocolPeers first = endpoints.Connect())
		{
			// The client's write keys are moved on to their last two records, as no test could send that many: one for data, and the last kept for an alert.
			// TLS numbers its records implicitly (RFC 5246, Section 6.1), so the server's read keys move on with them.
			RecordProtection keys = ApplicationWriteKeys(first.Client);
			limit = keys.SequenceLimit;
			keys.NextSequence = limit - 2;
			if (protocol.IsStream)
			{
				StreamReadKeys(first.Server).NextSequence = limit - 2;
			}

			received = first.Read(first.Server, first.Client.WriteRecord("last"u8));
			failure = await Assert.That(() => first.Client.WriteRecord("one too many"u8)).Throws<TlsException>();
			closing = first.Drain(first.Client).Single();
			first.DeliverTo(first.Server, [closing]);
			closed = first.Server.TryDequeueAlert(out TlsAlert alert) ? alert : default;
		}

		using ProtocolPeers peers = endpoints.Connect();

		// RFC 9325, Section 4.4: 1.2 without renegotiation cannot change its keys, so the connection ends at their limit, with close_notify in the last record they protect, rather than let the sequence number wrap (RFC 5246, Section 6.1); no fatal alert ended it, so the next connection resumes it, with new keys.
		// The server reads the close_notify only under the record number that the last record takes.
		await Assert.That(received).IsSequenceEqualTo("last"u8.ToArray());
		await Assert.That(failure?.Error).IsEqualTo(TlsError.KeyUsageLimitReached);
		await Assert.That(failure?.Alert).IsNull();
		await Assert.That(closing[0]).IsEqualTo((byte)ContentType.Alert);
		if (!protocol.IsStream)
		{
			await Assert.That(BinaryPrimitives.ReadUInt64BigEndian(closing.AsSpan(3)) & RecordProtection.MaxDtls12Sequence).IsEqualTo(limit - 1);
		}

		await Assert.That(closed).IsEqualTo(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.CloseNotify, IsReceived: true));
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5077-3.4-2")]
	[Covers("5077-3.4-3")]
	[Covers("5246-E.1-4")]
	[Covers("9846-E.1-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task TicketOf12_BesideVersion13_GoesWithARandomSessionId_WhichTheServerEchoes(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions(DtlsProtocols.Dtls12));
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> offered = HandshakeEdits.RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();
		ClientHello offer = ClientHello.Parse(offered.Last(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);
		ServerHello answer = ServerHello.Parse(HandshakeEdits.Single(answered, HandshakeType.ServerHello));

		// The first server gave the session a ticket and no session ID, so the ClientHello, which also offers 1.3, makes one up (RFC 5077, Section 3.4; Section 5.3 of draft-ietf-tls-rfc9147bis-02), and the server shows that it took the ticket by echoing it.
		await Assert.That(offer.SessionId.Length).IsEqualTo(32);
		await Assert.That(offer.FindExtension(ExtensionType.SupportedVersions)?.Length ?? 0).IsGreaterThan(0);
		await Assert.That(offer.FindExtension(ExtensionType.SessionTicket)?.Length ?? 0).IsGreaterThan(0);
		await Assert.That(answer.SessionId).IsSequenceEqualTo(offer.SessionId);
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9325-3.4-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumptionChainOf12_EndsAfterTwoTicketLifetimes(TestProtocol protocol)
	{
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketLifetime = TimeSpan.FromMinutes(1);
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		List<bool> resumed = [];

		// A certificate handshake, then a session every 50 seconds, each resuming from the ticket of the one before.
		for (int session = 0; session < 4; ++session)
		{
			using ProtocolPeers peers = endpoints.Connect(options);
			resumed.Add(peers.Client.IsResumed);
			time.Advance(TimeSpan.FromSeconds(50));
		}

		// RFC 9325, Section 3.4: the resumptions keep the master secret, so 150 seconds after the certificate handshake, past two ticket key rotations of a minute, the session starts over.
		await Assert.That(resumed).IsSequenceEqualTo([false, true, true, false]);
	}

	[Test]
	[Covers("9257-6.1.2-1")]
	[Covers("9325-3.4-8")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task OwnTicket_NeverReachesThePskResolver(TestProtocol protocol)
	{
		// A server that also takes external PSKs, alone with psk_ke as well.
		List<string> asked = [];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.PskKeyResolver = (identity, _) =>
		{
			asked.Add(Convert.ToHexString(identity.Span));
			return ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
		};
		serverOptions.AllowPskWithoutForwardSecrecy = true;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		endpoints.Connect().Dispose();

		using ProtocolPeers peers = endpoints.CreatePeers();
		// The ticket offered with psk_ke alone and no key share, with which it cannot resume (RFC 9325, Section 3.4).
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(WithPskKeOnly, protocol.IsStream);

		TlsException? failure = await Assert.That(peers.Handshake).Throws<TlsException>();

		// RFC 9257, Section 6.1.2: the ticket opens, so it is no external PSK identity; with neither a PSK nor a key share the handshake has no key exchange (RFC 9846, Section 4.2.1).
		await Assert.That(asked).IsEmpty();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("9846-9.2-14")]
	public async Task ClientKeepingTickets_OffersPskDheKeBeforeItHasOne()
	{
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsEngine client = ClientEngine(options);

		client.Handshake([], out _);
		ClientHello hello = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single())?.Hello ?? throw new InvalidOperationException("Not a ClientHello.");

		// RFC 9846, Section 4.3.9: the modes also say which tickets the server may issue, so a strict server issues none without them.
		await Assert.That(hello.FindExtension(ExtensionType.PskKeyExchangeModes) ?? []).IsSequenceEqualTo((byte[])[1, 1]);
		await Assert.That(hello.FindExtension(ExtensionType.PreSharedKey)).IsNull();
	}

	[Test]
	[Covers("9325-3.4-8")]
	[Covers("9846-4.3.9-5")]
	[Covers("9846-4.7.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithoutPskDheKe_GetsNoTicket(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.AllowResumption = false;
		using ProtocolPeers peers = new(protocol, options, ServerOptions());
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();

		// RFC 9846, Section 4.3.9: tickets resume only with psk_dhe_ke here, which the client did not offer.
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.NewSessionTicket);
		await Assert.That(sent).Any(static message => message.Type is HandshakeType.Finished);
	}

	[Test]
	[Covers("9846-C.4-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithoutATargetHost_KeepsNoTicket(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.TargetHost = null;
		options.CertificateValidator = TestValidators.AcceptAny;
		using ProtocolEndpoints endpoints = new(protocol, options, ServerOptions());
		endpoints.Connect().Dispose();

		using ProtocolPeers peers = endpoints.Connect();

		// RFC 9846, Appendix C.4: tickets kept under no name would go to whichever server comes next, linking connections meant to be apart.
		await Assert.That(peers.Client.IsResumed).IsFalse();
		await Assert.That(endpoints.CachedTickets).IsEqualTo(0);
	}

	[Test]
	[Covers("9147-5.1-4")]
	[Covers("9846-4.2.2-2")]
	[Covers("9846-4.2.4-11")]
	[Covers("9846-4.3.9-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SecondClientHello_KeepsPskKeyExchangeModesWhenNoPskFitsTheSuite(TestProtocol protocol)
	{
		// The first ClientHello carries no key share, so that a server of either protocol answers it with a HelloRetryRequest, which DTLS also sends for its cookie.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.PskIdentity = "device-1"u8.ToArray();
		clientOptions.PskKey = PskKey;
		clientOptions.AllowResumption = false;
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		clientOptions.InitialKeyShareGroups = [];
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls13);
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		// The HelloRetryRequest picks a SHA-384 suite, so the client drops its SHA-256 PSK from the second ClientHello.
		peers.Handshake();
		List<ClientHello> hellos = HandshakeEdits.ClientHellos(protocol, sent);

		// RFC 9846, Section 4.2.2: of the PSK extensions only pre_shared_key may change.
		await Assert.That(hellos).Count().IsEqualTo(2);
		await Assert.That(hellos[0].FindExtension(ExtensionType.PreSharedKey)).IsNotNull();
		await Assert.That(hellos[1].FindExtension(ExtensionType.PreSharedKey)).IsNull();
		await Assert.That(hellos[1].FindExtension(ExtensionType.PskKeyExchangeModes)).IsNotNull();
	}

	[Test]
	[Covers("9325-3.4-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResumingClientHello_CarriesAKeyShare(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();

		using ProtocolPeers peers = endpoints.CreatePeers();
		ClientHello hello = HandshakeOfferingFirst(peers);
		KeyShareEntry share = ExtensionCodec.ParseClientKeyShares(hello.FindExtension(ExtensionType.KeyShare) ?? []).Single();
		List<ushort> groups = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SupportedGroups) ?? []);

		// RFC 9325, Section 3.4: "clients SHOULD send a "key_share" when initiating session resumption", so that the first ClientHello that offers the ticket can resume with psk_dhe_ke, without a HelloRetryRequest asking for a share.
		// The client remembers the group the server took the first time.
		await Assert.That(hello.FindExtension(ExtensionType.PreSharedKey)).IsNotNull();
		await Assert.That(hello.FindExtension(ExtensionType.PskKeyExchangeModes) ?? []).IsSequenceEqualTo((byte[])[1, 1]);
		await Assert.That(groups).Contains(share.Group);
		await Assert.That(share.KeyExchange).IsNotEmpty();
		await Assert.That(peers.Client.IsResumed && peers.Server.IsResumed).IsTrue();
	}

	[Test]
	[Covers("9325-3.4-7")]
	[Covers("9846-2.2-1")]
	[CoversIndirectly("9846-4.3.11-19")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithPskKe_KeepsNoTicket(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.AllowPskWithoutForwardSecrecy = true;
		using ProtocolEndpoints endpoints = new(protocol, PskClientOptions(protocol, withoutForwardSecrecy: true), serverOptions);
		using (ProtocolPeers first = endpoints.Connect())
		{
			// A server may issue a ticket to a client that offers psk_ke alone (RFC 9846, Section 4.3.9), though this one does not.
			NewSessionTicketMessage ticket = new() { LifetimeSeconds = 60, AgeAdd = 7, Nonce = [1], Ticket = [1, 2, 3, 4] };
			first.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, ticket.Encode13());
			first.DeliverPending();
		}

		ClientHello hello = ConformanceHandshake.ClientHelloIn(protocol, ProtocolPeers.FirstFlight(endpoints.ClientConfiguration));
		(List<PskIdentity> identities, _, _) = ExtensionCodec.ParseClientPreSharedKey(hello.Extensions[^1].Data);

		// RFC 9325, Section 3.4: tickets resume with psk_dhe_ke, so the next ClientHello offers the external PSK alone.
		await Assert.That(identities.Single().Identity).IsSequenceEqualTo(DeviceIdentity);
	}

	[Test]
	[Covers("5077-3.4-3")]
	[Covers("9846-5-1")]
	[Arguments((byte)1)]
	[Arguments((byte)2)]
	public async Task ChangeCipherSpec_AfterAServerHelloThatDoesNotEchoTheSessionId_DoesNotPassForAResumption(byte value)
	{
		DtlsServerOptions otherServerOptions = ServerOptions(DtlsProtocols.Dtls12);
		otherServerOptions.AllowResumption = false;
		using DtlsConfiguration clientContext = ClientContext();
		using DtlsConfiguration firstServerContext = ServerContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration otherServerContext = DtlsConfiguration.CreateServer(otherServerOptions);
		using (DtlsEngine firstClient = new(clientContext))
		using (DtlsEngine firstServer = new(firstServerContext))
		{
			new SessionPump(firstClient, firstServer).Handshake();
		}

		// The other server cannot open the DTLS 1.2 ticket, so its ServerHello does not echo the session ID that went with it: a full handshake, which a ChangeCipherSpec slipped in after the ServerHello does not turn into a resumption.
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(otherServerContext);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> flight = SessionPump.Drain(server);
		(byte[] serverHello, byte[] rest) = SplitAfterFirstMessage(flight[0]);

		client.Handshake(serverHello, out _);
		// RFC 5246, Section 7.1: a ChangeCipherSpec is the single byte 1; until the server protects its records any other counts as the server's, and ends the handshake as an unexpected message (UnprotectedContentTests).
		// The record is numbered within the replay window of the server's records, so those that follow are still read (RFC 6347, Section 4.1.2.6).
		byte[] changeCipherSpec = new byte[RecordProtection.Dtls12HeaderSize + 1];
		RecordProtection.WriteDtls12Header(changeCipherSpec, ContentType.ChangeCipherSpec, ProtocolVersion.Dtls12, 40, 1);
		changeCipherSpec[^1] = value;
		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(() => client.Handshake(changeCipherSpec, out _));
		if (value is not 1)
		{
			await Assert.That(refusal).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
			await Assert.That(client.IsResumed).IsFalse();
			return;
		}

		SessionPump.Receive(client, [rest, .. flight.Skip(1)]);
		new SessionPump(client, server).Exchange();

		await Assert.That(refusal).IsNull();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(client.IsResumed).IsFalse();
	}

	[Test]
	[Covers("9846-4.7.1-13")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketLifetimeBeyondSevenDays_DoesNotEndTheSession(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		NewSessionTicketMessage ticket = new() { LifetimeSeconds = NewSessionTicketMessage.MaxLifetimeSeconds + 1, AgeAdd = 7, Nonce = [1], Ticket = [1, 2, 3, 4] };

		// The server exceeds the seven-day cap, and the client uses the ticket no longer than that (RFC 9846, Section 4.7.1).
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, ticket.Encode13());
		peers.DeliverPending();

		await Assert.That(peers.Client.Core.IsFaulted).IsFalse();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.7.1-5")]
	[Covers("9846-C.4-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task DefaultServer_SendsTwoTickets(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
		peers.Handshake();

		// RFC 9846, Appendix C.4: a client that opens a second connection while the first is up resumes it with a ticket of its own.
		await Assert.That(protocol.IsStream ? new TlsServerOptions().TicketsPerHandshake : new DtlsServerOptions().TicketsPerHandshake).IsEqualTo(2);
		await Assert.That(Tickets13(sent)).Count().IsEqualTo(2);
		await Assert.That(endpoints.CachedTickets).IsEqualTo(2);
	}

	[Test]
	[Covers("9147-5.8.4-1")]
	[Covers("9846-4.7.1-5")]
	[MatrixDataSource]
	public async Task EachHandshake_SendsTicketsPerHandshakeTickets_WithDistinctNonces([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(1, 3, 16)] int count)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketsPerHandshake = count;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		List<bool> resumed = [];
		List<NewSessionTicketMessage[]> issued = [];
		for (int i = 0; i < 2; ++i)
		{
			using ProtocolPeers peers = endpoints.CreatePeers();
			List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
			peers.Handshake();
			resumed.Add(peers.Server.IsResumed);
			issued.Add(Tickets13(sent));
		}

		// RFC 9846, Section 4.7.1: "Servers MAY send multiple tickets on a single connection", after the full handshake and the resumption alike.
		// The nonce is "unique across all tickets issued on this connection", or two tickets would carry the same PSK.
		await Assert.That(resumed).IsSequenceEqualTo([false, true]);
		foreach (NewSessionTicketMessage[] tickets in issued)
		{
			await Assert.That(tickets).Count().IsEqualTo(count);
			await Assert.That(tickets.Select(static ticket => Convert.ToHexString(ticket.Nonce)).Distinct()).Count().IsEqualTo(count);
			await Assert.That(tickets.Select(static ticket => Convert.ToHexString(ticket.Ticket)).Distinct()).Count().IsEqualTo(count);
		}
	}

	[Test]
	[Covers("9846-4.7.1-5")]
	[MatrixDataSource]
	public async Task TicketsPerHandshakeOutOfRange_IsRejected([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix(-1, 17)] int count)
	{
		DtlsServerOptions options = ServerOptions();
		options.TicketsPerHandshake = count;
		DtlsServerOptions withoutResumption = ServerOptions();
		withoutResumption.TicketsPerHandshake = count;
		withoutResumption.AllowResumption = false;

		// 0 is in range: no tickets, with 1.2 sessions resumed by session ID alone; AllowResumption = false resumes nothing.
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, options)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, withoutResumption)).Throws<ArgumentOutOfRangeException>();
	}

	[Test]
	public async Task Dtls12Handshake_SendsOneTicket()
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketsPerHandshake = 5;
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		List<int> sentTickets = [];
		List<bool> resumed = [];
		for (int i = 0; i < 2; ++i)
		{
			using DtlsEngine client = new(clientContext);
			using DtlsEngine server = new(serverContext);
			List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);
			new SessionPump(client, server).Handshake();
			sentTickets.Add(sent.Count(static message => message.Type is HandshakeType.NewSessionTicket));
			resumed.Add(client.IsResumed);
		}

		// RFC 5077, Section 3.3: the one NewSessionTicket goes in the handshake, before the ChangeCipherSpec; the option is for 1.3.
		await Assert.That(sentTickets).IsSequenceEqualTo([1, 1]);
		await Assert.That(resumed).IsSequenceEqualTo([false, true]);
		await Assert.That(CachedTickets(clientContext)).IsEqualTo(1);
	}

	[Test]
	[Covers("9846-C.4-1")]
	[Covers("9846-C.4-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ConcurrentHandshakes_EachResumeWithATicketOfItsOwn(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();

		ProtocolPeers[] connections = [endpoints.CreatePeers(), endpoints.CreatePeers(), endpoints.CreatePeers()];
		try
		{
			List<List<(HandshakeType Type, byte[] Body)>> sent = [.. connections.Select(static peers => HandshakeEdits.RecordMessages(peers.Client))];
			// All three start before any finishes, so they share the two tickets of the first connection.
			foreach (ProtocolPeers peers in connections)
			{
				peers.Client.Handshake([], out _);
			}

			foreach (ProtocolPeers peers in connections)
			{
				peers.Handshake();
			}

			string?[] identities = [.. sent.Select(messages => OfferedTicket(messages.First(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream))];

			// RFC 9846, Appendix C.4: "Clients SHOULD NOT reuse a ticket for multiple connections", so two tickets resume two connections, each with another ticket, and the third connection, which finds none left, makes a full handshake.
			await Assert.That(connections.Select(static peers => peers.Client.IsResumed)).IsSequenceEqualTo([true, true, false]);
			await Assert.That(connections.Select(static peers => peers.Server.IsResumed)).IsSequenceEqualTo([true, true, false]);
			await Assert.That(identities[0]).IsNotNull();
			await Assert.That(identities[1]).IsNotNull();
			await Assert.That(identities[1]).IsNotEqualTo(identities[0]);
			await Assert.That(identities[2]).IsNull();
		}
		finally
		{
			foreach (ProtocolPeers peers in connections)
			{
				peers.Dispose();
			}
		}
	}

	[Test]
	[Covers("9846-C.4-2")]
	public async Task Client_KeepsTheEightNewestTicketsOfAServer()
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketsPerHandshake = 10;
		ManualTimeProvider time = new();
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(server);
		new SessionPump(client, server) { Time = time }.Handshake();
		string[] issued = [.. Tickets13(sent).Select(static ticket => Convert.ToHexString(ticket.Ticket))];

		List<string> cached = [];
		ContextSettings settings = clientContext.AcquireSettings();
		try
		{
			ResumptionCache cache = settings.ClientTickets ?? throw new InvalidOperationException("No ticket cache.");
			while (cache.Take("localhost", time.GetUtcNow()) is { } ticket)
			{
				cached.Add(Convert.ToHexString(ticket.Ticket));
			}
		}
		finally
		{
			settings.Release();
		}

		// A server decides how many tickets it sends, so the client bounds what it keeps: the oldest two go, and the newest is offered first.
		await Assert.That(issued).Count().IsEqualTo(10);
		await Assert.That(cached).IsSequenceEqualTo(issued.Skip(2).Reverse());
	}

	[Test]
	[Covers("9846-4.3.11-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketAfterTheEightIdentitiesConsidered_IsIgnored(TestProtocol protocol)
	{
		// Eight tickets forged under the key name of the server's tickets, which any of them shows, then a ticket of the server, bound as the client would bind it there.
		// Each identity that the server considers may cost it a decryption, so it considers the first eight alone and ignores the others, as it ignores unknown PSKs (RFC 9846, Section 4.3.11): the handshake goes on in full.
		// A server that considered every identity would resume at the ninth, where this client never offered a PSK, and the client would refuse the selection.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		// Offering only secp256r1 and asking for no cookie avoids a HelloRetryRequest, whose transcript the binders would cover too.
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, WithCookie(protocol, ServerOptions(), cookieRequired: false));
		endpoints.Connect().Dispose();
		ClientTicket ticket = NewestTicket(endpoints.ClientConfiguration);
		// The marker of a ticket and the name of its key come first (TicketProtector).
		PskIdentity[] identities =
		[
			.. Enumerable.Range(0, 8).Select(_ => new PskIdentity([.. ticket.Ticket.AsSpan(0, 18), .. RandomNumberGenerator.GetBytes(ticket.Ticket.Length - 18)], 0)),
			new PskIdentity(ticket.Ticket, ticket.GetObfuscatedAge(DateTimeOffset.UtcNow))
		];
		using ProtocolPeers peers = endpoints.CreatePeers();
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? HandshakeEdits.RebindPsk(body, identities, 8, ticket.Secret, PskKind.Resumption, ticket.Suite.Hash, protocol.IsStream) : body;

		peers.Handshake();

		await Assert.That(peers.Server.IsResumed).IsFalse();
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
	}

	[Test]
	[Covers("5077-5.4-C1")]
	[Covers("9846-4.3.11-6")]
	[MatrixDataSource]
	public async Task ResumingClientHello_DecryptsItsTicketOnce([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool routed)
	{
		// A routing configuration has the handshake wait at NeedsConfiguration for the configuration of the server name, which the ticket was issued under, and then resume it: the decryption that told the ticket routed serves the resumption too.
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, routed ? new DtlsServerOptions() : ServerOptions());
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		using (ProtocolPeers first = new(protocol, clientConfiguration, serverConfiguration) { SelectedConfiguration = selected })
		{
			first.Handshake();
		}

		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration) { SelectedConfiguration = selected };
		int decryptions = CountTicketDecryptions(serverConfiguration, peers.Handshake);

		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(decryptions).IsEqualTo(1);
	}

	[Test]
	[MatrixDataSource]
	public async Task CacheWhoseClockWaitsForAThreadThatUsesTheCache_AsItKeepsOrRemovesAnEntry_HoldsThatThreadNotUp([Matrix] bool ofTheServer, [Matrix] bool expiring)
	{
		FailingClock time = new();
		DateTimeOffset now = time.GetUtcNow();
		using ResumptionCache tickets = new();
		using SessionCache sessions = new(16, TimeSpan.FromHours(1));
		// The tickets that every session of a client configuration shares, or the sessions of a server configuration.
		Action add = ofTheServer
			? () => sessions.Add([1, 2, 3], new SessionTicketState
			{
				Protocol = Versions.V12,
				Suite = CipherSuiteInfo.All.First(static suite => suite.Protocol is Versions.V12),
				AuthenticatedAt = now.ToUnixTimeMilliseconds(),
				ExpiresAt = (now + TimeSpan.FromHours(1)).ToUnixTimeMilliseconds(),
				ResumableUntil = (now + TimeSpan.FromHours(1)).ToUnixTimeMilliseconds(),
				Secret = new byte[48],
				ResumptionIdentity = new byte[SessionTicketState.ResumptionIdentityLength]
			}, time)
			: () => tickets.Add("server.example", new ClientTicket
			{
				Protocol = Versions.V13,
				Suite = CipherSuiteInfo.All.First(static suite => suite.Protocol is Versions.V13),
				Ticket = [1, 2, 3],
				Secret = new byte[32],
				ReceivedAt = now,
				AuthenticatedAt = now,
				ExpiresAt = now + TimeSpan.FromHours(1),
				Peer = null
			}, time);
		Func<int> count = ofTheServer ? () => sessions.Count : () => tickets.Count;
		Task<bool> countedInTime;
		if (expiring)
		{
			add();
			countedInTime = time.WaitAtTheNextReadingFor(() => _ = count());
			// The timers of the clock fire on the thread that moves it.
			time.Advance(TimeSpan.FromHours(1));
		}
		else
		{
			countedInTime = time.WaitAtTheNextReadingFor(() => _ = count());
			add();
		}

		// The cache reads the session's clock before its lock, as its timer does: read under it, the thread that the clock waits for would wait for the cache, which waits for the clock.
		await Assert.That(await countedInTime.WaitAsync(TimeSpan.FromSeconds(10))).IsTrue();
		await Assert.That(count()).IsEqualTo(expiring ? 0 : 1);
	}

	[Test]
	[Covers("9846-4.3.11-6")]
	[MatrixDataSource]
	public async Task ClientHelloOfTicketsThatDoNotFit_DecryptsEachOfTheEightConsideredOnce([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool routed)
	{
		// Nine copies of a ticket of the server, offered under another server name, which none resumes under (RFC 6066, Section 3), each a ticket that opens.
		// The server considers the first eight, and the decryption of each tells it a ticket, routes the handshake and finds that it does not fit.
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

		ClientTicket ticket = NewestTicket(clientConfiguration);
		PskIdentity[] identities = [.. Enumerable.Range(0, 9).Select(_ => new PskIdentity(ticket.Ticket, ticket.GetObfuscatedAge(DateTimeOffset.UtcNow)))];
		Func<HandshakeType, byte[], byte[]> otherName = ConformanceHandshake.EditClientHelloExtensions(static extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName("other.example"))), protocol.IsStream);
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration) { SelectedConfiguration = selected };
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? HandshakeEdits.RebindPsk(otherName(type, body), identities, 0, ticket.Secret, PskKind.Resumption, ticket.Suite.Hash, protocol.IsStream) : body;

		int decryptions = CountTicketDecryptions(serverConfiguration, peers.Handshake);

		await Assert.That(peers.Server.IsResumed).IsFalse();
		await Assert.That(peers.Server.Core.TargetHostName).IsEqualTo("other.example");
		await Assert.That(decryptions).IsEqualTo(8);
	}

	/// <summary>Runs the handshake of <paramref name="peers" />, and returns the first ClientHello that the client sent.</summary>
	private static ClientHello HandshakeOfferingFirst(ProtocolPeers peers)
	{
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);
		peers.Handshake();
		return ClientHello.Parse(sent.First(static message => message.Type is HandshakeType.ClientHello).Body, peers.Protocol.IsStream);
	}

	private static int CountTicketDecryptions(TlsConfigurationBase serverConfiguration, Action handshake)
	{
		ContextSettings settings = serverConfiguration.AcquireSettings();
		TicketProtector tickets = settings.Tickets ?? throw new InvalidOperationException("No tickets.");
		int decryptions = 0;
		tickets.Decrypting = () => ++decryptions;
		try
		{
			handshake();
			return decryptions;
		}
		finally
		{
			tickets.Decrypting = null;
			settings.Release();
		}
	}

	/// <summary>The ticket that the next handshake of a client configuration offers, which stays in its cache.</summary>
	internal static ClientTicket NewestTicket(TlsConfigurationBase clientConfiguration)
	{
		ContextSettings settings = clientConfiguration.AcquireSettings();
		try
		{
			ResumptionCache cache = settings.ClientTickets ?? throw new InvalidOperationException("No ticket cache.");
			ClientTicket ticket = cache.Take("localhost", DateTimeOffset.UtcNow) ?? throw new InvalidOperationException("No ticket.");
			cache.Add("localhost", ticket, TimeProvider.System);
			return ticket;
		}
		finally
		{
			settings.Release();
		}
	}

	/// <summary>The options of <see cref="ProtocolTestBase.PskClientOptions(TestProtocol, TlsCipherSuite?, bool)" /> with a target host, under which the client keeps the sessions it gets.</summary>
	private static DtlsClientOptions PskClientKeepingSessions(TestProtocol protocol)
	{
		DtlsClientOptions options = PskClientOptions(protocol);
		options.TargetHost = "localhost";
		return options;
	}

	/// <summary>The server options with a PskKeyResolver that calls <paramref name="counted" /> each time before it resolves as the one it replaces.</summary>
	private static DtlsServerOptions CountingResolutions(DtlsServerOptions options, Action counted)
	{
		TlsPskKeyResolver resolve = options.PskKeyResolver ?? throw new InvalidOperationException("No PSK resolver.");
		options.PskKeyResolver = (identity, cancellationToken) =>
		{
			counted();
			return resolve(identity, cancellationToken);
		};
		return options;
	}

	/// <summary>The server options with resumption keys and a scope that other servers share.</summary>
	private static DtlsServerOptions Shared(DtlsServerOptions options, TlsResumptionKeyRing ring)
	{
		options.ResumptionKeys = ring;
		options.ResumptionScope = "tests-v1"u8.ToArray();
		return options;
	}

	/// <summary>
	/// The state of a ticket that a server of <see cref="Shared" /> sealed under <paramref name="material" />, opened as <see cref="SharedResumptionKeyTests" /> opens one outside the library: AES-256-GCM under the key that HKDF-SHA256 derives for tickets.
	/// </summary>
	private static SessionTicketState? OpenShared(byte[] ticket, byte[] material)
	{
		byte[] key = HKDF.Expand(HashAlgorithmName.SHA256, HKDF.Extract(HashAlgorithmName.SHA256, material, []), 32, "dtls resumption ticket"u8.ToArray());
		ReadOnlySpan<byte> scope = "tests-v1"u8;
		ReadOnlySpan<byte> sealedState = ticket;
		// The marker and key name, the scope and the session ID, empty in TLS 1.3, are authenticated.
		byte[] associatedData = [.. sealedState.Slice(0, 18), (byte)scope.Length, .. scope, 0];
		byte[] state = new byte[sealedState.Length - 18 - 12 - 16];
		using AesGcm gcm = new(key, 16);
		gcm.Decrypt(sealedState.Slice(18, 12), sealedState.Slice(30, state.Length), sealedState.Slice(30 + state.Length), state, associatedData);
		return SessionTicketState.Decode(state);
	}

	private static NewSessionTicketMessage[] Tickets13(List<(HandshakeType Type, byte[] Body)> sent)
	{
		return [.. sent.Where(static message => message.Type is HandshakeType.NewSessionTicket).Select(static message => NewSessionTicketMessage.Parse13(message.Body))];
	}

	/// <summary>
	/// The ticket that <paramref name="clientHello" /> offers in pre_shared_key, in hex, or null when it offers none.
	/// <paramref name="stream" /> tells whether the ClientHello is a TLS one, which has no cookie field.
	/// </summary>
	private static string? OfferedTicket(byte[] clientHello, bool stream)
	{
		if (ClientHello.Parse(clientHello, stream).FindExtension(ExtensionType.PreSharedKey) is not { } data)
		{
			return null;
		}

		(List<PskIdentity> identities, _, _) = ExtensionCodec.ParseClientPreSharedKey(data);
		return Convert.ToHexString(identities.Single().Identity);
	}

	internal static int CachedTickets(DtlsConfiguration clientContext)
	{
		ContextSettings settings = clientContext.AcquireSettings();
		try
		{
			return settings.ClientTickets?.Count ?? 0;
		}
		finally
		{
			settings.Release();
		}
	}

	/// <summary>Re-encodes the ClientHello that a client of <paramref name="protocol" /> sent alone without its session ID, and returns how many bytes the ID had.</summary>
	private static (byte[] Sent, int Removed) WithoutSessionId(TestProtocol protocol, List<byte[]> flight)
	{
		int removed = 0;
		byte[] edited = ConformanceHandshake.EditClientHello(protocol, flight.Single(), hello =>
		{
			removed = hello.SessionId.Length;
			return new ClientHello
			{
				LegacyVersion = hello.LegacyVersion,
				Random = hello.Random,
				Cookie = hello.Cookie,
				IsStream = hello.IsStream,
				CipherSuites = hello.CipherSuites,
				CompressionMethods = hello.CompressionMethods,
				Extensions = hello.Extensions
			};
		});
		return (edited, removed);
	}

	private static async Task<(TlsStream Client, TlsStream Server)> ConnectAsync(TlsConfiguration clientConfiguration, TlsConfiguration serverConfiguration, CancellationToken cancellationToken)
	{
		(NetworkStream clientTcp, NetworkStream serverTcp) = await TcpStreams.ConnectAsync(cancellationToken);
		TlsStream client = new(clientTcp, clientConfiguration);
		TlsStream server = new(serverTcp, serverConfiguration);
		try
		{
			await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
			return (client, server);
		}
		catch
		{
			await client.DisposeAsync();
			await server.DisposeAsync();
			throw;
		}
	}

	private static async Task AssertRoundTripAsync(TlsStream client, TlsStream server, CancellationToken cancellationToken)
	{
		byte[] buffer = new byte[4];
		byte[] ping = "ping"u8.ToArray();
		byte[] pong = "pong"u8.ToArray();
		await client.WriteAsync(ping, cancellationToken);
		await server.ReadExactlyAsync(buffer, cancellationToken);
		await Assert.That(buffer).IsSequenceEqualTo(ping);
		await server.WriteAsync(pong, cancellationToken);
		await client.ReadExactlyAsync(buffer, cancellationToken);
		await Assert.That(buffer).IsSequenceEqualTo(pong);
	}

	/// <summary>The extensions of a 1.3 ClientHello with psk_ke alone and an empty key_share; the binders stay as they were.</summary>
	private static List<Extension> WithPskKeOnly(List<Extension> extensions)
	{
		return [.. extensions.Select(static extension => (ExtensionType)extension.Type switch
		{
			ExtensionType.PskKeyExchangeModes => new Extension(ExtensionType.PskKeyExchangeModes, [1, 0]),
			ExtensionType.KeyShare => new Extension(ExtensionType.KeyShare, [0, 0]),
			_ => extension
		})];
	}

	/// <summary>
	/// Splits the first record of an unprotected flight after its first handshake message, as a sender that gives each message a record of its own sends it; the rest of the record goes under a later record number, which the replay check takes.
	/// </summary>
	private static (byte[] First, byte[] Remainder) SplitAfterFirstMessage(byte[] datagram)
	{
		if (!RecordFramer.TryRead(datagram, 0, out RawRecord record))
		{
			throw new InvalidOperationException("The datagram does not start with a record.");
		}

		BufferReader reader = new(record.Payload);
		int firstLength = HandshakeMessage.HeaderSize + HandshakeMessage.ReadHeader(ref reader).FragmentLength;
		return (PlaintextHandshakeRecord(record.Sequence, record.Payload.Slice(0, firstLength)), [.. PlaintextHandshakeRecord(record.Sequence + 50, record.Payload.Slice(firstLength)), .. datagram.AsSpan(record.Length)]);
	}

	private static byte[] PlaintextHandshakeRecord(ulong sequence, ReadOnlySpan<byte> payload)
	{
		byte[] record = new byte[RecordProtection.Dtls12HeaderSize + payload.Length];
		RecordProtection.WriteDtls12Header(record, ContentType.Handshake, ProtocolVersion.Dtls12, sequence, payload.Length);
		payload.CopyTo(record.AsSpan(RecordProtection.Dtls12HeaderSize));
		return record;
	}
}

/// <summary>Where a ticket leaves the ClientHello of Encrypted Client Hello, or of GREASE ECH, no room (RFC 9849, Sections 5.1, 6.1.3 and 6.2.1).</summary>
public enum EchRoom
{
	/// <summary>In the extensions of the ClientHelloInner, beside which pre_shared_key alone has just room for it.</summary>
	ClientHelloInner,

	/// <summary>In the payload that seals the ClientHelloInner, padded for the longest ALPN list of the application's profiles, or in encrypted_client_hello around it.</summary>
	Payload,

	/// <summary>In the ClientHello that carries both the payload and the ticket, or the GREASE pre_shared_key that stands for it.</summary>
	ClientHello
}
