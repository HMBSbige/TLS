using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Security;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.Rfc9849EchPaddingTests;

namespace Tls.Tests;

/// <summary>The reassembly of ClientHello messages from addresses that have not passed the cookie exchange.</summary>
public class DtlsClientHelloAssemblerTests : DtlsTestBase
{
	/// <summary>What a record of 2^14 bytes holds beside the header of the handshake message (RFC 9147, Section 5.2).</summary>
	private const int LongestClientHello = (1 << 14) - 12;

	[Test]
	[Covers("9147-5.5-3")]
	public async Task DefaultClientsSecondClientHello_SpansDatagrams_AndCompletesItsHandshakeThroughThePublicCookieExchange()
	{
		using DtlsConfiguration context = ServerContext();
		using DtlsEngine client = ClientEngine();
		SocketAddress address = Address(40000);
		byte[] answer = new byte[1200];
		DtlsClientHelloAssembler fragments = new();

		// The custom I/O of a server: each datagram from an address without an engine goes to VerifyClientHello, and those that it finds Invalid to the assembler, whose ClientHello, once whole, VerifyClientHello takes in place of the datagram.
		client.Handshake([], out _);
		byte[] first = SessionPump.Drain(client).Single();
		bool firstTaken = fragments.TryAssemble(first, address, out _);
		DtlsClientHelloStatus firstStatus = context.VerifyClientHello(first, address, answer, out int written);
		client.Handshake(answer.AsSpan(0, written), out _);
		List<byte[]> second = SessionPump.Drain(client);
		List<DtlsClientHelloStatus> statuses = [];
		byte[]? clientHello = null;
		foreach (byte[] datagram in second)
		{
			DtlsClientHelloStatus status = context.VerifyClientHello(datagram, address, answer, out _);
			statuses.Add(status);
			if (status is DtlsClientHelloStatus.Invalid && fragments.TryAssemble(datagram, address, out byte[]? whole))
			{
				clientHello = whole;
			}
		}

		DtlsClientHelloStatus assembled = clientHello is null ? DtlsClientHelloStatus.Invalid : context.VerifyClientHello(clientHello, address, answer, out _);
		// The engine made for the accepted ClientHello takes it as its first datagram, and the handshake goes on between the engines.
		using DtlsEngine server = new(context, new DtlsEngineOptions { RemoteAddress = address });
		SessionPump.Receive(server, clientHello is null ? [] : [clientHello]);
		new SessionPump(client, server).Exchange();

		// The first ClientHello fits a datagram, whole in one record, which the assembler leaves to VerifyClientHello.
		// The stateless answer asks for the client's preferred hybrid key share, so the second ClientHello spans datagrams, none of which VerifyClientHello takes, and the assembler gives it back whole with the last of them, as one record that VerifyClientHello accepts and the engine takes.
		await Assert.That(firstTaken).IsFalse();
		await Assert.That(firstStatus).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
		await Assert.That(second.Count).IsGreaterThan(1);
		await Assert.That(statuses).DoesNotContain(static status => status is not DtlsClientHelloStatus.Invalid);
		await Assert.That(assembled).IsEqualTo(DtlsClientHelloStatus.Accepted);
		await Assert.That(client.IsHandshakeComplete && server.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("9147-5.5-3")]
	[Arguments(DtlsProtocols.Dtls12, AllProtocols, 16126)]
	[Arguments(AllProtocols, DtlsProtocols.Dtls12, 16126)]
	[Arguments(AllProtocols, AllProtocols, 16126)]
	[Arguments(DtlsProtocols.Dtls13, AllProtocols, 16381)]
	public async Task ClientPaddedToTheLongestLength_PassesTheCookieExchangeOfAServerThatKeepsNoState(DtlsProtocols clientProtocols, DtlsProtocols serverProtocols, int paddedLength)
	{
		DtlsClientOptions options = ClientOptions(clientProtocols);
		options.ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = paddedLength };
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(options);
		using DtlsConfiguration serverContext = ServerContext(serverProtocols);

		// The longest padding that the client takes, which the ClientHello repeated after a HelloVerifyRequest keeps beside the cookie, and the one after a HelloRetryRequest takes the cookie out of.
		await AssertConnectsWithoutServerState(clientContext, serverContext);
	}

	[Test]
	[Covers("6347-4.1-C1")]
	[Covers("9846-4.7.1-2")]
	[MatrixDataSource]
	public async Task LongestTicketThatTheClientOffers_PassesTheCookieExchangeOfAServerThatKeepsNoState(
		[Matrix(DtlsProtocols.Dtls13, AllProtocols)] DtlsProtocols clientProtocols,
		[Matrix] EchOffer ech)
	{
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate("public.example", 7, maximumNameLength: 32);
		DtlsClientOptions clientOptions = ClientOptions(clientProtocols);
		clientOptions.UseEncryptedClientHelloGrease = ech is EchOffer.Grease;
		clientOptions.EncryptedClientHelloConfigList = ech is EchOffer.Real ? TlsEncryptedClientHelloKey.CreateConfigList([key]) : null;
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls13);
		serverOptions.EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([key]);
		// The server takes the longest key share alone, and asks for it beside its cookie.
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.SecP384r1MLKEM1024];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		int longest = 0;
		for (int step = 1 << 13; step is not 0; step >>= 1)
		{
			ProtocolPeers.CacheTicket13(clientContext, "localhost", longest + step);
			longest += ClientHelloIn(ProtocolPeers.FirstFlight(clientContext)).FindExtension(ExtensionType.PreSharedKey) is null ? 0 : step;
		}

		ProtocolPeers.CacheTicket13(clientContext, "localhost", longest);

		// A ticket holds the client's certificate, so it may take thousands of bytes, twice in a ClientHello with ECH, whose payload is as long as a ClientHelloInner that offers it (RFC 9849, Sections 6.1.2 and 6.2.1).
		// The client offers one only if the ClientHello that answers the server still fits what one record holds whole.
		await Assert.That(longest).IsBetween(ech is EchOffer.None ? 13_000 : 6_000, 15_000);
		await AssertConnectsWithoutServerState(clientContext, serverContext);
	}

	[Test]
	[Covers("6347-4.1-C1")]
	[Covers("9846-4.7.1-2")]
	[Arguments(DtlsProtocols.Dtls12, new[] { TlsKeyExchangeGroup.X25519 }, null, 255)]
	[Arguments(DtlsProtocols.Dtls13, new[] { TlsKeyExchangeGroup.X25519 }, null, 6 + 255)]
	[Arguments(DtlsProtocols.Dtls13, new[] { TlsKeyExchangeGroup.MLKEM1024 }, null, 6 + 255)]
	[Arguments(DtlsProtocols.Dtls13, new[] { TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.X25519 }, TlsKeyExchangeGroup.X25519MLKEM768, 6 + 255 + (4 + 1216) - (4 + 32))]
	[Arguments(AllProtocols, new[] { TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.SecP384r1MLKEM1024 }, TlsKeyExchangeGroup.SecP384r1MLKEM1024, 6 + 255 + (4 + 1665) - (4 + 32))]
	public async Task LongestTicketThatTheClientOffers_FillsTheRecordOfTheClientHelloThatReturnsTheCookie(DtlsProtocols protocols, TlsKeyExchangeGroup[] groups, TlsKeyExchangeGroup? askedFor, int added)
	{
		DtlsClientOptions options = ClientOptions(protocols);
		options.KeyExchangeGroups = [.. groups];
		// GREASE ECH would take the ticket twice.
		options.UseEncryptedClientHelloGrease = false;
		using DtlsConfiguration configuration = DtlsConfiguration.CreateClient(options);
		int withoutTicket = ClientHellosWithATicket(configuration, protocols, 1000).First.Encode().Length - 1000;
		int longest = LongestClientHello - added - withoutTicket;
		(ClientHello first, ClientHello second) = ClientHellosWithATicket(configuration, protocols, longest, askedFor);
		(ClientHello tooLong, _) = ClientHellosWithATicket(configuration, protocols, longest + 1, askedFor);

		// A HelloVerifyRequest adds its cookie to the ClientHello, in legacy_cookie (RFC 6347, Section 4.2.1).
		// A HelloRetryRequest adds a cookie extension, and the key share that it asks for in place of the first one (RFC 9846, Section 4.2.2).
		// Both cookies are taken to have the 255 bytes that legacy_cookie holds.
		await Assert.That(OfferedTicket(first)).IsEqualTo(longest);
		await Assert.That(OfferedTicket(second)).IsEqualTo(longest);
		await Assert.That(second.Encode().Length).IsEqualTo(LongestClientHello);
		await Assert.That(OfferedTicket(tooLong)).IsZero();
	}

	[Test]
	[Covers("6347-4.1-C1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ClientHelloShortOfTheLongestPadding_StillReturnsTheCookieInOneRecord(DtlsProtocols protocols)
	{
		DtlsClientOptions options = ClientOptions(protocols);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		options.UseEncryptedClientHelloGrease = false;
		using DtlsConfiguration unpadded = DtlsConfiguration.CreateClient(options);
		options.ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = ClientHelloLayout.MaxPaddedLength(stream: false, (Versions)protocols) };
		using DtlsConfiguration padded = DtlsConfiguration.CreateClient(options);
		int withoutTicket = ClientHellosWithATicket(unpadded, protocols, 1000).Second.Encode().Length - 1000;
		int[] tickets = [.. Enumerable.Range(LongestClientHello - withoutTicket - 8, 9)];
		List<ClientHello> returned = [.. tickets.Select(length => ClientHellosWithATicket(padded, protocols, length).Second)];

		// The tickets, a byte apart up to the longest that the client offers, make ClientHellos that fall some bytes short of the padded length, or none.
		// One to three bytes short, the padding overshoots, as an extension takes four bytes at least (RFC 7685, Section 4).
		await Assert.That(returned.Select(OfferedTicket)).IsSequenceEqualTo(tickets);
		await Assert.That(returned.Max(static hello => hello.Encode().Length)).IsEqualTo(LongestClientHello);
	}

	/// <summary>The first ClientHello of a client that holds a ticket of <paramref name="ticketLength" /> bytes, and the second, which returns a cookie of 255 bytes.</summary>
	/// <param name="configuration">The configuration of the client.</param>
	/// <param name="protocols">The versions it enables: a HelloVerifyRequest carries the cookie to a client of DTLS 1.2 alone, a HelloRetryRequest to others.</param>
	/// <param name="ticketLength">The length of the ticket.</param>
	/// <param name="askedFor">The group whose key share the HelloRetryRequest asks for; null for none.</param>
	private static (ClientHello First, ClientHello Second) ClientHellosWithATicket(DtlsConfiguration configuration, DtlsProtocols protocols, int ticketLength, TlsKeyExchangeGroup? askedFor = null)
	{
		bool verified = protocols is DtlsProtocols.Dtls12;
		ProtocolPeers.CacheTicket(configuration, "localhost", verified ? TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 : TlsCipherSuite.TLS_AES_128_GCM_SHA256, ticketLength, new byte[verified ? 48 : 32]);
		using DtlsEngine client = new(configuration);
		ClientHello first = FirstClientHello(client);
		byte[] cookie = new byte[255];
		client.Handshake(verified ? ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, 0, HelloVerifyRequest.Encode(cookie), 0) : ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ServerHello, 0, RetryRequest(), 0), out _);
		return (first, ClientHelloIn(SessionPump.Drain(client)));

		byte[] RetryRequest()
		{
			List<Extension> extensions = [new(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16(ProtocolVersion.Dtls13)), new(ExtensionType.Cookie, ExtensionCodec.WriteCookie(cookie))];
			if (askedFor is { } group)
			{
				extensions.Add(new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteUInt16((ushort)group)));
			}

			return new ServerHello { Random = ServerHello.HelloRetryRequestRandom.ToArray(), CipherSuite = (ushort)TlsCipherSuite.TLS_AES_128_GCM_SHA256, Extensions = extensions }.Encode();
		}
	}

	/// <summary>The length of the ticket that a ClientHello offers, in pre_shared_key or in session_ticket; zero for none.</summary>
	private static int OfferedTicket(ClientHello hello)
	{
		return hello.FindExtension(ExtensionType.PreSharedKey) is { } offered ? ExtensionCodec.ParseClientPreSharedKey(offered).Identities.Single().Identity.Length : hello.FindExtension(ExtensionType.SessionTicket)?.Length ?? 0;
	}

	/// <summary>
	/// Connects a new engine of <paramref name="clientContext" /> through VerifyClientHello and an assembler, as a server that keeps no state before the cookie does, and checks that each ClientHello passes.
	/// </summary>
	private static async Task AssertConnectsWithoutServerState(DtlsConfiguration clientContext, DtlsConfiguration serverContext)
	{
		using DtlsEngine client = new(clientContext);
		SocketAddress address = Address(40000);
		byte[] answer = new byte[1200];
		DtlsClientHelloAssembler fragments = new();
		client.Handshake([], out _);
		byte[]? first = Assemble(SessionPump.Drain(client));
		int written = 0;
		DtlsClientHelloStatus firstStatus = first is null ? DtlsClientHelloStatus.Invalid : serverContext.VerifyClientHello(first, address, answer, out written);
		client.Handshake(answer.AsSpan(0, written), out _);
		byte[]? second = Assemble(SessionPump.Drain(client));
		DtlsClientHelloStatus secondStatus = second is null ? DtlsClientHelloStatus.Invalid : serverContext.VerifyClientHello(second, address, answer, out _);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { RemoteAddress = address });
		SessionPump.Receive(server, second is null ? [] : [second]);
		new SessionPump(client, server).Exchange();

		// Both ClientHellos fit what one record holds whole, so the assembler gives each back, and the second, with its cookie, starts the handshake.
		await Assert.That(firstStatus).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
		await Assert.That((second?.Length ?? int.MaxValue) - RecordProtection.Dtls12HeaderSize).IsLessThanOrEqualTo(DtlsEngine.MaxPlaintextRecordSize);
		await Assert.That(secondStatus).IsEqualTo(DtlsClientHelloStatus.Accepted);
		await Assert.That(client.IsHandshakeComplete && server.IsHandshakeComplete).IsTrue();

		byte[]? Assemble(List<byte[]> datagrams)
		{
			byte[]? whole = null;
			foreach (byte[] datagram in datagrams)
			{
				whole = fragments.TryAssemble(datagram, address, out byte[]? clientHello) ? clientHello : whole;
			}

			return whole;
		}
	}

	[Test]
	[Covers("6347-4.1-C1")]
	public async Task ClientHelloLongerThanOneRecordHolds_GetsIllegalParameterForItsFirstFragment_AndIsNotKept()
	{
		// Application protocols enough to take the ClientHello past the 16,372 bytes that one record holds whole, with no padding.
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.ApplicationProtocols = LongApplicationProtocols();
		using DtlsEngine client = ClientEngine(options);
		using DtlsConfiguration context = ServerContext();
		SocketAddress address = Address(40000);
		byte[] answer = new byte[1200];
		DtlsClientHelloAssembler fragments = new();

		client.Handshake([], out _);
		List<byte[]> datagrams = SessionPump.Drain(client);
		List<(DtlsClientHelloStatus Status, byte[] Answer)> answered = [];
		bool assembled = false;
		foreach (byte[] datagram in datagrams)
		{
			DtlsClientHelloStatus status = context.VerifyClientHello(datagram, address, answer, out int written);
			answered.Add((status, answer.AsSpan(0, written).ToArray()));
			assembled |= status is DtlsClientHelloStatus.Invalid && fragments.TryAssemble(datagram, address, out _);
		}

		bool kept = fragments.Contains(address);
		Exception? failure = null;
		try
		{
			SessionPump.Receive(client, [answered[0].Answer]);
		}
		catch (Exception exception)
		{
			failure = exception;
		}

		// The first fragment, whose header announces the length, draws illegal_parameter, an alert shorter than the fragment, so that a spoofed source gets no more than it sent; the others draw nothing, nor does the assembler keep them.
		// The client fails on the alert at once rather than time out.
		await Assert.That(datagrams.Count).IsGreaterThan(1);
		await Assert.That(answered[0].Status).IsEqualTo(DtlsClientHelloStatus.Rejected);
		await Assert.That(TransportLifecycleTests.IsPlaintextAlert(answered[0].Answer, TlsAlertDescription.IllegalParameter)).IsTrue();
		await Assert.That(answered[0].Answer.Length).IsLessThan(datagrams[0].Length);
		await Assert.That(answered.Skip(1)).DoesNotContain(static pair => pair.Status is not DtlsClientHelloStatus.Invalid || pair.Answer.Length is not 0);
		await Assert.That(assembled || kept).IsFalse();
		await Assert.That((failure as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	/// <summary>Application protocols whose ALPN extension takes a DTLS ClientHello past what one record holds whole, about 17 KB.</summary>
	internal static List<SslApplicationProtocol> LongApplicationProtocols()
	{
		return [.. Enumerable.Range(0, 70).Select(static index => new SslApplicationProtocol($"{index:D3}{new string('x', 247)}"))];
	}

	[Test]
	public async Task Fragments_AgeByTheClockOfTheAssembler_AndStartTheirClientHelloOverOnceTheyExpired()
	{
		ManualTimeProvider time = new();
		DtlsClientHelloAssembler assembler = new(time);
		SocketAddress early = Address(1);
		SocketAddress late = Address(2);
		byte[] hello = new byte[400];
		new Random(9147).NextBytes(hello);
		byte[] firstHalf = Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(0, 200), hello.Length, 0));
		byte[] secondHalf = Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(200), hello.Length, 200));

		// One second half arrives just before the three-second deadline.
		// The other arrives at expiry and starts a new assembly, completed by resending its first half.
		assembler.TryAssemble(firstHalf, early, out _);
		assembler.TryAssemble(firstHalf, late, out _);
		time.Advance(TimeSpan.FromSeconds(3) - TimeSpan.FromMilliseconds(1));
		bool beforeExpiry = assembler.TryAssemble(secondHalf, early, out _);
		time.Advance(TimeSpan.FromMilliseconds(1));
		bool afterExpiry = assembler.TryAssemble(secondHalf, late, out _);
		bool startedOver = assembler.TryAssemble(firstHalf, late, out byte[]? whole);

		await Assert.That(beforeExpiry).IsTrue();
		await Assert.That(afterExpiry).IsFalse();
		await Assert.That(startedOver).IsTrue();
		await Assert.That(whole is not null && whole.AsSpan(RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize).SequenceEqual(hello)).IsTrue();
	}

	[Test]
	[Covers("9147-5.5-3")]
	public async Task ReassembledClientHello_ReachesTheVerifierAndAnEngineWhole_UpToWhatOneRecordHolds()
	{
		using DtlsConfiguration context = ServerContext();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		SocketAddress address = Address(40000);
		byte[] response = new byte[4096];
		client.Handshake([], out _);
		context.VerifyClientHello(SessionPump.Drain(client).Single(), address, response, out int written);
		client.Handshake(response.AsSpan(0, written), out _);
		// The ClientHello that returns the cookie, padded to the most that one record holds whole within its limit of 2^14 bytes, and to one byte more, each fragmented as a client does.
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");
		byte[]? largest = Reassemble(initial.MessageSequence, PadClientHello(initial.Body, LargestReassembledClientHello), address);
		byte[]? longer = Reassemble(initial.MessageSequence, PadClientHello(initial.Body, LargestReassembledClientHello + 1), address);
		using DtlsEngine reassembled = new(context, new DtlsEngineOptions { RemoteAddress = address });
		SessionPump.Receive(reassembled, largest is null ? [] : [largest]);

		// RFC 9147, Section 5.5: the largest comes back whole, passes the cookie check, and reaches an engine, which answers it.
		// The longer one is not kept, as no record within the limit holds it whole, and the engine that its cookie would make takes a ClientHello after a stateless answer only whole in one record, and discards a longer record (RFC 6347, Section 4.1): its cookie would pass for a handshake that never starts.
		await Assert.That(largest).IsNotNull();
		await Assert.That(context.VerifyClientHello(largest, address, response, out _)).IsEqualTo(DtlsClientHelloStatus.Accepted);
		await Assert.That(reassembled.HasPendingOutput).IsTrue();
		await Assert.That(longer).IsNull();
	}

	[Test]
	[Covers("6347-4.1-C1")]
	public async Task RecordLongerThanTheLimit_CountsBeforeTheCookieNoMoreThanAnEngineTakesIt()
	{
		using DtlsConfiguration context = ServerContext();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		SocketAddress address = Address(40000);
		client.Handshake([], out _);
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");
		byte[] body = PadClientHello(initial.Body, LargestReassembledClientHello);
		// The ClientHello whole in one record, with a copy of its first bytes beside it, which takes the record past 2^14 bytes.
		byte[] oversized = Record([.. Fragment(HandshakeType.ClientHello, 0, body, body.Length, 0), .. Fragment(HandshakeType.ClientHello, 0, body.AsSpan(0, 4), body.Length, 0)]);
		using DtlsEngine server = new(context, new DtlsEngineOptions { RemoteAddress = address });
		SessionPump.Receive(server, [oversized]);

		// RFC 6347, Section 4.1: an engine discards a plaintext record longer than 2^14 bytes, and so does what reads a ClientHello before an engine exists, which would otherwise accept a cookie for a ClientHello that the engine it makes never takes.
		await Assert.That(server.HasPendingOutput).IsFalse();
		await Assert.That(context.VerifyClientHello(oversized, address, new byte[4096], out _)).IsEqualTo(DtlsClientHelloStatus.Invalid);
		await Assert.That(new DtlsClientHelloAssembler().Add(oversized, address)).IsNull();
	}

	/// <summary>Fragments a ClientHello into records of 1,000 bytes of it, numbered from 1, and returns what the assembler gives back for them.</summary>
	private static byte[]? Reassemble(ushort messageSequence, byte[] body, SocketAddress address)
	{
		DtlsClientHelloAssembler assembler = new();
		byte[]? whole = null;
		for (int offset = 0; offset < body.Length; offset += 1000)
		{
			byte[] record = Record(Fragment(HandshakeType.ClientHello, messageSequence, body.AsSpan(offset, Math.Min(1000, body.Length - offset)), body.Length, offset));
			RecordProtection.WriteDtls12Header(record, ContentType.Handshake, ProtocolVersion.Dtls12, (ulong)(1 + offset / 1000), record.Length - RecordProtection.Dtls12HeaderSize);
			whole = assembler.Add(record, address);
		}

		return whole;
	}

	[Test]
	public async Task FullTable_MakesRoomForANewClient()
	{
		DtlsClientHelloAssembler assembler = new();
		byte[] hello = new byte[400];
		// Spoofed sources leave the first half of a ClientHello each, enough to fill the table.
		for (int port = 1; port <= 1000; ++port)
		{
			assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(0, 200), hello.Length, 0)), Address(port));
		}

		SocketAddress client = Address(2000);
		assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(0, 200), hello.Length, 0)), client);
		byte[]? whole = assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(200), hello.Length, 200)), client);

		// RFC 9147, Section 11: the cookie exchange must not itself become a way to lock clients out.
		await Assert.That(whole).IsNotNull();
	}

	[Test]
	public async Task EntryDroppedToMakeRoom_IsLoggedAtDebug()
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsClientHelloAssembler assembler = new(TimeProvider.System, loggerFactory.CreateLogger("Tls.DtlsListener"));
		byte[] hello = new byte[400];

		// The table holds 256 sources; the next one takes the place of the oldest.
		for (int port = 1; port <= 257; ++port)
		{
			assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(0, 200), hello.Length, 0)), Address(port));
		}

		// One event for the one entry dropped, at Debug, as spoofed sources fill the table at will; it names one of the sources.
		LogEntry evicted = await Assert.That(log.WithId(206)).HasSingleItem();
		await Assert.That(evicted.Level).IsEqualTo(LogLevel.Debug);
		await Assert.That(evicted["RemoteEndPoint"] is IPEndPoint { Port: >= 1 and <= 256 } endPoint && endPoint.Address.Equals(IPAddress.Loopback)).IsTrue();
	}

	[Test]
	public async Task Candidate_StaysOutOfContains_AndGivesWayToAClientHelloThatStartsOver()
	{
		DtlsClientHelloAssembler assembler = new();
		SocketAddress address = Address(1);
		byte[] repeated = new byte[400];
		byte[] hello = new byte[400];
		new Random(1).NextBytes(repeated);
		new Random(2).NextBytes(hello);

		// The later half of a ClientHello, without the random, from the address of an association whose handshake is over, is a candidate.
		assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, repeated.AsSpan(200), repeated.Length, 200)), address, candidate: true);
		bool candidateCounts = assembler.Contains(address);
		// The first fragment of a ClientHello that starts over, at the same message_seq, takes the entry; a candidate meanwhile is not taken into it.
		assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(0, 200), hello.Length, 0)), address);
		bool startsOver = assembler.Contains(address);
		byte[]? fromCandidate = assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, repeated.AsSpan(200), repeated.Length, 200)), address, candidate: true);
		byte[]? whole = assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(200), hello.Length, 200)), address);

		// A candidate does not count as a ClientHello that starts over, whose later fragments follow it into reassembly, and none of its bytes end up in one.
		await Assert.That(candidateCounts).IsFalse();
		await Assert.That(startsOver).IsTrue();
		await Assert.That(fromCandidate).IsNull();
		await Assert.That(whole is not null && whole.AsSpan(RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize).SequenceEqual(hello)).IsTrue();
	}

	[Test]
	public async Task RecordWithAnotherMessageBesideTheClientHello_IsNotKept()
	{
		DtlsClientHelloAssembler assembler = new();
		SocketAddress address = Address(1);
		byte[] hello = new byte[400];

		// The first half of a ClientHello, then a Finished that no ClientHello record carries.
		assembler.Add(Record([.. Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(0, 200), hello.Length, 0), .. Fragment(HandshakeType.Finished, 1, new byte[12], 12, 0)]), address);

		// RFC 9147, Section 11: before the cookie exchange only the bytes of the ClientHello are kept.
		await Assert.That(assembler.Contains(address)).IsFalse();
	}

	[Test]
	[Covers("9147-5.5-7")]
	public async Task FaultyFragments_AreDroppedAndTheFirstOnesKept()
	{
		DtlsClientHelloAssembler assembler = new();
		SocketAddress address = Address(1);
		byte[] hello = new byte[400];
		new Random(9147).NextBytes(hello);
		byte[] changed = (byte[])hello.Clone();
		changed[180] ^= 1;
		// After the first half: a header cut short, the second half under another type or length, and the rest from byte 150 with a byte changed that arrived before.
		List<byte[]> faulty =
		[
			Record([(byte)HandshakeType.ClientHello, 0]),
			Record(Fragment(HandshakeType.ServerHello, 0, hello.AsSpan(200), hello.Length, 200)),
			Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(200), hello.Length + 1, 200)),
			Record(Fragment(HandshakeType.ClientHello, 0, changed.AsSpan(150), hello.Length, 150))
		];

		assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(0, 200), hello.Length, 0)), address);
		bool completedByFaults = faulty.Any(datagram => assembler.Add(datagram, address) is not null);
		byte[]? whole = assembler.Add(Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(200), hello.Length, 200)), address);

		// No session exists before the cookie exchange that the fragments could end, and a client may start a ClientHello over: fragments that are malformed or conflict with those that came first are dropped, and the first ones kept (RFC 9147, Sections 5.5 and 11).
		await Assert.That(completedByFaults).IsFalse();
		await Assert.That(whole is not null && whole.AsSpan(RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize).SequenceEqual(hello)).IsTrue();
	}

	[Test]
	public async Task SparseFragments_HoldNoMoreThanAWholeClientHello()
	{
		DtlsClientHelloAssembler assembler = new();
		SocketAddress address = Address(1);
		byte[] hello = new byte[DtlsClientHelloAssembler.MaxMessageSize];
		new Random(9147).NextBytes(hello);
		// One byte in every two of the largest ClientHello that is kept, a thousand fragments to a record, as a source needs no cookie to send.
		List<byte[]> sparse = [.. Enumerable.Range(0, hello.Length / 2).Chunk(1000).Select(indexes => Record([.. indexes.SelectMany(index => Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(index * 2, 1), hello.Length, index * 2))]))];
		// The whole ClientHello in two records of a datagram, the first of which holds part of it, as the assembler takes only such a datagram.
		int half = hello.Length / 2;
		byte[] whole = [.. Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(0, half), hello.Length, 0)), .. Record(Fragment(HandshakeType.ClientHello, 0, hello.AsSpan(half), hello.Length, half))];
		// A warm-up run excludes type loading and JIT allocations from the measurement.
		DtlsClientHelloAssembler warmUp = new();
		foreach (byte[] datagram in sparse)
		{
			warmUp.Add(datagram, address);
		}

		long before = GC.GetAllocatedBytesForCurrentThread();
		foreach (byte[] datagram in sparse)
		{
			assembler.Add(datagram, address);
		}

		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		// RFC 9147, Section 11: an entry takes no more memory than the whole message would, so a full table stays within its design.
		await Assert.That(allocated).IsLessThan(Reassembler.MemoryFor(hello.Length) * 9L / 8 + AllocationMeasurement.CollectionSlack);
		await Assert.That(assembler.Add(whole, address)).IsNotNull();
	}

	private static SocketAddress Address(int port)
	{
		return new IPEndPoint(IPAddress.Loopback, port).Serialize();
	}

	private static byte[] Fragment(HandshakeType type, ushort sequence, ReadOnlySpan<byte> body, int length, int offset)
	{
		byte[] fragment = new byte[HandshakeMessage.HeaderSize + body.Length];
		HandshakeMessage.WriteHeader(fragment, type, length, sequence, offset, body.Length);
		body.CopyTo(fragment.AsSpan(HandshakeMessage.HeaderSize));
		return fragment;
	}

	private static byte[] Record(byte[] payload)
	{
		byte[] record = new byte[RecordProtection.Dtls12HeaderSize + payload.Length];
		RecordProtection.WriteDtls12Header(record, ContentType.Handshake, ProtocolVersion.Dtls12, 0, payload.Length);
		payload.CopyTo(record, RecordProtection.Dtls12HeaderSize);
		return record;
	}
}
