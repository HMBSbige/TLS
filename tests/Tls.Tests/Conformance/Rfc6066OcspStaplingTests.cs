using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// The server staples a current response from <see cref="TlsCertificateContext.UpdateOcspResponse" /> when the client requests it, in CertificateStatus for 1.2 (RFC 6066, Section 8) or the leaf entry for 1.3 (RFC 9846, Section 4.5.1.1).
/// </summary>
/// <remarks>
/// <para>
/// These clients validate with a PlatformCertificateValidator, which takes no stapled response, so they send no status_request, and the tests add one to their ClientHellos.
/// Such a client still refuses what answers it, as it asked for nothing itself: a 1.3 server's Certificate goes to it without its extensions, which completes the handshake, and a 1.2 client refuses the ServerHello, after the server has sent its whole flight.
/// </para>
/// <para>
/// The responses are those of <see cref="TestOcspResponse" />, which the context checks; OcspResponseCheckTests has what it refuses.
/// The tests that need bytes of a given length or content set them with <see cref="TlsCertificateContext.UpdateOcspResponseUnchecked" />.
/// </para>
/// </remarks>
public class Rfc6066OcspStaplingTests : ProtocolTestBase
{
	/// <summary>An OCSP status_request with empty responder and request-extension lists.</summary>
	private static readonly byte[] OcspRequest = [CertificateStatus.Ocsp, 0, 0, 0, 0];

	/// <summary>A response for <see cref="ProtocolTestBase.Cert" />, which is self-signed and so answers for itself.</summary>
	private readonly byte[] _response;

	public Rfc6066OcspStaplingTests()
	{
		_response = new TestOcspResponse().EncodeSelfIssued(Cert);
	}

	[Test]
	[Covers("6066-8-4")]
	[Covers("9325-7.5-2")]
	[Covers("9846-4.5.1-6")]
	[Covers("9846-4.5.1.1-1")]
	[Covers("9849-10.7-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Server13_StaplesTheResponseInTheLeafEntry_ForAClientThatAsks(TestProtocol protocol)
	{
		(X509Certificate2 root, X509Certificate2 intermediate, X509Certificate2 leaf) = IssueChain();
		using (root)
		using (intermediate)
		using (leaf)
		{
			TlsCertificateContext context = TestCredentials.Context(leaf, [intermediate]);
			using ECDsa intermediateKey = TestCertificateFactory.PrivateEcdsaKey(intermediate) ?? throw new InvalidOperationException();
			// The intermediate, which the chain has after the leaf, issued the leaf and signs its status.
			byte[] response = new TestOcspResponse().Encode(leaf, intermediate, intermediate, intermediateKey);
			context.UpdateOcspResponse(response);
			DtlsClientOptions clientOptions = ClientOptions(protocol);
			clientOptions.CertificateValidator = Trusting(root);
			using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [context] });
			AskForOcsp(peers);
			List<byte[]> certificates = StripCertificateExtensions(peers.Server);

			peers.Handshake();

			// 6066-8-4, 9846-4.5.1.1-1: the leaf's entry carries status_request, whose body is a CertificateStatus of the ocsp type with the response; the intermediate's entry carries nothing (9846-4.5.1-6).
			// The client takes the Certificate without them and completes, also through the HelloRetryRequest of the DTLS cookie exchange, whose second ClientHello asks again.
			List<(byte[] Certificate, List<Extension> Extensions)> entries = ReadEntries13(certificates.Single());
			await Assert.That(entries).Count().IsEqualTo(2);
			await Assert.That(Hex(entries[0].Certificate)).IsEqualTo(Hex(leaf.RawData));
			await Assert.That(entries[0].Extensions).HasSingleItem();
			await Assert.That(Hex(Extension.Find(entries[0].Extensions, ExtensionType.StatusRequest))).IsEqualTo(Hex(Status(response)));
			await Assert.That(entries[1].Extensions).IsEmpty();
			await AssertRoundTripAsync(peers);
		}
	}

	[Test]
	[Covers("6066-1.1-1")]
	[Covers("6066-8-4")]
	[Covers("6066-8-6")]
	[Covers("6066-8-C1")]
	[Covers("9325-7.5-2")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	public async Task Server12_SendsACertificateStatusAfterTheCertificate_ForAClientThatAsks(TestProtocol protocol, bool clientCertificateRequested)
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		context.UpdateOcspResponse(_response);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [context], ClientCertificateRequested = clientCertificateRequested };
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		AskForOcsp(peers);
		List<(HandshakeType Type, byte[] Body)> sent = [];
		byte[]? transcript = null;
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			// The transcript as the message after the CertificateStatus is added, so that it ends with the CertificateStatus.
			if (type is HandshakeType.ServerKeyExchange)
			{
				transcript = HandshakeContextOf(peers.Server).Transcript.GetBytes(Versions.V12).ToArray();
			}

			sent.Add((type, body));
			return body;
		};

		// The client asked for nothing itself, and refuses the status_request that answers the one added to its ClientHello.
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.UnsupportedExtension);

		// 6066-8-C1: the CertificateStatus follows the Certificate at once, before the ServerKeyExchange and the CertificateRequest; 6066-8-6: the ServerHello announces it with an empty status_request; 6066-8-4: it carries the response as a CertificateStatus of the ocsp type.
		await Assert.That(string.Join(",", sent.Select(static message => message.Type))).IsEqualTo(clientCertificateRequested
			? "ServerHello,Certificate,CertificateStatus,ServerKeyExchange,CertificateRequest,ServerHelloDone"
			: "ServerHello,Certificate,CertificateStatus,ServerKeyExchange,ServerHelloDone");
		await Assert.That(Hex(Extension.Find(ServerHello.Parse(sent[0].Body).Extensions, ExtensionType.StatusRequest))).IsEqualTo("");
		byte[] status = sent[2].Body;
		await Assert.That(Hex(status)).IsEqualTo(Hex(Status(_response)));
		// 6066-1.1-1: the CertificateStatus goes into the transcript that Finished hashes, right after the Certificate, with the handshake header of the protocol.
		int header = protocol.IsStream ? 4 : 12;
		await Assert.That(transcript).IsNotNull();
		await Assert.That(transcript.AsSpan().EndsWith(status)).IsTrue();
		await Assert.That(transcript.AsSpan()[^(status.Length + header)]).IsEqualTo((byte)HandshakeType.CertificateStatus);
	}

	/// <remarks>
	/// A resumption and an external PSK handshake are those of 1.2 alone: in 1.3 neither sends a Certificate, and the binder covers the ClientHello, which can then not be edited here.
	/// </remarks>
	[Test]
	[Covers("6066-8-2")]
	[Covers("6066-8-4")]
	[Covers("6066-8-8")]
	[Covers("9846-4.3-5")]
	[Covers("9846-4.5.1-6")]
	[MatrixDataSource]
	[MatrixExclusion(TestProtocol.Tls13, "resumption")]
	[MatrixExclusion(TestProtocol.Dtls13, "resumption")]
	[MatrixExclusion(TestProtocol.Tls13, "external PSK")]
	[MatrixExclusion(TestProtocol.Dtls13, "external PSK")]
	public async Task Server_StaplesNothing(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("client that does not ask", "no response", "request of another type", "expired response", "resumption", "external PSK")] string reason)
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		DtlsServerOptions serverOptions = new() { ServerCertificateContexts = [context] };
		DtlsEngineOptions? engineOptions = null;
		using ProtocolEndpoints? resumed = reason is "resumption" ? new(protocol, clientOptions, serverOptions) : null;
		// The response comes after the session, which the client resumes.
		resumed?.Connect().Dispose();
		switch (reason)
		{
			case "expired response":
				// Past the nextUpdate of the response, an hour from now, and within the validity of the certificate.
				ManualTimeProvider time = new();
				time.Advance(TimeSpan.FromHours(2));
				engineOptions = new DtlsEngineOptions { TimeProvider = time };
				break;
			case "external PSK":
				// A suite of the PSK alone, so that the server, which would take a certificate suite first, authenticates with the PSK.
				clientOptions = PskClientOptions(protocol, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
				serverOptions.PskKeyResolver = PskServerOptions().PskKeyResolver;
				break;
		}

		context.UpdateOcspResponse(_response);
		if (reason is "no response")
		{
			context.UpdateOcspResponse([]);
		}

		using ProtocolPeers peers = resumed?.CreatePeers() ?? new ProtocolPeers(protocol, clientOptions, serverOptions, engineOptions);
		if (reason is not "client that does not ask")
		{
			AskForOcsp(peers, reason is "request of another type" ? [2, 0xFF, 0xFF, 0xFF] : null);
		}

		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();

		// 6066-8-8: no CertificateStatus and no status_request without the client's status_request; in 1.3, no extension in the Certificate either (9846-4.5.1-6).
		// 6066-8-4: nor without a suitable response for the certificate that goes, which an expired one is not, as the client that asked for it would refuse it (6066-8-9; RFC 6960, Section 4.2.2.1), and none goes in a handshake that sends no certificate.
		// 6066-8-2: RFC 6066 defines ocsp(1) alone, and the server does not read a request of another type, such as ocsp_multi(2) of RFC 6961, which RFC 9846, Section 4.5.1.1 deprecates.
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.CertificateStatus);
		foreach ((HandshakeType type, byte[] body) in sent)
		{
			if (type is HandshakeType.ServerHello)
			{
				await Assert.That(Extension.Find(ServerHello.Parse(body).Extensions, ExtensionType.StatusRequest)).IsNull();
			}
			else if (type is HandshakeType.Certificate && protocol.Versions is DtlsProtocols.Dtls13)
			{
				await Assert.That(ReadEntries13(body)).All(static entry => entry.Extensions.Count is 0);
			}
		}

		await Assert.That(sent.Exists(static message => message.Type is HandshakeType.Certificate or HandshakeType.CompressedCertificate)).IsEqualTo(reason is not ("resumption" or "external PSK"));
		await Assert.That(peers.Client.IsResumed).IsEqualTo(reason is "resumption");
		await Assert.That(context.OcspResponse.IsEmpty).IsEqualTo(reason is "no response");
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("6066-8-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task UpdateOcspResponse_ReachesTheNextHandshakesOfTheConfiguration(TestProtocol protocol)
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		byte[] second = new TestOcspResponse { NextUpdate = DateTimeOffset.UtcNow.AddHours(2) }.EncodeSelfIssued(Cert);
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] });

		context.UpdateOcspResponse(_response);
		byte[]? first = StapledResponse13(protocol, server);
		context.UpdateOcspResponse(second);
		byte[]? next = StapledResponse13(protocol, server);
		context.UpdateOcspResponse([]);
		byte[]? none = StapledResponse13(protocol, server);

		// Each handshake staples the response that the context held when it chose the certificate, in the configuration that holds it from before; an empty response stops the stapling.
		await Assert.That(Hex(first)).IsEqualTo(Hex(Status(_response)));
		await Assert.That(Hex(next)).IsEqualTo(Hex(Status(second)));
		await Assert.That(none).IsNull();
	}

	[Test]
	[Covers("9846-4.5.1.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LongestResponse_FillsTheExtensionsOfTheLeafEntry(TestProtocol protocol)
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		// No responder signs a response of exactly this length, so the bytes go in unchecked.
		byte[] longest = RandomNumberGenerator.GetBytes(TlsCertificateContext.MaxOcspResponseLength);
		context.UpdateOcspResponseUnchecked(longest);
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] });

		byte[]? stapled = StapledResponse13(protocol, server);

		// The extensions of an entry are a vector of at most 2^16-1 bytes (RFC 9846, Section 4.5.1): the type and length of status_request, the status type and the length of the response take 8 of them, and the response the rest, so that one byte more does not fit.
		await Assert.That(Hex(stapled)).IsEqualTo(Hex(Status(longest)));
		await Assert.That(stapled?.Length).IsEqualTo(ushort.MaxValue - Extension.HeaderSize);
		await Assert.That(() => CertificateMessage.Encode13([], [Cert.RawData], new byte[TlsCertificateContext.MaxOcspResponseLength + 1])).Throws<EncodingLimitException>();
	}

	[Test]
	[Covers("6066-8-4")]
	[Covers("9846-4.5.1.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompressedCertificate_CarriesTheStapledResponse(TestProtocol protocol)
	{
		// Unchecked, repetitive bytes stand in for the OCSP response so the compressed Certificate is shorter and replaces it (RFC 8879, Section 4).
		byte[] response = new byte[1024];
		response.AsSpan().Fill(0x30);
		TlsCertificateContext context = TestCredentials.Context(Cert);
		context.UpdateOcspResponseUnchecked(response);
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), new DtlsServerOptions { ServerCertificateContexts = [context] });
		AskForOcsp(peers);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		// The client decompresses the Certificate and refuses its status_request, which it did not ask for itself.
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.UnsupportedExtension);

		// The whole Certificate is compressed, the stapled response with it.
		byte[] certificate = HandshakeEdits.Single(sent, HandshakeType.Certificate);
		byte[] compressed = HandshakeEdits.Single(sent, HandshakeType.CompressedCertificate);
		await Assert.That(Hex(CertificateCompression.Decompress(compressed, CertificateCompression.DefaultAlgorithms, 1 << 16))).IsEqualTo(Hex(certificate));
		await Assert.That(Hex(Extension.Find(ReadEntries13(certificate)[0].Extensions, ExtensionType.StatusRequest))).IsEqualTo(Hex(Status(response)));
	}

	[Test]
	[Covers("8879-4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompressedCertificate_IsCompressedOnceWithTheResponseAndOnceWithout_ForClientsThatAlternate(TestProtocol protocol)
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		context.UpdateOcspResponse(_response);
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] });
		HashSet<string> certificates = [];

		for (int handshake = 0; handshake < 4; ++handshake)
		{
			// A client of a configuration of its own, which has no session to resume.
			using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
			using ProtocolPeers peers = new(protocol, client, server);
			List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);
			if (handshake % 2 is 0)
			{
				// The client refuses the status_request, which it did not ask for itself, once the server has compressed its Certificate.
				AskForOcsp(peers);
				await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
			}
			else
			{
				peers.Handshake();
			}

			await Assert.That(sent).Any(static message => message.Type is HandshakeType.CompressedCertificate);
			certificates.Add(Convert.ToHexString(HandshakeEdits.Single(sent, HandshakeType.Certificate)));
		}

		// The configuration keeps the Certificate with the response and the one without, so the clients that alternate between them have each compressed once.
		await Assert.That(certificates).Count().IsEqualTo(2);
		await Assert.That(CompressionsOf(server)).IsEqualTo(2);
	}

	[Test]
	[Covers("6066-8-2")]
	[MatrixDataSource]
	public async Task StatusRequestThatDoesNotParse_IsRefusedWithDecodeError(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("", "01", "010000", "010000000000", "01000200000000")] string request)
	{
		// No status type; no responder list; no request extensions; data after them; a ResponderID of no bytes, where one needs a byte at least.
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		AskForOcsp(peers, Convert.FromHexString(request));

		// 6066-8-2: the extension_data is a CertificateStatusRequest, which the server reads whether or not it has a response to staple.
		await Assert.That(Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9846-4.5.1-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientCertificate_CarriesNoOcspResponse(TestProtocol protocol)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		TlsCertificateContext clientContext = TestCredentials.Context(clientCertificate);
		clientContext.UpdateOcspResponse(new TestOcspResponse().EncodeSelfIssued(clientCertificate));
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [clientContext];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptionsTrusting(clientCertificate, required: true));
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();

		// 9846-4.5.1-7: the server's CertificateRequest asks for no OCSP response, so the client's entry carries none, though its context has one.
		await Assert.That(ReadEntries13(HandshakeEdits.Single(sent, HandshakeType.Certificate)).Single().Extensions).IsEmpty();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("6066-8-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Server_StaplesTheResponse_UntilFiveMinutesBeforeItsNextUpdateAndNotAfter(TestProtocol protocol)
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		DateTimeOffset nextUpdate = DateTimeOffset.UtcNow.AddHours(1);
		byte[] response = new TestOcspResponse { NextUpdate = nextUpdate }.EncodeSelfIssued(Cert);
		context.UpdateOcspResponse(response);
		DateTimeOffset expiration = context.OcspResponseExpiration ?? throw new InvalidOperationException();
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] });
		ManualTimeProvider time = new();
		time.Advance(expiration - time.GetUtcNow());

		byte[]? atExpiration = StapledResponse13(protocol, server, time);
		time.Advance(TimeSpan.FromSeconds(1));
		byte[]? afterExpiration = StapledResponse13(protocol, server, time);
		// A response set unchecked has no nextUpdate that the context knows, and goes for as long as it is set.
		context.UpdateOcspResponseUnchecked(response);
		byte[]? unchecked13 = StapledResponse13(protocol, server, time);

		// The clock of the server's engine decides, at the handshake: a response is current up to its nextUpdate (RFC 6960, Section 4.2.2.1), and the server stops 5 minutes before, so that a client whose clock runs ahead by as much, and which allows no skew, still takes it.
		await Assert.That(expiration).IsEqualTo(new DateTimeOffset(nextUpdate.Ticks - (nextUpdate.Ticks % TimeSpan.TicksPerSecond), TimeSpan.Zero) - TimeSpan.FromMinutes(5));
		await Assert.That(Hex(atExpiration)).IsEqualTo(Hex(Status(response)));
		await Assert.That(afterExpiration).IsNull();
		await Assert.That(Hex(unchecked13)).IsEqualTo(Hex(Status(response)));
	}

	[Test]
	[Covers("6066-8-4")]
	[MatrixDataSource]
	public async Task Server_StaplesAResponseAheadOfItsClock_OnceItIsCurrent([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(false, true)] bool delegated)
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		ManualTimeProvider time = new();
		DateTimeOffset ahead = time.GetUtcNow().AddMinutes(3);
		using ECDsa certKey = TestCertificateFactory.PrivateEcdsaKey(Cert) ?? throw new InvalidOperationException();
		using ECDsa responderKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 responder = TestOcspResponse.CreateResponder(responderKey, Cert, certKey, notBefore: ahead);
		// A thisUpdate, or the notBefore of the certificate of a delegated responder, 3 minutes ahead of the clock, as of a responder whose clock runs ahead.
		byte[] response = delegated
			? new TestOcspResponse { Certificates = [responder] }.Encode(Cert, Cert, responder, responderKey)
			: new TestOcspResponse { ThisUpdate = ahead }.EncodeSelfIssued(Cert);
		context.UpdateOcspResponse(response, timeProvider: time);
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] });

		byte[]? before = StapledResponse13(protocol, server, time);
		time.Advance(TimeSpan.FromMinutes(3));
		byte[]? once = StapledResponse13(protocol, server, time);

		// The context takes the response within the 5 minutes that it allows for the responder's clock, but a client whose clock agrees with the server's would refuse it as yet to come, so the server staples it only once it is current by the clock of its engine.
		await Assert.That(before).IsNull();
		await Assert.That(Hex(once)).IsEqualTo(Hex(Status(response)));
	}

	[Test]
	public async Task UpdateOcspResponse_CopiesTheResponse_AndRefusesOneTooLongForTheLeafEntry()
	{
		TlsCertificateContext context = TestCredentials.Context(Cert);
		byte[] response = [.. _response];

		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();

		context.UpdateOcspResponse(response);
		response[0] ^= 1;

		// The context keeps a copy, which the caller's array does not change, and a response too long leaves it as it was.
		await Assert.That(Hex(context.OcspResponse.ToArray())).IsEqualTo(Hex(_response));
		await Assert.That(() => context.UpdateOcspResponse(new byte[TlsCertificateContext.MaxOcspResponseLength + 1])).Throws<ArgumentException>();
		await Assert.That(Hex(context.OcspResponse.ToArray())).IsEqualTo(Hex(_response));

		context.UpdateOcspResponse([]);

		await Assert.That(context.OcspResponse.IsEmpty).IsTrue();
	}

	/// <summary>The CertificateStatus that carries <paramref name="response" />: the ocsp status type, then the response with a 24-bit length.</summary>
	private static byte[] Status(byte[] response)
	{
		return [CertificateStatus.Ocsp, (byte)(response.Length >> 16), (byte)(response.Length >> 8), (byte)response.Length, .. response];
	}

	/// <summary>Adds status_request with <paramref name="request" />, by default one for OCSP, to each ClientHello that the client sends.</summary>
	private static void AskForOcsp(ProtocolPeers peers, byte[]? request = null)
	{
		Extension extension = new(ExtensionType.StatusRequest, request ?? OcspRequest);
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => HandshakeEdits.Insert(extensions, extension), peers.Protocol.IsStream);
	}

	/// <summary>
	/// Records each 1.3 Certificate that a server sends, and sends it without the extensions of its entries, which the client did not ask for itself; a CompressedCertificate then carries the Certificate so stripped.
	/// </summary>
	private static List<byte[]> StripCertificateExtensions(TlsEngineBase server)
	{
		List<byte[]> certificates = [];
		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.Certificate)
			{
				return body;
			}

			certificates.Add(body);
			return CertificateMessage.Encode13([], [.. ReadEntries13(body).Select(static entry => entry.Certificate)]);
		};
		return certificates;
	}

	/// <summary>
	/// The status_request that a 1.3 server of <paramref name="server" /> stapled to its leaf in a full handshake with a new client that asks for it; null when it stapled none.
	/// <paramref name="serverTime" /> is the clock of the server's engine, or null for the system's.
	/// </summary>
	private byte[]? StapledResponse13(TestProtocol protocol, TlsConfigurationBase server, TimeProvider? serverTime = null)
	{
		using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using ProtocolPeers peers = new(protocol, client, server, null, serverTime is null ? null : new DtlsEngineOptions { TimeProvider = serverTime });
		AskForOcsp(peers);
		List<byte[]> certificates = StripCertificateExtensions(peers.Server);
		peers.Handshake();
		return Extension.Find(ReadEntries13(certificates.Single())[0].Extensions, ExtensionType.StatusRequest);
	}

	private static int CompressionsOf(TlsConfigurationBase server)
	{
		ContextSettings settings = server.AcquireSettings();
		try
		{
			return settings.CompressedCertificates.Compressions;
		}
		finally
		{
			settings.Release();
		}
	}

	/// <summary>The entries of a 1.3 Certificate body, read without checking their extensions, as a client that asked for them would.</summary>
	private static List<(byte[] Certificate, List<Extension> Extensions)> ReadEntries13(byte[] body)
	{
		BufferReader reader = new(body);
		reader.ReadVector8();
		BufferReader list = new(reader.ReadVector24());
		reader.EnsureEmpty();
		List<(byte[] Certificate, List<Extension> Extensions)> entries = [];
		while (!list.IsEmpty)
		{
			byte[] certificate = list.ReadVector24().ToArray();
			entries.Add((certificate, Extension.ParseList(list.ReadVector16())));
		}

		return entries;
	}

	/// <summary>Issues an ECDSA root, an intermediate under it with its private key, and a localhost leaf with its private key under the intermediate.</summary>
	/// <remarks>The CA names are unique, so that the platform's chain engine cannot mix them up with the CAs of other tests.</remarks>
	private static (X509Certificate2 Root, X509Certificate2 Intermediate, X509Certificate2 Leaf) IssueChain()
	{
		using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		X500DistinguishedName rootName = new($"CN=Test Root {Guid.NewGuid():N}");
		X509Certificate2 root = TestCertificateFactory.Create(rootName.Name, new PublicKey(rootKey), rootName, X509SignatureGenerator.CreateForECDsa(rootKey));
		using X509Certificate2 issuing = TestCertificateFactory.Create($"CN=Test Intermediate {Guid.NewGuid():N}", new PublicKey(intermediateKey), rootName, X509SignatureGenerator.CreateForECDsa(rootKey));
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(leafKey), issuing.SubjectName, X509SignatureGenerator.CreateForECDsa(intermediateKey));
		return (root, TestCertificateFactory.WithPrivateKey(issuing, intermediateKey), TestCertificateFactory.WithPrivateKey(issued, leafKey));
	}
}
