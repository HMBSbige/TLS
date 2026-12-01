using CryptoBase.X509;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests.Conformance;

/// <summary>
/// A client whose validator checks stapled OCSP responses requests one in every ClientHello (RFC 6066, Sections 8 and 11.6).
/// It passes the TLS 1.2 CertificateStatus or the TLS 1.3 leaf entry response (RFC 9846, Section 4.5.1.1) to the validator and rejects unsolicited responses.
/// </summary>
/// <remarks>
/// The server's certificate is the leaf of <see cref="TestStaplingChain" />, whose validator learns the leaf's status from a stapled response alone.
/// The server staples the bytes that a test gives it, unchecked; Rfc6066OcspStaplingTests has what the server checks and sends.
/// </remarks>
public class Rfc6066ClientOcspStaplingTests : ProtocolTestBase
{
	/// <summary>status_request for OCSP with no responders and no request extensions.</summary>
	private const string RequestForOcsp = "0100000000";

	[Test]
	[Covers("6066-8-1")]
	[Covers("6066-8-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWhoseValidatorChecksAResponse_AsksForOcspInEveryClientHello(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		DtlsClientOptions clientOptions = StaplingClientOptions(protocol, chain.Validator());
		DtlsServerOptions serverOptions = StaplingServerOptions(protocol, chain, chain.Response(), cookieRequired: true);
		if (protocol is TestProtocol.Tls13)
		{
			// A server that takes P-384 alone asks for its key share with a HelloRetryRequest, as a DTLS server asks for its cookie.
			clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1];
			serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();

		// 6066-8-1, 6066-8-2: status_request for OCSP, which names no responders and asks for no nonce, also in the ClientHello that answers a HelloVerifyRequest or HelloRetryRequest, which changes nothing else (RFC 6347, Section 4.2.1; RFC 9846, Section 4.2.2).
		List<ClientHello> hellos = HandshakeEdits.ClientHellos(protocol, sent);
		await Assert.That(hellos).Count().IsEqualTo(protocol is TestProtocol.Tls12 ? 1 : 2);
		await Assert.That(hellos).All(static hello => Hex(hello.FindExtension(ExtensionType.StatusRequest)) == RequestForOcsp);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("6066-8-1")]
	[MatrixDataSource]
	public async Task ClientWhoseValidatorTakesNoResponse_AsksForNone(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("default", "platform with revocation", "trust anchor without revocation")] string validator)
	{
		using TestStaplingChain chain = new();
		DtlsClientOptions options = StaplingClientOptions(protocol, validator switch
		{
			"default" => null,
			"platform with revocation" => new PlatformCertificateValidator(new X509ChainPolicy { RevocationMode = X509RevocationMode.Online }),
			_ => TestValidators.TrustAnchor(TestCredentials.Decode(chain.Root))
		});

		// A PlatformCertificateValidator takes no stapled response, whatever its policy, and a TrustAnchorCertificateValidator that checks no revocation ignores one, so the client asks for nothing that it would not check (RFC 6066, Section 8).
		await Assert.That(FirstClientHello(protocol, options).FindExtension(ExtensionType.StatusRequest)).IsNull();
	}

	[Test]
	[Covers("6066-8-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task SoftFailClientThatIgnoresStapledResponses_AsksForNoneAndTakesAnUnknownStatus(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		TestValidators.Recording validator = new(chain.Validator(ignoreRevocationUnknown: true, ignoreStapledOcspResponse: true));
		byte[] tryLater = chain.Response(new TestOcspResponse { Status = OcspResponseStatus.TryLater });
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, validator), StaplingServerOptions(protocol, chain, tryLater));
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();

		// IgnoreStapledOcspResponse makes UsesStapledOcspResponse false, so the client asks for nothing, and the tryLater that the server holds, which the client would have to refuse (6066-8-9), never comes; the validator takes the status that it cannot learn offline as unknown.
		ClientHello hello = ClientHello.Parse(sent.First(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);
		await Assert.That(hello.FindExtension(ExtensionType.StatusRequest)).IsNull();
		await Assert.That(Hex(validator.Contexts.Single().StapledOcspResponse.ToArray())).IsEqualTo("");
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("6066-8-1")]
	[Arguments(TestProtocol.Tls12, "raw public key")]
	[Arguments(TestProtocol.Tls13, "raw public key")]
	[Arguments(TestProtocol.Dtls12, "raw public key")]
	[Arguments(TestProtocol.Dtls13, "raw public key")]
	[Arguments(TestProtocol.Tls12, "PSK")]
	[Arguments(TestProtocol.Dtls12, "PSK")]
	public async Task ClientThatTakesNoServerCertificate_AsksForNone(TestProtocol protocol, string authentication)
	{
		using TestStaplingChain chain = new();
		DtlsClientOptions options = authentication is "PSK" ? PskClientOptions(protocol) : StaplingClientOptions(protocol, null);
		options.CertificateValidator = chain.Validator();
		if (authentication is not "PSK")
		{
			options.ServerCertificateTypes = [TlsCertificateType.RawPublicKey];
			options.RawPublicKeyValidationCallback = static (_, _) => true;
		}

		// A response names its certificate by the issuer and serial number, which a raw public key lacks, and a 1.2 client with a PSK offers PSK suites alone, under which no certificate comes, so either asks for nothing, though its validator checks responses.
		await Assert.That(FirstClientHello(protocol, options).FindExtension(ExtensionType.StatusRequest)).IsNull();
	}

	[Test]
	[Covers("6066-1.1-1")]
	[Covers("6066-8-9")]
	[Covers("9846-4.5.1.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task GoodResponse_GoesToTheValidator_AndTheHandshakeCompletes(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		byte[] response = chain.Response();
		TestValidators.Recording validator = new(chain.Validator());
		CertificateValidationContext? created = null;
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, validator), StaplingServerOptions(protocol, chain, response))
		{
			Validate = engine =>
			{
				created = engine.CreateCertificateValidationContext();
				_ = engine.AcceptWithDefaultValidation();
				return null;
			}
		};
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();

		// 6066-8-9: the validator gets the response as the server stapled it, in a 1.2 CertificateStatus, which the Finished messages hash (6066-1.1-1), or in the status_request of the leaf's 1.3 entry (9846-4.5.1.1-1), and finds the leaf good.
		// The context that an application creates to validate itself carries it too, and the client keeps it no longer than the handshake.
		await Assert.That(sent.Any(static message => message.Type is HandshakeType.CertificateStatus)).IsEqualTo(protocol.Versions is DtlsProtocols.Dtls12);
		await Assert.That(validator.Contexts).HasSingleItem();
		await Assert.That(Hex(validator.Contexts[0].StapledOcspResponse.ToArray())).IsEqualTo(Hex(response));
		await Assert.That(Hex(created?.StapledOcspResponse.ToArray())).IsEqualTo(Hex(response));
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("6066-8-9")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RevokedResponse_FailsTheHandshakeWithCertificateRevoked(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		byte[] response = chain.Response(new TestOcspResponse { CertificateStatus = TestOcspResponse.CertStatus.Revoked, RevocationReason = X509RevocationReason.KeyCompromise });
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, chain.Validator()), StaplingServerOptions(protocol, chain, response));

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// The response is satisfactory, and says that the certificate is revoked, which certificate_revoked reports (RFC 9846, Section 6.2).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.CertificateRevoked);
	}

	[Test]
	[Covers("6066-8-9")]
	[MatrixDataSource]
	public async Task UnsatisfactoryResponse_FailsTheHandshakeWithBadCertificateStatusResponse(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("bad signature", "expired", "unknown status", "for another certificate", "from another responder", "unsuccessful", "not DER")] string problem,
		[Matrix(false, true)] bool ignoreRevocationUnknown)
	{
		using TestStaplingChain chain = new();
		using X509Certificate2 other = chain.Issue();
		using ECDsa strangerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using X509Certificate2 stranger = TestCertificateFactory.CreateEcdsaSelfSigned(strangerKey, "CN=Test Stranger");
		DateTimeOffset now = DateTimeOffset.UtcNow;
		byte[] response = problem switch
		{
			"bad signature" => chain.Response(new TestOcspResponse { BadSignature = true }),
			"expired" => chain.Response(new TestOcspResponse { ThisUpdate = now.AddHours(-3), NextUpdate = now.AddHours(-2) }),
			"unknown status" => chain.Response(new TestOcspResponse { CertificateStatus = TestOcspResponse.CertStatus.Unknown }),
			"for another certificate" => chain.Response(certificate: other),
			// The responder is neither the issuer nor its delegate.
			"from another responder" => new TestOcspResponse().Encode(chain.Leaf, chain.Root, stranger, strangerKey),
			"unsuccessful" => chain.Response(new TestOcspResponse { Status = OcspResponseStatus.TryLater }),
			_ => [0x30, 0x00]
		};
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, chain.Validator(ignoreRevocationUnknown)), StaplingServerOptions(protocol, chain, response));

		(Exception? client, Exception? server) = EncryptedClientHelloTestBase.RunToFailure(peers);

		// 6066-8-9: the validator refuses the response, and the client fails the handshake with bad_certificate_status_response, as an authentication failure, also when it takes an unknown status, which lets a server staple nothing but not staple a refused response; it lets go of the response.
		// The server that receives the alert fails as one whose certificate was refused.
		await Assert.That(client).IsTypeOf<AuthenticationException>();
		await Assert.That(AlertOf(client)).IsEqualTo(TlsAlertDescription.BadCertificateStatusResponse);
		await Assert.That(server).IsTypeOf<AuthenticationException>();
		await Assert.That(AlertOf(server)).IsEqualTo(TlsAlertDescription.BadCertificateStatusResponse);
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();
	}

	[Test]
	[Covers("6066-11.6-C1")]
	[Covers("6066-11.6-1")]
	[MatrixDataSource]
	public async Task ServerThatStaplesNothing_LeavesTheValidatorToCheckWithoutAResponse(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(false, true)] bool ignoreRevocationUnknown)
	{
		using TestStaplingChain chain = new();
		TestValidators.Recording validator = new(chain.Validator(ignoreRevocationUnknown));
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, validator), StaplingServerOptions(protocol, chain, response: null));

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 6066-11.6-C1: a server that pretends not to support the extension gains nothing, as the validator checks the certificate as it would without stapling.
		// Offline, no source tells the status, so the handshake fails unless the application takes an unknown status, as one that requires no OCSP validation does (6066-11.6-1).
		await Assert.That(Hex(validator.Contexts.Single().StapledOcspResponse.ToArray())).IsEqualTo("");
		await Assert.That(alert).IsEqualTo(ignoreRevocationUnknown ? null : TlsAlertDescription.CertificateUnknown);
	}

	[Test]
	[Covers("6066-11.6-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerHelloThatAnswersStatusRequest_NeedsNoCertificateStatus(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		TestValidators.Recording validator = new(chain.Validator(ignoreRevocationUnknown: true));
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, validator), StaplingServerOptions(protocol, chain, response: null));
		// A server without a response that answers status_request all the same, as RFC 6066, Section 8 lets it.
		List<(HandshakeType Type, byte[] Body)> sent = AnswerStatusRequest(peers.Server);

		peers.Handshake();

		// The ServerHello announces a CertificateStatus that does not come: the ServerKeyExchange follows the Certificate, and the validator checks the certificate without a response.
		await Assert.That(Extension.Find(ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello)).Extensions, ExtensionType.StatusRequest)).IsNotNull();
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.CertificateStatus);
		await Assert.That(Hex(validator.Contexts.Single().StapledOcspResponse.ToArray())).IsEqualTo("");
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("6066-8-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerHelloStatusRequestWithData_IsRefusedWithDecodeError(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, chain.Validator()), StaplingServerOptions(protocol, chain, chain.Response()));
		// The response where RFC 6066 puts nothing, as a 1.3 CertificateEntry would carry it.
		byte[] status = CertificateStatus.Encode(chain.Response());
		peers.Server.Core.OutgoingMessageFilter = EditServerHelloExtensions(extensions => HandshakeEdits.Replace(extensions, new Extension(ExtensionType.StatusRequest, status)));

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 6066-8-6: the ServerHello that announces a CertificateStatus carries status_request with empty extension_data.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("6066-1.1-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumedServerHelloThatAnswersStatusRequest_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		using ProtocolEndpoints endpoints = new(protocol, StaplingClientOptions(protocol, chain.Validator()), StaplingServerOptions(protocol, chain, chain.Response()));
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.CreatePeers();
		_ = AnswerStatusRequest(peers.Server);

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 6066-1.1-4: a server that resumes the session "MUST ignore the extensions and send a server hello containing none of the extension types".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task PskServerHelloThatAnswersStatusRequest_IsTaken(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		// A client that offers 1.3 and a 1.2 PSK, and so asks for OCSP, and a 1.2 server that picks a PSK suite and answers status_request all the same.
		DtlsClientOptions clientOptions = PskClientOptions(protocol);
		clientOptions.CertificateValidator = chain.Validator();
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls12;
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, serverOptions, cookieRequired: false));
		List<(HandshakeType Type, byte[] Body)> serverSent = AnswerStatusRequest(peers.Server);
		List<(HandshakeType Type, byte[] Body)> clientSent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();

		// A PSK suite sends no Certificate to staple a response to, so the answer announces nothing, and the client goes on without one.
		await Assert.That(ClientHello.Parse(HandshakeEdits.Single(clientSent, HandshakeType.ClientHello), protocol.IsStream).FindExtension(ExtensionType.StatusRequest)).IsNotNull();
		await Assert.That(Extension.Find(ServerHello.Parse(HandshakeEdits.Single(serverSent, HandshakeType.ServerHello)).Extensions, ExtensionType.StatusRequest)).IsNotNull();
		await Assert.That(serverSent).DoesNotContain(static message => message.Type is HandshakeType.Certificate);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.1.4-2")]
	[Covers("9846-4.3-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResponseThatTheClientDidNotAskFor_IsRefusedWithUnsupportedExtension(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		byte[] response = chain.Response();
		// A validator that checks no stapled response, under ClientHellos that ask for one all the same: the client knows that it asked for nothing.
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, TestValidators.TrustAnchor(TestCredentials.Decode(chain.Root))), StaplingServerOptions(protocol, chain, response));
		Extension request = new(ExtensionType.StatusRequest, Convert.FromHexString(RequestForOcsp));
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => HandshakeEdits.Insert(extensions, request), protocol.IsStream);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// The server staples the response, after a ServerHello that answers status_request in 1.2 and in the leaf's entry in 1.3, and the client refuses that answer to a request that it did not make (RFC 5246, Section 7.4.1.4; RFC 9846, Section 4.3).
		byte[] stapled = protocol.Versions is DtlsProtocols.Dtls12
			? CertificateStatus.ReadOcspResponse(HandshakeEdits.Single(sent, HandshakeType.CertificateStatus)).ToArray()
			: CertificateMessage.Parse13(HandshakeEdits.Single(sent, HandshakeType.Certificate), [request]).OcspResponse;
		await Assert.That(Hex(stapled)).IsEqualTo(Hex(response));
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("6066-8-8")]
	[Covers("6066-8-C1")]
	[MatrixDataSource]
	public async Task CertificateStatusOutOfPlace_IsRefused(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix("after the Certificate", "unannounced", "twice", "before the Certificate", "after the ServerKeyExchange")] string place)
	{
		using TestStaplingChain chain = new();
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, chain.Validator()), StaplingServerOptions(protocol, chain, chain.Response()));
		(List<WireMessage> flight, Dictionary<HandshakeType, byte[]> bodies) = ServerFlight12(peers);
		if (place is "unannounced")
		{
			ServerHello hello = ServerHello.Parse(bodies[HandshakeType.ServerHello]);
			bodies[HandshakeType.ServerHello] = HandshakeEdits.With(hello, extensions: [.. hello.Extensions.Where(static extension => extension.Type is not (ushort)ExtensionType.StatusRequest)]).Encode();
		}

		HandshakeType[] order = place switch
		{
			"twice" => [HandshakeType.ServerHello, HandshakeType.Certificate, HandshakeType.CertificateStatus, HandshakeType.CertificateStatus, HandshakeType.ServerKeyExchange, HandshakeType.ServerHelloDone],
			"before the Certificate" => [HandshakeType.ServerHello, HandshakeType.CertificateStatus, HandshakeType.Certificate, HandshakeType.ServerKeyExchange, HandshakeType.ServerHelloDone],
			"after the ServerKeyExchange" => [HandshakeType.ServerHello, HandshakeType.Certificate, HandshakeType.ServerKeyExchange, HandshakeType.CertificateStatus, HandshakeType.ServerHelloDone],
			_ => [HandshakeType.ServerHello, HandshakeType.Certificate, HandshakeType.CertificateStatus, HandshakeType.ServerKeyExchange, HandshakeType.ServerHelloDone]
		};
		List<byte[]> edited = EncodeServerFlight12(protocol, flight[0], [.. order.Select(type => (type, bodies[type]))]);

		TlsAlertDescription? alert = ClientRefusal12(peers, edited);

		// 6066-8-C1, 6066-8-8: a CertificateStatus comes once, right after the Certificate, and only after a ServerHello that answered status_request; anywhere else it is unexpected_message (RFC 5246, Section 7.4).
		// The server's flight is the same messages, each in a record of its own, which the client takes where the CertificateStatus belongs.
		await Assert.That(string.Join(",", flight.Select(static message => message.Type))).IsEqualTo("ServerHello,Certificate,CertificateStatus,ServerKeyExchange,ServerHelloDone");
		await Assert.That(alert).IsEqualTo(place is "after the Certificate" ? null : TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-4.5.1.1-1")]
	[MatrixDataSource]
	public async Task CertificateStatusThatDoesNotDecode_IsRefusedWithDecodeError(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix("", "01", "01000000", "0100000230", "0100000130ff", "020000023000")] string status)
	{
		// No status type; no response; an empty response, which OCSPResponse<1..2^24-1> does not allow; one shorter than its length; a byte after it; ocsp_multi of RFC 6961, which the client did not ask for, and which RFC 9846, Section 4.5.1.1 deprecates.
		using TestStaplingChain chain = new();
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, chain.Validator()), StaplingServerOptions(protocol, chain, chain.Response()));
		byte[] malformed = Convert.FromHexString(status);
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type switch
		{
			HandshakeType.CertificateStatus => malformed,
			HandshakeType.Certificate when protocol.Versions is DtlsProtocols.Dtls13 => EditEntries13(body, (index, extensions) => index is 0 ? HandshakeEdits.Replace(extensions, new Extension(ExtensionType.StatusRequest, malformed)) : extensions),
			_ => body
		};

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// The body of a 1.2 CertificateStatus, or of status_request in a 1.3 entry, is a CertificateStatus of the ocsp type (9846-4.5.1.1-1).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9846-4.5.1.1-1")]
	[MatrixDataSource]
	public async Task StatusOfAnotherEntry_IsReadAndDropped([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(false, true)] bool decodes)
	{
		using TestStaplingChain chain = new();
		byte[] response = chain.Response();
		// The server sends the root after the leaf and staples a status to it too.
		TlsCertificateContext context = TestCredentials.Context(chain.Leaf, [chain.Root]);
		context.UpdateOcspResponseUnchecked(response);
		TestValidators.Recording validator = new(chain.Validator());
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, validator), WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [context] }, cookieRequired: false));
		byte[] status = decodes ? CertificateStatus.Encode([0x30, 0x03, 0x0A, 0x01, 0x02]) : [CertificateStatus.Ocsp];
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate
			? EditEntries13(body, (index, extensions) => index is 1 ? [new Extension(ExtensionType.StatusRequest, status)] : extensions)
			: body;

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// The client reads the status_request of every entry, but the validator takes a response for the peer's own certificate alone, the leaf's.
		await Assert.That(alert).IsEqualTo(decodes ? null : TlsAlertDescription.DecodeError);
		if (decodes)
		{
			await Assert.That(Hex(validator.Contexts.Single().StapledOcspResponse.ToArray())).IsEqualTo(Hex(response));
		}
	}

	[Test]
	[Covers("6066-8-9")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResponseStapledToARawPublicKey_IsRefusedWithBadCertificateStatusResponse(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		// A client that takes a raw public key or a certificate, and so asks for OCSP, from a server with a raw public key, which staples nothing itself.
		DtlsClientOptions clientOptions = StaplingClientOptions(protocol, chain.Validator());
		clientOptions.ServerCertificateTypes = [TlsCertificateType.RawPublicKey, TlsCertificateType.X509];
		clientOptions.RawPublicKeyValidationCallback = static (_, _) => true;
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, new DtlsServerOptions { ServerRawPublicKeys = [TestCredentials.Key(serverKey)] }, cookieRequired: false));
		byte[] status = CertificateStatus.Encode(chain.Response());
		TlsAlertDescription? alert;
		if (protocol.Versions is DtlsProtocols.Dtls13)
		{
			peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate
				? EditEntries13(body, (_, extensions) => [.. extensions, new Extension(ExtensionType.StatusRequest, status)])
				: body;
			alert = Refusal(peers, peers.Client);
		}
		else
		{
			// The server's flight with an empty status_request in its ServerHello, and a CertificateStatus right after its Certificate.
			(List<WireMessage> flight, Dictionary<HandshakeType, byte[]> bodies) = ServerFlight12(peers);
			ServerHello hello = ServerHello.Parse(bodies[HandshakeType.ServerHello]);
			bodies[HandshakeType.ServerHello] = HandshakeEdits.With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.StatusRequest, [])]).Encode();
			bodies[HandshakeType.CertificateStatus] = status;
			HandshakeType[] order = [HandshakeType.ServerHello, HandshakeType.Certificate, HandshakeType.CertificateStatus, HandshakeType.ServerKeyExchange, HandshakeType.ServerHelloDone];
			alert = ClientRefusal12(peers, EncodeServerFlight12(protocol, flight[0], [.. order.Select(type => (type, bodies[type]))]));
		}

		// A response names its certificate by the issuer and serial number (RFC 6960, Section 4.1.1), which a raw public key lacks, so no response stapled to one is satisfactory (6066-8-9).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.BadCertificateStatusResponse);
	}

	[Test]
	[Covers("8879-4-1")]
	[Covers("9846-4.5.1.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompressedCertificate_BringsTheResponseToTheValidator(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		// A response with an extension of zeros that no validator knows, which it ignores as it is not critical (RFC 6960, Section 4.4), and that makes the Certificate compress well, so that a CompressedCertificate goes in its place (RFC 8879, Section 4).
		byte[] response = chain.Response(new TestOcspResponse { ResponseExtensions = [new X509Extension("1.3.6.1.4.1.55555.1", new byte[1024], critical: false)] });
		TestValidators.Recording validator = new(chain.Validator());
		using ProtocolPeers peers = new(protocol, StaplingClientOptions(protocol, validator), StaplingServerOptions(protocol, chain, response));
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();

		// The client decompresses the Certificate, and the leaf's entry gives the validator the response.
		await Assert.That(sent).Contains(static message => message.Type is HandshakeType.CompressedCertificate);
		await Assert.That(Hex(validator.Contexts.Single().StapledOcspResponse.ToArray())).IsEqualTo(Hex(response));
		await AssertRoundTripAsync(peers);
	}

	/// <summary>Options of a client of <paramref name="protocol" /> for localhost that validates with <paramref name="validator" />, or the default validator for null.</summary>
	private static DtlsClientOptions StaplingClientOptions(TestProtocol protocol, ICertificateValidator? validator)
	{
		return new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = validator, EnabledProtocols = protocol.Versions };
	}

	/// <summary>
	/// Options of a server of the chain's leaf that staples <paramref name="response" /> unchecked, or nothing for null; DTLS asks for a cookie only with <paramref name="cookieRequired" />.
	/// </summary>
	private static DtlsServerOptions StaplingServerOptions(TestProtocol protocol, TestStaplingChain chain, byte[]? response, bool cookieRequired = false)
	{
		return WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [chain.Context(response)] }, cookieRequired);
	}

	/// <summary>Has the server answer status_request with an empty one in its ServerHello, and records each handshake message that it sends so.</summary>
	private static List<(HandshakeType Type, byte[] Body)> AnswerStatusRequest(TlsEngineBase server)
	{
		Func<HandshakeType, byte[], byte[]> answer = EditServerHelloExtensions(static extensions => [.. extensions, new Extension(ExtensionType.StatusRequest, [])]);
		List<(HandshakeType Type, byte[] Body)> sent = [];
		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			body = answer(type, body);
			sent.Add((type, body));
			return body;
		};
		return sent;
	}

	/// <summary>
	/// Starts the handshake and hands the ClientHello to the server, without the cookie exchange of DTLS, and returns the server's 1.2 flight as it went over the wire, before the client gets it, with the body of each type of message.
	/// </summary>
	private static (List<WireMessage> Flight, Dictionary<HandshakeType, byte[]> Bodies) ServerFlight12(ProtocolPeers peers)
	{
		List<WireMessage> flight = PlaintextMessages(peers.Protocol, peers.DeliverTo(peers.Server, peers.Start()));
		return (flight, flight.ToDictionary(static message => message.Type, static message => message.Body));
	}

	/// <summary>
	/// The server's 1.2 flight with <paramref name="messages" />, each in a record of its own: the bytes of TLS as one element, or the datagrams of DTLS, whose message_seq and record numbers go on from those of <paramref name="first" />.
	/// </summary>
	private static List<byte[]> EncodeServerFlight12(TestProtocol protocol, WireMessage first, List<(HandshakeType Type, byte[] Body)> messages)
	{
		List<byte[]> records = [.. messages.Select((message, index) => EncodePlaintextMessage(protocol, message.Type, message.Body, (ushort)(first.MessageSequence + index), first.RecordSequence + (ulong)index))];
		return protocol.IsStream ? [[.. records.SelectMany(static record => record)]] : records;
	}

	/// <summary>A 1.3 Certificate with the extensions of each entry as <paramref name="edit" /> rewrites them, given the entry's index from the leaf.</summary>
	private static byte[] EditEntries13(byte[] body, Func<int, List<Extension>, List<Extension>> edit)
	{
		BufferReader reader = new(body);
		ReadOnlySpan<byte> context = reader.ReadVector8();
		BufferReader list = new(reader.ReadVector24());
		BufferWriter writer = new(body.Length + 1024);
		writer.WriteVector8(context);
		int entries = writer.BeginVector(3);
		for (int index = 0; !list.IsEmpty; ++index)
		{
			writer.WriteVector24(list.ReadVector24());
			Extension.WriteList(writer, edit(index, Extension.ParseList(list.ReadVector16())));
		}

		writer.EndVector(entries, 3);
		return writer.ToArray();
	}

	/// <summary>
	/// The alert that the client refuses <paramref name="flight" /> with, a 1.2 flight of the server as <see cref="EncodeServerFlight12" /> encodes it; null when it takes it and answers with its own flight.
	/// </summary>
	private static TlsAlertDescription? ClientRefusal12(ProtocolPeers peers, List<byte[]> flight)
	{
		List<byte[]> answer = [];
		if (Refusal(() => answer = peers.DeliverTo(peers.Client, flight)) is { } alert)
		{
			return peers.Client.Core.IsFaulted ? alert : throw new InvalidOperationException("The client did not fail.");
		}

		return answer.Count is not 0 ? null : throw new InvalidOperationException("The client neither took the flight nor refused it.");
	}
}
