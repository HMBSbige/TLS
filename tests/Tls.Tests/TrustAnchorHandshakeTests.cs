using CryptoBase.X509;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Tests.Conformance;
using static Tls.Tests.Conformance.EncryptedClientHelloTestBase;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>
/// trust_anchors (draft-ietf-tls-trust-anchor-ids-08) beside what else shapes a handshake: a second ClientHello, certificate compression, Encrypted Client Hello, a resumed session, messages of several datagrams, and a peer that takes no part.
/// </summary>
/// <remarks>
/// Each peer has two certificates, of <see cref="FirstId" /> and of <see cref="SecondId" />, and asks for the second one of the other, which sends its first unless it goes by the list.
/// </remarks>
public class TrustAnchorHandshakeTests : ProtocolTestBase
{
	private const string PublicName = "public.example";

	private static readonly TrustAnchorId FirstId = TrustAnchorId.Parse("32473.1");
	private static readonly TrustAnchorId SecondId = TrustAnchorId.Parse("32473.2");
	private static readonly TrustAnchorId PublicId = TrustAnchorId.Parse("32473.3");

	private readonly X509Certificate2 _first = CreateCertificate("CN=First", "localhost");
	private readonly X509Certificate2 _second = CreateCertificate("CN=Second", "localhost");

	/// <summary>The certificate of the client-facing server, beside the two that ECH hides.</summary>
	private readonly X509Certificate2 _public = CreateCertificate("CN=Public", PublicName);

	private readonly TrustAnchorCertificateValidator _trust;

	public TrustAnchorHandshakeTests()
	{
		_trust = TestValidators.TrustAnchor(TestCredentials.Decode(_first), TestCredentials.Decode(_second), TestCredentials.Decode(_public));
	}

	[After(Test)]
	public void DisposeCertificates()
	{
		_trust.Dispose();
		_first.Dispose();
		_second.Dispose();
		_public.Dispose();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task SecondClientHello_GetsTheCertificateItAsksFor_ButNotFromAServerOf12(TestProtocol protocol)
	{
		// The client offers both versions, without a key share of the server's group, which a 1.3 server asks for in a HelloRetryRequest; a DTLS server also asks for its cookie, there or in the HelloVerifyRequest of 1.2.
		DtlsServerOptions serverOptions = AskingServerOptions();
		serverOptions.EnabledProtocols = protocol.Versions;
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, AskingClientOptions(protocol.WithVersions(DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13)), serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		bool asked = protocol is not TestProtocol.Dtls12;
		await Assert.That(ClientHellos(protocol, sent)).Count().IsEqualTo(2);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo((asked ? _second : _first).Thumbprint);
		await Assert.That(peers.Client.Core.MatchesTrustAnchors).IsEqualTo(asked);
	}

	[Test]
	[Covers("8879-5-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompressedCertificatesOfBothPeers_SayThatTheyMatch(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = AskingServerOptions();
		serverOptions.ClientCertificateRequired = true;
		using ProtocolPeers peers = new(protocol, AskingClientOptions(protocol), serverOptions);
		List<(HandshakeType Type, byte[] Body)> sentByClient = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> sentByServer = RecordMessages(peers.Server);

		peers.Handshake();

		// Each peer reads the match from what it decompresses, and refuses one that it did not ask for.
		await Assert.That(peers.Client.Core.MatchesTrustAnchors).IsTrue();
		await AssertMatchAsync(sentByServer, peers.Client.GetRemoteCertificate());
		await AssertMatchAsync(sentByClient, peers.Server.GetRemoteCertificate());

		async Task AssertMatchAsync(List<(HandshakeType Type, byte[] Body)> sent, Certificate? received)
		{
			byte[] certificate = CertificateCompression.Decompress(Single(sent, HandshakeType.CompressedCertificate), CertificateCompression.DefaultAlgorithms, 0xffffff);
			Extension match = await Assert.That(ReadEntries13(certificate).Single().Extensions).HasSingleItem();
			await Assert.That(match.Type).IsEqualTo((ushort)ExtensionType.TrustAnchors);
			await Assert.That(match.Data).IsEmpty();
			await Assert.That(received?.Thumbprint).IsEqualTo(_second.Thumbprint);
		}
	}

	[Test]
	[Covers("9849-10.5-3")]
	[Covers("9849-10.5-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.2-C1")]
	[MatrixDataSource]
	public async Task AcceptedEch_HasTheServerChooseByTheListOfTheClientHelloInner_WhichNoClientHelloOuterShows([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool retried)
	{
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate(PublicName, 7);
		using TlsEncryptedClientHelloKeyRing ring = new([key]);
		DtlsClientOptions clientOptions = AskingClientOptions(protocol);
		clientOptions.EncryptedClientHelloConfigList = TlsEncryptedClientHelloKey.CreateConfigList([key]);
		// The client sends a key share of X25519 and none of secp256r1.
		DtlsServerOptions serverOptions = WithCookie(protocol, ClientFacingServerOptions(ring), cookieRequired: retried);
		serverOptions.KeyExchangeGroups = [retried ? TlsKeyExchangeGroup.Secp256r1 : TlsKeyExchangeGroup.X25519];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sentByClient = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> sentByServer = RecordMessages(peers.Server);

		peers.Handshake();

		// The server gets the list although no ClientHelloOuter has it, so ech_outer_extensions does not refer to it either (RFC 9849, Section 5.1).
		List<ClientHello> outer = ClientHellos(protocol, sentByClient);
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(outer).Count().IsEqualTo(retried ? 2 : 1);
		await Assert.That(outer).All(static hello => hello.FindExtension(ExtensionType.TrustAnchors) is null);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_second.Thumbprint);
		await Assert.That(peers.Client.Core.MatchesTrustAnchors).IsTrue();
		// Those of the name in the ClientHelloInner, without that of the public name.
		await Assert.That(AvailableIn(sentByServer)).IsSequenceEqualTo([FirstId, SecondId]);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RejectedEch_LeavesTheServerWithoutTheList_AndTheClientWithRetryConfigsAlone(TestProtocol protocol)
	{
		using TlsEncryptedClientHelloKeyRing ring = new([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]);
		using ProtocolPeers peers = new(protocol, StaleClientOptions(protocol), ClientFacingServerOptions(ring));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		TlsException? failure = RunToFailure(peers).Client as TlsException;

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.EchRequired);
		await Assert.That(failure?.EncryptedClientHelloRetryConfigList.IsEmpty).IsFalse();
		await Assert.That(failure?.SelectRetryTrustAnchorId([FirstId, SecondId, PublicId])).IsNull();
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_public.Thumbprint);
		await Assert.That(HoldersOfTrustAnchors(protocol, sent)).IsEmpty();
	}

	[Test]
	[Covers("9846-4.3-6")]
	[MatrixDataSource]
	public async Task RejectedEch_HasTheClientRefuseWhatAnswersTheListOfItsClientHelloInner([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool inCertificate)
	{
		using TlsEncryptedClientHelloKeyRing ring = new([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]);
		using ProtocolPeers peers = new(protocol, StaleClientOptions(protocol), ClientFacingServerOptions(ring));
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type switch
		{
			HandshakeType.EncryptedExtensions when !inCertificate => EncodeExtensions([.. ParseEncryptedExtensions(body), new Extension(ExtensionType.TrustAnchors, ExtensionCodec.WriteTrustAnchorIds([PublicId]))]),
			HandshakeType.Certificate when inCertificate => EditEntries13(body, static (_, extensions) => [.. extensions, new Extension(ExtensionType.TrustAnchors, [])]),
			_ => body
		};

		TlsException? failure = RunToFailure(peers).Client as TlsException;

		// The server answers the ClientHelloOuter, which asks for nothing, so its list is no offer to retry with either.
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
		await Assert.That(failure?.SelectRetryTrustAnchorId([PublicId])).IsNull();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RequestAfterAResumedHandshake_GetsTheClientCertificateItAsksFor(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, AskingClientOptions(protocol), AskingServerOptions());
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.Connect();
		List<(HandshakeType Type, byte[] Body)> sentByServer = RecordMessages(peers.Server);
		List<(HandshakeType Type, byte[] Body)> sentByClient = RecordMessages(peers.Client);

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(CertificateRequestMessage.Parse13(Single(sentByServer, HandshakeType.CertificateRequest)).GetTrustAnchorIds() ?? []).IsSequenceEqualTo([SecondId]);
		await Assert.That(peers.Client.GetPeerAdvertisedTrustAnchorIds() ?? []).IsSequenceEqualTo([SecondId]);
		await Assert.That(HoldersOfTrustAnchors(protocol, sentByClient)).IsSequenceEqualTo([HandshakeType.Certificate]);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_second.Thumbprint);
	}

	[Test]
	[Covers("9147-4.4-13")]
	[Covers("9147-5.5-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-2")]
	public async Task ListsOfSeveralDatagrams_ArriveWhole()
	{
		// Of each list, some 4 KB, the last ID alone chooses the second certificate of the peer.
		TrustAnchorId[] served = CreateIds(1);
		List<TrustAnchorId> asked = [.. CreateIds(0), served[^1]];
		DtlsClientOptions clientOptions = AskingClientOptions(TestProtocol.Dtls13);
		clientOptions.RequestedTrustAnchorIds = asked;
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(_first, trustAnchorId: FirstId), TestCredentials.Context(_second, trustAnchorId: served[^1])];
		DtlsServerOptions serverOptions = AskingServerOptions();
		serverOptions.RequestedTrustAnchorIds = asked;
		serverOptions.ServerCertificateContexts = [.. served.Select((id, index) => TestCredentials.Context(index < served.Length - 1 ? _first : _second, trustAnchorId: id))];
		serverOptions.ClientCertificateRequired = true;
		DtlsEngineOptions options = new() { TimeProvider = new ManualTimeProvider() };
		using ProtocolPeers peers = new(TestProtocol.Dtls13, clientOptions, serverOptions, options);
		List<(HandshakeType Type, byte[] Body)> sentByClient = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> sentByServer = RecordMessages(peers.Server);

		peers.Handshake();

		// The first ClientHello too, which the server takes before its cookie proves the address of the client.
		byte[][] hellos = [.. sentByClient.Where(static message => message.Type is HandshakeType.ClientHello).Select(static message => message.Body)];
		await Assert.That(hellos).Count().IsEqualTo(2);
		foreach (byte[] message in (byte[][])[.. hellos, Single(sentByServer, HandshakeType.EncryptedExtensions), Single(sentByServer, HandshakeType.CertificateRequest)])
		{
			await Assert.That(message.Length).IsGreaterThan(3 * options.DatagramMtu);
		}

		await Assert.That(AvailableIn(sentByServer)).IsSequenceEqualTo(served);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_second.Thumbprint);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_second.Thumbprint);
		// The client needs neither list once the handshake completes.
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();

		static TrustAnchorId[] CreateIds(int arc)
		{
			return [.. Enumerable.Range(0, 150).Select(index => TrustAnchorId.Parse($"32473.{arc}.2147483647.2147483647.2147483647.2147483647.{index}"))];
		}
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task EmptyListOfTheServer_IsRefusedWithDecodeError(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, AskingClientOptions(protocol), new DtlsServerOptions { ServerCertificateContexts = Contexts(null, null) });
		peers.Server.Core.OutgoingMessageFilter = ConformanceHandshake.EditAnswer(static extensions => [.. extensions, new Extension(ExtensionType.TrustAnchors, ExtensionCodec.WriteTrustAnchorIds([]))]);

		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task MatchBesideARawPublicKey_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = AskingClientOptions(protocol);
		clientOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey, TlsCertificateType.X509];
		clientOptions.RawPublicKeyValidationCallback = static (_, _) => true;
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerRawPublicKeys = [TestCredentials.PrivateKey(_first)] });
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.Certificate ? EditEntries13(body, static (_, extensions) => [.. extensions, new Extension(ExtensionType.TrustAnchors, [])]) : body;

		// No trust anchor issued a raw public key.
		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3-4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-1")]
	[MatrixDataSource]
	[MatrixExclusion(TestProtocol.Tls13, true, true)]
	[MatrixExclusion(TestProtocol.Dtls13, true, true)]
	public async Task PeersOfWhichOneAtMostTakesPart_GetTheFirstCertificateOfEachOther([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool client, [Matrix] bool server)
	{
		// A peer that takes part asks for a trust anchor and names those of its own certificates; one that does not does neither.
		DtlsClientOptions clientOptions = AskingClientOptions(protocol);
		DtlsServerOptions serverOptions = AskingServerOptions();
		serverOptions.ClientCertificateRequired = true;
		if (!client)
		{
			clientOptions.RequestedTrustAnchorIds = null;
			clientOptions.ClientCertificateContexts = Contexts(null, null);
		}

		if (!server)
		{
			serverOptions.RequestedTrustAnchorIds = null;
			serverOptions.ServerCertificateContexts = Contexts(null, null);
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sentByClient = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> sentByServer = RecordMessages(peers.Server);

		peers.Handshake();

		// Nothing answers the request of the one, and the other sees nothing that it did not ask for.
		HandshakeType[] requests = client ? [HandshakeType.ClientHello] : server ? [HandshakeType.CertificateRequest] : [];
		await Assert.That(HoldersOfTrustAnchors(protocol, [.. sentByClient, .. sentByServer])).IsSequenceEqualTo(requests);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_first.Thumbprint);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_first.Thumbprint);
	}

	private static X509Certificate2 CreateCertificate(string subject, string name)
	{
		return TestCertificateFactory.CreateEcdsaSelfSigned(subject, names => names.AddDnsName(name));
	}

	/// <summary>The trust anchors that the EncryptedExtensions of a server list.</summary>
	private static IReadOnlyList<TrustAnchorId> AvailableIn(List<(HandshakeType Type, byte[] Body)> sent)
	{
		return ExtensionCodec.ParseTrustAnchorIds(Extension.Find(ParseEncryptedExtensions(Single(sent, HandshakeType.EncryptedExtensions)), ExtensionType.TrustAnchors), allowEmpty: false);
	}

	/// <summary>The types of the messages that have trust_anchors, each once, in the order sent.</summary>
	private static IEnumerable<HandshakeType> HoldersOfTrustAnchors(TestProtocol protocol, List<(HandshakeType Type, byte[] Body)> sent)
	{
		return sent.Where(message => ExtensionsOf(message.Type, message.Body, protocol.IsStream).Exists(static extension => extension.Type is (ushort)ExtensionType.TrustAnchors)).Select(static message => message.Type).Distinct();
	}

	private List<TlsCertificateContext> Contexts(TrustAnchorId? first, TrustAnchorId? second)
	{
		return [TestCredentials.Context(_first, trustAnchorId: first), TestCredentials.Context(_second, trustAnchorId: second)];
	}

	private DtlsClientOptions AskingClientOptions(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateValidator = _trust;
		options.RequestedTrustAnchorIds = [SecondId];
		options.ClientCertificateContexts = Contexts(FirstId, SecondId);
		return options;
	}

	/// <summary>A client of an ECHConfig whose key the server does not have.</summary>
	private DtlsClientOptions StaleClientOptions(TestProtocol protocol)
	{
		DtlsClientOptions options = AskingClientOptions(protocol);
		options.EncryptedClientHelloConfigList = TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]);
		return options;
	}

	private DtlsServerOptions AskingServerOptions()
	{
		return new DtlsServerOptions { ServerCertificateContexts = Contexts(FirstId, SecondId), CertificateValidator = _trust, RequestedTrustAnchorIds = [SecondId] };
	}

	private DtlsServerOptions ClientFacingServerOptions(TlsEncryptedClientHelloKeyRing keys)
	{
		return new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(_public, trustAnchorId: PublicId), .. Contexts(FirstId, SecondId)], EncryptedClientHelloKeys = keys };
	}
}
