using CryptoBase.X509;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>
/// The trust anchors that a client asks for certificates of in trust_anchors of its ClientHello (draft-ietf-tls-trust-anchor-ids-08, Sections 5.1, 5.2 and 10.1), over TLS and DTLS: what each source of the IDs sends, when none goes out, and how the server reads them.
/// </summary>
public class TrustAnchorRequestTests : ProtocolTestBase
{
	/// <summary>The most bytes of IDs that trust_anchors holds: extension_data takes 65535, two of them the length of the list (Section 5.1).</summary>
	private const int LongestList = ushort.MaxValue - 2;

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-4-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-7")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-10")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.1-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.1-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.1-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C1")]
	[Arguments(TestProtocol.Tls13, null, null, null)]
	[Arguments(TestProtocol.Tls13, "", "0000", "")]
	[Arguments(TestProtocol.Tls13, "32473.2 32473.1.5 32473.1 32473.2", "00100481FD59010581FD5901050481FD5902", "32473.1 32473.1.5 32473.2")]
	[Arguments(TestProtocol.Dtls13, null, null, null)]
	[Arguments(TestProtocol.Dtls13, "", "0000", "")]
	[Arguments(TestProtocol.Dtls13, "32473.2 32473.1.5 32473.1 32473.2", "00100481FD59010581FD5901050481FD5902", "32473.1 32473.1.5 32473.2")]
	public async Task RequestedTrustAnchorIds_ReachTheServer_EachOnceInTheOrderOfTheirBytes(TestProtocol protocol, string? requested, string? extension, string? received)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.RequestedTrustAnchorIds = requested is null ? null : TrustAnchorIds(requested);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		// Section 5.1: opaque TrustAnchorID<1..32> and TrustAnchorID RequestedTrustAnchorList<0..2^16-1>; Section 4: each ID is the contents of a RELATIVE-OID, in which 32473 is 81 FD 59.
		// Section 10.1: a client sends nothing unasked, and an order that is always the same tells nothing about it.
		await Assert.That(Hex(ClientHellos(protocol, sent)[0].FindExtension(ExtensionType.TrustAnchors))).IsEqualTo(extension);
		await Assert.That(Text(peers.Server.GetPeerAdvertisedTrustAnchorIds())).IsEqualTo(received);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-6")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-13")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Validator_IsAskedOnceForEachConnection_AtTheTimeOfItsClock(TestProtocol protocol)
	{
		ManualTimeProvider time = new();
		DateTimeOffset start = time.GetUtcNow();
		// It names what it trusts at the time, as one does that learns the landmarks of a Merkle Tree CA.
		TestValidators.Naming validator = new(FixtureTrust, now => TrustAnchorIds($"32473.{(now - start).Hours}"));
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateValidator = validator;
		options.RequestValidatorTrustAnchorIds = true;
		using ProtocolEndpoints endpoints = new(protocol, options, ServerOptions());
		DtlsEngineOptions engineOptions = new() { TimeProvider = time };

		using ProtocolPeers first = endpoints.Connect(engineOptions, null);
		time.Advance(TimeSpan.FromHours(1));
		using ProtocolPeers second = endpoints.Connect(engineOptions, null);

		await Assert.That(Text(first.Server.GetPeerAdvertisedTrustAnchorIds())).IsEqualTo("32473.0");
		await Assert.That(Text(second.Server.GetPeerAdvertisedTrustAnchorIds())).IsEqualTo("32473.1");
		await Assert.That(validator.Times).IsSequenceEqualTo([start, start.AddHours(1)]);
	}

	[Test]
	[Covers("6347-4.2.1-6")]
	[Covers("9846-4.2.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task SecondClientHello_RepeatsTheTrustAnchorsOfTheFirst(TestProtocol negotiated)
	{
		// A HelloRetryRequest for a group that the client sends no key share of, or a HelloVerifyRequest of DTLS 1.2, which a client that offers 1.3 too gets in answer to a ClientHello with trust_anchors.
		TestProtocol protocol = negotiated.WithVersions(DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = negotiated.Versions;
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		// The validator learns something new between the two.
		int asked = 0;
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateValidator = new TestValidators.Naming(FixtureTrust, _ => TrustAnchorIds($"32473.{++asked}"));
		options.RequestValidatorTrustAnchorIds = true;
		using ProtocolPeers peers = new(protocol, options, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		// RFC 9846, Section 4.2.2 lists what a second ClientHello may change, and RFC 6347, Section 4.2.1 has it repeat the parameters of the first.
		await Assert.That(ClientHellos(protocol, sent).Select(static hello => Hex(hello.FindExtension(ExtensionType.TrustAnchors)))).IsSequenceEqualTo((string?[])["00050481FD5901", "00050481FD5901"]);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(negotiated);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C2")]
	[Arguments(TestProtocol.Tls12, new[] { TlsCertificateType.X509 }, false)]
	[Arguments(TestProtocol.Tls13, new[] { TlsCertificateType.RawPublicKey }, false)]
	[Arguments(TestProtocol.Tls13, new[] { TlsCertificateType.RawPublicKey, TlsCertificateType.X509 }, true)]
	[Arguments(TestProtocol.Dtls12, new[] { TlsCertificateType.X509 }, false)]
	[Arguments(TestProtocol.Dtls13, new[] { TlsCertificateType.RawPublicKey }, false)]
	[Arguments(TestProtocol.Dtls13, new[] { TlsCertificateType.RawPublicKey, TlsCertificateType.X509 }, true)]
	public async Task TrustAnchors_GoOutOnlyWhereACertificateOf13MayCome(TestProtocol protocol, TlsCertificateType[] types, bool expected)
	{
		TestValidators.Naming validator = new(FixtureTrust, static _ => TrustAnchorIds("32473.1"));
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateValidator = validator;
		options.RequestValidatorTrustAnchorIds = true;
		options.AcceptedCertificateTypes = [.. types];
		options.RawPublicKeyValidationCallback = static (_, _) => true;
		using ProtocolPeers first = new(protocol, options, ServerOptions());
		using ProtocolPeers retry = new(protocol, options, ServerOptions(), new DtlsEngineOptions { RetryTrustAnchorId = TrustAnchorId.Parse("32473.1") });

		ClientHello[] hellos = [ClientHelloIn(protocol, first.Start()), ClientHelloIn(protocol, retry.Start())];

		// Section 12.1: trust_anchors is for TLS 1.3 or later, and a raw public key has no trust anchor.
		await Assert.That(hellos).All(hello => hello.FindExtension(ExtensionType.TrustAnchors) is not null == expected);
		await Assert.That(validator.Times).Count().IsEqualTo(expected ? 1 : 0);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.1-4")]
	[MatrixDataSource]
	public async Task RetryTrustAnchorId_IsAllThatItsConnectionAsksFor([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool fromValidator)
	{
		const string configured = "32473.1 32473.2";
		TestValidators.Naming validator = new(FixtureTrust, static _ => TrustAnchorIds(configured));
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateValidator = validator;
		options.RequestedTrustAnchorIds = fromValidator ? null : TrustAnchorIds(configured);
		options.RequestValidatorTrustAnchorIds = fromValidator;
		using ProtocolEndpoints endpoints = new(protocol, options, ServerOptions());

		using ProtocolPeers retry = endpoints.Connect(new DtlsEngineOptions { RetryTrustAnchorId = TrustAnchorId.Parse("32473.3") });
		int asked = validator.Times.Count;
		using ProtocolPeers next = endpoints.Connect();

		// Section 5.6: the retry requests "only the selected trust anchor ID"; Section 10.1: a connection that has nothing to do with it does not show it.
		await Assert.That(Text(retry.Server.GetPeerAdvertisedTrustAnchorIds())).IsEqualTo("32473.3");
		await Assert.That(asked).IsEqualTo(0);
		await Assert.That(Text(next.Server.GetPeerAdvertisedTrustAnchorIds())).IsEqualTo(configured);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task RequestThatCouldNotBeSent_IsRefused(TestProtocol protocol)
	{
		(List<TrustAnchorId> Requested, bool FromValidator, string? Option)[] cases =
		[
			(TrustAnchorIds("32473.1"), true, nameof(TlsOptionsBase.RequestValidatorTrustAnchorIds)),
			([TrustAnchorId.Parse("32473.1"), null!], false, nameof(TlsOptionsBase.RequestedTrustAnchorIds)),
			(IdsOf(LongestList), false, null),
			// The order and the repetitions of the caller's list count for nothing.
			([.. IdsOf(LongestList), .. IdsOf(LongestList)], false, null),
			(IdsOf(LongestList + 1), false, nameof(TlsOptionsBase.RequestedTrustAnchorIds))
		];
		foreach ((List<TrustAnchorId> requested, bool fromValidator, string? option) in cases)
		{
			DtlsClientOptions options = ClientOptions(protocol);
			options.RequestedTrustAnchorIds = requested;
			options.RequestValidatorTrustAnchorIds = fromValidator;

			await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, options)).IsEqualTo(option is null ? null : (typeof(ArgumentException), option));
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task TrustAnchorsThatLeaveTheClientHelloNoRoom_FailTheConnectionBeforeItSendsAnything([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool fromValidator)
	{
		// The configured list fits trust_anchors, but not beside the other extensions, which only the connection tells; that of the validator does not even fit trust_anchors.
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateValidator = new TestValidators.Naming(FixtureTrust, static _ => IdsOf(LongestList + 1024));
		options.RequestedTrustAnchorIds = fromValidator ? null : IdsOf(LongestList);
		options.RequestValidatorTrustAnchorIds = fromValidator;
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		TlsException? failure = await Assert.That(peers.Start).Throws<TlsException>();

		// RFC 9846, Section 6.2: internal_error, of which the server hears nothing, as it knows of no connection.
		await Assert.That((failure?.Error, failure?.Alert)).IsEqualTo((TlsError.InternalError, null));
		await Assert.That(peers.Client.HasPendingOutput).IsFalse();
	}

	[Test]
	[MatrixDataSource]
	public async Task ValidatorThatFailsToNameTrustAnchors_FailsTheConnectionBeforeItSendsAnything([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool throws)
	{
		NotSupportedException thrown = new("No trust anchor IDs.");
		DtlsClientOptions options = ClientOptions(protocol);
		options.CertificateValidator = new TestValidators.Naming(FixtureTrust, _ => throws ? throw thrown : [null!]);
		options.RequestValidatorTrustAnchorIds = true;
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		Exception? failure = await Assert.That(peers.Start).Throws<Exception>();

		await Assert.That(failure?.GetType()).IsEqualTo(throws ? typeof(NotSupportedException) : typeof(InvalidOperationException));
		await Assert.That(ReferenceEquals(failure, thrown)).IsEqualTo(throws);
		await Assert.That(peers.Client.Core.Failure).IsSameReferenceAs(failure);
		await Assert.That(peers.Client.HasPendingOutput).IsFalse();
		await Assert.That(SentAlerts(peers.Client)).IsEmpty();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-C1")]
	[MatrixDataSource]
	public async Task TrustAnchorsThatDoNotDecode_AreRefusedWithDecodeError([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool resumption)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		if (resumption)
		{
			endpoints.Connect().Dispose();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<Extension> offered = [];
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => offered = Insert(extensions, IdWithoutBytes), protocol.IsStream);

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// Section 5.1: opaque TrustAnchorID<1..32>; a server that resumes needs no list, but checks it all the same, ahead of the PSK.
		// The failed engine then has no list to give, rather than one that does not decode.
		await Assert.That(offered[^1].Type is (ushort)ExtensionType.PreSharedKey).IsEqualTo(resumption);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
		await Assert.That(peers.Server.GetPeerAdvertisedTrustAnchorIds()).IsNull();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C2")]
	[MatrixDataSource]
	public async Task TrustAnchors_CountForNothingToAServerOf12([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool malformed)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.RequestedTrustAnchorIds = TrustAnchorIds("32473.1");
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls12;
		using ProtocolPeers peers = new(protocol, options, serverOptions);
		if (malformed)
		{
			peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Replace(extensions, IdWithoutBytes), protocol.IsStream);
		}

		peers.Handshake();

		// Section 12.1: the extension is for TLS 1.3 or later, so its contents mean nothing before.
		ClientHello received = ClientHello.Parse(peers.Server.Core.ClientHelloBody.Span, protocol.IsStream);
		await Assert.That(Hex(received.FindExtension(ExtensionType.TrustAnchors))).IsEqualTo(malformed ? Hex(IdWithoutBytes.Data) : "00050481FD5901");
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls12));
		await Assert.That(peers.Server.GetPeerAdvertisedTrustAnchorIds()).IsNull();
	}

	/// <summary>trust_anchors of a ClientHello with a list of one ID without a byte, which no ID is.</summary>
	private static Extension IdWithoutBytes => new(ExtensionType.TrustAnchors, [0, 1, 0]);

	/// <summary>Different IDs that take <paramref name="length" /> bytes of trust_anchors, each after a length byte.</summary>
	private static List<TrustAnchorId> IdsOf(int length)
	{
		List<TrustAnchorId> ids = [];
		for (int left = length; left > 0; left -= 33)
		{
			// At most 32 bytes (Section 4), each a component of its own.
			byte[] id = new byte[Math.Min(left, 33) - 1];
			(id[0], id[1]) = ((byte)(ids.Count / 128), (byte)(ids.Count % 128));
			ids.Add(TrustAnchorId.Decode(id));
		}

		return ids;
	}

	/// <summary>The IDs in dotted decimal, separated by spaces, so that no list differs from an empty one.</summary>
	private static string? Text(IReadOnlyList<TrustAnchorId>? ids)
	{
		return ids is null ? null : string.Join(' ', ids);
	}
}
