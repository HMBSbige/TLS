using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// The certificate that a client sends to a server that asks for trust anchors in trust_anchors of its CertificateRequest (draft-ietf-tls-trust-anchor-ids-08, Sections 5.3 to 5.5), in the handshake and after it, and whether the client says that it matches.
/// </summary>
/// <remarks>The client's certificates go by the names that <see cref="Context" /> knows, which their subjects bear.</remarks>
public class TrustAnchorClientCertificateTests : ProtocolTestBase
{
	/// <summary>The trust anchor IDs of the CAs of the certificates "x" and "y".</summary>
	private const string X = "32473.2", Y = "32473.10";

	/// <summary>The ID of the Merkle Tree CA (draft-ietf-plants-merkle-tree-certs-09) of the certificates "standalone" and "landmark", which the first of them has too.</summary>
	private const string Authority = "32473.1";

	/// <summary>The group of the CA and of the landmarks up to 9 of its log (Section 8.2.1), which a server asks for that knows later landmarks than that of the certificate.</summary>
	private const string Landmarks = $"{Authority}.2.1.9";

	private readonly TestMerkleTreeAuthority _authority = new(Authority);

	[After(Test)]
	public void DisposeAuthority()
	{
		_authority.Dispose();
	}

	/// <summary>What a client answers a request with.</summary>
	/// <param name="Local">The client's certificates, in its order.</param>
	/// <param name="Asks">The IDs that the server asks for; null for no trust_anchors.</param>
	/// <param name="Sent">The certificate that the client sends; null for none.</param>
	/// <param name="Matches">Whether the client says that it matches.</param>
	/// <param name="Issuer">The CA that the server lists in certificate_authorities, by its common name, or the Merkle Tree CA by its ID; null without it.</param>
	public sealed record Choice(string Local, string? Asks, string? Sent, bool Matches = false, string? Issuer = null);

	public static IEnumerable<Choice> Choices()
	{
		// A certificate whose trust anchor the server asks for goes ahead of the others.
		// Among several, the server's list, which is unordered (Section 5.1), decides nothing, so the client's order does, but one that has expired goes last.
		yield return new Choice("x", X, "x", Matches: true);
		yield return new Choice("plain x", X, "x", Matches: true);
		yield return new Choice("y x", $"{X} {Y}", "y", Matches: true);
		yield return new Choice("expired x", X, "x", Matches: true);

		// One whose trust anchor the server leaves out does not go, unless the list is empty.
		// One without an ID takes no part in this and serves as the fallback (Section 5.3).
		yield return new Choice("x", Y, null);
		yield return new Choice("x", "", "x");
		yield return new Choice("x", null, "x");
		yield return new Choice("x plain", Y, "plain");

		// Either extension lets a certificate go (Section 5.4), but only trust_anchors makes it one that matches (Section 5.5).
		yield return new Choice("x", X, "x", Matches: true, Issuer: "other");
		yield return new Choice("x", Y, "x", Issuer: "x root");
		yield return new Choice("plain", Y, "plain", Issuer: "plain");
		yield return new Choice("plain", Y, null, Issuer: "other");

		// draft-ietf-plants-merkle-tree-certs-09, Section 8.1: a standalone certificate also goes without a signal, but behind any other, even one that is not signed as the server lists.
		yield return new Choice("standalone plain", Authority, "standalone", Matches: true);
		yield return new Choice("standalone", null, "standalone");
		yield return new Choice("standalone plain", null, "plain");
		yield return new Choice("standalone unlisted", "", "unlisted");

		// Section 8.2 of that draft: a landmark-relative one goes only to a server that says that it knows the landmark, which the name of the CA does not.
		yield return new Choice("landmark", Landmarks, "landmark", Matches: true);
		yield return new Choice("landmark", Authority, null);
		yield return new Choice("landmark", null, null);
		yield return new Choice("landmark", null, null, Issuer: Authority);
	}

	[Test]
	[Covers("9846-4.3-3")]
	[Covers("9846-4.5.1-7")]
	[Covers("9846-4.5.1-8")]
	[Covers("9846-4.5.1.2-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3-4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-11.2.1-C1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-3")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-2")]
	[MatrixDataSource]
	public async Task Client_SendsTheCertificateThatSuitsTheRequestBest_AndSaysWhetherItMatches([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [MatrixMethod<TrustAnchorClientCertificateTests>(nameof(Choices))] Choice choice)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [.. choice.Local.Split(' ').Select(Context)];
		DtlsServerOptions serverOptions = RequestingServer();
		serverOptions.RequestedTrustAnchorIds = choice.Asks is { } asks ? TrustAnchorIds(asks) : null;
		serverOptions.ClientCertificateIssuers = choice.Issuer switch
		{
			null => null,
			Authority => [TrustAnchorId.Parse(Authority).EncodeName()],
			{ } name => [NameOf(name).RawData]
		};
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<Answer> answers = RecordAnswers(peers.Client);

		peers.Handshake();

		await Assert.That(answers).IsSequenceEqualTo([new Answer(choice.Sent, choice.Matches)]);
		// The server takes the certificate, also one that it did not ask for, as its validator alone decides on it (Section 11.2.1).
		await Assert.That(NameOf(peers.Server.GetRemoteCertificate())).IsEqualTo(choice.Sent);
		// The application of the client can see what the client went by.
		await Assert.That(Text(peers.Client.GetPeerAdvertisedTrustAnchorIds())).IsEqualTo(choice.Asks);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-1")]
	[Arguments(TestProtocol.Tls13, X, true)]
	[Arguments(TestProtocol.Tls13, Y, false)]
	[Arguments(TestProtocol.Dtls13, X, true)]
	[Arguments(TestProtocol.Dtls13, Y, false)]
	public async Task CertificateChosenAtCertificateRequested_GoesWhateverTheServerAsksFor_AndSaysWhetherItMatches(TestProtocol protocol, string asks, bool matches)
	{
		DtlsServerOptions serverOptions = RequestingServer();
		serverOptions.RequestedTrustAnchorIds = TrustAnchorIds(asks);
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions) { ClientCertificate = Context("x") };
		List<Answer> answers = RecordAnswers(peers.Client);

		peers.Handshake();

		// Section 5.5: "If, and only if, the authenticating party sends a certification path that matches", whoever chose it.
		await Assert.That(answers).IsSequenceEqualTo([new Answer("x", matches)]);
	}

	[Test]
	[Covers("9846-4.7.2-3")]
	[Covers("9846-4.7.2-4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RequestAfterTheHandshake_IsAnsweredByItsOwnTrustAnchors(TestProtocol protocol)
	{
		string trusted = Y;
		DtlsServerOptions serverOptions = RequestingServer();
		serverOptions.CertificateValidator = new TestValidators.Naming(TestValidators.AcceptAny, _ => TrustAnchorIds(trusted));
		serverOptions.RequestValidatorTrustAnchorIds = true;
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [Context("x")];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<Answer> answers = RecordAnswers(peers.Client);
		peers.Handshake();
		string? inTheHandshake = Text(peers.Client.GetPeerAdvertisedTrustAnchorIds());

		// The validator of the server learns of the client's CA in between.
		trusted = X;
		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		await Assert.That(answers).IsSequenceEqualTo([new Answer(null, false), new Answer("x", true)]);
		await Assert.That(NameOf(peers.Server.GetRemoteCertificate())).IsEqualTo("x");
		await Assert.That(inTheHandshake).IsEqualTo(Y);
		await Assert.That(Text(peers.Client.GetPeerAdvertisedTrustAnchorIds())).IsEqualTo(X);
	}

	[Test]
	[RunsDtls]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-1")]
	public async Task AnswerThatWaitedForTheOneBefore_GoesByTheTrustAnchorsOfItsOwnRequest()
	{
		DtlsServerOptions serverOptions = RequestingServer();
		serverOptions.RequestedTrustAnchorIds = TrustAnchorIds(X);
		DtlsClientOptions clientOptions = ClientOptions(TestProtocol.Dtls13);
		clientOptions.ClientCertificateContexts = [Context("x")];
		using ProtocolPeers peers = new(TestProtocol.Dtls13, clientOptions, serverOptions);
		peers.Handshake();
		List<Answer> answers = RecordAnswers(peers.Client);

		// Three requests at once, as RFC 9147, Section 5.8.4 allows, though this server awaits the answer to the first alone.
		peers.Server.RequestClientCertificate();
		foreach (string asks in (string[])[Y, X])
		{
			peers.Server.Core.SendPostHandshakeMessage(HandshakeType.CertificateRequest, new CertificateRequestMessage { Context = [1], SignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256], TrustAnchors = ExtensionCodec.WriteTrustAnchorIds(TrustAnchorIds(asks)) }.Encode13());
		}

		List<byte[]> first = peers.DeliverTo(peers.Client, peers.Drain(peers.Server));
		// The second answer goes once the server acknowledges the first, when the client has the third request too.
		peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, first));

		await Assert.That(answers).IsSequenceEqualTo([new Answer("x", true), new Answer(null, false)]);
		await Assert.That(Text(peers.Client.GetPeerAdvertisedTrustAnchorIds())).IsEqualTo(X);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task MatchInAnotherEntryThanTheFirst_IsRefusedByTheServer(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = RequestingServer();
		serverOptions.RequestedTrustAnchorIds = TrustAnchorIds(X);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [Context("x")];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		// The entry of the intermediate CA repeats what the client says in the first one.
		peers.Client.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.Certificate ? HandshakeEdits.EditEntries13(body, static (index, extensions) => index is 0 ? extensions : [new Extension(ExtensionType.TrustAnchors, [])]) : body;

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		// Section 5.1 names no alert, but there the extension answers nothing (RFC 9846, Section 4.3).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task RequestOf12_CannotAskForTrustAnchors(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = RequestingServer();
		serverOptions.RequestedTrustAnchorIds = TrustAnchorIds(Y);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ClientCertificateContexts = [Context("x")];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		peers.Handshake();

		// So the certificate goes that a request of 1.3 for another trust anchor leaves out.
		await Assert.That(peers.Client.GetPeerAdvertisedTrustAnchorIds()).IsNull();
		await Assert.That(NameOf(peers.Server.GetRemoteCertificate())).IsEqualTo("x");
	}

	/// <summary>A server that requests a certificate and takes any.</summary>
	private DtlsServerOptions RequestingServer()
	{
		DtlsServerOptions options = ServerOptions();
		options.ClientCertificateRequested = true;
		options.CertificateValidator = TestValidators.AcceptAny;
		return options;
	}

	/// <summary>A certificate of the client.</summary>
	/// <param name="name">
	/// "plain" for one without a trust anchor ID; "y" for one with <see cref="Y" />, "x" for one with <see cref="X" />, which an intermediate CA issued, and "expired" for another with <see cref="X" />.
	/// "unlisted" for one without an ID that a CA on P-384 signed with SHA-256, which no scheme of 1.3 names; "standalone" and "landmark" for those of <see cref="_authority" />.
	/// </param>
	private TlsCertificateContext Context(string name)
	{
		using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		CertificateRequest request = new(NameOf(name), key, HashAlgorithmName.SHA256);
		// id-kp-clientAuth.
		request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], critical: false));
		using X509Certificate2 selfSigned = TestCertificateFactory.CreateSelfSigned(request, key, name is "expired" ? TimeSpan.FromSeconds(-1) : TimeSpan.FromDays(1));
		TrustAnchorId? id = name switch
		{
			"x" or "expired" => TrustAnchorId.Parse(X),
			"y" => TrustAnchorId.Parse(Y),
			_ => null
		};
		switch (name)
		{
			case "x" or "unlisted":
				using (ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
				using (ECDsa caKey = ECDsa.Create(name is "x" ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384))
				{
					X500DistinguishedName ca = NameOf($"{name} CA");
					using X509Certificate2 intermediate = TestCertificateFactory.Create(ca.Name, new PublicKey(caKey), NameOf($"{name} root"), X509SignatureGenerator.CreateForECDsa(rootKey));
					using X509Certificate2 leaf = request.Create(ca, X509SignatureGenerator.CreateForECDsa(caKey), selfSigned.NotBefore, selfSigned.NotAfter, [1]);
					return TlsCertificateContext.Create(TestCredentials.Chain(leaf, [intermediate]), TestCredentials.Key(key), trustAnchorId: id);
				}
			case "standalone" or "landmark":
				(Certificate standalone, Certificate landmarkRelative, ulong landmark) = _authority.Issue(TestCredentials.Decode(selfSigned));
				return name is "standalone"
					? TlsCertificateContext.Create([standalone], TestCredentials.Key(key))
					: TlsCertificateContext.Create([landmarkRelative], TestCredentials.Key(key), trustAnchorId: _authority.Authority.GetLandmarkId(logNumber: 1, landmark));
			default:
				return TestCredentials.Context(selfSigned, trustAnchorId: id);
		}
	}

	private static X500DistinguishedName NameOf(string commonName)
	{
		return new X500DistinguishedName($"CN={commonName}");
	}

	/// <summary>The name that <see cref="Context" /> knows a certificate by; null for none.</summary>
	private static string? NameOf(Certificate? certificate)
	{
		return certificate is null ? null : new X500DistinguishedName(certificate.Subject.Span).Name["CN=".Length..];
	}

	/// <summary>What a 1.3 Certificate of the client holds: the certificate, null for an empty list, and whether an empty trust_anchors says that its chain matches.</summary>
	private readonly record struct Answer(string? Certificate, bool Matches);

	/// <summary>Records the answers of <paramref name="client" />, in none of which another entry than the first may have trust_anchors.</summary>
	private static List<Answer> RecordAnswers(TlsEngineBase client)
	{
		List<Answer> answers = [];
		client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.Certificate)
			{
				(_, List<byte[]> chain, LeafExtensions leaf) = CertificateMessage.Parse13(body, [new Extension(ExtensionType.TrustAnchors, [])]);
				answers.Add(new Answer(NameOf(chain is [var first, ..] ? Certificate.Decode(first) : null), leaf.MatchesTrustAnchors));
			}

			return body;
		};
		return answers;
	}

	private static string? Text(IReadOnlyList<TrustAnchorId>? ids)
	{
		return ids is null ? null : string.Join(' ', ids);
	}
}
