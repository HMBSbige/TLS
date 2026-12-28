using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// The chain that a 1.3 server sends to a client by its trust_anchors (draft-ietf-tls-trust-anchor-ids-08), whether the server says that the chain matches, and the trust anchors that it says it has chains of.
/// </summary>
/// <remarks>
/// <para>
/// The tests write a server as its chains in the order of its configuration, each a letter with its flags and the name of its leaf.
/// S is a standalone certificate of a Merkle Tree CA, and L42 one relative to its landmark 42 (draft-ietf-plants-merkle-tree-certs-09, Section 6.4).
/// N and A are ordinary chains without a trust anchor ID, and x, y and z ones with it; each letter has a CA of its own.
/// I is a leaf of an ordinary CA, whose own certificate is a standalone one of the Merkle Tree CA.
/// ! requires an acceptable issuer, ~ has a signature that the client does not list, ^ has a key that signs with no scheme of the client's, and - ends with a certificate that has expired.
/// (b c) names the leaf b and c, () leaves it without a name, and any other leaf is named a.
/// </para>
/// <para>
/// Trust anchors go by the letters of their chains: C is the Merkle Tree CA, C.1.1.42 its landmark 42, and C.2.1.42 the group of its landmarks up to that one (Section 8.2.1).
/// </para>
/// </remarks>
public class TrustAnchorSelectionTests : ProtocolTestBase
{
	/// <summary>What a server sends to a client; a list has ", " between its items.</summary>
	/// <param name="Chains">The server's chains.</param>
	/// <param name="Asks">The IDs of the client's trust_anchors; null without it.</param>
	/// <param name="Sent">The chain that the server sends; null when it refuses the client.</param>
	/// <param name="Marked">Whether trust_anchors in the Certificate says that the chain matches.</param>
	/// <param name="Available">The IDs of trust_anchors in the EncryptedExtensions; null without it.</param>
	/// <param name="ServerName">The name that the client asks for; null without server_name.</param>
	/// <param name="Issuers">The letters of the CAs that the client lists in certificate_authorities; empty without it.</param>
	/// <param name="AllowsOthers">Whether the server sets AllowUnrecognizedServerName.</param>
	/// <param name="Refusal">The alert that the server refuses the client with.</param>
	public sealed record Selection(string Chains, string? Asks, string? Sent, bool Marked = false, string? Available = null, string? ServerName = "a", string Issuers = "", bool AllowsOthers = false, TlsAlertDescription? Refusal = null);

	public static IEnumerable<Selection> Selections()
	{
		// A client that does not know trust_anchors gets no proof while an ordinary chain of the name that it asks for can go, even one signed with an algorithm that it does not list.
		// If it names the Merkle Tree CA alone, the proof goes ahead of such a chain, but not of one signed as it lists.
		// No name tells that it has a landmark.
		yield return new Selection("S, N", null, "N");
		yield return new Selection("S", null, "S");
		yield return new Selection("S, N~", null, "N~");
		yield return new Selection("N~(b), S", null, "S", AllowsOthers: true);
		yield return new Selection("S, N~", null, "S", Issuers: "C");
		yield return new Selection("S, N~", null, "N~", Issuers: "CN");
		yield return new Selection("S, N", null, "N", Issuers: "C");
		yield return new Selection("S!", null, null, Refusal: TlsAlertDescription.HandshakeFailure);
		yield return new Selection("L42", null, null, Refusal: TlsAlertDescription.HandshakeFailure);
		yield return new Selection("L42", null, null, Issuers: "C", Refusal: TlsAlertDescription.HandshakeFailure);
		yield return new Selection("x, N", null, "x");
		yield return new Selection("x!, N", null, "N");

		// The server's order decides among the chains that match, and an ID that none has leaves the choice as it is.
		yield return new Selection("S, N", "C", "S", Marked: true, "C");
		yield return new Selection("S, N", "C.2.1.45", "S", Marked: true, "C");
		yield return new Selection("S, N", "", "N", Available: "C");
		yield return new Selection("S, N", "D", "N", Available: "C");
		yield return new Selection("N, S", "C", "S", Marked: true, "C");
		yield return new Selection("S, N~", "", "N~", Available: "C");
		yield return new Selection("S, N~", "D", "N~", Available: "C");
		yield return new Selection("S!, N", "", "N", Available: "C");
		yield return new Selection("x, N", "y", "x", Available: "x");
		yield return new Selection("x!, N", "y", "N", Available: "x");
		yield return new Selection("x!, y!", "", null, Refusal: TlsAlertDescription.HandshakeFailure);
		yield return new Selection("y, z", "z", "z", Marked: true, "y, z");
		yield return new Selection("S, I, N", "", "N", Available: "C");
		yield return new Selection("A, x", "x", "x", Marked: true, "x", Issuers: "A");
		yield return new Selection("x", "z", "x", Available: "x", Issuers: "x");

		// A landmark matches by its own ID and by the groups of its log from it on, and the CA by every group of its landmarks.
		yield return new Selection("L42, S, N", "C.2.1.45", "L42", Marked: true, "C.1.1.42, C");
		yield return new Selection("L42, S, N", "C.2.1.41", "S", Marked: true, "C.1.1.42, C");
		yield return new Selection("L42, S, N", "C.2.2.50", "S", Marked: true, "C.1.1.42, C");
		yield return new Selection("L42, S, N", "C.1.1.42", "L42", Marked: true, "C.1.1.42, C");
		yield return new Selection("L42, S, N", "C.1.1.43", "N", Available: "C.1.1.42, C");
		yield return new Selection("S, L42, N", "C.2.1.45", "S", Marked: true, "C, C.1.1.42");
		yield return new Selection("L50, L42, S", "C.2.1.45", "L42", Marked: true, "C.1.1.50, C.1.1.42, C");
		yield return new Selection("L42", "", null, Refusal: TlsAlertDescription.HandshakeFailure);

		// A chain with a signature that the client does not list goes only when no other can, whatever the client asks for.
		yield return new Selection("x~, N", "x", "N");
		yield return new Selection("x~", "x", "x~", Marked: true, "x");
		yield return new Selection("x~, y~", "y", "y~", Marked: true, "x, y");
		yield return new Selection("x~!, y!", "x, y", "y!", Marked: true, "y, x");
		yield return new Selection("I~", "C", "I~", Marked: true, "C");
		yield return new Selection("I~, N", "C", "N");

		// A chain whose key the client does not take never goes, so its trust anchor is not on the list either.
		yield return new Selection("x^, y", "x", "y", Available: "y");

		// Of the chains that match, those that have expired go last.
		yield return new Selection("L42-, S, N", "C.2.1.45", "S", Marked: true, "C, C.1.1.42");
		yield return new Selection("I-, S, N", "C", "S", Marked: true, "C");
		yield return new Selection("S-", "C", "S-", Marked: true, "C");
		yield return new Selection("x-, N", "x", "x-", Marked: true, "x");
		yield return new Selection("x-, y~", "x, y", "x-", Marked: true, "x");

		// Only the certificates of the name that the client asks for count.
		// Without a name that the server knows, they are its default certificate, those that share a name with it, and those without a name.
		// The default certificate is the first that requires no acceptable issuer, or the first if they all do, an ordinary one ahead of those of the Merkle Tree CA.
		yield return new Selection("N(a), S(b)", "C", "N(a)", AllowsOthers: true);
		yield return new Selection("N(a), S(b)", "C", "N(a)", ServerName: "c", AllowsOthers: true);
		yield return new Selection("N(a)", null, null, ServerName: "c", Refusal: TlsAlertDescription.UnrecognizedName);
		yield return new Selection("A(b), N(a)", null, "A(b)", Issuers: "A", AllowsOthers: true);
		yield return new Selection("x(a), y(b)", "", "x(a)", Available: "x", ServerName: "c", AllowsOthers: true);
		yield return new Selection("x!(a), y(b)", "x", "x!(a)", Marked: true, "x", AllowsOthers: true);
		yield return new Selection("L42(a), N(a), L50(b), N(b)", "", "N(a)", Available: "C.1.1.42", ServerName: null);
		yield return new Selection("L42(a), N(a), L50(b), N(b)", "C.1.1.50", "N(a)", Available: "C.1.1.42", ServerName: null);
		yield return new Selection("L42(a), N(a), L50(b), N(b)", "C.1.1.50", "L50(b)", Marked: true, "C.1.1.50", ServerName: "b");
		yield return new Selection("x!(a), N(b)", "x", "N(b)", ServerName: null);
		yield return new Selection("S(a), N(b), N(a)", "C", "N(b)", ServerName: null);
		yield return new Selection("x!(a), S(b)", "x", "S(b)", Available: "C", ServerName: null);
		yield return new Selection("x!(a), y!(b)", "x, y", "x!(a)", Marked: true, "x", ServerName: null);
		yield return new Selection("N(a b), x(B), y(c)", "x, y", "x(B)", Marked: true, "x", ServerName: null);
		yield return new Selection("N(a), x()", "x", "x()", Marked: true, "x", ServerName: null);

		// What goes for another reason says that it matches too.
		yield return new Selection("x~(a), y(b)", "y", "y(b)", Marked: true, ServerName: "c", AllowsOthers: true);
	}

	[Test]
	[Covers("9846-4.5.1.2-9")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-C2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3-4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.3-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4-3")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4.1-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.4.1-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.2-C1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-6.4-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.1-3")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-1")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-2")]
	[Covers("draft-ietf-plants-merkle-tree-certs-09-8.2-3")]
	[MatrixDataSource]
	public async Task Server_SendsTheChainThatSuitsTheClientBest_AndSaysWhichItHas([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [MatrixMethod<TrustAnchorSelectionTests>(nameof(Selections))] Selection selection)
	{
		using ChainFactory factory = new();
		using TestServer server = new(protocol, factory, selection.Chains, selection.AllowsOthers);

		Answer answer = server.Answer(selection.ServerName, selection.Asks is { } asks ? ParseIds(asks) : null, selection.Issuers);

		await Assert.That(answer).IsEqualTo(new Answer(selection.Sent, selection.Marked, selection.Available, selection.Refusal));
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-C2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-C1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AvailableTrustAnchors_AreThoseThatAClientGetsAChainOfByAskingForThemAlone_InTheServersOrder(TestProtocol protocol)
	{
		// A client that retries with one of the listed IDs must get a chain of it, or its retry is in vain (Section 5.6).
		using ChainFactory factory = new();
		Random random = new(1);
		List<string> violations = [];
		for (int round = 0; round < 150; ++round)
		{
			string chains = string.Join(", ", Enumerable.Range(0, random.Next(1, 8)).Select(_ => RandomChain(random)).Distinct());
			(string? serverName, string issuers, bool allowsOthers) = (Pick(random, null, "a", "b", "c"), Pick(random, "", "", "C", "N", "x"), random.Next(2) is 0);
			using TestServer server = new(protocol, factory, chains, allowsOthers);
			Answer fallback = Ask();
			(TrustAnchorId Id, Answer Answer)[] alone = [.. server.TrustAnchorIds.Select(id => (id, Ask(id)))];
			// A server that refuses a client tells it nothing, so the list is that of any client that it serves.
			string? list = alone.Select(static asked => asked.Answer).Prepend(fallback).FirstOrDefault(static answer => answer.Refusal is null)?.Available;
			List<TrustAnchorId> available = ParseIds(list ?? "");
			foreach ((TrustAnchorId id, Answer answer) in alone)
			{
				// An ID that the list leaves out changes nothing.
				Check(available.Contains(id) ? answer.Marked && server.TrustAnchorOf(answer) == id : answer.Sent == fallback.Sent, answer, id);
			}

			for (int skipped = 0; skipped < available.Count; ++skipped)
			{
				TrustAnchorId[] rest = [.. available.Skip(skipped)];
				Answer answer = Ask(rest);
				Check(answer.Marked && server.TrustAnchorOf(answer) == rest[0], answer, rest);
			}

			// Whatever the client asks for, a landmark group included, what it gets for it is on the list.
			TrustAnchorId[] asked = random.GetItems([.. server.TrustAnchorIds, .. ParseIds("C.2.1.41, C.2.1.45, C.2.1.55, D")], 2);
			Answer chosen = Ask(asked);
			Check(chosen.Sent == fallback.Sent || (chosen.Marked && server.TrustAnchorOf(chosen) is { } sent && available.Contains(sent)), chosen, asked);

			Answer Ask(params TrustAnchorId[] ids)
			{
				return server.Answer(serverName, [.. ids], issuers);
			}

			void Check(bool holds, Answer answer, params TrustAnchorId[] asked)
			{
				if (!holds || (answer.Refusal is null && answer.Available != list))
				{
					violations.Add($"{chains}; server name {serverName ?? "none"}, issuers {issuers}, allows others {allowsOthers}; asked for {string.Join(", ", asked.Select(FormatId))}: {answer}; for none: {fallback}");
				}
			}
		}

		await Assert.That(violations).IsEmpty();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ChainThatExpires_GivesWayToTheNextByTheClockOfTheEngine(TestProtocol protocol)
	{
		using ChainFactory factory = new();
		using TestServer server = new(protocol, factory, "x-, y");
		DateTimeOffset expiration = factory["x-"].TargetCertificate.NotAfter;

		await Assert.That(server.Answer("a", ParseIds("x, y"), time: new ClockAt(expiration))).IsEqualTo(new Answer("x-", true, "x, y", null));
		await Assert.That(server.Answer("a", ParseIds("x, y"), time: new ClockAt(expiration.AddSeconds(1)))).IsEqualTo(new Answer("y", true, "y, x", null));
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-10.2-C1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientWithoutAServerName_FindsNoCertificateOfAnotherService(TestProtocol protocol)
	{
		// The first certificate names a, those of b and c are of other services, and no name can ask for the last.
		using ChainFactory factory = new();
		using TestServer server = new(protocol, factory, "N(a), S(a), x(a), y(b), L50(b), N(b), z!(c), L42()");
		Answer first = server.Answer(null, []);
		List<string?> found = [first.Sent];
		found.AddRange(ParseIds(first.Available ?? "").Select(id => server.Answer(null, [id]).Sent));
		// Nor does guessing find more: the IDs of every chain, and a group of every landmark.
		found.AddRange(server.TrustAnchorIds.Concat(ParseIds("C.2.1.99")).Select(id => server.Answer(null, [id]).Sent));

		await Assert.That(first.Available).IsEqualTo("C, x, C.1.1.42");
		await Assert.That(found.OfType<string>().Distinct().Order(StringComparer.Ordinal)).IsSequenceEqualTo(["L42()", "N(a)", "S(a)", "x(a)"]);
		// They are there for a client that names them.
		await Assert.That(server.Answer("b", []).Available).IsEqualTo("y, C.1.1.50");
		await Assert.That(server.Answer("c", ParseIds("z"))).IsEqualTo(new Answer("z!(c)", true, "z", null));
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-2")]
	[Arguments(TestProtocol.Tls13, 1985, null)]
	[Arguments(TestProtocol.Tls13, 1986, TlsAlertDescription.InternalError)]
	[Arguments(TestProtocol.Dtls13, 1985, null)]
	[Arguments(TestProtocol.Dtls13, 1986, TlsAlertDescription.InternalError)]
	public async Task ServerWithMoreTrustAnchorsThanTheListHolds_FailsTheHandshake_RatherThanLeaveSomeOut(TestProtocol protocol, int trustAnchors, TlsAlertDescription? refusal)
	{
		using ChainFactory factory = new();
		using ProtocolPeers peers = PeersWithLongList(protocol, factory, LongestIds(trustAnchors));

		await Assert.That(ConformanceHandshake.Refusal(peers, peers.Server)).IsEqualTo(refusal);
	}

	[Test]
	[Covers("9849-7.1-8")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerThatRejectsEch_NamesEveryTrustAnchor_BesideTheRetryConfigsThatStillFit(TestProtocol protocol)
	{
		// The client sends a GREASE ECH, which a server takes for one that it cannot decrypt (RFC 9849, Section 7.1), and the list leaves room for two of the three retry configs.
		using ChainFactory factory = new();
		TrustAnchorId[] ids = LongestIds(1980);
		TlsEncryptedClientHelloKey[] keys = [.. ((byte[])[1, 2, 3]).Select(static id => TlsEncryptedClientHelloKey.Generate("public.example", id))];
		using TlsEncryptedClientHelloKeyRing ring = new(keys);
		using ProtocolPeers peers = PeersWithLongList(protocol, factory, ids, ring);
		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);

		peers.Handshake();

		await Assert.That(ExtensionCodec.ParseTrustAnchorIds(Extension.Find(answered, ExtensionType.TrustAnchors) ?? [], allowEmpty: false)).IsSequenceEqualTo(ids);
		await Assert.That(Extension.Find(answered, ExtensionType.EncryptedClientHello) ?? []).IsSequenceEqualTo(TlsEncryptedClientHelloKey.CreateConfigList(keys[..2]));
	}

	/// <summary>Different IDs of the greatest length, each of which takes 33 of the 65535 bytes of the list: its length, 3 bytes for the arc 32473, and one for each of 29 others.</summary>
	private static TrustAnchorId[] LongestIds(int count)
	{
		string prefix = $"32473{string.Concat(Enumerable.Repeat(".1", 27))}";
		return [.. Enumerable.Range(0, count).Select(i => TrustAnchorId.Parse($"{prefix}.{i / 100}.{i % 100}"))];
	}

	/// <summary>A client that asks for no trust anchor, and a server with a chain for each of <paramref name="ids" />, in their order.</summary>
	private ProtocolPeers PeersWithLongList(TestProtocol protocol, ChainFactory factory, TrustAnchorId[] ids, TlsEncryptedClientHelloKeyRing? ring = null)
	{
		DtlsServerOptions serverOptions = new()
		{
			ServerCertificateContexts = [.. ids.Select(id => factory.CreateChain("localhost", id))],
			EncryptedClientHelloKeys = ring
		};
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = TestValidators.AcceptAny;
		clientOptions.RequestedTrustAnchorIds = [];
		// Datagrams of the largest size, so that the flight goes at once rather than on the client's ACKs.
		return new ProtocolPeers(protocol, clientOptions, serverOptions, protocol.IsStream ? null : new DtlsEngineOptions { DatagramMtu = EngineCore.MaxDatagramMtu });
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.6-2")]
	[MatrixDataSource]
	public async Task ServerOfAPskHandshake_SaysWhichChainsItHasToo([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix("ticket", "external", "external without signature_algorithms")] string psk)
	{
		using ChainFactory factory = new();
		DtlsClientOptions clientOptions = psk is "ticket" ? ClientOptions(protocol) : ClientOptionsWithPsk(protocol, pskKeOnly: false);
		clientOptions.CertificateValidator = TestValidators.AcceptAny;
		clientOptions.RequestedTrustAnchorIds = ParseIds("C");
		// With the DTLS cookie off, this keeps out a HelloRetryRequest, for which RebindExternalPsk makes no binder.
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.ServerCertificateContexts = [factory["S(localhost)"], factory["N(localhost)"]];
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, WithCookie(protocol, serverOptions, cookieRequired: false));
		if (psk is "ticket")
		{
			using ProtocolPeers first = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration);
			first.Handshake();
			await Assert.That(first.Client.Core.MatchesTrustAnchors).IsTrue();
		}

		using ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration);
		if (psk is "external without signature_algorithms")
		{
			// A client that takes no certificate may leave them out (RFC 9846, Section 4.3.3), and then no chain can go to it.
			peers.Client.Core.OutgoingMessageFilter = (type, body) =>
			{
				if (type is not HandshakeType.ClientHello)
				{
					return body;
				}

				ClientHello hello = ClientHello.Parse(body, protocol.IsStream);
				(List<PskIdentity> identities, _, _) = ExtensionCodec.ParseClientPreSharedKey(hello.Extensions[^1].Data);
				List<Extension> extensions = HandshakeEdits.Without(HandshakeEdits.Without(hello.Extensions, ExtensionType.SignatureAlgorithms), ExtensionType.SignatureAlgorithmsCert);
				return HandshakeEdits.RebindExternalPsk(HandshakeEdits.With(hello, extensions: extensions).Encode(), identities, PskKey, protocol.IsStream);
			};
		}

		List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);
		peers.Handshake();

		await Assert.That((peers.Client.IsResumed, peers.Server.PskIdentity is not null)).IsEqualTo((psk is "ticket", psk is not "ticket"));
		await Assert.That(AvailableIn(answered)).IsEqualTo(psk is "external without signature_algorithms" ? null : "C");
		await Assert.That(peers.Client.Core.MatchesTrustAnchors).IsFalse();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-5")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.5-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerThatAnswersWithARawPublicKey_SaysNothingOfTrustAnchors(TestProtocol protocol)
	{
		using ChainFactory factory = new();
		using ISignatureKey key = factory.CreateKey();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.AcceptedCertificateTypes = [TlsCertificateType.X509, TlsCertificateType.RawPublicKey];
		clientOptions.RawPublicKeyValidationCallback = static (_, _) => true;
		clientOptions.RequestedTrustAnchorIds = ParseIds("C");
		DtlsServerOptions serverOptions = new()
		{
			ServerCertificateContexts = [factory["S(localhost)"]],
			ServerRawPublicKeys = [key],
			LocalCertificateTypes = [TlsCertificateType.RawPublicKey, TlsCertificateType.X509]
		};
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);
		foreach (bool resumed in (bool[])[false, true])
		{
			using ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration);
			List<Extension> answered = ConformanceHandshake.CaptureServerExtensions(peers.Server);
			peers.Handshake();

			await Assert.That((peers.Client.IsResumed, peers.Client.GetRemoteRawPublicKey() is not null)).IsEqualTo((resumed, true));
			await Assert.That((AvailableIn(answered), peers.Client.Core.MatchesTrustAnchors)).IsEqualTo((null, false));
		}
	}

	[Test]
	[Covers("5246-7.4.2-13")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C2")]
	[Arguments(TestProtocol.Tls12, "S, N", "N", null)]
	[Arguments(TestProtocol.Tls12, "S", null, TlsAlertDescription.HandshakeFailure)]
	[Arguments(TestProtocol.Dtls12, "S, N", "N", null)]
	[Arguments(TestProtocol.Dtls12, "S", null, TlsAlertDescription.HandshakeFailure)]
	public async Task Server12_SendsNoMerkleTreeCertificate_NotEvenToAClientThatAsksForOne(TestProtocol protocol, string chains, string? sent, TlsAlertDescription? refusal)
	{
		using ChainFactory factory = new();
		using TestServer server = new(protocol, factory, chains);

		// The client offers 1.3 as well, in which alone trust_anchors says that it takes a proof; no pair of 1.2 names one (RFC 5246, Section 7.4.2).
		await Assert.That(server.Answer("a", ParseIds("C"))).IsEqualTo(new Answer(sent, false, null, refusal));
	}

	private static string RandomChain(Random random)
	{
		return $"{Pick(random, "S", "L42", "L50", "N", "A", "I", "x", "y", "z")}{string.Concat("!~^-".Where(_ => random.Next(4) is 0))}({Pick(random, "a", "a", "b", "")})";
	}

	private static T Pick<T>(Random random, params ReadOnlySpan<T> items)
	{
		return items[random.Next(items.Length)];
	}

	private static List<TrustAnchorId> ParseIds(string ids)
	{
		return [.. ids.Split(", ", StringSplitOptions.RemoveEmptyEntries).Select(ParseId)];
	}

	private static TrustAnchorId ParseId(string id)
	{
		// The enterprise number of examples (RFC 5612), then the letter.
		return TrustAnchorId.Parse($"32473.{(int)id[0]}{id[1..]}");
	}

	private static string FormatId(TrustAnchorId id)
	{
		string[] components = id.ToString().Split('.');
		return string.Join('.', [((char)int.Parse(components[1])).ToString(), .. components[2..]]);
	}

	/// <summary>The IDs of the available trust anchors among the extensions that a server answered with; null without the list.</summary>
	private static string? AvailableIn(List<Extension> answered)
	{
		return Extension.Find(answered, ExtensionType.TrustAnchors) is { } list ? string.Join(", ", ExtensionCodec.ParseTrustAnchorIds(list, allowEmpty: true).Select(FormatId)) : null;
	}

	private sealed class ClockAt(DateTimeOffset now) : TimeProvider
	{
		public override DateTimeOffset GetUtcNow()
		{
			return now;
		}
	}

	/// <summary>What a server sends: the chain, whether it says that it matches, and the IDs of its available trust anchors; or its alert.</summary>
	private sealed record Answer(string? Sent, bool Marked, string? Available, TlsAlertDescription? Refusal);

	/// <summary>A server with the chains that <paramref name="chains" /> lists, which answers one client after the other.</summary>
	private sealed class TestServer(TestProtocol protocol, ChainFactory factory, string chains, bool allowsOthers = false) : IDisposable
	{
		private readonly string[] _chains = chains.Split(", ");

		private readonly TlsConfigurationBase _configuration = ProtocolPeers.CreateServerConfiguration(protocol, WithCookie(protocol, new DtlsServerOptions
		{
			EnabledProtocols = protocol.Versions,
			ServerCertificateContexts = [.. chains.Split(", ").Select(chain => factory[chain])],
			AllowUnrecognizedServerName = allowsOthers,
			AllowResumption = false
		}, cookieRequired: false));

		public IEnumerable<TrustAnchorId> TrustAnchorIds => _chains.Select(chain => factory[chain].TrustAnchorId).OfType<TrustAnchorId>().Distinct();

		public TrustAnchorId? TrustAnchorOf(Answer answer)
		{
			return answer.Sent is { } sent ? factory[sent].TrustAnchorId : null;
		}

		/// <summary>The answer to a client that offers 1.2 and 1.3, and lists ECDSA on P-256 with SHA-256 alone, for the handshake and for certificates.</summary>
		public Answer Answer(string? serverName, List<TrustAnchorId>? trustAnchorIds, string issuers = "", TimeProvider? time = null)
		{
			using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, new DtlsClientOptions { TargetHost = serverName, AcceptedSignatureAlgorithms = [TlsSignatureScheme.EcdsaSecp256r1Sha256], CertificateValidator = TestValidators.AcceptAny, RequestedTrustAnchorIds = trustAnchorIds });
			using ProtocolPeers peers = new(protocol, client, _configuration, new DtlsEngineOptions { TimeProvider = time ?? TimeProvider.System });
			peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions =>
			{
				List<Extension> edited = HandshakeEdits.Replace(extensions, new Extension(ExtensionType.SignatureAlgorithmsCert, ExtensionCodec.WriteUInt16List([(ushort)TlsSignatureScheme.EcdsaSecp256r1Sha256])));
				return issuers is "" ? edited : [.. edited, new Extension(ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities([.. issuers.Select(ChainFactory.NameOf)]))];
			}, protocol.IsStream);

			List<Extension> extensions = ConformanceHandshake.CaptureServerExtensions(peers.Server);
			TlsAlertDescription? refusal = ConformanceHandshake.Refusal(peers, peers.Server);
			string? received = peers.Client.GetRemoteCertificate()?.Thumbprint;
			string? sent = received is null ? null : _chains.Single(chain => factory[chain].TargetCertificate.Thumbprint == received);
			return new Answer(sent, peers.Client.Core.MatchesTrustAnchors, AvailableIn(extensions), refusal);
		}

		public void Dispose()
		{
			_configuration.Dispose();
		}
	}

	/// <summary>The chains that the tests write, each made once, all with one of two keys, the first of which signs for every ordinary CA too.</summary>
	private sealed class ChainFactory : IDisposable
	{
		private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		private readonly ECDsa _otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
		private readonly ISignatureKey _signingKey;
		private readonly ISignatureKey _otherSigningKey;
		private readonly TestMerkleTreeAuthority _merkleTreeAuthority = new(ParseId("C").ToString());
		private readonly Dictionary<string, TlsCertificateContext> _chains = [];

		public ChainFactory()
		{
			_signingKey = CreateKey();
			_otherSigningKey = TestCredentials.Key(_otherKey);
		}

		public TlsCertificateContext this[string chain] => _chains.TryGetValue(chain, out TlsCertificateContext? made) ? made : _chains[chain] = Create(chain);

		/// <summary>The DER name of the CA of a letter.</summary>
		public static ReadOnlyMemory<byte> NameOf(char letter)
		{
			return letter is 'C' ? ParseId("C").EncodeName() : new X500DistinguishedName($"CN={letter}").RawData;
		}

		public ISignatureKey CreateKey()
		{
			return TestCredentials.Key(_key);
		}

		/// <summary>The chain N with the given name of its leaf, and with a trust anchor ID.</summary>
		public TlsCertificateContext CreateChain(string name, TrustAnchorId id)
		{
			return TlsCertificateContext.Create([this[$"N({name})"].TargetCertificate], _signingKey, trustAnchorId: id);
		}

		public void Dispose()
		{
			_signingKey.Dispose();
			_otherSigningKey.Dispose();
			_merkleTreeAuthority.Dispose();
			_key.Dispose();
			_otherKey.Dispose();
		}

		private TlsCertificateContext Create(string chain)
		{
			char kind = chain[0];
			bool restricted = chain.Contains('!');
			string name = chain.Split('(', ')') is [_, var given, _] ? given : "a";
			(ECDsa key, ISignatureKey signingKey) = chain.Contains('^') ? (_otherKey, _otherSigningKey) : (_key, _signingKey);
			TimeSpan validity = TimeSpan.FromDays(chain.Contains('-') ? -1 : 1);
			Certificate leaf = CreateLeaf(kind, name, key, chain.Contains('~') ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256, kind is 'I' ? TimeSpan.FromDays(1) : validity);
			(Certificate[] certificates, TrustAnchorId? id) = kind switch
			{
				'N' or 'A' => ([leaf], null),
				// The library takes the ID from the certificate, unless not every client may get the chain.
				'S' => ([_merkleTreeAuthority.Issue(leaf).Standalone], restricted ? ParseId("C") : null),
				'I' => ([leaf, _merkleTreeAuthority.Issue(CreateAuthority(kind, validity)).Standalone], restricted ? ParseId("C") : null),
				'L' => ([_merkleTreeAuthority.Issue(leaf).LandmarkRelative], ParseId($"C.1.1.{chain[1..3]}")),
				_ => ((Certificate[])[leaf], ParseId(chain[..1]))
			};
			return TlsCertificateContext.Create(certificates, signingKey, restricted, id);
		}

		private Certificate CreateLeaf(char issuer, string name, ECDsa key, HashAlgorithmName hash, TimeSpan validity)
		{
			CertificateRequest request = new("CN=Leaf", key, hash);
			request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
			if (name is not "")
			{
				SubjectAlternativeNameBuilder names = new();
				foreach (string dnsName in name.Split(' '))
				{
					names.AddDnsName(dnsName);
				}

				request.CertificateExtensions.Add(names.Build());
			}

			return Issue(request, issuer, validity);
		}

		private Certificate CreateAuthority(char letter, TimeSpan validity)
		{
			CertificateRequest request = new($"CN={letter}", _key, HashAlgorithmName.SHA256);
			request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
			return Issue(request, 'C', validity);
		}

		/// <summary>The certificate that the CA of <paramref name="issuer" /> signs with ECDSA on P-256, for which the client lists SHA-256 alone.</summary>
		private Certificate Issue(CertificateRequest request, char issuer, TimeSpan validity)
		{
			DateTimeOffset now = DateTimeOffset.UtcNow;
			using X509Certificate2 certificate = request.Create(new X500DistinguishedName(NameOf(issuer).Span), X509SignatureGenerator.CreateForECDsa(_key), now.AddDays(-2), now + validity, RandomNumberGenerator.GetBytes(8));
			return TestCredentials.Decode(certificate);
		}
	}
}
