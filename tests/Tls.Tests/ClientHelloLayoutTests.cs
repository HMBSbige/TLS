using Tls.Protocol;
using Tls.Tests.Conformance;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>
/// The order of a client's ClientHello extensions that TlsClientHelloLayout sets or draws, over TLS and DTLS: where the listed extensions and the others go, and that every ClientHello of a handshake keeps the order, with pre_shared_key last and the GREASE extensions first and last (RFC 9846, Sections 4.2.2 and 4.3; RFC 8701, Section 3.1; RFC 6347, Section 4.2.1).
/// </summary>
public class ClientHelloLayoutTests : ProtocolTestBase
{
	/// <summary>How many handshakes a test of permuted ClientHellos runs, enough that a fixed order would show.</summary>
	private const int Handshakes = 64;

	/// <summary>
	/// An order that puts first what the library puts late, with connection_id, an extension of DTLS alone, which a TLS ClientHello never carries.
	/// </summary>
	private static readonly List<TlsClientHelloExtension> Listed =
	[
		TlsClientHelloExtension.RenegotiationInfo,
		TlsClientHelloExtension.ConnectionId,
		TlsClientHelloExtension.ServerName,
		TlsClientHelloExtension.Cookie,
		TlsClientHelloExtension.KeyShare,
		TlsClientHelloExtension.SupportedVersions,
		TlsClientHelloExtension.TrustAnchors
	];

	[Test]
	[Covers("8701-5-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ExtensionOrder_PutsTheListedExtensionsFirst_AndTheOthersAfterInTheLibrarysOrder(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		options.RequestedTrustAnchorIds = [];
		options.ClientHelloLayout = new TlsClientHelloLayout { ExtensionOrder = Listed };
		DtlsClientOptions reference = ClientOptions(protocol);
		reference.UseGrease = true;
		reference.RequestedTrustAnchorIds = [];
		reference.ClientHelloLayout = new TlsClientHelloLayout();
		List<ushort> types = ClientHelloFingerprint.ExtensionTypes(ConformanceHandshake.FirstClientHello(protocol, options));
		List<ushort> library = ClientHelloFingerprint.ExtensionTypes(ConformanceHandshake.FirstClientHello(protocol, reference));
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		// The listed extensions that the ClientHello carries come first in the order of the list, the others follow as the library orders them, and the GREASE extensions keep the first and last places (RFC 8701, Section 3.1).
		// Only the order changes.
		List<ushort> listed = [.. Listed.Select(static extension => (ushort)extension).Where(library.Contains)];
		IEnumerable<ushort> others = library.Skip(1).SkipLast(1).Where(type => !listed.Contains(type));
		await Assert.That(Grease.IsReserved(types[0]) && Grease.IsReserved(types[^1])).IsTrue();
		await Assert.That(types.Skip(1).SkipLast(1)).IsSequenceEqualTo(listed.Concat(others));
		await Assert.That(types.Where(static type => !Grease.IsReserved(type)).Order()).IsSequenceEqualTo(library.Where(static type => !Grease.IsReserved(type)).Order());
		await Assert.That(listed.Contains((ushort)TlsClientHelloExtension.ConnectionId)).IsEqualTo(!protocol.IsStream);
		await Assert.That(listed).Contains((ushort)TlsClientHelloExtension.TrustAnchors);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("9846-4.2.2-2")]
	[MatrixDataSource]
	public async Task SecondClientHello_KeepsTheOrder_AndChangesOnlyWhatAHelloRetryRequestAllows([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool permuted)
	{
		// The server takes secp256r1 alone, so it asks for its key share, and for a cookie too, which the order puts where it lists it.
		DtlsServerOptions server = ServerOptions();
		server.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		options.ClientHelloLayout = permuted ? TlsClientHelloLayout.CreatePermuted() : new TlsClientHelloLayout { ExtensionOrder = Listed };
		for (int i = 0; i < 8; ++i)
		{
			using ProtocolPeers peers = new(protocol, options, server);
			List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);
			peers.Handshake();
			List<ClientHello> hellos = ClientHellos(protocol, sent);

			// RFC 9846, Section 4.2.2: "the client MUST send the same ClientHello without modification, except as follows": a key share of the group asked for, a cookie, and the binders of pre_shared_key.
			// The order of the rest is that of the first, and the cookie is where the layout puts it: first of what the listed order ranks after it, and at a place of its own when permuted.
			await Assert.That(hellos).Count().IsEqualTo(2);
			(ClientHello first, ClientHello second) = (hellos[0], hellos[1]);
			await Assert.That(second.Random).IsSequenceEqualTo(first.Random);
			await Assert.That(second.CipherSuites).IsSequenceEqualTo(first.CipherSuites);
			IEnumerable<Extension> repeated = second.Extensions.Where(static extension => extension.Type is not (ushort)ExtensionType.Cookie);
			await Assert.That(repeated.Select(static extension => extension.Type)).IsSequenceEqualTo(first.Extensions.Select(static extension => extension.Type));
			foreach ((Extension original, Extension retry) in first.Extensions.Zip(repeated))
			{
				if (original.Type is not (ushort)ExtensionType.KeyShare)
				{
					await Assert.That(retry.Data).IsSequenceEqualTo(original.Data);
				}
			}

			if (!permuted && !protocol.IsStream)
			{
				await Assert.That(ClientHelloFingerprint.Order(second)).StartsWith("GREASE,RenegotiationInfo,ConnectionId,ServerName,Cookie,KeyShare,SupportedVersions,");
			}
		}
	}

	[Test]
	[Covers("6347-4.2.1-6")]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloAfterAHelloVerifyRequest_RepeatsTheFirstButForTheCookie(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		options.ClientHelloLayout = TlsClientHelloLayout.CreatePermuted();
		using ProtocolPeers peers = new(protocol, options, WithCookie(protocol, ServerOptions(), cookieRequired: true));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		List<ClientHello> hellos = ClientHellos(protocol, sent);
		await Assert.That(hellos).Count().IsEqualTo(2);
		// RFC 6347, Section 4.2.1: "the client MUST use the same parameter values (version, random, session_id, cipher_suites, compression_method) as it did in the original ClientHello", and the library repeats the extensions byte for byte, in the order drawn for the first.
		ClientHello second = hellos[1];
		await Assert.That(second.Cookie.Length).IsGreaterThan(0);
		second.Cookie = [];
		await Assert.That(second.Encode()).IsSequenceEqualTo(hellos[0].Encode());
	}

	[Test]
	[Covers("9846-4.3-9")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls)]
	public async Task PermutedClientHelloThatResumes_PutsPreSharedKeyLast(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		options.ClientHelloLayout = TlsClientHelloLayout.CreatePermuted();
		using ProtocolEndpoints endpoints = new(protocol, options, ServerOptions());
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			first.Handshake();
		}

		for (int i = 0; i < 8; ++i)
		{
			using ProtocolPeers peers = endpoints.CreatePeers();
			List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);
			peers.Handshake();
			ClientHello hello = FirstClientHello(protocol, sent);

			// RFC 9846, Section 4.3: pre_shared_key "MUST be the last extension in the ClientHello", after the second GREASE extension, whatever the order drawn; a (D)TLS 1.2 ticket goes in session_ticket, which takes part.
			List<ushort> types = ClientHelloFingerprint.ExtensionTypes(hello);
			if (protocol.Versions.HasFlag(DtlsProtocols.Dtls13))
			{
				await Assert.That((types[^1], Grease.IsReserved(types[^2]))).IsEqualTo(((ushort)ExtensionType.PreSharedKey, true));
			}
			else
			{
				await Assert.That(types).DoesNotContain((ushort)ExtensionType.PreSharedKey);
				await Assert.That(Grease.IsReserved(types[^1])).IsTrue();
			}

			await Assert.That(peers.Client.IsResumed).IsTrue();
		}
	}

	[Test]
	[Covers("8701-5-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task PermutedHandshakes_DrawOrdersOfTheirOwn_WhichChangeJa3AndNotJa4(TestProtocol protocol)
	{
		// Without resumption, which adds pre_shared_key, every ClientHello carries the same extensions.
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		options.AllowResumption = false;
		options.RequestedTrustAnchorIds = [];
		options.ClientHelloLayout = TlsClientHelloLayout.CreatePermuted();
		using TlsConfigurationBase client = ProtocolPeers.CreateClientConfiguration(protocol, options);
		using TlsConfigurationBase server = ProtocolPeers.CreateServerConfiguration(protocol, WithCookie(protocol, ServerOptions(), cookieRequired: false));
		HashSet<string> orders = [];
		HashSet<int> trustAnchorPlaces = [];
		HashSet<string> ja3 = [];
		HashSet<string> ja4 = [];
		for (int i = 0; i < Handshakes; ++i)
		{
			using ProtocolPeers peers = new(protocol, client, server);
			List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);
			peers.Handshake();
			ClientHello hello = FirstClientHello(protocol, sent);
			orders.Add(ClientHelloFingerprint.Order(hello));
			trustAnchorPlaces.Add(ClientHelloFingerprint.ExtensionTypes(hello).IndexOf((ushort)ExtensionType.TrustAnchors));
			ja3.Add(ClientHelloFingerprint.Ja3(hello));
			ja4.Add(ClientHelloFingerprint.Ja4(hello));

			// RFC 8701, Section 5: GREASE values keep to the protocol; the two GREASE extensions stay first and last and differ in type (RFC 9846, Section 4.3), which ClientHello.Parse checks.
			await Assert.That(Grease.IsReserved(hello.Extensions[0].Type) && Grease.IsReserved(hello.Extensions[^1].Type)).IsTrue();
			await Assert.That(hello.Extensions.Skip(1).SkipLast(1)).DoesNotContain(static extension => Grease.IsReserved(extension.Type));
			await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
		}

		// Twenty or so extensions in 64 draws: a repeated order is all but impossible, and JA4, which sorts the extensions, does not see the order.
		await Assert.That(orders).Count().IsGreaterThan(Handshakes / 2);
		await Assert.That(ja3).Count().IsGreaterThan(Handshakes / 2);
		// An extension that TlsClientHelloExtension left out would keep to the place after all of them.
		await Assert.That(trustAnchorPlaces).Count().IsGreaterThan(1);
		await Assert.That(ja4).HasSingleItem();
	}

	/// <summary>The first ClientHello among recorded messages: a DTLS server asks for a cookie, or for the hybrid it prefers, in a HelloRetryRequest.</summary>
	private static ClientHello FirstClientHello(TestProtocol protocol, List<(HandshakeType Type, byte[] Body)> sent)
	{
		return ClientHello.Parse(sent.First(static message => message.Type is HandshakeType.ClientHello).Body, protocol.IsStream);
	}

	[Test]
	[Covers("9846-4.3-10")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ExtensionListedTwice_IsRefused(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.ClientHelloLayout = new TlsClientHelloLayout { ExtensionOrder = [TlsClientHelloExtension.KeyShare, TlsClientHelloExtension.ServerName, TlsClientHelloExtension.KeyShare] };

		// RFC 9846, Section 4.3: "There MUST NOT be more than one extension of the same type in a given extension block", so each has one place.
		await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, options)).IsEqualTo((typeof(ArgumentException), nameof(TlsClientHelloLayout.ExtensionOrder)));
	}

	[Test]
	[Arguments(TestProtocol.Tls, (ushort)41)]
	[Arguments(TestProtocol.Tls, (ushort)0x0a0a)]
	[Arguments(TestProtocol.Dtls, (ushort)41)]
	[Arguments(TestProtocol.Dtls, (ushort)22)]
	public async Task ExtensionThatTheLibraryDoesNotPlace_IsRefused(TestProtocol protocol, ushort type)
	{
		// pre_shared_key goes last whatever the layout, GREASE extensions keep their places, and encrypt_then_mac is not implemented.
		DtlsClientOptions options = ClientOptions(protocol);
		options.ClientHelloLayout = new TlsClientHelloLayout { ExtensionOrder = [TlsClientHelloExtension.ServerName, (TlsClientHelloExtension)type] };

		await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, options)).IsEqualTo((typeof(ArgumentOutOfRangeException), nameof(TlsClientHelloLayout.ExtensionOrder)));
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ExtensionOrderWithPermuteExtensions_IsRefused(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		TlsClientHelloLayout layout = TlsClientHelloLayout.CreatePermuted();
		layout.ExtensionOrder = [];
		options.ClientHelloLayout = layout;

		await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, options)).IsEqualTo((typeof(ArgumentException), nameof(TlsClientHelloLayout.PermuteExtensions)));
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task LayoutChangedAfterTheConfigurationIsCreated_ChangesNothing(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		TlsClientHelloLayout layout = new() { ExtensionOrder = [TlsClientHelloExtension.ServerName] };
		options.ClientHelloLayout = layout;
		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(protocol, options);

		layout.ExtensionOrder = [TlsClientHelloExtension.SupportedGroups];
		layout.ExtensionOrder.Add(TlsClientHelloExtension.ServerName);
		ClientHello hello = ConformanceHandshake.ClientHelloIn(protocol, ProtocolPeers.FirstFlight(configuration));

		await Assert.That(hello.Extensions[0].Type).IsEqualTo((ushort)ExtensionType.ServerName);
		await Assert.That(TlsClientHelloLayout.CreatePermuted()).IsNotSameReferenceAs(TlsClientHelloLayout.CreatePermuted());
	}
}

/// <summary>
/// Both ECH hellos share an extension order, with compressed extensions contiguous at the end of the inner hello in outer order (RFC 9849, Sections 5.1 and 6.1).
/// Real and GREASE ECH expose the same outer layout (Section 10.10.4).
/// </summary>
public class ClientHelloLayoutEchTests : EncryptedClientHelloTestBase
{
	[Test]
	[Covers("9849-5.1-3")]
	[Covers("9849-5.1-4")]
	[Covers("9849-6.1-5")]
	[Covers("9849-6.1-9")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task PermutedClientHelloInner_RepeatsWhatItCompressesInTheOrderOfTheClientHelloOuter(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.UseGrease = true;
		options.ClientHelloLayout = TlsClientHelloLayout.CreatePermuted();
		HashSet<string> orders = [];
		for (int i = 0; i < 16; ++i)
		{
			(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single());
			(ClientHello inner, byte[] encoded, TestHpkeContext context) = Open(outer, body);
			context.Dispose();
			ClientHello encodedHello = ClientHello.Parse(encoded, out _, protocol.IsStream);
			List<ushort> referenced = EchClientHello.ParseOuterExtensions(encodedHello.FindExtension(ExtensionType.EchOuterExtensions) ?? []);
			List<ushort> innerTypes = ClientHelloFingerprint.ExtensionTypes(inner);
			orders.Add(ClientHelloFingerprint.Order(outer));

			// RFC 9849, Section 5.1: the compressed extensions are "ordered contiguously in ClientHelloInner", where ech_outer_extensions stands for them, and "MUST appear in ClientHelloOuter in the same relative order"; the ClientHelloInner puts them last, ahead of pre_shared_key alone.
			int start = innerTypes.IndexOf(referenced[0]);
			await Assert.That(referenced).Count().IsGreaterThanOrEqualTo(2);
			await Assert.That(innerTypes.Skip(start).Take(referenced.Count)).IsSequenceEqualTo(referenced);
			await Assert.That(start + referenced.Count).IsEqualTo(innerTypes.Count);
			await Assert.That(outer.Extensions.Select(static extension => extension.Type).Where(referenced.Contains)).IsSequenceEqualTo(referenced);
			// The extensions that the ClientHelloInner carries itself keep the order of the ClientHelloOuter too.
			List<ushort> outerTypes = ClientHelloFingerprint.ExtensionTypes(outer);
			List<ushort> own = [.. innerTypes.Take(start).Where(outerTypes.Contains)];
			await Assert.That(outerTypes.Where(own.Contains)).IsSequenceEqualTo(own);
		}

		using ProtocolPeers peers = Peers(protocol, options, ServerOptions(protocol, cookieRequired: false));
		peers.Handshake();
		await Assert.That(orders).Count().IsGreaterThan(1);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[MatrixDataSource]
	public async Task RealAndGreaseEch_ShowTheSameExtensionsInTheSameOrder([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool permuted)
	{
		// The ClientHelloOuter of real ECH and a ClientHello with GREASE ECH, of the same layout and the same server name length.
		DtlsClientOptions echOptions = ClientOptions(ConfigList, protocol);
		echOptions.ApplicationProtocols = [new System.Net.Security.SslApplicationProtocol("h2")];
		echOptions.ClientHelloLayout = Layout();
		DtlsClientOptions greaseOptions = ClientOptions(default, protocol);
		greaseOptions.ApplicationProtocols = [new System.Net.Security.SslApplicationProtocol("h2")];
		greaseOptions.ClientHelloLayout = Layout();
		ClientHello outer = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, echOptions).Single()).Hello;
		ClientHello plain = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, greaseOptions).Single()).Hello;

		// RFC 9849, Section 10.10.4: a fixed layout gives both the same extensions in the same order, of the same lengths; a permuted one gives each a draw of the same orders, and the same extensions.
		await Assert.That(ClientHelloFingerprint.ExtensionTypes(outer).Order()).IsSequenceEqualTo(ClientHelloFingerprint.ExtensionTypes(plain).Order());
		await Assert.That(ClientHelloFingerprint.MessageLength(outer)).IsEqualTo(ClientHelloFingerprint.MessageLength(plain));
		await Assert.That(outer.FindExtension(ExtensionType.EncryptedClientHello)?.Length).IsEqualTo(plain.FindExtension(ExtensionType.EncryptedClientHello)?.Length);
		if (!permuted)
		{
			await Assert.That(ClientHelloFingerprint.Order(outer)).IsEqualTo(ClientHelloFingerprint.Order(plain));
			await Assert.That(ClientHelloFingerprint.Order(outer)).StartsWith("EncryptedClientHello,ApplicationLayerProtocolNegotiation,ServerName,");
		}

		TlsClientHelloLayout Layout()
		{
			return permuted ? TlsClientHelloLayout.CreatePermuted() : new TlsClientHelloLayout { ExtensionOrder = [TlsClientHelloExtension.EncryptedClientHello, TlsClientHelloExtension.ApplicationLayerProtocolNegotiation, TlsClientHelloExtension.ServerName] };
		}
	}
}
