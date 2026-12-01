using System.Net.Security;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// X25519 in both versions and X25519MLKEM768 in 1.3 (RFC 8422, Sections 5.1 and 5.4; RFC 9846, Section 7.4.2; RFC 10024, Section 4), over TLS and DTLS.
/// </summary>
public class X25519KeyExchangeTests : DtlsTestBase
{
	// The u-coordinate 0 and that of a point of order 8, either of which gives the all-zero secret with every private key (RFC 7748, Section 6.1).
	private const string ZeroPoint = "0000000000000000000000000000000000000000000000000000000000000000";
	private const string OrderEightPoint = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";

	[Test]
	[Covers("9846-2-1")]
	[Covers("9846-4.3.8-18")]
	[Covers("9846-9.1-8")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task X25519Of13_SendsRawThirtyTwoByteKeyShares(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		Dictionary<HandshakeType, List<byte[]>> clientSent = Tap(peers.Client);
		Dictionary<HandshakeType, List<byte[]>> serverSent = Tap(peers.Server);
		peers.Handshake();
		ServerHello serverHello = ServerHello.Parse(serverSent[HandshakeType.ServerHello].Single());

		// RFC 9846, Section 4.3.8.2: the key_exchange of X25519 is the 32-byte public value of RFC 7748, Section 6.1.
		// 9846-2-1 and 9846-4.3.8-18: the server's share is "in the same group as the KeyShareEntry value offered by the client", the X25519 one.
		await Assert.That(Describe(ClientShares(clientSent[HandshakeType.ClientHello][^1], protocol.IsStream))).IsEqualTo("X25519:32");
		await Assert.That(Describe([ExtensionCodec.ParseServerKeyShare(serverHello.FindExtension(ExtensionType.KeyShare) ?? [])])).IsEqualTo("X25519:32");
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519);
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8422-4-1")]
	[Covers("8422-5.1-1")]
	[Covers("8422-5.1-2")]
	[Covers("8422-5.1.2-3")]
	[Covers("8422-5.1.2-5")]
	[Covers("8422-5.1-3")]
	[Covers("8422-5.2-2")]
	[Covers("9325-4.2.1-7")]
	[Covers("9325-4.2.1-8")]
	[Covers("9846-9.1-8")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task X25519Of12_SendsANamedCurveWithARawPoint(TestProtocol protocol)
	{
		// The server prefers X25519; the client lists secp256r1 too, as the curve of the server's certificate (RFC 8422, Section 5.3).
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		Dictionary<HandshakeType, List<byte[]>> clientSent = Tap(peers.Client);
		Dictionary<HandshakeType, List<byte[]>> serverSent = Tap(peers.Server);
		peers.Handshake();
		ClientHello clientHello = ClientHello.Parse(clientSent[HandshakeType.ClientHello][^1], protocol.IsStream);
		ServerHello serverHello = ServerHello.Parse(serverSent[HandshakeType.ServerHello].Single());
		byte[] serverKeyExchange = serverSent[HandshakeType.ServerKeyExchange].Single();
		byte[] clientKeyExchange = clientSent[HandshakeType.ClientKeyExchange].Single();

		// RFC 8422, Section 5.1.1: x25519(29).
		// Section 5.1.2: both sides list the uncompressed format alone.
		await Assert.That(Convert.ToHexString(clientHello.FindExtension(ExtensionType.SupportedGroups) ?? [])).IsEqualTo("0004001D0017");
		await Assert.That(Convert.ToHexString(clientHello.FindExtension(ExtensionType.EcPointFormats) ?? [])).IsEqualTo("0100");
		await Assert.That(Convert.ToHexString(serverHello.FindExtension(ExtensionType.EcPointFormats) ?? [])).IsEqualTo("0100");
		// Sections 5.4 and 5.7: named_curve, x25519 and the ECPoint, here the 32-byte u-coordinate of RFC 7748.
		await Assert.That(Convert.ToHexString(serverKeyExchange.AsSpan(0, 4))).IsEqualTo("03001D20");
		await Assert.That((clientKeyExchange.Length, clientKeyExchange[0])).IsEqualTo((33, (byte)32));
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519);
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7748-6.1-2")]
	[Covers("9846-7.4.2-3")]
	[MatrixDataSource]
	public async Task LowOrderX25519KeyShareOf13_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(true, false)] bool fromServer, [Matrix(ZeroPoint, OrderEightPoint)] string point)
	{
		TlsAlertDescription? alert = LowOrderKeyShareRefusal(ClientOptions(protocol), ServerOptions(), protocol, TlsKeyExchangeGroup.X25519, fromServer, Convert.FromHexString(point));

		// RFC 9846, Section 7.4.2: the all-zero secret of a small-order point ends the handshake, refused as any invalid share is.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("7748-6.1-2")]
	[Covers("8422-5.10-2")]
	[Covers("8422-5.11-3")]
	[MatrixDataSource]
	public async Task LowOrderX25519PointOf12_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix(true, false)] bool fromServer, [Matrix(ZeroPoint, OrderEightPoint)] string point)
	{
		TlsAlertDescription? alert = LowOrderPointRefusal(protocol, TlsKeyExchangeGroup.X25519, fromServer, Convert.FromHexString(point));

		// RFC 8422, Sections 5.10 and 5.11: an all-zero premaster secret ends the handshake.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-5.1-7")]
	public async Task X25519MLKEM768KeyShare_IsAcceptedWithoutARetry()
	{
		// A hybrid-only offer and disabled cookie exchange permit a single ClientHello.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CookieRequired = false;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		Dictionary<HandshakeType, List<byte[]>> clientSent = Tap(client);
		Dictionary<HandshakeType, List<byte[]>> serverSent = Tap(server);
		new SessionPump(client, server).Handshake();
		ServerHello serverHello = ServerHello.Parse(serverSent[HandshakeType.ServerHello].Single());

		// RFC 10024, Sections 4.1 and 4.2: 1184 + 32 bytes from the client and 1088 + 32 from the server, after a single ClientHello.
		await Assert.That(Describe(ClientShares(clientSent[HandshakeType.ClientHello].Single()))).IsEqualTo("X25519MLKEM768:1216");
		await Assert.That(Describe([ExtensionCodec.ParseServerKeyShare(serverHello.FindExtension(ExtensionType.KeyShare) ?? [])])).IsEqualTo("X25519MLKEM768:1120");
		await Assert.That(client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519MLKEM768);
		await Assert.That(server.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519MLKEM768);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-5.1-1")]
	[Covers("9147-5.1-4")]
	[Covers("9147-5.2-4")]
	[Covers("9846-4.2.3-12")]
	[CoversIndirectly("9846-4.2.4-1")]
	[Covers("9846-4.2.4-2")]
	[CoversIndirectly("9846-4.2.4-3")]
	[Covers("9846-4.2.4-7")]
	[CoversIndirectly("9846-4.2.4-9")]
	[CoversIndirectly("9846-4.2.4-12")]
	[Covers("9846-4.3.8-17")]
	[Covers("9846-9.2-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task X25519MLKEM768_IsAskedForWithAHelloRetryRequest(TestProtocol protocol)
	{
		// The client sends an X25519 share alone, as its defaults do in DTLS; without the cookie exchange, the HelloRetryRequest only asks for the server's group.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519];
		DtlsServerOptions serverOptions = ServerOptions();
		if (!protocol.IsStream)
		{
			serverOptions.CookieRequired = false;
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		Dictionary<HandshakeType, List<byte[]>> clientSent = Tap(peers.Client);
		peers.Handshake();
		ServerHello retry = ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0]) ?? throw new InvalidOperationException("No HelloRetryRequest.");

		// RFC 9846, Section 4.3.8: the key share is a prediction, so the server asks for the first group in its own list.
		await Assert.That(retry.IsHelloRetryRequest).IsTrue();
		await Assert.That(Convert.ToHexString(retry.FindExtension(ExtensionType.KeyShare) ?? [])).IsEqualTo("11EC");
		await Assert.That(string.Join(" then ", clientSent[HandshakeType.ClientHello].Select(body => Describe(ClientShares(body, protocol.IsStream))))).IsEqualTo("X25519:32 then X25519MLKEM768:1216");
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519MLKEM768);
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519MLKEM768);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9147-5.5-3")]
	public async Task X25519MLKEM768ServerHello_IsFragmentedToFitTheMtu()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls13);
		using DtlsConfiguration serverContext = ServerContext();
		DtlsEngineOptions options = new() { DatagramMtu = 256 };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		SessionPump pump = new(client, server);
		pump.Handshake();
		// The HelloRetryRequest is small; the ServerHello carries the 1120-byte key share.
		List<HandshakeFragmentHeader> serverHello = [.. PlaintextMessages(pump.ServerDatagrams).Select(static message => message.Header).Where(static header => header is { Type: HandshakeType.ServerHello, Length: > 1120 })];

		// RFC 9147, Sections 4.4 and 5.5: the ServerHello goes in fragments, each in a datagram within the MTU.
		await Assert.That(serverHello).Count().IsGreaterThan(1);
		await Assert.That(serverHello.Sum(static header => header.FragmentLength)).IsEqualTo(serverHello[0].Length);
		await Assert.That(pump.ServerDatagrams.Concat(pump.ClientDatagrams).Max(static datagram => datagram.Length)).IsLessThanOrEqualTo(256);
		await Assert.That(client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519MLKEM768);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Version12_PassesOverTheHybridsTheClientLists(TestProtocol protocol)
	{
		// The client offers 1.3 too, so its supported_groups lists the hybrids, which only 1.3 defines (RFC 10024).
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls12);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.SecP256r1MLKEM768, TlsKeyExchangeGroup.SecP384r1MLKEM1024, TlsKeyExchangeGroup.Secp384r1];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		peers.Handshake();

		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls12));
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.Secp384r1);
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.Secp384r1);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-9.2-11")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloOf12_ListsNoHybrid(TestProtocol protocol)
	{
		ClientHello hello = ConformanceHandshake.FirstClientHello(protocol, ClientOptions(protocol));

		// The default list without the hybrids: x25519, secp256r1, x448, secp384r1 and secp521r1.
		await Assert.That(Convert.ToHexString(hello.FindExtension(ExtensionType.SupportedGroups) ?? [])).IsEqualTo("000A001D0017001E00180019");
	}

	[Test]
	[Covers("8701-3.1-16")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerKeyExchangeNamingAHybrid_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The client lists X25519MLKEM768 for 1.3, but no 1.2 ServerKeyExchange may name it.
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions(DtlsProtocols.Dtls12));
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.ServerKeyExchange ? [body[0], 0x11, 0xEC, .. body.AsSpan(3)] : body;

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	/// <summary>
	/// The alert that the receiver of a 1.3 key share of <paramref name="group" /> with a public key of small order refuses it with: the client's share to the server, or the server's to the client when <paramref name="fromServer" />.
	/// </summary>
	internal static TlsAlertDescription? LowOrderKeyShareRefusal(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, TestProtocol protocol, TlsKeyExchangeGroup group, bool fromServer, byte[] lowOrder)
	{
		clientOptions.KeyExchangeGroups = [group];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		if (fromServer)
		{
			peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ServerHello ? WithServerKeyShare(body, lowOrder, group) : body;
		}
		else
		{
			peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? WithClientKeyShare(body, lowOrder, group, protocol.IsStream) : body;
		}

		return ConformanceHandshake.Refusal(peers, fromServer ? peers.Client : peers.Server);
	}

	/// <summary>
	/// The alert that the receiver of a 1.2 ECDHE_PSK point of <paramref name="group" /> of small order refuses it with: in the client's ClientKeyExchange, or in the server's ServerKeyExchange when <paramref name="fromServer" />, which ECDHE_PSK leaves unsigned (RFC 5489, Section 2), so that a peer can send any point in either direction.
	/// </summary>
	internal static TlsAlertDescription? LowOrderPointRefusal(TestProtocol protocol, TlsKeyExchangeGroup group, bool fromServer, byte[] lowOrder)
	{
		DtlsClientOptions clientOptions = PskClientOptions(protocol, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
		clientOptions.KeyExchangeGroups = [group];
		using ProtocolPeers peers = new(protocol, clientOptions, PskServerOptions(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256));
		// The ECPoint ends both ServerKeyExchange and ClientKeyExchange (RFC 8422, Sections 5.4 and 5.7; RFC 5489, Section 2).
		HandshakeType swapped = fromServer ? HandshakeType.ServerKeyExchange : HandshakeType.ClientKeyExchange;
		(fromServer ? peers.Server : peers.Client).Core.OutgoingMessageFilter = (type, body) => type == swapped ? [.. body.AsSpan(0, body.Length - lowOrder.Length), .. lowOrder] : body;

		return ConformanceHandshake.Refusal(peers, fromServer ? peers.Client : peers.Server);
	}

	/// <summary>Records the body of each handshake message an engine of either protocol builds, and sends it unchanged; stateless retries are not built that way.</summary>
	internal static Dictionary<HandshakeType, List<byte[]>> Tap(TlsEngineBase engine)
	{
		Dictionary<HandshakeType, List<byte[]>> sent = [];
		engine.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (!sent.TryGetValue(type, out List<byte[]>? bodies))
			{
				bodies = [];
				sent[type] = bodies;
			}

			bodies.Add(body);
			return body;
		};
		return sent;
	}

	/// <summary>The key shares of a ClientHello body, a TLS one when <paramref name="stream" /> says so.</summary>
	internal static List<KeyShareEntry> ClientShares(byte[] clientHello, bool stream = false)
	{
		return ExtensionCodec.ParseClientKeyShares(ClientHello.Parse(clientHello, stream).FindExtension(ExtensionType.KeyShare) ?? []);
	}

	/// <summary>Names each key share by its group and the length of its key_exchange.</summary>
	internal static string Describe(IEnumerable<KeyShareEntry> shares)
	{
		return string.Join(",", shares.Select(static share => $"{(TlsKeyExchangeGroup)share.Group}:{share.KeyExchange.Length}"));
	}

	/// <summary>A ServerHello with the server's key share replaced by a public key of <paramref name="group" />.</summary>
	internal static byte[] WithServerKeyShare(byte[] body, byte[] publicKey, TlsKeyExchangeGroup group = TlsKeyExchangeGroup.X25519)
	{
		ServerHello hello = ServerHello.Parse(body);
		Replace(hello.Extensions, new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteServerKeyShare(new KeyShareEntry((ushort)group, publicKey))));
		return hello.Encode();
	}

	/// <summary>A ClientHello with its key shares replaced by one public key of <paramref name="group" />; a TLS one when <paramref name="stream" /> says so.</summary>
	internal static byte[] WithClientKeyShare(byte[] body, byte[] publicKey, TlsKeyExchangeGroup group = TlsKeyExchangeGroup.X25519, bool stream = false)
	{
		ClientHello hello = ClientHello.Parse(body, stream);
		Replace(hello.Extensions, new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteClientKeyShares([new KeyShareEntry((ushort)group, publicKey)])));
		return hello.Encode();
	}

	private static void Replace(List<Extension> extensions, Extension replacement)
	{
		extensions[extensions.FindIndex(extension => extension.Type == replacement.Type)] = replacement;
	}

	/// <summary>The unprotected handshake fragments in <paramref name="datagrams" />, which lead any protected records of a datagram.</summary>
	private static List<(HandshakeFragmentHeader Header, byte[] Body)> PlaintextMessages(IEnumerable<byte[]> datagrams)
	{
		List<(HandshakeFragmentHeader, byte[])> messages = [];
		foreach (byte[] datagram in datagrams)
		{
			ReadOnlySpan<byte> rest = datagram;
			while (RecordFramer.TryRead(rest, 0, out RawRecord record) && record.IsPlaintextHandshake)
			{
				BufferReader reader = new(record.Payload);
				HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
				messages.Add((header, reader.ReadBytes(header.FragmentLength).ToArray()));
				rest = rest.Slice(record.Length);
			}
		}

		return messages;
	}
}
