using Tls.Protocol;

namespace Tls.Tests;

/// <summary>X448 in both versions (RFC 7748, Section 6.2; RFC 8422, Sections 5.1 and 5.4; RFC 9846, Section 7.4.2), over TLS and DTLS.</summary>
public class X448KeyExchangeTests : DtlsTestBase
{
	// The small-order inputs u = 0 and u = p - 1, either of which gives the all-zero secret with every private key (RFC 7748, Section 6.2).
	private const string ZeroPoint = "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
	private const string MinusOnePoint = "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff";

	[Test]
	[Covers("9846-4.3.8-18")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task X448Of13_SendsRawFiftySixByteKeyShares(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X448];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		Dictionary<HandshakeType, List<byte[]>> clientSent = X25519KeyExchangeTests.Tap(peers.Client);
		Dictionary<HandshakeType, List<byte[]>> serverSent = X25519KeyExchangeTests.Tap(peers.Server);
		peers.Handshake();
		ServerHello serverHello = ServerHello.Parse(serverSent[HandshakeType.ServerHello].Single());

		// RFC 9846, Section 4.3.8.2: the key_exchange of X448 is the 56-byte public value of RFC 7748, Section 6.2, in the group the client offered.
		await Assert.That(X25519KeyExchangeTests.Describe(X25519KeyExchangeTests.ClientShares(clientSent[HandshakeType.ClientHello][^1], protocol.IsStream))).IsEqualTo("X448:56");
		await Assert.That(X25519KeyExchangeTests.Describe([ExtensionCodec.ParseServerKeyShare(serverHello.FindExtension(ExtensionType.KeyShare) ?? [])])).IsEqualTo("X448:56");
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X448);
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X448);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8422-5.1.2-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task X448Of12_SendsANamedCurveWithARawPoint(TestProtocol protocol)
	{
		// The server puts X448 first; the client lists secp256r1 too, as the curve of the server's certificate (RFC 8422, Section 5.3).
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X448, TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X448, TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		Dictionary<HandshakeType, List<byte[]>> clientSent = X25519KeyExchangeTests.Tap(peers.Client);
		Dictionary<HandshakeType, List<byte[]>> serverSent = X25519KeyExchangeTests.Tap(peers.Server);
		peers.Handshake();
		ClientHello clientHello = ClientHello.Parse(clientSent[HandshakeType.ClientHello][^1], protocol.IsStream);
		byte[] serverKeyExchange = serverSent[HandshakeType.ServerKeyExchange].Single();
		byte[] clientKeyExchange = clientSent[HandshakeType.ClientKeyExchange].Single();

		// RFC 8422, Section 5.1.1: x448(30).
		// Sections 5.4 and 5.7: named_curve, x448 and the ECPoint, here the 56-byte u-coordinate of RFC 7748.
		await Assert.That(Convert.ToHexString(clientHello.FindExtension(ExtensionType.SupportedGroups) ?? [])).IsEqualTo("0004001E0017");
		await Assert.That(Convert.ToHexString(serverKeyExchange.AsSpan(0, 4))).IsEqualTo("03001E38");
		await Assert.That((clientKeyExchange.Length, clientKeyExchange[0])).IsEqualTo((57, (byte)56));
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X448);
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X448);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7748-6.2-1")]
	[Covers("9846-7.4.2-3")]
	[MatrixDataSource]
	public async Task LowOrderX448KeyShareOf13_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(true, false)] bool fromServer, [Matrix(ZeroPoint, MinusOnePoint)] string point)
	{
		TlsAlertDescription? alert = X25519KeyExchangeTests.LowOrderKeyShareRefusal(ClientOptions(protocol), ServerOptions(), protocol, TlsKeyExchangeGroup.X448, fromServer, Convert.FromHexString(point));

		// RFC 9846, Section 7.4.2: the all-zero secret of a small-order point ends the handshake, refused as any invalid share is.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("7748-6.2-1")]
	[Covers("8422-5.10-2")]
	[Covers("8422-5.11-3")]
	[MatrixDataSource]
	public async Task LowOrderX448PointOf12_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix(true, false)] bool fromServer, [Matrix(ZeroPoint, MinusOnePoint)] string point)
	{
		TlsAlertDescription? alert = X25519KeyExchangeTests.LowOrderPointRefusal(protocol, TlsKeyExchangeGroup.X448, fromServer, Convert.FromHexString(point));

		// RFC 8422, Sections 5.10 and 5.11: an all-zero premaster secret ends the handshake.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}
}
