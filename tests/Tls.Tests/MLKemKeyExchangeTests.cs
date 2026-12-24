using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;
using static Tls.Tests.RememberedKeyExchangeGroupTests;

namespace Tls.Tests;

/// <summary>Handshakes of TLS 1.3 and DTLS 1.3 whose key exchange is ML-KEM alone (draft-ietf-tls-mlkem).</summary>
/// <remarks>The shares that a peer refuses are tested with those of the hybrids, <see cref="Conformance.Rfc10024HybridKeyExchangeTests" />.</remarks>
public class MLKemKeyExchangeTests : DtlsTestBase
{
	[Test]
	[Covers("draft-ietf-tls-mlkem-11-4.1-C1")]
	[Covers("draft-ietf-tls-mlkem-11-4.2-C1")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM512, 0x0200, 800, 768)]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM768, 0x0201, 1184, 1088)]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM1024, 0x0202, 1568, 1568)]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM512, 0x0200, 800, 768)]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM768, 0x0201, 1184, 1088)]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM1024, 0x0202, 1568, 1568)]
	public async Task GroupThatBothSidesList_CarriesTheHandshake(TestProtocol protocol, TlsKeyExchangeGroup group, ushort codePoint, int encapsulationKeyLength, int ciphertextLength)
	{
		using ProtocolPeers peers = PeersOf(protocol, group);
		List<(HandshakeType Type, byte[] Body)> clientSent = RecordMessages(peers.Client);
		List<(HandshakeType Type, byte[] Body)> serverSent = RecordMessages(peers.Server);
		peers.Handshake();
		ClientHello hello = ClientHello.Parse(clientSent[0].Body, protocol.IsStream);
		KeyShareEntry clientShare = ExtensionCodec.ParseClientKeyShares(hello.FindExtension(ExtensionType.KeyShare) ?? []).Single();
		KeyShareEntry serverShare = ExtensionCodec.ParseServerKeyShare(ServerHello.Parse(Single(serverSent, HandshakeType.ServerHello)).FindExtension(ExtensionType.KeyShare) ?? []);

		// draft-ietf-tls-mlkem, Section 4.2: the client's key_exchange is the encapsulation key, and the server's the ciphertext.
		await Assert.That(ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SupportedGroups) ?? [])).IsSequenceEqualTo([codePoint]);
		await Assert.That((clientShare.Group, clientShare.KeyExchange.Length)).IsEqualTo((codePoint, encapsulationKeyLength));
		await Assert.That((serverShare.Group, serverShare.KeyExchange.Length)).IsEqualTo((codePoint, ciphertextLength));
		await Assert.That(peers.Client.NegotiatedKeyExchangeGroup).IsEqualTo(group);
		await Assert.That(peers.Server.NegotiatedKeyExchangeGroup).IsEqualTo(group);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls13, "X25519MLKEM768:1216,X25519:32")]
	[Arguments(TestProtocol.Dtls13, "X25519:32")]
	public async Task GroupAskedForByAHelloRetryRequest_IsSentAloneNextTime(TestProtocol protocol, string first)
	{
		// Neither client sends a share of MLKEM1024 at first, which the server takes alone.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.MLKEM1024];
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(protocol.Versions), cookieRequired: false);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.MLKEM1024];
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, serverOptions);

		Attempt asked = RememberedKeyExchangeGroupTests.Connect(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration);
		Attempt remembered = RememberedKeyExchangeGroupTests.Connect(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration);

		await Assert.That((asked.KeyShares, asked.RetryKeyShares, asked.Group)).IsEqualTo((first, "MLKEM1024:1568", TlsKeyExchangeGroup.MLKEM1024));
		await Assert.That((remembered.KeyShares, remembered.Retried, remembered.Group)).IsEqualTo(("MLKEM1024:1568", false, TlsKeyExchangeGroup.MLKEM1024));
	}

	[Test]
	[Covers("draft-ietf-tls-mlkem-11-4.3-C1")]
	[MatrixDataSource]
	public async Task CiphertextThatDoesNotMatchTheKey_ShowsOnlyInTheRecordsThatFollow(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(TlsKeyExchangeGroup.MLKEM512, TlsKeyExchangeGroup.MLKEM768, TlsKeyExchangeGroup.MLKEM1024)] TlsKeyExchangeGroup group)
	{
		using ProtocolPeers peers = PeersOf(protocol, group);
		peers.Server.Core.OutgoingMessageFilter = EditServerHelloExtensions(static extensions =>
		{
			KeyShareEntry share = ExtensionCodec.ParseServerKeyShare(Extension.Find(extensions, ExtensionType.KeyShare) ?? []);
			byte[] ciphertext = share.KeyExchange.ToArray();
			ciphertext[0] ^= 1;
			return Replace(extensions, new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteServerKeyShare(share with { KeyExchange = ciphertext })));
		});

		TlsAlertDescription? alert = null;
		try
		{
			alert = Refusal(peers, peers.Client);
		}
		catch (InvalidOperationException) when (!protocol.IsStream)
		{
			// The handshake did not complete, and neither side failed.
		}

		// ML-KEM rejects implicitly (FIPS 203, Section 6.3): decapsulation returns a secret that the server does not have and tells nobody.
		// So the client refuses no share; in TLS its next record fails to decrypt (RFC 9846, Section 5.2), and in DTLS it drops the records that do (RFC 9147, Section 4.5.2).
		await Assert.That(alert).IsEqualTo(protocol.IsStream ? TlsAlertDescription.BadRecordMac : null);
		await Assert.That(peers.Client.Core.IsFaulted).IsEqualTo(protocol.IsStream);
		await Assert.That(peers.Client.IsHandshakeComplete || peers.Server.IsHandshakeComplete).IsFalse();
	}

	/// <summary>Peers of <paramref name="protocol" /> that list <paramref name="group" /> alone.</summary>
	private ProtocolPeers PeersOf(TestProtocol protocol, TlsKeyExchangeGroup group)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [group];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.KeyExchangeGroups = [group];
		return new ProtocolPeers(protocol, clientOptions, serverOptions);
	}
}
