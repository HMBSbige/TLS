using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// Features this library leaves out, which the profiles rule out or, for some deployments, advise against: truncated HMAC and encrypt-then-MAC (RFC 9325, Section 4.6; RFC 7925, Section 13), client certificate URLs and trusted CA keys (RFC 7925, Sections 4.4.5 and 4.4.6), and 0-RTT (RFC 9325, Section 3.10).
/// </summary>
public class UnsupportedFeatureConformanceTests : DtlsTestBase
{
	private const ushort ClientCertificateUrl = 2;
	private const ushort TrustedCaKeys = 3;
	private const ushort TruncatedHmac = 4;
	private const ushort EncryptThenMac = 22;
	private const ushort EarlyData = 42;

	[Test]
	[Covers("7925-4.4.6-1")]
	[Covers("7925-13-2")]
	[Covers("9325-3.10-1")]
	[Covers("9325-4.6-1")]
	[Covers("9847-D1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHello_OffersNoneOfTheLeftOutExtensions(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();

		ClientHello hello = ClientHelloIn(protocol, ProtocolPeers.FirstFlight(endpoints.ClientConfiguration));

		// 9325-4.6-1: "Implementations MUST NOT use the Truncated HMAC Extension"; 7925-13-2: encrypt-then-MAC and truncated MAC "MUST NOT be used"; 7925-4.4.6-1: trusted_ca_keys "is NOT RECOMMENDED"; 9325-3.10-1: no early_data, though the ClientHello resumes a ticket of 1.3.
		await Assert.That(hello.FindExtension(ExtensionType.PreSharedKey)).IsNotNull();
		await Assert.That(hello.Extensions.Select(static extension => extension.Type).Intersect([ClientCertificateUrl, TrustedCaKeys, TruncatedHmac, EncryptThenMac, EarlyData])).IsEmpty();
	}

	[Test]
	[Covers("7925-4.4.5-2")]
	[Covers("7925-13-2")]
	[Covers("9325-4.6-1")]
	[Covers("9847-D1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LeftOutExtensionsOfAClient_AreIgnored(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// client_certificate_url, trusted_ca_keys with a pre_agreed entry, truncated_hmac and encrypt_then_mac, all empty but trusted_ca_keys (RFC 6066, Sections 5, 6 and 7; RFC 7366, Section 2), ahead of the client's own.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions =>
			[new Extension(ClientCertificateUrl, []), new Extension(TrustedCaKeys, [0, 1, 0]), new Extension(TruncatedHmac, []), new Extension(EncryptThenMac, []), .. extensions], protocol.IsStream);
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// 9325-4.6-1, 7925-13-2: the server neither answers truncated_hmac nor encrypt_then_mac, so the AEAD suite runs as it is; 7925-4.4.5-2: client certificate URLs "are NOT RECOMMENDED" for constrained servers, and this one does not take them up.
		await Assert.That(answered).IsNotEmpty();
		await Assert.That(answered.Select(static extension => extension.Type).Intersect([ClientCertificateUrl, TrustedCaKeys, TruncatedHmac, EncryptThenMac])).IsEmpty();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9847-D2")]
	[Covers("9847-D3")]
	[Arguments(TestProtocol.Tls12, (ushort)53)]
	[Arguments(TestProtocol.Tls13, (ushort)53)]
	[Arguments(TestProtocol.Tls13, (ushort)40)]
	[Arguments(TestProtocol.Tls13, (ushort)46)]
	[Arguments(TestProtocol.Dtls12, (ushort)53)]
	[Arguments(TestProtocol.Dtls13, (ushort)53)]
	[Arguments(TestProtocol.Dtls13, (ushort)40)]
	[Arguments(TestProtocol.Dtls13, (ushort)46)]
	public async Task DeprecatedOrReservedExtensionOfAClient_IsIgnored(TestProtocol protocol, ushort type)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// 53 with a connection ID of four bytes, cid<0..2^8-1> as the drafts before RFC 9146 had it; 40 and 46 with a byte each.
		byte[] data = type is 53 ? [4, 1, 2, 3, 4] : [0];
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => [new Extension(type, data), .. extensions], protocol.IsStream);
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// RFC 9847, Section 4, Table 1 marks 53 connection_id (deprecated), 40 and 46 (Reserved) D: the server does not answer them, and in DTLS 53 is not taken for the connection_id (54) of RFC 9146, which would have the server send to the connection ID in it; TLS has no connection IDs.
		await Assert.That(answered).IsNotEmpty();
		await Assert.That(answered.Select(static extension => extension.Type)).DoesNotContain(type);
		if (peers.Server is DtlsEngine server)
		{
			await Assert.That(Hex(server.PeerConnectionId.ToArray())).IsNotEqualTo("01020304");
		}

		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9847-D2")]
	[Covers("9847-D3")]
	[Arguments(TestProtocol.Tls12, (ushort)53)]
	[Arguments(TestProtocol.Tls13, (ushort)53)]
	[Arguments(TestProtocol.Tls12, (ushort)40)]
	[Arguments(TestProtocol.Tls13, (ushort)46)]
	[Arguments(TestProtocol.Dtls12, (ushort)53)]
	[Arguments(TestProtocol.Dtls13, (ushort)53)]
	[Arguments(TestProtocol.Dtls12, (ushort)40)]
	[Arguments(TestProtocol.Dtls13, (ushort)46)]
	public async Task ServerHelloWithADeprecatedOrReservedExtension_IsRefusedWithUnsupportedExtension(TestProtocol protocol, ushort type)
	{
		// A shared group and disabled cookie exchange let the server answer the first ClientHello with ServerHello.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions serverOptions = WithCookie(protocol, ServerOptions(protocol.Versions), cookieRequired: false);
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		TlsAlertDescription? alert = ClientRefusal(peers, hello => hello.IsHelloRetryRequest ? null : With(hello, extensions: [.. hello.Extensions, new Extension(type, [0])]));

		// RFC 9847, Section 4, Table 1: the client never offers 53, 40 or 46, so an answer with one is unsolicited (RFC 5246, Section 7.4.1.4; RFC 9846, Section 4.3).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("9325-3.10-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketAllowingEarlyData_IsResumedWithoutIt(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using (ProtocolPeers first = endpoints.Connect())
		{
			// lifetime, age_add, nonce, ticket, then early_data with max_early_data_size 1024 (RFC 9846, Sections 4.3.10 and 4.7.1).
			first.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, [0, 0, 0, 60, 0, 0, 0, 7, 1, 9, 0, 4, 1, 2, 3, 4, 0, 8, 0, (byte)EarlyData, 0, 4, 0, 0, 4, 0]);
			first.DeliverPending();
		}

		ClientHello hello = ClientHelloIn(protocol, ProtocolPeers.FirstFlight(endpoints.ClientConfiguration));

		// 9325-3.10-1: "applications MUST avoid this feature unless an explicit specification exists": the client resumes, and sends no early_data.
		await Assert.That(hello.FindExtension(ExtensionType.PreSharedKey)).IsNotNull();
		await Assert.That(hello.FindExtension((ExtensionType)EarlyData)).IsNull();
	}
}
