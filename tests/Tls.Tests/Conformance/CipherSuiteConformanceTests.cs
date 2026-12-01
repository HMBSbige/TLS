using System.Net.Security;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// Cipher suites that this library does not negotiate in TLS 1.2 and DTLS 1.2: the null suite and anonymous ones (RFC 5246, Appendix A.5), RC4 (RFC 6347, Section 4.1.2.2, as RFC 7465 forbids it in TLS), and static RSA, static and ephemeral finite-field DH, static ECDH and CBC (RFC 9325, Sections 4.1, 4.2 and 7.4).
/// </summary>
public class CipherSuiteConformanceTests : DtlsTestBase
{
	/// <summary>One suite of each kind, by its IANA code point.</summary>
	/// <remarks>The static RSA, DH and ECDH suites and the DHE ones are among those that RFC 10015, Sections 5.1 to 5.4 mark D (9847-D5).</remarks>
	public static IEnumerable<ushort> ForbiddenSuites()
	{
		// 5246-A.5-1: TLS_NULL_WITH_NULL_NULL.
		yield return 0x0000;
		// 5246-A.5-2: TLS_ECDH_anon_WITH_AES_128_CBC_SHA and TLS_DH_anon_WITH_AES_128_GCM_SHA256.
		yield return 0xC018;
		yield return 0x00A6;
		// 6347-4.1.2.2-1: TLS_ECDHE_ECDSA_WITH_RC4_128_SHA.
		yield return 0xC007;
		// 9325-4.1-5: TLS_RSA_WITH_AES_128_GCM_SHA256; 9325-4.2.1-4: TLS_RSA_WITH_AES_128_CBC_SHA.
		yield return 0x009C;
		yield return 0x002F;
		// 9325-4.1-6, 9325-7.4-1: TLS_DH_RSA_WITH_AES_128_GCM_SHA256.
		yield return 0x00A0;
		// 9325-4.1-7: TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256.
		yield return 0xC02D;
		// 9325-4.1-9, 9325-7.4-2: TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 and TLS_DHE_PSK_WITH_AES_128_GCM_SHA256.
		yield return 0x009E;
		yield return 0x00AA;
		// 9325-4.2-2: TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, a CBC suite without encrypt_then_mac.
		yield return 0xC023;
		// 10015-4-1, 10015-4-2: TLS_RSA_PSK_WITH_AES_128_GCM_SHA256 (RFC 10015, Table 4).
		yield return 0x00AC;
		// 10015-3-1, 10015-3-2: TLS_PSK_DHE_WITH_AES_128_CCM_8 (RFC 10015, Table 3).
		yield return 0xC0AA;
		// 9847-5-1: TLS_SHA256_SHA256, which authenticates without encrypting (RFC 9150), marked D in RFC 9847, Table 2.
		yield return 0xC0B4;
	}

	[Test]
	[Covers("5246-9-1")]
	[Covers("5246-A.5-1")]
	[Covers("5246-A.5-2")]
	[Covers("6347-4.1.2.2-1")]
	[Covers("9147-5.3-C3")]
	[Covers("9325-4.1-1")]
	[Covers("9325-4.1-2")]
	[Covers("9325-4.1-3")]
	[Covers("9325-4.1-5")]
	[Covers("9325-4.1-6")]
	[Covers("9325-4.1-7")]
	[Covers("9325-4.1-9")]
	[Covers("9325-4.2.1-4")]
	[Covers("9325-4.2-2")]
	[Covers("9325-7.4-1")]
	[Covers("9847-5-1")]
	[Covers("9847-D4")]
	[Covers("9847-D5")]
	[Covers("10015-2-1")]
	[Covers("10015-2-2")]
	[Covers("10015-2-3")]
	[Covers("10015-2-4")]
	[Covers("10015-3-1")]
	[Covers("10015-3-2")]
	[Covers("10015-4-1")]
	[Covers("10015-4-2")]
	[MatrixDataSource]
	public async Task ForbiddenSuite_CannotBeConfigured([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [MatrixMethod<CipherSuiteConformanceTests>(nameof(ForbiddenSuites))] ushort suite)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [(TlsCipherSuite)suite];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [(TlsCipherSuite)suite];

		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, clientOptions)).Throws<NotSupportedException>();
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, serverOptions)).Throws<NotSupportedException>();
	}

	[Test]
	[Covers("9147-5.3-C3")]
	[Covers("10015-2-1")]
	[Covers("10015-2-3")]
	[Covers("10015-3-1")]
	[Covers("10015-4-1")]
	[Covers("10015-5.2-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task DefaultClientHellos_OfferNoForbiddenSuite(TestProtocol protocol)
	{
		List<ushort> offered = [.. FirstClientHello(protocol, ClientOptions(protocol)).CipherSuites, .. FirstClientHello(protocol, PskClientOptions(protocol, withoutForwardSecrecy: true)).CipherSuites];

		await Assert.That(offered.Intersect(ForbiddenSuites())).IsEmpty();
	}

	[Test]
	[Covers("5246-9-1")]
	[Covers("5246-A.5-1")]
	[Covers("5246-A.5-2")]
	[Covers("6347-4.1.2.2-1")]
	[Covers("9325-4.1-5")]
	[Covers("9325-4.1-6")]
	[Covers("9325-4.1-7")]
	[Covers("9325-4.1-9")]
	[Covers("9325-4.2.1-4")]
	[Covers("9325-4.2-2")]
	[Covers("9325-7.4-1")]
	[Covers("9325-7.4-2")]
	[Covers("9847-5-1")]
	[Covers("9847-D4")]
	[Covers("9847-D5")]
	[Covers("10015-2-2")]
	[Covers("10015-2-4")]
	[Covers("10015-3-2")]
	[Covers("10015-4-2")]
	[Covers("10015-5.2-2")]
	[MatrixDataSource]
	public async Task ClientHelloOfferingOnlyAForbiddenSuite_IsRefusedWithHandshakeFailure([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [MatrixMethod<CipherSuiteConformanceTests>(nameof(ForbiddenSuites))] ushort suite)
	{
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.PskKeyResolver = PskServerOptions().PskKeyResolver;
		serverOptions.AllowPskWithoutForwardSecrecy = true;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		peers.Client.Core.OutgoingMessageFilter = EditClientHello(hello => With(hello, cipherSuites: [suite]), protocol.IsStream);

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// The server, with a certificate and a PSK, still finds no suite it may negotiate (RFC 5246, Section 7.4.1.3).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
	}

	[Test]
	[Covers("5246-A.5-1")]
	[Covers("5246-A.5-2")]
	[Covers("6347-4.1.2.2-1")]
	[Covers("7925-3.1-C1")]
	[Covers("9325-4.1-5")]
	[Covers("9325-4.1-6")]
	[Covers("9325-4.1-7")]
	[Covers("9325-4.1-9")]
	[Covers("9325-4.2.1-4")]
	[Covers("9325-4.2-2")]
	[Covers("9325-7.4-1")]
	[Covers("9847-D4")]
	[Covers("9847-D5")]
	[Covers("10015-5.2-1")]
	[MatrixDataSource]
	public async Task ServerHelloSelectingAForbiddenSuite_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [MatrixMethod<CipherSuiteConformanceTests>(nameof(ForbiddenSuites))] ushort suite)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = EditServerHello(hello => With(hello, cipherSuite: suite));

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// The client offered none of these, and a server choosing a suite the client did not offer is illegal_parameter (RFC 5246, Section 7.4.1.3).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9847-5-1")]
	[Covers("9847-D4")]
	[MatrixDataSource]
	public async Task IntegrityOnlySuiteOf13_IsNeitherNegotiatedNorAccepted([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix((ushort)0xC0B4, (ushort)0xC0B5)] ushort suite)
	{
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		using ProtocolPeers offering = new(protocol, ClientOptions(protocol), serverOptions);
		offering.Client.Core.OutgoingMessageFilter = EditClientHello(hello => With(hello, cipherSuites: [suite]), protocol.IsStream);
		using ProtocolPeers selecting = new(protocol, ClientOptions(protocol), serverOptions);
		selecting.Server.Core.OutgoingMessageFilter = EditServerHello(hello => With(hello, cipherSuite: suite));

		// 9847-5-1 deprecates the RFC 9150 integrity-only suites TLS_SHA256_SHA256 and TLS_SHA384_SHA384.
		// A server offered only one finds no suite, and a client rejects selection of an unoffered suite.
		await Assert.That(Refusal(offering, offering.Server)).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(Refusal(selecting, selecting.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("7925-9-1")]
	[Covers("9325-7.4-2")]
	[MatrixDataSource]
	public async Task EphemeralKeys_AreNewInEveryHandshake([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix(false, true)] bool fromServer)
	{
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		List<string> keys = [];
		for (int i = 0; i < 3; ++i)
		{
			// Without resumption, so that each handshake is a full one with a key exchange.
			DtlsClientOptions options = ClientOptions(protocol);
			options.AllowResumption = false;
			using TlsConfigurationBase freshClient = ProtocolPeers.CreateClientConfiguration(protocol, options);
			using ProtocolPeers peers = new(protocol, freshClient, serverConfiguration);
			peers.Handshake();
			// ServerECDHParams encodes the curve type and named curve before the length-prefixed point (RFC 8422, Section 5.4).
			// ClientKeyExchange carries only the length-prefixed point (Section 5.7).
			HandshakeType type = fromServer ? HandshakeType.ServerKeyExchange : HandshakeType.ClientKeyExchange;
			byte[] body = PlaintextMessages(protocol, fromServer ? peers.ServerSent : peers.ClientSent).FindLast(message => message.Type == type)?.Body ?? throw new InvalidOperationException($"No {type}.");
			int start = fromServer ? 3 : 0;
			keys.Add(Convert.ToHexString(body.AsSpan(start + 1, body[start])));
		}

		// 7925-9-1: "implementations SHOULD NOT reuse ephemeral DH keys over multiple protocol exchanges"; 9325-7.4-2 asks the same of finite-field DH keys, which this library does not have.
		await Assert.That(keys.Distinct()).Count().IsEqualTo(keys.Count);
	}
}
