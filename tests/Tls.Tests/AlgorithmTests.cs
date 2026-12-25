using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>Suites and key exchanges that need explicit opt-in or that a default handshake does not reach, over TLS and DTLS.</summary>
public class AlgorithmTests : DtlsTestBase
{
	[Test]
	[Covers("5487-2-1")]
	[Covers("5489-2-1")]
	[Covers("7925-4.2-7")]
	[Covers("7925-9-2")]
	[MatrixDataSource]
	public async Task ListedPskSuite_Negotiates(
		[Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix(
			TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256,
			TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384,
			TlsCipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
			TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM,
			TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM,
			TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8,
			TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM_8,
			TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256,
			TlsCipherSuite.TLS_AES_128_CCM_8_SHA256)] TlsCipherSuite suite)
	{
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, suite), PskServerOptions(suite));
		peers.Handshake();

		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7925-4.3-1")]
	[Covers("7925-4.4-2")]
	[Covers("7925-9-2")]
	[MatrixDataSource]
	public async Task ListedCertificateSuite_Negotiates(
		[Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix(
			TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
			TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
			TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
			TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8,
			TlsCipherSuite.TLS_AES_128_CCM_8_SHA256)] TlsCipherSuite suite)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [suite];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [suite];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("4279-5.2-1")]
	[Covers("4279-5.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task PskOnlySuite_CarriesTheIdentityHint(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = PskServerOptions(TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8);
		serverOptions.PskIdentityHint = "hint"u8.ToArray();
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8), serverOptions);
		peers.Handshake();
		List<WireMessage> messages = PlaintextMessages(protocol, peers.ServerSent);

		// RFC 4279, Section 2: the hint travels in a ServerKeyExchange, which a plain PSK server omits otherwise; its psk_identity_hint is all it holds.
		await Assert.That(Hex(messages.Single(static message => message.Type is HandshakeType.ServerKeyExchange).Body)).IsEqualTo("0004" + Convert.ToHexString("hint"u8));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("7925-13-1")]
	[Covers("9147-4.5.3-6")]
	[Covers("9325-4.1-1")]
	[Covers("9325-4.1-2")]
	[Covers("9325-4.1-3")]
	[Covers("9325-4.1-4")]
	[Covers("9325-4.1-8")]
	[Covers("9846-E.5-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task DefaultSuites_LeaveOutCcm8AndSuitesWithoutForwardSecrecy(TestProtocol protocol)
	{
		List<ushort> offered = [.. FirstClientHello(protocol, PskClientOptions(protocol)).CipherSuites, .. FirstClientHello(protocol, ClientOptions(protocol)).CipherSuites];

		await Assert.That(offered).DoesNotContain(static id => CipherSuiteInfo.Find(id) is { IsDefault: false });
		await Assert.That(offered).Contains((ushort)TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
	}

	[Test]
	[Covers("9257-6-3")]
	[Covers("9325-4.1-8")]
	[Covers("9846-E.5-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ForwardSecretSuite_WinsOverOneListedFirst(TestProtocol protocol)
	{
		List<TlsCipherSuite> suites = [TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256];
		DtlsClientOptions clientOptions = PskClientOptions(protocol);
		clientOptions.CipherSuites = suites;
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.CipherSuites = suites;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();

		// RFC 9325, Section 4.1: prefer forward secrecy.
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
	}

	[Test]
	[Covers("8442-5-1")]
	[Arguments(TestProtocol.Tls12, 16, false)]
	[Arguments(TestProtocol.Tls12, 23, false)]
	[Arguments(TestProtocol.Tls12, 24, true)]
	[Arguments(TestProtocol.Dtls12, 16, false)]
	[Arguments(TestProtocol.Dtls12, 23, false)]
	[Arguments(TestProtocol.Dtls12, 24, true)]
	public async Task PskShorterThan192Bits_IsNotOfferedWithTheAes256Suites(TestProtocol protocol, int keyLength, bool offered)
	{
		List<TlsCipherSuite> suites = [.. CipherSuiteInfo.All.Where(static suite => suite.UsesPsk).Select(static suite => suite.Id)];
		DtlsClientOptions options = PskClientOptions(protocol);
		options.PskKey = PskKey.AsMemory(0, keyLength);
		options.CipherSuites = suites;
		List<CipherSuiteInfo> offeredSuites = [.. OfferedSuites(protocol, options)];
		int aes256 = CipherSuiteInfo.All.Count(static suite => suite is { UsesPsk: true, UsesAes256: true });

		// RFC 8442, Section 5: an AES-256 suite needs a PSK of at least 192-bit security; the others go out with any key the context takes.
		await Assert.That(aes256).IsGreaterThan(0);
		await Assert.That(offeredSuites.Count(static suite => suite.UsesAes256)).IsEqualTo(offered ? aes256 : 0);
		await Assert.That(offeredSuites.Count(static suite => !suite.UsesAes256)).IsEqualTo(suites.Count - aes256);
	}

	[Test]
	[Covers("8442-5-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task PskShorterThan192Bits_WithOnlyAes256Suites_IsRefused(TestProtocol protocol)
	{
		DtlsClientOptions options = PskClientOptions(protocol);
		options.PskKey = PskKey.AsMemory(0, 16);
		options.CipherSuites = [TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384, TlsCipherSuite.TLS_PSK_WITH_AES_256_CCM];

		// RFC 8442, Section 5: the key goes without the AES-256 suites, which leaves no suite to offer it with.
		ArgumentException? failure = await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, options)).Throws<ArgumentException>();
		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.CipherSuites));
	}

	[Test]
	[Covers("8442-5-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task DefaultPskServer_TakesAes128GcmWhenA12ClientOffersBoth(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol), PskServerOptions());
		peers.Handshake();

		// RFC 8442, Section 5 requires 192-bit PSK strength for AES-256, but the server selects the suite before ClientKeyExchange identifies the PSK.
		// This justifies the AES-128 preference under RFC 9325, Section 4.2.1.
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
	}

	[Test]
	[Covers("4279-2-2")]
	[Covers("8442-5-1")]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384, 16)]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384, 23)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384, 16)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384, 23)]
	public async Task Aes256PskSuite_WithAKeyShorterThan192Bits_FailsWhereAWrongKeyFails(TestProtocol protocol, TlsCipherSuite suite, int keyLength)
	{
		// The client offers the AES-256 suite alone, with a key long enough for it, while the server holds a shorter key for its identity, which it learns from the ClientKeyExchange.
		bool asked = false;
		DtlsServerOptions serverOptions = PskServerOptions(suite);
		serverOptions.PskKeyResolver = (_, _) =>
		{
			asked = true;
			return ValueTask.FromResult<ReadOnlyMemory<byte>?>(PskKey.AsMemory(0, keyLength));
		};
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, suite), serverOptions);

		TlsAlertDescription? alert = ServerRefusalOrDrop(peers);

		// RFC 8442, Section 5: an AES-256 suite needs a PSK of 192-bit security.
		// Going on as for a wrong key (RFC 4279, Section 2) tells a client that offers AES-256 alone nothing about the key: TLS refuses its Finished with bad_record_mac, and DTLS drops it.
		await Assert.That(asked).IsTrue();
		await Assert.That(alert).IsEqualTo(protocol.IsStream ? TlsAlertDescription.BadRecordMac : null);
	}

	[Test]
	[Covers("8442-5-1")]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384)]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384)]
	public async Task Aes256PskSuite_WithA192BitKey_Negotiates(TestProtocol protocol, TlsCipherSuite suite)
	{
		ReadOnlyMemory<byte> key = PskKey.AsMemory(0, 24);
		DtlsClientOptions clientOptions = PskClientOptions(protocol, suite);
		clientOptions.PskKey = key;
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { PskKeyResolver = (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(key), CipherSuites = [suite] });
		peers.Handshake();

		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9325-4.2.1-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Server_PrefersAes256GcmWhenA12ClientOffersBoth(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		peers.Handshake();

		// RFC 9325, Section 4.2.1: a server prefers the stronger suite that the client offers.
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
	}

	[Test]
	[Covers("9325-4.2.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls)]
	public async Task DefaultClient_ProposesEcdheRsaWithAes128GcmFirstIn12(TestProtocol protocol)
	{
		List<CipherSuiteInfo> offered = [.. OfferedSuites(protocol, ClientOptions(protocol))];
		int first12 = offered.FindIndex(static suite => suite.Protocol is Versions.V12);

		// RFC 9325, Section 4.2.1: clients SHOULD propose TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 first; the 1.3 suites still go before it.
		await Assert.That(offered[first12].Id).IsEqualTo(TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
		await Assert.That(offered.Take(first12)).All(static suite => suite.Protocol is Versions.V13);
		await Assert.That(offered.Count(static suite => suite.Protocol is Versions.V13)).IsEqualTo(protocol.Versions is AllProtocols ? 4 : 0);
		IEnumerable<CipherSuiteInfo> others = CipherSuiteInfo.All.Where(static suite => suite is { IsDefault: true, Protocol: Versions.V12, UsesCertificate: true, Id: not TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 });
		await Assert.That(offered.Skip(first12 + 1).Select(static suite => suite.Id)).IsSequenceEqualTo(others.Select(static suite => suite.Id));
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ExplicitClientSuites_AreOfferedInTheirOrder(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256];
		IEnumerable<TlsCipherSuite> offered = OfferedSuites(protocol, clientOptions).Select(static suite => suite.Id);

		await Assert.That(offered).IsSequenceEqualTo(clientOptions.CipherSuites);
	}

	[Test]
	[MatrixDataSource]
	public async Task DefaultServer_TakesAes256GcmFromADefault12Client([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool rsa)
	{
		using X509Certificate2 certificate = rsa ? TestCertificateFactory.CreateRsaSelfSigned() : TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(certificate);
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(certificate)] });
		peers.Handshake();

		// RFC 9325, Section 4.2.1: the server SHOULD prefer the stronger suite that the client offers beside the one it proposes first.
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(rsa ? TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 : TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
	}

	[Test]
	[Covers("9846-4.3.8-1")]
	[Covers("9846-4.3.8-20")]
	[Covers("9846-4.3.9-1")]
	[Covers("9846-4.3.9-7")]
	[Covers("9846-9.2-12")]
	[Covers("9846-9.2-16")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task PskWithoutForwardSecrecy_SendsAnEmptyKeyShare(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.AllowPskWithoutForwardSecrecy = true;
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, withoutForwardSecrecy: true), serverOptions);
		peers.Handshake();
		ClientHello hello = ClientHelloIn(protocol, peers.ClientSent);

		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls13));
		// RFC 9846, Section 9.2: key_share accompanies supported_groups even when it has no entries.
		await Assert.That(Convert.ToHexString(hello.FindExtension(ExtensionType.KeyShare) ?? [0xff])).IsEqualTo("0000");
		await Assert.That(Convert.ToHexString(hello.FindExtension(ExtensionType.PskKeyExchangeModes) ?? [])).IsEqualTo("0100");
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsNull();
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsNull();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9257-6-3")]
	[Covers("9846-4.2.1-2")]
	[Covers("9846-4.3.8-2")]
	[Covers("9846-4.3.9-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskWithoutForwardSecrecy_RefusedByTheServer_FallsBackToItsCertificate(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithPsk(protocol), CertificateServerOptionsWithPsk());
		peers.Handshake();

		// The server asks for a key share with a HelloRetryRequest and authenticates with its certificate instead.
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsNotNull();
	}

	[Test]
	[Covers("9846-4.3.9-4")]
	[Covers("9846-4.3.9-7")]
	[Covers("9846-4.3.11-16")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskWithoutForwardSecrecy_ServerHelloThatTakesThePskBesideTheKeyShareOfTheRetry_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The client of the fallback above, which lists psk_ke alone and sends the key share that the HelloRetryRequest asks for, so that it can fall back to the certificate; the ServerHello selects its PSK beside that key share.
		using ProtocolPeers peers = new(protocol, ClientOptionsWithPsk(protocol), CertificateServerOptionsWithPsk());
		peers.Server.Core.OutgoingMessageFilter = SelectPskInServerHello(keepKeyShare: true);

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// A PSK with a key share is psk_dhe_ke (RFC 9846, Section 4.3.9), which the client did not list, so the server selected a mode that it must not.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.3.11-15")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskWithoutForwardSecrecy_ServerHelloThatTakesThePskAloneAfterARetryForAKeyShare_IsTaken(TestProtocol protocol)
	{
		// The client of the fallback above; the ServerHello that follows the HelloRetryRequest for a key share selects the PSK without one.
		using ProtocolPeers peers = new(protocol, ClientOptionsWithPsk(protocol), CertificateServerOptionsWithPsk());
		peers.Server.Core.OutgoingMessageFilter = SelectPskInServerHello(keepKeyShare: false);
		List<byte[]> secondHello = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start()));
		List<byte[]> serverFlight = peers.DeliverTo(peers.Server, secondHello);

		// Only the ServerHello is delivered, as the rest of the flight is protected under keys of the certificate handshake that the server went on with.
		peers.DeliverTo(peers.Client, [FirstRecord(protocol, serverFlight)]);

		// psk_ke, the mode that the client listed, takes no key share (RFC 9846, Section 4.3.9), whatever the HelloRetryRequest asked for: RFC 9846, Section 4.3.8 holds the ServerHello to the group of the HelloRetryRequest only for an (EC)DHE key exchange.
		await Assert.That(peers.Client.Core.IsFaulted).IsFalse();
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsNull();
		await Assert.That(peers.Client.Core.HoldsEphemeralKey).IsFalse();

		static byte[] FirstRecord(TestProtocol protocol, List<byte[]> flight)
		{
			if (protocol.IsStream)
			{
				return StreamFlights.Encode(TlsRecords(flight).Take(1));
			}

			return RecordFramer.TryRead(flight[0], 0, out RawRecord record) ? flight[0].AsSpan(0, record.Length).ToArray() : throw new InvalidOperationException("No record.");
		}
	}

	[Test]
	[Covers("9846-4.3.11-7")]
	[MatrixDataSource]
	public async Task ServerWithACertificateAndAPskKeyResolver_TakesThePskWhenTheResolverReturnsItsKey([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool known)
	{
		DtlsClientOptions clientOptions = ClientOptionsWithPsk(protocol, pskKeOnly: false);
		DtlsServerOptions serverOptions = CertificateServerOptionsWithPsk();
		// The application keeps the client on the certificate by returning no key for its identity.
		if (!known)
		{
			serverOptions.PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
		}
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		peers.Handshake();

		// The PSK goes whenever the resolver returns its key; without it the client, which sent a key share, gets the certificate (RFC 9846, Section 4.3.11).
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(known ? null : Cert.Thumbprint);
		// PskIdentity is that of the PSK that authenticated the handshake, on both sides, and none after the fallback, which no PSK authenticated: the client never proved that it has the PSK of the identity it offered.
		byte[] identity = "device-1"u8.ToArray();
		foreach (TlsEngineBase engine in new[] { peers.Client, peers.Server })
		{
			await Assert.That(engine.PskIdentity.HasValue).IsEqualTo(known);
			await Assert.That(engine.PskIdentity ?? default).IsSequenceEqualTo(known ? identity : []);
		}

		await AssertRoundTripAsync(peers);
	}

	[Test]
	[MatrixDataSource]
	public async Task Server12WithACertificateAndAPsk_TakesTheFirstSuiteOfItsOrderThatTheClientOffers([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool pskFirst)
	{
		DtlsServerOptions serverOptions = CertificateServerOptionsWithPsk(protocol.Versions);
		serverOptions.CipherSuites = pskFirst ? [TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256] : null;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		// A ClientHello that offers an ECDHE_PSK suite after the certificate suites.
		peers.Client.Core.OutgoingMessageFilter = EditClientHello(static hello => With(hello, cipherSuites: [.. hello.CipherSuites, (ushort)TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256]), protocol.IsStream);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		// The client names no identity before the server picks the suite, and the one that it gets may not be among those that it offers itself.
		Refusal(peers.Handshake);

		// The suite goes before the identity (RFC 4279, Section 2), by the order of CipherSuites, which puts the certificate suites first by default.
		ServerHello hello = ServerHello.Parse(HandshakeEdits.Single(sent, HandshakeType.ServerHello));
		await Assert.That((TlsCipherSuite)hello.CipherSuite).IsEqualTo(pskFirst ? TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 : TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
	}

	[Test]
	[MatrixDataSource]
	public async Task Server12WithAPsk_TakesTheCertificateSuiteBeforeThePskSuite_WhenTheFirstCertificateHasNoSuite([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol)
	{
		// The client offers no ECDHE_RSA suite, so the server skips its first certificate and selects ECDHE_ECDSA ahead of PSK.
		using X509Certificate2 rsaCertificate = TestCertificateFactory.CreateRsaSelfSigned();
		DtlsServerOptions serverOptions = CertificateServerOptionsWithPsk(protocol.Versions);
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(rsaCertificate), TestCredentials.Context(Cert)];
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		peers.Client.Core.OutgoingMessageFilter = EditClientHello(static hello => With(hello, cipherSuites: [(ushort)TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, (ushort)TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256]), protocol.IsStream);

		peers.Handshake();

		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
	}

	[Test]
	[Covers("4279-2-C1")]
	[MatrixDataSource]
	public async Task Client12WithAPsk_OffersOnlyPskSuites([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12, TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool withPsk)
	{
		DtlsClientOptions options = withPsk ? ClientOptionsWithPsk(protocol, pskKeOnly: false) : ClientOptions(protocol);
		List<KeyExchangeKind> offered12 = [.. OfferedSuites(protocol, options).Where(static suite => suite.Protocol is Versions.V12).Select(static suite => suite.KeyExchange)];

		// A 1.2 server selects the suite before learning the PSK identity (RFC 4279, Section 2), so a client with a PSK offers only PSK suites for 1.2 even when it also offers 1.3, and one without a PSK offers only certificate suites.
		await Assert.That(offered12).IsNotEmpty();
		if (withPsk)
		{
			await Assert.That(offered12).All(static kind => kind is KeyExchangeKind.EcdhePsk or KeyExchangeKind.Psk);
		}
		else
		{
			await Assert.That(offered12).Contains(KeyExchangeKind.EcdheEcdsa);
			await Assert.That(offered12).Contains(KeyExchangeKind.EcdheRsa);
			await Assert.That(offered12).DoesNotContain(static kind => kind is KeyExchangeKind.EcdhePsk or KeyExchangeKind.Psk);
		}
	}

	[Test]
	[Covers("5246-7.4.2-12")]
	[Covers("8422-4-3")]
	[Covers("8422-5.1-4")]
	[Covers("8422-5.1-5")]
	[Covers("8422-5.3-4")]
	[Covers("8422-5.3-5")]
	[MatrixDataSource]
	public async Task Certificate_OnACurveThe12ClientDoesNotList_IsNotUsed([Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol, [Matrix] bool withP384Certificate)
	{
		using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
		using X509Certificate2 p384Certificate = TestCertificateFactory.CreateEcdsaSelfSigned(p384, "CN=P-384 localhost");
		// With the P-256 certificate alone the client lists another NIST curve, P-384; with a P-384 certificate too it lists X25519 alone.
		DtlsClientOptions options = ClientOptions(protocol);
		options.KeyExchangeGroups = withP384Certificate ? [TlsKeyExchangeGroup.X25519] : [TlsKeyExchangeGroup.Secp384r1];
		using ProtocolPeers peers = new(protocol, options, new DtlsServerOptions { ServerCertificateContexts = withP384Certificate ? [TestCredentials.Context(Cert), TestCredentials.Context(p384Certificate)] : [TestCredentials.Context(Cert)] });

		TlsException? refused = await Assert.That(peers.Handshake).Throws<TlsException>();

		// RFC 8422, Section 5.3: no ECDHE_ECDSA suite then, and the server has no other; its error names the curve as the reason.
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(refused?.Message).IsEqualTo("The client lists the curve of no certificate of the server for this client (RFC 8422, Section 5.3).");
	}

	[Test]
	[Covers("8422-5.3-C1")]
	[MatrixDataSource]
	public async Task Server12Key_IsRefusedWithIllegalParameterUnlessTheClientListsItsCurve(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix] bool rawPublicKey,
		[Matrix] bool listed)
	{
		// The server's key is on P-256, and its ECDHE group is P-384.
		// The ClientHello lists both curves where the server reads it, so that the server takes the key, and only the client knows whether it listed P-256 itself.
		using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = listed ? [TlsKeyExchangeGroup.Secp384r1, TlsKeyExchangeGroup.Secp256r1] : [TlsKeyExchangeGroup.Secp384r1];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		if (rawPublicKey)
		{
			clientOptions.AcceptedCertificateTypes = [TlsCertificateType.RawPublicKey];
			clientOptions.RawPublicKeyValidationCallback = static (_, _) => true;
			serverOptions.ServerCertificateContexts = null;
			serverOptions.ServerRawPublicKeys = [TestCredentials.Key(serverKey)];
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Client.Core.OutgoingMessageFilter = ListBothCurvesToTheServer(protocol);

		if (listed)
		{
			peers.Handshake();
			await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
			return;
		}

		TlsException? refused = await Assert.That(peers.Handshake).Throws<TlsException>();

		// RFC 8422, Section 5.3: the server's key exceeds what the client takes, which ends the handshake as a ServerKeyExchange of an unoffered group does.
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(refused?.Message).IsEqualTo("The curve of the server's key is not in supported_groups.");
	}

	[Test]
	[Covers("8422-5.4-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerKeyExchangeOfAGroupThe12ClientDoesNotList_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// The client lists P-256 alone, the curve of the server's certificate, and the server has P-384 alone for its ECDHE group.
		// The ClientHello lists both curves where the server reads it, so that the server chooses P-384, and only the client knows that it did not offer it.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Client.Core.OutgoingMessageFilter = ListBothCurvesToTheServer(protocol);
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Server);

		TlsException? refused = await Assert.That(peers.Handshake).Throws<TlsException>();

		// RFC 8422, Section 5.4: the group of the ServerKeyExchange exceeds what the client handles.
		await Assert.That(KeyExchangeMessages.ParseServerKeyExchange(HandshakeEdits.Single(sent, HandshakeType.ServerKeyExchange), psk: false).Group).IsEqualTo((ushort)TlsKeyExchangeGroup.Secp384r1);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(refused?.Message).IsEqualTo("The server chose an unoffered group.");
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Server13Certificate_OnACurveTheClientDoesNotListForKeyExchange_IsTaken(TestProtocol protocol)
	{
		// The server's certificate is on P-256, and the client lists only P-384 in supported_groups; in 1.3 the signature scheme names the curve (RFC 9846, Section 4.3.3), and supported_groups only the key exchange.
		DtlsClientOptions options = ClientOptions(protocol);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		await Assert.That(peers.Client.Core.NegotiatedProtocol).IsEqualTo(Versions.V13);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Server12_WithAnRsaCertificateBesideOneOnAnUnlistedCurve_ReportsNoCommonSuite(TestProtocol protocol)
	{
		using X509Certificate2 rsaCertificate = TestCertificateFactory.CreateRsaSelfSigned();
		// The client lists only P-384, which leaves out the certificate on P-256, and offers no ECDHE_RSA suite for the RSA one.
		DtlsClientOptions options = ClientOptions(protocol);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		options.CipherSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256];
		using ProtocolPeers peers = new(protocol, options, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(Cert), TestCredentials.Context(rsaCertificate)] });

		TlsException? refused = await Assert.That(peers.Handshake).Throws<TlsException>();

		// The curve is not what keeps the RSA certificate out, so the error does not blame the curve.
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(refused?.Message).IsEqualTo("No common cipher suite.");
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskKeOnlyOffer_WithoutAnAcceptedPsk_IsRefused(TestProtocol protocol)
	{
		// The server does not know the identity, and psk_ke brings no key share for a certificate handshake to fall back to: a handshake with neither (EC)DHE nor a PSK would derive its keys from public values (RFC 9846, Section 4.2.1).
		DtlsClientOptions clientOptions = ClientOptionsWithPsk(protocol);
		clientOptions.PskIdentity = "device-2"u8.ToArray();
		DtlsServerOptions serverOptions = CertificateServerOptionsWithPsk();
		serverOptions.AllowPskWithoutForwardSecrecy = true;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		AuthenticationException? failure = await Assert.That(peers.Handshake).Throws<AuthenticationException>();

		// The decrypt_error of an unknown identity, as for a wrong key.
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That((failure?.InnerException as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("9257-6.1.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TicketShapedExternalIdentity_ReachesTheResolver(TestProtocol protocol)
	{
		// The external identity has the length and marker of a ticket but fails ticket decryption.
		byte[] ticketLike = [0xd7, 0x15, .. new byte[40]];
		DtlsClientOptions clientOptions = PskClientOptions(protocol);
		clientOptions.PskIdentity = ticketLike;
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { PskKeyResolver = (identity, _) => ValueTask.FromResult(identity.Span.SequenceEqual(ticketLike) ? new ReadOnlyMemory<byte>?(PskKey) : null) });

		peers.Handshake();

		// RFC 9257, Section 6.1.2: only an identity that opens as a ticket is taken for a resumption PSK.
		await Assert.That(peers.Server.Core.PskIdentity ?? default).IsSequenceEqualTo(ticketLike);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PskIdentity_AppearsOnlyOnceTheHandshakeCompletes(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol), PskServerOptions());

		// Each side takes the PSK well before its handshake completes, the server from the resolver, whose question, OfferedPskIdentity, goes once it is answered.
		List<byte[]> flight = peers.Start();
		for (TlsEngineBase receiver = peers.Server; flight.Count is not 0; receiver = receiver == peers.Server ? peers.Client : peers.Server)
		{
			flight = peers.DeliverTo(receiver, flight);
			await Assert.That((peers.Client.PskIdentity.HasValue, peers.Server.PskIdentity.HasValue)).IsEqualTo((peers.Client.IsHandshakeComplete, peers.Server.IsHandshakeComplete));
			await Assert.That(peers.Server.OfferedPskIdentity.Length).IsEqualTo(0);
		}

		await Assert.That(peers.Client.PskIdentity ?? default).IsSequenceEqualTo("device-1"u8.ToArray());
		await Assert.That(peers.Server.PskIdentity ?? default).IsSequenceEqualTo("device-1"u8.ToArray());
	}

	[Test]
	[Covers("9846-4.3.11-9")]
	[MatrixDataSource]
	public async Task PskIdentity_OfAFailedHandshake_StaysNull([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool knownIdentity)
	{
		DtlsClientOptions clientOptions = PskClientOptions(protocol);
		if (knownIdentity)
		{
			clientOptions.PskKey = "another key of thirty-two bytes!"u8.ToArray();
		}
		else
		{
			clientOptions.PskIdentity = "stranger"u8.ToArray();
		}

		using ProtocolPeers peers = new(protocol, clientOptions, PskServerOptions());

		// Over DTLS 1.2 the server drops the client's Finished, which it cannot decrypt, and the handshake stalls instead of failing (RFC 6347, Section 4.1.2.7).
		Exception? failure = ProtocolTransports.Capture(peers.Handshake);

		// The identity that a client only claims is none that authenticated it, and does not turn into one as the engines go.
		await Assert.That(failure).IsNotNull();
		await Assert.That((peers.Client.PskIdentity.HasValue, peers.Server.PskIdentity.HasValue, peers.Server.OfferedPskIdentity.Length)).IsEqualTo((false, false, 0));
		peers.Client.Dispose();
		peers.Server.Dispose();
		await Assert.That((peers.Client.PskIdentity.HasValue, peers.Server.PskIdentity.HasValue)).IsEqualTo((false, false));
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task EmptyPskIdentityOf12_IsNotNull(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = PskServerOptions(TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8);
		serverOptions.PskKeyResolver = static (identity, _) => ValueTask.FromResult(identity.IsEmpty ? new ReadOnlyMemory<byte>?(PskKey) : null);
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol, TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8), serverOptions);
		// A peer whose psk_identity is of no bytes, which RFC 4279, Section 2 allows and the library's client does not send.
		peers.Client.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.ClientKeyExchange ? [0, 0] : body;

		peers.Handshake();

		// The PSK authenticated the client all the same, which null would deny.
		await Assert.That(peers.Server.PskIdentity.HasValue).IsTrue();
		await Assert.That(peers.Server.PskIdentity?.Length).IsEqualTo(0);
	}

	[Test]
	[Covers("9257-6-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ShortPsk_IsRejected(TestProtocol protocol)
	{
		DtlsClientOptions options = PskClientOptions(protocol);
		options.PskKey = new byte[15];
		bool asked = false;
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.PskKeyResolver = (_, _) =>
		{
			asked = true;
			return ValueTask.FromResult<ReadOnlyMemory<byte>?>(new byte[15]);
		};
		using ProtocolPeers peers = new(protocol, PskClientOptions(protocol), serverOptions);

		// RFC 9257, Section 6: a PSK MUST be at least 128 bits long, whether a client is configured with it or a server sets it.
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, options)).Throws<ArgumentException>();
		await Assert.That(peers.Handshake).Throws<ArgumentException>();
		await Assert.That(asked).IsTrue();
	}

	[Test]
	[Covers("8442-3-1")]
	[Covers("8442-3-2")]
	[Covers("9147-5.2-5")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerWith12SuitesAlone_Negotiates12WithAClientOfferingBoth(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = PskClientOptions(protocol);
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8];
		// The CoAP suite alone, while both versions stay enabled by default.
		using ProtocolPeers peers = new(protocol, clientOptions, PskServerOptions(TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8));

		peers.Handshake();

		// RFC 7507, Section 3: a version the settings leave no suite for is not supported, so the server picks the one it can complete.
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls12));
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8);
	}

	[Test]
	[Covers("9846-9.2-4")]
	[Covers("9846-9.2-15")]
	[Covers("9846-9.3-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientHello_ListsTheCertificateSignaturesItAccepts(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		ClientHello hello = FirstClientHello(protocol, options);
		List<ushort> schemes = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SignatureAlgorithmsCert) ?? throw new InvalidOperationException("No signature_algorithms_cert."));

		// RFC 9846, Section 4.3.3: X509Chain also takes certificates signed with RSASSA-PKCS1-v1_5, whose rsa_pkcs1_* code points sign no 1.3 handshake message, so they are named apart.
		await Assert.That(schemes).Contains(0x0401);
		await Assert.That(schemes).Contains(0x0804);
		await Assert.That(schemes).DoesNotContain(0x0201);
	}

	[Test]
	[Covers("9846-2.2-2")]
	[Covers("9846-4.2.2-14")]
	[Covers("9846-4.3.11-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ExternalPskWithoutASha256Suite_IsRejected(TestProtocol protocol)
	{
		DtlsClientOptions options = PskClientOptions(protocol, TlsCipherSuite.TLS_AES_256_GCM_SHA384);

		// This external PSK uses the default SHA-256 hash (RFC 9846, Section 4.3.11), but the only configured suite uses SHA-384.
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, options)).Throws<ArgumentException>();
	}

	[Test]
	[Covers("9846-6.2-7")]
	[Covers("9846-6.2-8")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task UnknownPskIdentity_IsRefusedWithDecryptError(TestProtocol protocol)
	{
		DtlsClientOptions unknownOptions = PskClientOptions(protocol);
		unknownOptions.PskIdentity = "stranger"u8.ToArray();
		using ProtocolPeers unknown = new(protocol, unknownOptions, PskServerOptions());
		DtlsClientOptions wrongKeyOptions = PskClientOptions(protocol);
		wrongKeyOptions.PskKey = "another key of thirty-two bytes!"u8.ToArray();
		using ProtocolPeers wrongKey = new(protocol, wrongKeyOptions, PskServerOptions());

		// RFC 9846, Section 6.2: the alert of a wrong key's binder, so that it does not tell which identities exist.
		// (D)TLS 1.2 goes on instead, in PskConformanceTests.UnknownIdentity_FailsWhereAWrongKeyFails.
		await Assert.That(Refusal(unknown, unknown.Server)).IsEqualTo(TlsAlertDescription.DecryptError);
		await Assert.That(Refusal(wrongKey, wrongKey.Server)).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("8422-4-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task PskOnlyOffer_LeavesOutTheGroupAndPointFormatExtensions(TestProtocol protocol)
	{
		ClientHello hello = FirstClientHello(protocol, PskClientOptions(protocol, TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8));

		// RFC 8422, Section 4: a client that proposes no ECC suite does not send these extensions.
		await Assert.That(hello.FindExtension(ExtensionType.SupportedGroups)).IsNull();
		await Assert.That(hello.FindExtension(ExtensionType.EcPointFormats)).IsNull();
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12, (ushort)TlsKeyExchangeGroup.X25519)]
	[Arguments(DtlsProtocols.Dtls13, (ushort)TlsKeyExchangeGroup.X25519MLKEM768)]
	public async Task DefaultHandshake_PrefersTheHybridGroupInDtls13(DtlsProtocols protocol, ushort expected)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();

		// The client's key share is X25519; the server's HelloRetryRequest, sent for the cookie anyway, asks for X25519MLKEM768.
		await Assert.That((ushort?)client.Core.KeyExchangeGroup).IsEqualTo(expected);
		await Assert.That((ushort?)server.Core.KeyExchangeGroup).IsEqualTo(expected);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-4.2.2-1")]
	[Covers("9846-4.3.8-4")]
	[Covers("9846-4.3.8-5")]
	[Covers("9846-4.3.8-9")]
	[Covers("9846-9.2-11")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task DefaultClientHello_SharesTheFirstGroups_AndInDtlsFitsOneDatagram(TestProtocol protocol)
	{
		List<byte[]> flight = ProtocolPeers.FirstFlight(protocol, ClientOptions(protocol));
		ClientHello hello = ClientHelloIn(protocol, flight);
		List<KeyShareEntry> shares = ExtensionCodec.ParseClientKeyShares(hello.FindExtension(ExtensionType.KeyShare) ?? []);

		// X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, x25519, secp256r1, x448, secp384r1 and secp521r1.
		// The DTLS share is the first group that is not a hybrid, which keeps the ClientHello in one datagram; TLS, which no datagram limits, shares the first hybrid too, in the order of supported_groups.
		await Assert.That(Convert.ToHexString(hello.FindExtension(ExtensionType.SupportedGroups) ?? [])).IsEqualTo("001011EC11EB11ED001D0017001E00180019");
		(TlsKeyExchangeGroup, int)[] expected = protocol.IsStream ? [(TlsKeyExchangeGroup.X25519MLKEM768, 1216), (TlsKeyExchangeGroup.X25519, 32)] : [(TlsKeyExchangeGroup.X25519, 32)];
		await Assert.That(shares.Select(static share => ((TlsKeyExchangeGroup)share.Group, share.KeyExchange.Length))).IsSequenceEqualTo(expected);
		// In DTLS, the ClientHello is whole in the first record of a single datagram, which TryParse alone takes.
		await Assert.That(protocol.IsStream || flight is [var datagram] && ClientHelloVerifier.TryParse(datagram) is not null).IsTrue();
	}

	[Test]
	[CoversIndirectly("9846-2-1")]
	[Covers("9846-4.2.1-3")]
	[Covers("9846-4.3.8-7")]
	[Covers("9846-9.2-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerList_DecidesTheGroupWhateverKeyShareTheClientSent(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1, TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		peers.Handshake();

		// RFC 9846, Section 4.3.8: the client's secp256r1 key share is a prediction, so the server asks for its preferred secp384r1.
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.Secp384r1);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.3.7-5")]
	[Covers("9846-4.3.7-6")]
	[Arguments(TestProtocol.Tls13, false, "001011EC11EB11ED001D0017001E00180019")]
	[Arguments(TestProtocol.Tls13, true, null)]
	[Arguments(TestProtocol.Dtls13, false, "001011EC11EB11ED001D0017001E00180019")]
	[Arguments(TestProtocol.Dtls13, true, null)]
	public async Task ServerPreferringAGroupTheClientDoesNotList_SendsItsGroupsInEncryptedExtensions(TestProtocol protocol, bool hybridListed, string? expected)
	{
		// The default client lists X25519MLKEM768, which the default server prefers; the other lists x25519 and secp256r1 alone.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = hybridListed ? null : [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		byte[] encryptedExtensions = [];
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.EncryptedExtensions)
			{
				encryptedExtensions = body;
			}

			return body;
		};
		peers.Handshake();

		// RFC 9846, Section 4.3.7: every group the server supports, in its order, when it accepts a group it likes less than another one.
		await Assert.That(Extension.Find(ParseExtensions(encryptedExtensions), ExtensionType.SupportedGroups) is { } groups ? Convert.ToHexString(groups) : null).IsEqualTo(expected);
		await Assert.That(peers.Server.Core.KeyExchangeGroup).IsEqualTo(hybridListed ? TlsKeyExchangeGroup.X25519MLKEM768 : TlsKeyExchangeGroup.X25519);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-4.2.1-1")]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.SecP256r1MLKEM768)]
	[Arguments(TestProtocol.Tls13, TlsKeyExchangeGroup.MLKEM768)]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.SecP256r1MLKEM768)]
	[Arguments(TestProtocol.Dtls13, TlsKeyExchangeGroup.MLKEM768)]
	public async Task ServerListingOnlyGroupsWithMLKem_RequiresPostQuantumKeyExchange(TestProtocol protocol, TlsKeyExchangeGroup group)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = protocol.Versions;
		serverOptions.KeyExchangeGroups = [group];
		DtlsClientOptions listingOptions = ClientOptions(protocol);
		listingOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519, group];
		DtlsClientOptions classicalOptions = ClientOptions(protocol);
		classicalOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers listing = new(protocol, listingOptions, serverOptions);
		using ProtocolPeers classical = new(protocol, classicalOptions, serverOptions);
		listing.Handshake();

		await Assert.That(listing.Server.Core.KeyExchangeGroup).IsEqualTo(group);
		await Assert.That(classical.Handshake).Throws<TlsException>();
	}

	[Test]
	[Covers("9846-9.1-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientList_OptsOutOfHybridGroups(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		peers.Handshake();
		ClientHello hello = ClientHelloIn(protocol, peers.ClientSent);

		await Assert.That(Convert.ToHexString(hello.FindExtension(ExtensionType.SupportedGroups) ?? [])).IsEqualTo("000400170018");
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.Secp256r1);
	}

	[Test]
	[Covers("9846-4.3.8-3")]
	[Covers("9846-4.3.8-6")]
	[Covers("9846-4.3.8-10")]
	[Covers("9846-9.2-6")]
	[Arguments(TestProtocol.Tls13, "SecP384r1MLKEM1024,Secp521r1", "SecP384r1MLKEM1024,Secp521r1")]
	[Arguments(TestProtocol.Tls13, "X25519,MLKEM512", "X25519,MLKEM512")]
	[Arguments(TestProtocol.Tls13, "MLKEM768,X25519MLKEM768,X25519", "MLKEM768,X25519")]
	[Arguments(TestProtocol.Tls13, "X25519MLKEM768,MLKEM1024,X25519,Secp256r1", "X25519MLKEM768,X25519")]
	[Arguments(TestProtocol.Tls13, "MLKEM1024,X25519MLKEM768", "MLKEM1024")]
	[Arguments(TestProtocol.Dtls13, "SecP384r1MLKEM1024,Secp521r1", "Secp521r1")]
	[Arguments(TestProtocol.Dtls13, "X25519,MLKEM512", "X25519")]
	[Arguments(TestProtocol.Dtls13, "MLKEM768,X25519MLKEM768,X25519", "X25519")]
	[Arguments(TestProtocol.Dtls13, "MLKEM1024,X25519MLKEM768", "MLKEM1024")]
	public async Task ClientKeyShares_AreItsFirstGroupWithoutMLKem_AndInTlsItsFirstWithIt(TestProtocol protocol, string groups, string expected)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [.. groups.Split(',').Select(Enum.Parse<TlsKeyExchangeGroup>)];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [clientOptions.KeyExchangeGroups[0], TlsKeyExchangeGroup.Secp384r1];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();
		ClientHello hello = ClientHelloIn(protocol, peers.ClientSent);
		List<KeyShareEntry> shares = ExtensionCodec.ParseClientKeyShares(hello.FindExtension(ExtensionType.KeyShare) ?? []);

		// In DTLS the share without ML-KEM keeps the first ClientHello small, and the server then asks for the group that it prefers; in TLS the share with ML-KEM goes beside it, in the order of supported_groups.
		// Without a group that lacks ML-KEM, the first of the list goes alone.
		await Assert.That(string.Join(',', shares.Select(static share => (TlsKeyExchangeGroup)share.Group))).IsEqualTo(expected);
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(clientOptions.KeyExchangeGroups[0]);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8422-4-2")]
	[Covers("8422-5.1-5")]
	[Covers("9325-4.2.1-5")]
	[Covers("9325-4.2.1-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Version12_UsesTheServersFirstCommonEcdheGroup(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.MLKEM768, TlsKeyExchangeGroup.SecP256r1MLKEM768, TlsKeyExchangeGroup.Secp521r1, TlsKeyExchangeGroup.Secp256r1];
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.MLKEM768, TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp521r1];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();
		ClientHello hello = ClientHelloIn(protocol, peers.ClientSent);

		// A 1.2-only ClientHello leaves out the groups with ML-KEM, which (D)TLS 1.3 alone uses, and the server passes over them.
		await Assert.That(Convert.ToHexString(hello.FindExtension(ExtensionType.SupportedGroups) ?? [])).IsEqualTo("000400170019");
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.Secp521r1);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8422-4-C1")]
	[MatrixDataSource]
	public async Task Version12ClientHello_WithoutSupportedGroups_GetsSecp256r1AndAnyCertificateCurve(
		[Matrix(TestProtocol.Tls12, TestProtocol.Dtls12)] TestProtocol protocol,
		[Matrix] bool serverHasSecp256r1)
	{
		// The server's certificate is on P-384, and its first group is secp384r1.
		using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
		using X509Certificate2 p384Certificate = TestCertificateFactory.CreateEcdsaSelfSigned(p384, "CN=P-384 localhost");
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(p384Certificate);
		DtlsServerOptions serverOptions = new()
		{
			ServerCertificateContexts = [TestCredentials.Context(p384Certificate)],
			KeyExchangeGroups = serverHasSecp256r1 ? [TlsKeyExchangeGroup.Secp384r1, TlsKeyExchangeGroup.Secp256r1] : [TlsKeyExchangeGroup.Secp384r1]
		};
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Without(extensions, ExtensionType.SupportedGroups), protocol.IsStream);

		if (!serverHasSecp256r1)
		{
			// RFC 8422, Section 4 leaves the curve to the server, which takes secp256r1 alone; without it, no ECDHE suite is left.
			TlsException? refused = await Assert.That(peers.Handshake).Throws<TlsException>();
			await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
			await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
			return;
		}

		peers.Handshake();

		// secp256r1 for the key exchange, though the server prefers secp384r1, and the certificate on P-384, as no list restricts it.
		await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.Secp256r1);
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8422-5.9-3")]
	[Covers("9325-4.5-2")]
	[Covers("9846-B.3.1.4-1")]
	[Covers("9847-D6")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task KeyExchangeGroups_AreValidated(TestProtocol protocol)
	{
		DtlsServerOptions empty = ServerOptions();
		empty.KeyExchangeGroups = [];
		// secp224r1, which this library does not implement (RFC 9847 deprecates it).
		DtlsServerOptions unknown = ServerOptions();
		unknown.KeyExchangeGroups = [(TlsKeyExchangeGroup)21];
		DtlsServerOptions kemsWith12 = ServerOptions();
		kemsWith12.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.MLKEM768];
		DtlsClientOptions clientKemsWith12 = ClientOptions(protocol);
		clientKemsWith12.KeyExchangeGroups = [TlsKeyExchangeGroup.MLKEM1024];
		DtlsServerOptions kemsOnly = ServerOptions(DtlsProtocols.Dtls13);
		kemsOnly.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.MLKEM512];
		DtlsServerOptions x25519With12 = ServerOptions();
		x25519With12.KeyExchangeGroups = [TlsKeyExchangeGroup.MLKEM768, TlsKeyExchangeGroup.X25519];

		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, empty)).Throws<ArgumentException>();
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, unknown)).Throws<ArgumentOutOfRangeException>();
		// 1.2 ECDHE suites cannot use a group with ML-KEM, but X25519 serves them (RFC 8422, Section 5.1.1).
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, kemsWith12)).Throws<ArgumentException>();
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, clientKemsWith12)).Throws<ArgumentException>();
		using TlsConfigurationBase kemsOnlyConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, kemsOnly);
		using TlsConfigurationBase x25519Configuration = ProtocolPeers.CreateServerConfiguration(protocol, x25519With12);
	}

	private static IEnumerable<CipherSuiteInfo> OfferedSuites(TestProtocol protocol, DtlsClientOptions options)
	{
		return FirstClientHello(protocol, options).CipherSuites.Select(CipherSuiteInfo.Find).OfType<CipherSuiteInfo>();
	}

	/// <summary>Reads the extensions of an EncryptedExtensions body.</summary>
	private static List<Extension> ParseExtensions(byte[] body)
	{
		BufferReader reader = new(body);
		return Extension.ParseList(reader.ReadVector16());
	}

	/// <summary>A server with its certificate that knows the PSK of the identity device-1 as well.</summary>
	private DtlsServerOptions CertificateServerOptionsWithPsk(DtlsProtocols protocols = AllProtocols)
	{
		DtlsServerOptions options = ServerOptions(protocols);
		options.PskKeyResolver = PskServerOptions().PskKeyResolver;
		return options;
	}

	/// <summary>Has a ServerHello that is no HelloRetryRequest select the client's first PSK, keeping or dropping its key share.</summary>
	private static Func<HandshakeType, byte[], byte[]> SelectPskInServerHello(bool keepKeyShare)
	{
		return (message, body) => message is HandshakeType.ServerHello && ServerHello.Parse(body) is { IsHelloRetryRequest: false } hello
			? With(hello, extensions: [.. keepKeyShare ? hello.Extensions : Without(hello.Extensions, ExtensionType.KeyShare), new Extension(ExtensionType.PreSharedKey, ExtensionCodec.WriteUInt16(0))]).Encode()
			: body;
	}

	/// <summary>Lists secp384r1 and secp256r1 in the supported_groups that the server reads, whatever the client lists itself.</summary>
	private static Func<HandshakeType, byte[], byte[]> ListBothCurvesToTheServer(TestProtocol protocol)
	{
		byte[] bothCurves = ExtensionCodec.WriteUInt16List([(ushort)TlsKeyExchangeGroup.Secp384r1, (ushort)TlsKeyExchangeGroup.Secp256r1]);
		return EditClientHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.SupportedGroups, bothCurves)), protocol.IsStream);
	}
}
