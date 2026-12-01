using System.Net.Security;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>
/// The library permits sub-16-byte PSKs only for TLS or DTLS 1.2 with AllowShortPskKey (RFC 4279, Section 5.3 and RFC 9257, Section 6).
/// </summary>
public class ShortPskTests : DtlsTestBase
{
	private static readonly byte[] ShortKey = "8bytekey"u8.ToArray();

	private static DtlsClientOptions ShortKeyClientOptions(DtlsProtocols protocols = AllProtocols, params TlsCipherSuite[] suites)
	{
		return ShortKeyClientOptions(TestProtocol.Dtls.WithVersions(protocols), suites);
	}

	private static DtlsClientOptions ShortKeyClientOptions(TestProtocol protocol, params TlsCipherSuite[] suites)
	{
		return new DtlsClientOptions
		{
			PskIdentity = "device-1"u8.ToArray(),
			PskKey = ShortKey,
			AllowShortPskKey = true,
			EnabledProtocols = protocol.Versions,
			CipherSuites = suites is [] ? null : [.. suites]
		};
	}

	private static DtlsServerOptions ShortKeyServerOptions(bool allowShortKey, DtlsProtocols protocols = AllProtocols)
	{
		return new DtlsServerOptions
		{
			PskKeyResolver = ResolveShortKey,
			AllowShortPskKey = allowShortKey,
			EnabledProtocols = protocols,
			CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8]
		};
	}

	private static ValueTask<ReadOnlyMemory<byte>?> ResolveShortKey(ReadOnlyMemory<byte> identity, CancellationToken cancellationToken)
	{
		return ValueTask.FromResult(identity.Span.SequenceEqual("device-1"u8) ? new ReadOnlyMemory<byte>?(ShortKey) : null);
	}

	[Test]
	[Covers("4279-5.3-2")]
	[Covers("7925-4.2-3")]
	[MatrixDataSource]
	public async Task HandshakeOf12_WithTheOptionOnBothSides_Succeeds([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_PSK_WITH_AES_128_CCM_8)] TlsCipherSuite suite)
	{
		using ProtocolPeers peers = new(protocol, ShortKeyClientOptions(protocol, suite), ShortKeyServerOptions(allowShortKey: true));
		peers.Handshake();

		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls12));
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	public async Task Dtls12Transports_WithTheOptionOnBothSides_Connect(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ShortKeyClientOptions(DtlsProtocols.Dtls12));
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ShortKeyServerOptions(allowShortKey: true));

		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(server.ConnectionInfo?.CipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[Covers("4279-5.3-2")]
	[Covers("9257-6-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientWithoutTheOption_IsRejected(TestProtocol protocol)
	{
		DtlsClientOptions options = ShortKeyClientOptions(protocol);
		options.AllowShortPskKey = false;

		// RFC 9257, Section 6: a PSK MUST be at least 128 bits long, unless the caller opts in for 1.2.
		ArgumentException? failure = await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, options)).Throws<ArgumentException>();
		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.PskKey));
	}

	[Test]
	public async Task EmptyKey_IsRejectedWithTheOption()
	{
		DtlsClientOptions options = ShortKeyClientOptions(DtlsProtocols.Dtls12);
		options.PskKey = ReadOnlyMemory<byte>.Empty;

		await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentException>();
	}

	[Test]
	[Covers("4279-5.3-2")]
	[Covers("9257-6-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerWithoutTheOption_RejectsTheKey(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ShortKeyClientOptions(protocol), ShortKeyServerOptions(allowShortKey: false));

		// The peers hand the resolver's key to SetPreSharedKey, which refuses it.
		ArgumentException? failure = await Assert.That(peers.Handshake).Throws<ArgumentException>();
		await Assert.That(failure?.ParamName).IsEqualTo("key");
	}

	[Test]
	[Covers("9257-6-2")]
	[Covers("9846-4.3.1-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientOf13_OffersTheShortKeyOnlyTo12(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ShortKeyClientOptions(protocol), ShortKeyServerOptions(allowShortKey: true, DtlsProtocols.Dtls12));
		peers.Handshake();
		ClientHello hello = Conformance.ConformanceHandshake.ClientHelloIn(protocol, peers.ClientSent);
		List<ushort> versions = ExtensionCodec.ParseUInt16List(hello.FindExtension(ExtensionType.SupportedVersions) ?? throw new InvalidOperationException("No supported_versions."), 1);

		// RFC 9257, Section 6: 1.3 never uses the key, so its ClientHello carries no pre_shared_key for it.
		await Assert.That(versions).Contains(ProtocolVersion.Version13(protocol.IsStream));
		await Assert.That(hello.FindExtension(ExtensionType.PreSharedKey)).IsNull();
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls12));
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	public async Task ShortKey_DoesNotNeedASha256Dtls13Suite()
	{
		// SHA-256 is the default hash for an external PSK (RFC 9846, Section 4.3.11), but this short key is eligible only for DTLS 1.2.
		using DtlsEngine client = ClientEngine(ShortKeyClientOptions(AllProtocols, TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256));
		using DtlsEngine server = ServerEngine(ShortKeyServerOptions(allowShortKey: true, DtlsProtocols.Dtls12));
		new SessionPump(client, server).Handshake();

		await Assert.That(client.NegotiatedCipherSuite).IsEqualTo(TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
	}

	[Test]
	public async Task ShortKey_WithoutADtls12PskSuite_IsRejected()
	{
		DtlsClientOptions options = ShortKeyClientOptions(DtlsProtocols.Dtls13);

		ArgumentException? failure = await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentException>();
		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.CipherSuites));
	}

	[Test]
	public async Task ShortKey_WithPskWithoutForwardSecrecy_IsRejected()
	{
		DtlsClientOptions options = ShortKeyClientOptions();
		options.UsePskWithoutForwardSecrecy = true;

		// psk_ke exists in 1.3 only, which never uses the key.
		ArgumentException? failure = await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentException>();
		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.UsePskWithoutForwardSecrecy));
	}

	[Test]
	public async Task Dtls13Transport_TakesAShortKeyForAnUnknownIdentity_AndFallsBackToItsCertificate(CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = ClientOptionsWithPsk(TestProtocol.Dtls13, pskKeOnly: false);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.PskKeyResolver = ResolveShortKey;
		serverOptions.AllowShortPskKey = true;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);

		// DtlsTransport does not abort with internal_error, as it does for a short key without the option.
		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(client.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[Covers("9257-6-2")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Dtls13Server_TakesAShortKeyForAnUnknownIdentity_WithoutAFallback(bool withoutForwardSecrecy)
	{
		// The missing certificate or missing key share rules out certificate authentication.
		DtlsClientOptions clientOptions = ClientOptionsWithPsk(TestProtocol.Dtls13, withoutForwardSecrecy);
		DtlsServerOptions serverOptions = withoutForwardSecrecy ? ServerOptions() : ShortKeyServerOptions(allowShortKey: true);
		serverOptions.PskKeyResolver = ResolveShortKey;
		serverOptions.AllowShortPskKey = true;
		serverOptions.AllowPskWithoutForwardSecrecy = withoutForwardSecrecy;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);

		Exception? thrown = await Assert.That(() => new SessionPump(client, server).Handshake()).Throws<Exception>();
		TlsException? failure = thrown as TlsException ?? thrown?.InnerException as TlsException;

		// Refused as an unknown identity, before any binder check, with the alert a wrong key also gets (RFC 9846, Section 6.2).
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.DecryptError);
		await Assert.That(failure?.Message).Contains("Unknown PSK identity");
	}
}
