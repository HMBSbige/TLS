using Tls.Protocol;
using static Tls.Tests.Conformance.HandshakeEdits;
using static Tls.Tests.RememberedKeyExchangeGroupTests;

namespace Tls.Tests;

/// <summary>The key shares of the first 1.3 ClientHello that InitialKeyShareGroups lists (RFC 9846, Section 4.3.8).</summary>
public class InitialKeyShareGroupTests : DtlsTestBase
{
	[Test]
	[Covers("9846-4.3.8-4")]
	[Covers("9846-4.3.8-5")]
	[Arguments(true, TlsKeyExchangeGroup.X25519MLKEM768)]
	[Arguments(false, TlsKeyExchangeGroup.X25519)]
	public async Task HybridAndX25519_ReachServersWithAndWithoutTheHybridWithoutARetry(bool hybridServer, TlsKeyExchangeGroup expected)
	{
		// Without the cookie exchange a server answers the first ClientHello at once when it carries a key share of the group the server takes; the second server supports X25519 and secp256r1 alone, so it takes the later share.
		using DtlsConfiguration clientContext = HybridAndX25519Client();
		using DtlsConfiguration defaultContext = ClientContext(DtlsProtocols.Dtls13);
		DtlsServerOptions serverOptions = ServerOptionsWithoutCookies();
		serverOptions.KeyExchangeGroups = hybridServer ? null : [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);

		Attempt attempt = Connect(clientContext, serverContext);
		Attempt reference = Connect(defaultContext, serverContext);

		// 9846-4.3.8-4 and -5: the key shares "MUST appear in the same order" as supported_groups, of which they "MAY be a non-contiguous subset"; supported_groups keeps the default list.
		// The hybrid share takes the first ClientHello over one datagram.
		await Assert.That((attempt.KeyShares, attempt.Retried, attempt.Group)).IsEqualTo(("X25519MLKEM768:1216,X25519:32", false, expected));
		await Assert.That(attempt.SupportedGroups).IsEqualTo(reference.SupportedGroups);
		await Assert.That(attempt.FirstFlightDatagrams).IsEqualTo(2);
	}

	[Test]
	[Covers("9846-4.3.8-8")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task KeySharesOfAHybridAndOfItsEcdheGroup_AreGeneratedIndependently(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.X25519];
		List<KeyShareEntry> shares = ExtensionCodec.ParseClientKeyShares(Conformance.ConformanceHandshake.FirstClientHello(protocol, options).FindExtension(ExtensionType.KeyShare) ?? []);

		// 9846-4.3.8-8: "The key_exchange values for each KeyShareEntry MUST be generated independently."
		// The X25519MLKEM768 share ends with an X25519 public key, after the 1184 bytes of the ML-KEM-768 encapsulation key (RFC 10024, Section 4.1), which is not that of the X25519 share.
		await Assert.That(shares).Count().IsEqualTo(2);
		await Assert.That(Convert.ToHexString(shares[0].KeyExchange.Span.Slice(1184))).IsNotEqualTo(Convert.ToHexString(shares[1].KeyExchange.Span));
	}

	[Test]
	[Covers("9846-4.3.8-17")]
	public async Task ServerThatPrefersAGroupWithoutAKeyShare_AsksForItAndGetsItAlone()
	{
		// The server prefers secp256r1, which the client lists without a key share.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.X25519];
		clientOptions.UseGrease = true;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		DtlsServerOptions serverOptions = ServerOptionsWithoutCookies();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.X25519];
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);

		Attempt attempt = Connect(clientContext, serverContext);

		// 9846-4.3.8-17: the client "MUST replace the original "key_share" extension with one containing only a new KeyShareEntry for the group indicated in the selected_group field"; both shares of the first ClientHello go, and its GREASE share with them.
		await Assert.That(attempt.KeyShares).EndsWith("X25519MLKEM768:1216,X25519:32");
		await Assert.That((attempt.Retried, attempt.RetryKeyShares, attempt.Group)).IsEqualTo((true, "Secp256r1:65", TlsKeyExchangeGroup.Secp256r1));
	}

	[Test]
	[Covers("9846-4.2.2-2")]
	public async Task HelloRetryRequestForACookieAlone_KeepsEveryKeyShare()
	{
		// The default server asks for a cookie, and takes the hybrid, whose share the client sent.
		using DtlsConfiguration clientContext = HybridAndX25519Client();
		using DtlsConfiguration serverContext = ServerContext();

		Attempt attempt = Connect(clientContext, serverContext);

		// 9846-4.2.2-2: "the client MUST send the same ClientHello without modification", but for the cookie; key_share changes only for a group that the HelloRetryRequest names.
		await Assert.That((attempt.Retried, attempt.KeySharesRepeated, attempt.Group)).IsEqualTo((true, true, TlsKeyExchangeGroup.X25519MLKEM768));
	}

	[Test]
	[Covers("9846-4.3.8-1")]
	[Covers("9846-4.3.8-2")]
	public async Task EmptyList_SendsNoKeyShare_AndTheServerAsksForItsGroup()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.InitialKeyShareGroups = [];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptionsWithoutCookies());

		Attempt attempt = Connect(clientContext, serverContext);

		// 9846-4.3.8-1: "Clients MAY send an empty client_shares list to request group selection from the server, at the cost of an additional round trip"; the server names the first group of its list that the client lists.
		await Assert.That((attempt.KeyShares, attempt.FirstFlightDatagrams)).IsEqualTo(("", 1));
		await Assert.That((attempt.Retried, attempt.RetryKeyShares, attempt.Group)).IsEqualTo((true, "X25519MLKEM768:1216", TlsKeyExchangeGroup.X25519MLKEM768));
	}

	[Test]
	[Covers("9846-4.3.7-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task List_TurnsTheMemoryOfServerGroupsOff(TestProtocol protocol)
	{
		// RememberKeyExchangeGroups stays on, and the server asks for the hybrid each time.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519];
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, WithCookie(protocol, ServerOptions(), cookieRequired: false));

		Attempt first = RememberedKeyExchangeGroupTests.Connect(protocol, clientConfiguration, serverConfiguration);
		Attempt second = RememberedKeyExchangeGroupTests.Connect(protocol, clientConfiguration, serverConfiguration);

		// Reusing the remembered group would put the hybrid share in the second connection's first ClientHello.
		await Assert.That((first.KeyShares, first.Retried)).IsEqualTo(("X25519:32", true));
		await Assert.That((second.KeyShares, second.Retried)).IsEqualTo(("X25519:32", true));
	}

	[Test]
	[Covers("9846-4.3.8-3")]
	[Covers("9846-4.3.8-4")]
	[Covers("9846-4.3.8-9")]
	[Covers("9846-4.3.8-10")]
	[Arguments("Secp256r1", "X25519,X25519MLKEM768")]
	[Arguments("X25519,X25519", null)]
	[Arguments("X25519,Secp256r1,X25519", null)]
	[Arguments("X25519,X25519MLKEM768", null)]
	public async Task ListThatKeyShareCannotCarry_IsRefused(string initial, string? groups)
	{
		// A group the client does not list, one listed twice, adjacent or not, and the order of the default list reversed.
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.KeyExchangeGroups = groups is null ? null : Groups(groups);
		options.InitialKeyShareGroups = Groups(initial);

		ArgumentException? failure = await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentException>();

		// 9846-4.3.8-3, -4, -9 and -10: each key share is of a group of supported_groups, in its order and once; the context refuses a list that would break this.
		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.InitialKeyShareGroups));
	}

	[Test]
	public async Task UnknownGroup_IsRefused()
	{
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.InitialKeyShareGroups = [(TlsKeyExchangeGroup)0x1234];

		ArgumentOutOfRangeException? failure = await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentOutOfRangeException>();

		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.InitialKeyShareGroups));
	}

	[Test]
	[Arguments(true)]
	[Arguments(false)]
	public async Task PskWithoutForwardSecrecy_TakesNoKeyShare(bool empty)
	{
		DtlsClientOptions options = new()
		{
			PskIdentity = "device-1"u8.ToArray(),
			PskKey = PskKey,
			UsePskWithoutForwardSecrecy = true,
			InitialKeyShareGroups = empty ? [] : [TlsKeyExchangeGroup.X25519]
		};

		// psk_ke uses no key share (RFC 9846, Section 4.3.9), so a PSK-only client takes an empty initial group list and refuses any other.
		if (empty)
		{
			using DtlsConfiguration context = DtlsConfiguration.CreateClient(options);
			await Assert.That(context).IsNotNull();
		}
		else
		{
			ArgumentException? failure = await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentException>();
			await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.InitialKeyShareGroups));
		}
	}

	[Test]
	[Covers("9846-4.3.8-15")]
	[Covers("9846-4.3.8-16")]
	public async Task HelloRetryRequestForTheGroupOfALaterKeyShare_IsRefusedWithIllegalParameter()
	{
		// The client sends secp256r1 and secp384r1 shares.
		// The server takes X25519, the first group of its list that the client lists, and asks for it; the edit asks for secp384r1 instead, whose share the client sent second.
		Extension keyShare = new(ExtensionType.KeyShare, ExtensionCodec.WriteUInt16((ushort)TlsKeyExchangeGroup.Secp384r1));

		TlsAlertDescription? alert = ClientRefusal(TwoEcdheSharesClient(), ServerOptions(), hello => hello.IsHelloRetryRequest ? With(hello, extensions: [.. Without(hello.Extensions, ExtensionType.KeyShare), keyShare]) : null);

		// 9846-4.3.8-15 and -16: selected_group must not be "a group which was provided in the "key_share" extension in the original ClientHello", any of its shares; otherwise "the client MUST abort the handshake with an "illegal_parameter" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	public async Task ServerHelloInAGroupWithoutAKeyShare_IsRefusedWithIllegalParameter()
	{
		// The server takes secp384r1, whose share the client sent second; the edit names X25519, which the client lists without a share.
		DtlsServerOptions serverOptions = ServerOptionsWithoutCookies();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];

		TlsAlertDescription? alert = ClientRefusal(TwoEcdheSharesClient(), serverOptions, static hello =>
		{
			KeyShareEntry share = ExtensionCodec.ParseServerKeyShare(hello.FindExtension(ExtensionType.KeyShare) ?? []);
			return With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.KeyShare, ExtensionCodec.WriteServerKeyShare(share with { Group = (ushort)TlsKeyExchangeGroup.X25519 }))));
		});

		// The server answers one of the key shares of the ClientHello (RFC 9846, Section 4.3.8), which a group without one cannot be.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	public async Task ServerHelloInTheGroupOfTheLaterKeyShare_Completes()
	{
		DtlsServerOptions serverOptions = ServerOptionsWithoutCookies();
		serverOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp384r1];
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(TwoEcdheSharesClient());
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);

		Attempt attempt = Connect(clientContext, serverContext);

		await Assert.That((attempt.KeyShares, attempt.Retried, attempt.Group)).IsEqualTo(("Secp256r1:65,Secp384r1:97", false, TlsKeyExchangeGroup.Secp384r1));
	}

	/// <summary>A DTLS 1.3 client whose first ClientHello carries X25519MLKEM768 and X25519 key shares, with the default groups.</summary>
	private DtlsConfiguration HybridAndX25519Client()
	{
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519MLKEM768, TlsKeyExchangeGroup.X25519];
		return DtlsConfiguration.CreateClient(options);
	}

	/// <summary>A DTLS 1.3 client that lists secp256r1, secp384r1 and X25519 and sends secp256r1 and secp384r1 key shares, which keep each hello in one record.</summary>
	private DtlsClientOptions TwoEcdheSharesClient()
	{
		DtlsClientOptions options = ClientOptions(DtlsProtocols.Dtls13);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1, TlsKeyExchangeGroup.X25519];
		options.InitialKeyShareGroups = [TlsKeyExchangeGroup.Secp256r1, TlsKeyExchangeGroup.Secp384r1];
		return options;
	}

	private static Attempt Connect(DtlsConfiguration clientContext, DtlsConfiguration serverContext)
	{
		return RememberedKeyExchangeGroupTests.Connect(clientContext, serverContext);
	}

	private DtlsServerOptions ServerOptionsWithoutCookies()
	{
		DtlsServerOptions options = ServerOptions();
		options.CookieRequired = false;
		return options;
	}

	private static List<TlsKeyExchangeGroup> Groups(string names)
	{
		return [.. names.Split(',').Select(Enum.Parse<TlsKeyExchangeGroup>)];
	}
}
