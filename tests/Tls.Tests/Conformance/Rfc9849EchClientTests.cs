using System.Security.Cryptography;
using Tls.Protocol;
using static Tls.Tests.Conformance.HandshakeEdits;
using Hpke = Tls.Crypto.Hpke;
using HpkeKem = Tls.Crypto.HpkeKem;

namespace Tls.Tests.Conformance;

/// <summary>The client's side of Encrypted Client Hello (RFC 9849, Section 6), over TLS and DTLS: the configs it takes and what it refuses from a server.</summary>
public class Rfc9849EchClientTests : EncryptedClientHelloTestBase
{
	private static readonly EchCipherSuite[] Suites = [new(Hpke.HkdfSha256, Hpke.Aes128Gcm)];

	[Test]
	[Covers("9849-6.1.4-1")]
	[Arguments(TestProtocol.Tls, 7)]
	[Arguments(TestProtocol.Tls, 9)]
	[Arguments(TestProtocol.Dtls, 7)]
	[Arguments(TestProtocol.Dtls, 9)]
	public async Task HelloRetryRequestConfirmation_OfAnotherLength_IsRefusedWithDecodeError(TestProtocol protocol, int length)
	{
		// RFC 9849, Section 6.1.4: the extension of a HelloRetryRequest holds eight bytes.
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), SharedServerOptions(RetryGroups(protocol), [Key]));

		TlsAlertDescription? alert = ConformanceHandshake.ClientRefusal(peers, hello => hello.IsHelloRetryRequest
			? With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, new byte[length])))
			: null);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9849-6.2.1-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Grease_ChecksTheHelloRetryRequestExtensionAndOtherwiseIgnoresIt(TestProtocol protocol)
	{
		// RFC 9849, Section 6.2.1: a client that sent GREASE ECH checks the extension and ignores it, so eight random bytes pass.
		using ProtocolPeers ignoring = Peers(protocol, ClientOptions(default, protocol), SharedServerOptions(RetryGroups(protocol)));
		using ProtocolPeers refusing = Peers(protocol, ClientOptions(default, protocol), SharedServerOptions(RetryGroups(protocol)));

		TlsAlertDescription? ignored = ConformanceHandshake.ClientRefusal(ignoring, hello => hello.IsHelloRetryRequest
			? With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, RandomNumberGenerator.GetBytes(8))])
			: null);
		TlsAlertDescription? refused = ConformanceHandshake.ClientRefusal(refusing, hello => hello.IsHelloRetryRequest
			? With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, new byte[9])])
			: null);

		await Assert.That(ignored).IsNull();
		await Assert.That(refused).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HelloRetryRequestExtension_WithoutAnOffer_IsRefusedWithUnsupportedExtension(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(default, protocol);
		options.UseEncryptedClientHelloGrease = false;
		using ProtocolPeers peers = Peers(protocol, options, SharedServerOptions(RetryGroups(protocol)));

		TlsAlertDescription? alert = ConformanceHandshake.ClientRefusal(peers, hello => hello.IsHelloRetryRequest
			? With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, new byte[8])])
			: null);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("9849-6.1.5-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerHelloWithoutConfirmation_AfterAHelloRetryRequestThatAccepted_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// RFC 9849, Section 6.1.5: a HelloRetryRequest that confirmed ECH binds the ServerHello to confirm it too.
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), SharedServerOptions(RetryGroups(protocol), [Key]));
		bool retried = false;

		TlsAlertDescription? alert = ConformanceHandshake.ClientRefusal(peers, hello =>
		{
			if (hello.IsHelloRetryRequest)
			{
				retried = true;
				return null;
			}

			byte[] random = [.. hello.Random];
			random[^1] ^= 1;
			return new ServerHello { LegacyVersion = hello.LegacyVersion, Random = random, SessionId = hello.SessionId, CipherSuite = hello.CipherSuite, Extensions = hello.Extensions };
		});

		await Assert.That(retried).IsTrue();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9849-6.1.2-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task RejectingServerThatResumes_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// RFC 9849, Section 6.1.2: the PSKs of the ClientHelloOuter are random, so a server that rejected ECH and selects one gets illegal_parameter.
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.PskIdentity = "device-1"u8.ToArray();
		options.PskKey = RandomNumberGenerator.GetBytes(32);
		using ProtocolPeers peers = Peers(protocol, options, SharedServerOptions([TlsKeyExchangeGroup.X25519]));

		TlsAlertDescription? alert = ConformanceHandshake.ClientRefusal(peers, static hello => hello.IsHelloRetryRequest
			? null
			: With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.PreSharedKey, ExtensionCodec.WriteUInt16(0))]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9849-5-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task RetryConfigs_AfterAnAcceptedEch_AreRefusedWithUnsupportedExtension(TestProtocol protocol)
	{
		// RFC 9849, Section 5: retry configs answer the outer extension only.
		TlsAlertDescription? alert = EncryptedExtensionsRefusal(protocol, ConfigList, extensions => [.. extensions, new Extension(ExtensionType.EncryptedClientHello, ConfigList)]);

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("9849-6.1.6-4")]
	[Covers("9849-6.2.1-4")]
	[MatrixDataSource]
	public async Task MalformedRetryConfigs_AreRefusedWithDecodeError([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix(false, true)] bool grease)
	{
		// RFC 9849, Sections 6.1.6 and 6.2.1: a client whose ECH the server rejected checks the syntax of the retry configs, and so does one that sent GREASE ECH, which keeps none.
		byte[] stale = grease ? [] : TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]);
		TlsAlertDescription? alert = EncryptedExtensionsRefusal(protocol, stale, extensions => Replace(extensions, new Extension(ExtensionType.EncryptedClientHello, [0xba, 0xdd, 0xec, 0xcc])));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task InvalidConfigList_IsRefusedWhenTheContextIsCreated(TestProtocol protocol)
	{
		byte[] list = ConfigList;

		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(list.AsMemory(0, list.Length - 1), protocol))).Throws<ArgumentException>();
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(list.AsMemory(1), protocol))).Throws<ArgumentException>();
		// ECH needs 1.3 (RFC 9849, Section 6.1).
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(list, protocol.WithVersions(DtlsProtocols.Dtls12)))).Throws<ArgumentException>();
	}

	[Test]
	[Covers("9849-4-1")]
	[Covers("9849-4-2")]
	[Covers("9849-4.2-2")]
	[Covers("9849-4.2-3")]
	[Covers("9849-4.2-4")]
	[Covers("9849-5-2")]
	[Covers("9849-6.1-1")]
	[Covers("9849-6.1.7-5")]
	[Covers("9849-6.1.7-8")]
	[Covers("9849-6.1.7-9")]
	[Covers("9849-6.1.7-10")]
	[Covers("9849-10.4-1")]
	[Covers("9180-7.1.4-1")]
	[Covers("9180-7.1.4-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task UnusableConfigs_AreSkippedForTheFirstUsableOne(TestProtocol protocol)
	{
		TlsEncryptedClientHelloKey later = TlsEncryptedClientHelloKey.Generate("later.example", 8);
		byte[] list = EchConfig.EncodeList([.. UnusableConfigs(), Key.Config.ToArray(), later.Config.ToArray()]);
		using ProtocolPeers peers = Peers(protocol, ClientOptions(list, protocol), ServerOptions(protocol));
		EchClientHello ech = EchClientHello.Parse(ReadClientHelloWithBody(protocol, peers.Start().Single()).Hello.FindExtension(ExtensionType.EncryptedClientHello) ?? []);

		// RFC 9849, Sections 4, 4.2, 6.1 and 6.1.7: another version, KEM or cipher suite, a mandatory extension or one twice, or a public_name that is no host name or reads as an IPv4 address make a config one to skip.
		await Assert.That(peers.Client.EncryptedClientHelloPublicName).IsEqualTo(PublicName);
		await Assert.That(ech.ConfigId).IsEqualTo((byte)7);
		await Assert.That(ech.CipherSuite).IsEqualTo(new EchCipherSuite(Hpke.HkdfSha256, Hpke.Aes128Gcm));
	}

	[Test]
	[Covers("9849-4.2-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ConfigExtensions_InAnyOrder_AreTaken(TestProtocol protocol)
	{
		// RFC 9849, Section 4.2: the extensions of an ECHConfig may come in any order; here two that clients ignore, the higher type first.
		// The client offers ECH with the config, and the server, whose key it is, decrypts.
		EchConfig config = EchConfig.Parse(Key.Config.Span);
		byte[] reordered = EchConfig.Encode(7, HpkeKem.X25519.Id, config.PublicKey, config.CipherSuites, 32, PublicName, [0x2A2A, 0x1A1A]);
		using ProtocolPeers peers = Peers(protocol, ClientOptions(EchConfig.EncodeList([reordered]), protocol), ServerOptions(protocol, keys: [new TlsEncryptedClientHelloKey(reordered, Key.PrivateKey)]));

		peers.Handshake();

		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(SecretName);
	}

	[Test]
	[Covers("9849-4.2-4")]
	[Covers("9849-6.1-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task RequiredEch_RefusesAContextWithoutAUsableConfig(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(EchConfig.EncodeList(UnusableConfigs()), protocol);
		options.EncryptedClientHelloRequired = true;
		DtlsClientOptions withoutList = ClientOptions(default, protocol);
		withoutList.EncryptedClientHelloRequired = true;
		DtlsClientOptions usable = ClientOptions(ConfigList, protocol);
		usable.EncryptedClientHelloRequired = true;

		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, options)).Throws<ArgumentException>();
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, withoutList)).Throws<ArgumentException>();
		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(protocol, usable);
	}

	[Test]
	[Covers("9849-6.1-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task NoUsableConfig_SendsGrease(TestProtocol protocol)
	{
		using ProtocolPeers peers = Peers(protocol, ClientOptions(EchConfig.EncodeList(UnusableConfigs()), protocol), ServerOptions(protocol));
		ClientHello hello = ReadClientHelloWithBody(protocol, peers.Start().Single()).Hello;

		// RFC 9849, Section 6.1: without a compatible config the client proceeds with GREASE ECH (Section 6.2).
		await Assert.That(peers.Client.EncryptedClientHelloPublicName).IsNull();
		await Assert.That(hello.FindExtension(ExtensionType.EncryptedClientHello)).IsNotNull();
	}

	[Test]
	[Covers("9849-6.1.7-10")]
	[RunsTls]
	[RunsDtls]
	[Arguments("192.0.2.1")]
	[Arguments("0x7f")]
	[Arguments("host.0X1F")]
	[Arguments("under_score.example")]
	[Arguments("-dash.example")]
	[Arguments("example.")]
	[Arguments(".example")]
	[Arguments("exämple.org")]
	public async Task Generate_RefusesAPublicNameThatIsNoHostName(string name)
	{
		// The keys serve servers of either protocol alike.
		await Assert.That(() => TlsEncryptedClientHelloKey.Generate(name, 1)).Throws<ArgumentException>();
	}

	[Test]
	public async Task CreateConfigList_ListsTheConfigsInOrder()
	{
		TlsEncryptedClientHelloKey second = TlsEncryptedClientHelloKey.Generate("other.example", 8);
		List<EchConfig> configs = EchConfig.ParseList(TlsEncryptedClientHelloKey.CreateConfigList([Key, second]), out int count);

		await Assert.That(count).IsEqualTo(2);
		await Assert.That(string.Join(",", configs.Select(static config => $"{config.ConfigId}:{config.PublicName}:{config.MaximumNameLength}"))).IsEqualTo("7:public.example:32,8:other.example:0");
		await Assert.That(configs).All(static config => config.IsUsable && config.CipherSuites.Count is 3);
	}

	[Test]
	[Arguments("empty")]
	[Arguments("header")]
	[Arguments("short")]
	[Arguments("long")]
	[Arguments("contents")]
	[Arguments("null")]
	public async Task CreateConfigList_RefusesAKeyWhoseConfigIsNotOneWholeECHConfig(string config)
	{
		byte[] whole = Key.Config.ToArray();
		TlsEncryptedClientHelloKey key = config switch
		{
			"empty" => new TlsEncryptedClientHelloKey(default, default),
			// The config version lacks its two-byte contents length.
			"header" => new TlsEncryptedClientHelloKey(whole.AsMemory(0, 2), default),
			// A length that runs past the config, or stops short of its end, which a list would read into the next config.
			"short" => new TlsEncryptedClientHelloKey(whole.AsMemory(0, whole.Length - 1), Key.PrivateKey),
			"long" => new TlsEncryptedClientHelloKey((byte[])[.. whole, 0], Key.PrivateKey),
			// Of the version this library knows, but with contents that do not decode.
			"contents" => new TlsEncryptedClientHelloKey((byte[])[.. whole.AsSpan(0, 2), 0, 1, 7], default),
			_ => null!
		};

		// Each would make a list that ParseList refuses, or reads otherwise, so that the error would come only when a client is configured with it.
		await Assert.That(() => TlsEncryptedClientHelloKey.CreateConfigList([Key, key])).Throws<ArgumentException>().WithParameterName("keys");
	}

	[Test]
	public async Task CreateConfigList_TakesAConfigOfAnotherVersion_WhichClientsSkip()
	{
		// RFC 9849, Section 4: a client skips a config of a version that it does not know by its length, so such a config may be listed beside one it knows.
		TlsEncryptedClientHelloKey future = new((byte[])[0xba, 0xdd, 0x00, 0x02, 1, 2], default);
		List<EchConfig> configs = EchConfig.ParseList(TlsEncryptedClientHelloKey.CreateConfigList([future, Key]), out int count);

		await Assert.That(count).IsEqualTo(2);
		await Assert.That(configs.Single().ConfigId).IsEqualTo(Key.Config.Span[4]);
	}

	/// <summary>Configs that a client skips, each with a public name of its own.</summary>
	private byte[][] UnusableConfigs()
	{
		byte[] publicKey = EchConfig.Parse(Key.Config.Span).PublicKey;
		byte[] offCurve = EchConfig.Parse(TlsEncryptedClientHelloKey.Generate("curve.example", 10, kem: TlsHpkeKem.DhKemP256).Config.Span).PublicKey;
		offCurve[^1] ^= 1;
		return
		[
			// A version this library does not know, skipped by its length.
			[0xba, 0xdd, 0x00, 0x05, 1, 2, 3, 4, 5],
			EchConfig.Encode(1, 0x6666, [1, 2, 3, 4], Suites, 0, "kem.example"),
			EchConfig.Encode(2, HpkeKem.X25519.Id, publicKey, [new EchCipherSuite(0x1111, 0x2222), new EchCipherSuite(Hpke.HkdfSha256, 0x2222)], 0, "suite.example"),
			WithExtension(EchConfig.Encode(3, HpkeKem.X25519.Id, publicKey, Suites, 0, "mandatory.example"), 0xFAFA),
			EchConfig.Encode(4, HpkeKem.X25519.Id, publicKey, Suites, 0, "dns_names_have_no_underscores.example"),
			EchConfig.Encode(5, HpkeKem.X25519.Id, publicKey, Suites, 0, "198.51.100.1"),
			// A public key of small order, to which HPKE cannot encapsulate (RFC 9180, Section 7.1.4).
			EchConfig.Encode(6, HpkeKem.X25519.Id, [1, .. new byte[31]], Suites, 0, "small.example"),
			EchConfig.Encode(9, HpkeKem.X25519.Id, publicKey, Suites, 0, "twice.example", [0x2A2A, 0x2A2A]),
			// A point off the curve, which fails partial public key validation (RFC 9180, Section 7.1.4); a key of another length than its KEM's; and a KEM of the drafts of post-quantum HPKE, ML-KEM-768, which the library does not support.
			EchConfig.Encode(10, (ushort)TlsHpkeKem.DhKemP256, offCurve, Suites, 0, "curve.example"),
			EchConfig.Encode(11, (ushort)TlsHpkeKem.DhKemP384, publicKey, Suites, 0, "length.example"),
			EchConfig.Encode(12, 0x0041, new byte[1184], Suites, 0, "mlkem.example")
		];
	}

	/// <summary>
	/// The alert the client of <paramref name="protocol" /> refuses the server's EncryptedExtensions with, as <paramref name="edit" /> rewrites their extensions; the client offers ECH with <paramref name="configList" />, or GREASE ECH without one.
	/// </summary>
	private TlsAlertDescription? EncryptedExtensionsRefusal(TestProtocol protocol, ReadOnlyMemory<byte> configList, Func<List<Extension>, List<Extension>> edit)
	{
		using ProtocolPeers peers = Peers(protocol, ClientOptions(configList, protocol), SharedServerOptions([TlsKeyExchangeGroup.X25519], [Key]));
		peers.Server.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.EncryptedExtensions ? EncodeExtensions(edit(ParseEncryptedExtensions(body))) : body;

		return ConformanceHandshake.Refusal(peers.Handshake);
	}
}
