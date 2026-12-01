using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>The server's side of Encrypted Client Hello (RFC 9849, Section 7), over TLS and DTLS: what it refuses, the second ClientHello, and split mode.</summary>
public class Rfc9849EchServerTests : EncryptedClientHelloTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task MalformedOuterExtension_IsRefusedWithDecodeError(TestProtocol protocol)
	{
		// payload<1..2^16-1>: an empty payload does not decode.
		TlsAlertDescription? alert = FirstClientHelloRefusal(protocol, sent => ConformanceHandshake.EditClientHello(protocol, sent, hello =>
		{
			EchClientHello ech = EchClientHello.Parse(hello.FindExtension(ExtensionType.EncryptedClientHello) ?? []);
			return With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, EchClientHello.EncodeOuter(ech.CipherSuite, ech.ConfigId, ech.Enc, []))));
		}));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9849-7-1")]
	[Covers("9849-7-2")]
	[Covers("9849-7-4")]
	[MatrixDataSource]
	public async Task OtherTypes_AreRefusedByAServerWithKeys([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix((byte)1, (byte)2)] byte type)
	{
		// RFC 9849, Section 7: an unknown ECHClientHelloType, and an inner one at a server that decrypts ECH itself, are illegal_parameter.
		TlsAlertDescription? alert = FirstClientHelloRefusal(protocol, sent => ConformanceHandshake.EditClientHello(protocol, sent, hello => With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, [type])))));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	public async Task ServerHello_IsTheSameWhicheverContextTheInnerServerNameSelects()
	{
		// The contexts behind the public name differ in whether they allow the return routability check, which the ServerHello answers in the clear; the context with the ECH keys decides it, as it does the suite and the group.
		string allowing = ServerHelloShape(innerAllowsReturnRoutabilityCheck: true);
		string refusing = ServerHelloShape(innerAllowsReturnRoutabilityCheck: false);

		await Assert.That(refusing).IsEqualTo(allowing);
		await Assert.That(allowing).Contains($"{(ushort)ExtensionType.ReturnRoutabilityCheck}:0");
	}

	/// <summary>
	/// The cipher suite of the ServerHello that answers an accepted ECH, then the type and length of each of its extensions, when the inner server name selects a context that allows the return routability check or not; both sides offer connection IDs.
	/// </summary>
	private string ServerHelloShape(bool innerAllowsReturnRoutabilityCheck)
	{
		using DtlsConfiguration inner = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)], AllowReturnRoutabilityCheck = innerAllowsReturnRoutabilityCheck });
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions(cookieRequired: false, groups: [TlsKeyExchangeGroup.X25519]));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = new(clientContext, new DtlsEngineOptions { ConnectionId = new byte[] { 1, 2, 3, 4 } });
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { ConnectionId = new byte[] { 5, 6, 7, 8 } });
		client.Handshake([], out _);
		List<byte[]> flight = new SessionPump(client, server) { SelectedConfiguration = inner }.DeliverTo(server, SessionPump.Drain(client));
		ServerHello hello = server.IsEncryptedClientHelloAccepted ? ReadServerHello(flight[0]) ?? throw new InvalidOperationException("No ServerHello.") : throw new InvalidOperationException("The server did not accept ECH.");
		return string.Join(",", [$"{hello.CipherSuite:X4}", .. hello.Extensions.Select(static extension => $"{extension.Type}:{extension.Data.Length}")]);
	}

	[Test]
	public async Task InnerExtensionWithData_IsRefusedWithDecodeErrorByABackend()
	{
		// The inner variant is empty after its type (RFC 9849, Section 5), so data after it is decode_error (RFC 9846, Section 4.3).
		using DtlsConfiguration backendContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)] });
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(default));
		using DtlsEngine client = new(clientContext);
		using DtlsEngine backend = new(backendContext);
		client.Handshake([], out _);
		byte[] edited = EditClientHello(SessionPump.Drain(client).Single(), hello => With(hello, extensions: Insert(Without(hello.Extensions, ExtensionType.EncryptedClientHello), new Extension(ExtensionType.EncryptedClientHello, [1, 42]))));

		await Assert.That(Refusal(() => Receive(backend, [edited]))).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9849-5.1-6")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task NonZeroPadding_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		TlsAlertDescription? alert = FirstClientHelloRefusal(protocol, sent => Reseal(protocol, sent, static encoded =>
		{
			byte[] edited = [.. encoded];
			edited[^1] = 1;
			return edited;
		}));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9849-5.1-4")]
	[Covers("9849-5.1-7")]
	[CoversIndirectly("9849-5.1-8")]
	[Arguments(TestProtocol.Tls, "encrypted_client_hello")]
	[Arguments(TestProtocol.Tls, "missing")]
	[Arguments(TestProtocol.Tls, "reversed")]
	[Arguments(TestProtocol.Tls, "twice")]
	[Arguments(TestProtocol.Dtls, "encrypted_client_hello")]
	[Arguments(TestProtocol.Dtls, "missing")]
	[Arguments(TestProtocol.Dtls, "reversed")]
	[Arguments(TestProtocol.Dtls, "twice")]
	public async Task InvalidOuterExtensionReferences_AreRefusedWithIllegalParameter(TestProtocol protocol, string reference)
	{
		// RFC 9849, Section 5.1: a reference to encrypted_client_hello, to an extension the ClientHelloOuter lacks, out of its order, or twice.
		TlsAlertDescription? alert = FirstClientHelloRefusal(protocol, sent => Reseal(protocol, sent, encoded => EditEncodedHello(encoded, hello =>
		{
			List<ushort> types = EchClientHello.ParseOuterExtensions(hello.FindExtension(ExtensionType.EchOuterExtensions) ?? []);
			List<ushort> edited = reference switch
			{
				"encrypted_client_hello" => [.. types, (ushort)ExtensionType.EncryptedClientHello],
				"missing" => [.. types, 0x1234],
				"reversed" => [.. Enumerable.Reverse(types)],
				_ => [.. types, types[0]]
			};
			return With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.EchOuterExtensions, EchClientHello.EncodeOuterExtensions(edited))));
		}, protocol.IsStream)));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9849-7.1-5")]
	[Arguments(TestProtocol.Tls, "no inner extension")]
	[Arguments(TestProtocol.Tls, "1.2")]
	[Arguments(TestProtocol.Tls, "no supported_versions")]
	[Arguments(TestProtocol.Dtls, "no inner extension")]
	[Arguments(TestProtocol.Dtls, "1.2")]
	[Arguments(TestProtocol.Dtls, "no supported_versions")]
	public async Task InvalidClientHelloInner_IsRefusedWithIllegalParameter(TestProtocol protocol, string flaw)
	{
		// RFC 9849, Section 7.1: the ClientHelloInner carries the inner encrypted_client_hello and offers no 1.2 or below, which one without supported_versions does.
		List<ushort> versions = [ProtocolVersion.Version13(protocol.IsStream), ProtocolVersion.Version12(protocol.IsStream)];
		TlsAlertDescription? alert = FirstClientHelloRefusal(protocol, sent => Reseal(protocol, sent, encoded => EditEncodedHello(encoded, hello => flaw switch
		{
			"no inner extension" => With(hello, extensions: Without(hello.Extensions, ExtensionType.EncryptedClientHello)),
			"1.2" => With(hello, extensions: [.. Without(hello.Extensions, ExtensionType.SupportedVersions), new Extension(ExtensionType.SupportedVersions, ExtensionCodec.WriteUInt16List(versions, lengthSize: 1))]),
			_ => With(hello, extensions: Without(hello.Extensions, ExtensionType.SupportedVersions))
		}, protocol.IsStream)));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9846-4.2.2-7")]
	[Covers("9846-E.5-9")]
	[Arguments(TestProtocol.Tls, "ClientHelloOuter")]
	[Arguments(TestProtocol.Tls, "ClientHelloInner")]
	[Arguments(TestProtocol.Dtls, "ClientHelloOuter")]
	[Arguments(TestProtocol.Dtls, "ClientHelloInner")]
	public async Task ClientHelloWhoseLegacyVersionIsNot12_IsRefusedWithProtocolVersion(TestProtocol protocol, string which)
	{
		// 1.3 in legacy_version: in the ClientHelloOuter, which the server checks as it receives it, before it decrypts anything; or in the ClientHelloInner, resealed, which the server goes on with once it decrypts it (RFC 9849, Section 7.1).
		ushort later = ProtocolVersion.Version13(protocol.IsStream);
		TlsAlertDescription? alert = FirstClientHelloRefusal(protocol, sent => which is "ClientHelloOuter"
			? ConformanceHandshake.EditClientHello(protocol, sent, hello => HandshakeEdits.With(hello, version: later))
			: Reseal(protocol, sent, encoded => EditEncodedHello(encoded, hello => HandshakeEdits.With(hello, version: later), protocol.IsStream)));

		// RFC 9846, Section 4.2.2 and Appendix E.5: each ClientHello that says another version than 1.2 ends the handshake with protocol_version, the ClientHelloOuter and the ClientHelloInner alike.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.ProtocolVersion);
	}

	[Test]
	[Covers("9849-5-3")]
	[Covers("9849-7.1-6")]
	[Covers("9849-7.1-8")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Rejected_SendsTheKeysMarkedForRetry(TestProtocol protocol)
	{
		// Two keys: one that is no longer published, and the one that is; the client's config has the config_id of the second, but a key the server does not hold, so it does not decrypt.
		TlsEncryptedClientHelloKey retired = TlsEncryptedClientHelloKey.Generate(PublicName, 9, isRetryConfig: false);
		using ProtocolPeers peers = Peers(protocol, ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]), protocol), ServerOptions(protocol, keys: [retired, Key]));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		RunToFailure(peers);
		byte[]? retryConfigs = Extension.Find(ParseEncryptedExtensions(Single(sent, HandshakeType.EncryptedExtensions)), ExtensionType.EncryptedClientHello);

		// RFC 9849, Section 7.1: the configs marked for retry, and no other.
		await Assert.That(Convert.ToHexString(retryConfigs ?? [])).IsEqualTo(Convert.ToHexString(ConfigList));
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsFalse();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(PublicName);
	}

	[Test]
	[Covers("9849-4.1-1")]
	[Covers("9849-4.1-2")]
	[Covers("9849-7.1-2")]
	[Covers("9849-7.1-4")]
	[Covers("9849-8.1-2")]
	[Arguments(TestProtocol.Tls, true)]
	[Arguments(TestProtocol.Tls, false)]
	[Arguments(TestProtocol.Dtls, true)]
	[Arguments(TestProtocol.Dtls, false)]
	public async Task KeysWithTheSameConfigId_AreTriedInTurn(TestProtocol protocol, bool retiredConfig)
	{
		// RFC 9849, Section 7.1: the candidates are the configs whose config_id matches, and the server tries each until one decrypts.
		// Clients with cached configs can still use the retired key, which is absent from retry configs (Sections 4.1 and 8.1).
		// It shares the current key's config_id, which Section 4.1 asks servers to avoid.
		TlsEncryptedClientHelloKey retired = TlsEncryptedClientHelloKey.Generate(PublicName, 7, isRetryConfig: false);
		using ProtocolPeers peers = Peers(protocol, ClientOptions(retiredConfig ? TlsEncryptedClientHelloKey.CreateConfigList([retired]) : ConfigList, protocol), ServerOptions(protocol, keys: [retired, Key]));

		peers.Handshake();

		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(SecretName);
	}

	[Test]
	public async Task Accepted_SendsNoRetryConfigs()
	{
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions());
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(server);

		Pump(client, server).Handshake();

		await Assert.That(Extension.Find(ParseEncryptedExtensions(Single(sent, HandshakeType.EncryptedExtensions)), ExtensionType.EncryptedClientHello)).IsNull();
	}

	[Test]
	[Covers("9849-7.1.1-1")]
	[Covers("9849-7.1.1-2")]
	[Covers("9849-7.1.1-3")]
	[Arguments(TestProtocol.Tls, "missing", TlsAlertDescription.MissingExtension)]
	[Arguments(TestProtocol.Tls, "config_id", TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Tls, "enc", TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Tls, "payload", TlsAlertDescription.DecryptError)]
	[Arguments(TestProtocol.Dtls, "missing", TlsAlertDescription.MissingExtension)]
	[Arguments(TestProtocol.Dtls, "config_id", TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Dtls, "enc", TlsAlertDescription.IllegalParameter)]
	[Arguments(TestProtocol.Dtls, "payload", TlsAlertDescription.DecryptError)]
	public async Task SecondClientHelloOuter_MustFollowTheFirst(TestProtocol protocol, string flaw, TlsAlertDescription expected)
	{
		// RFC 9849, Section 7.1.1: after accepting ECH, the second ClientHelloOuter carries the extension with the same config_id and cipher suite and no enc, and its payload opens with the HPKE context of the first; the server, which answered statelessly, keeps that context's enc in its cookie.
		TlsAlertDescription? alert = SecondClientHelloRefusal(protocol, sent => ConformanceHandshake.EditClientHello(protocol, sent, hello =>
		{
			EchClientHello ech = EchClientHello.Parse(hello.FindExtension(ExtensionType.EncryptedClientHello) ?? []);
			byte[] payload = [.. ech.Payload];
			payload[0] ^= 1;
			return flaw switch
			{
				"missing" => With(hello, extensions: Without(hello.Extensions, ExtensionType.EncryptedClientHello)),
				"config_id" => With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, EchClientHello.EncodeOuter(ech.CipherSuite, (byte)(ech.ConfigId + 1), ech.Enc, ech.Payload)))),
				"enc" => With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, EchClientHello.EncodeOuter(ech.CipherSuite, ech.ConfigId, new byte[32], ech.Payload)))),
				_ => With(hello, extensions: Replace(hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, EchClientHello.EncodeOuter(ech.CipherSuite, ech.ConfigId, ech.Enc, payload))))
			};
		}));

		await Assert.That(alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("9849-5-5")]
	[Covers("9849-7.1-7")]
	[Covers("9849-10.8-1")]
	public async Task HelloRetryRequest_LooksTheSameWhetherTheServerAcceptsEchOrNot()
	{
		// RFC 9849, Section 10.10.4: real and GREASE ECH differ neither in the code points of the extensions sent in the clear nor in the length of messages.
		// A server that rejects ECH sends eight bytes, random to observers, where the confirmation goes (Section 7.1), and the cookie, which keeps the outcome, has the same length and shows nothing of it.
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions(groups: [TlsKeyExchangeGroup.X25519]));
		using DtlsConfiguration accepted = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsConfiguration stale = DtlsConfiguration.CreateClient(ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7, maximumNameLength: 32)])));
		using DtlsConfiguration grease = DtlsConfiguration.CreateClient(ClientOptions(ReadOnlyMemory<byte>.Empty));
		List<ServerHello> retries = [.. new[] { accepted, stale, grease }.Select(context => HelloRetryRequest(context, serverContext))];

		await Assert.That(retries.Select(static retry => string.Join(',', retry.Extensions.Select(static extension => extension.Type))).Distinct()).HasSingleItem();
		await Assert.That(retries).All(static retry => retry.FindExtension(ExtensionType.EncryptedClientHello) is { Length: EchClientHello.ConfirmationLength });
		await Assert.That(retries.Select(static retry => retry.Encode().Length).Distinct()).HasSingleItem();
		await Assert.That(retries.Select(static retry => Convert.ToHexString(retry.FindExtension(ExtensionType.EncryptedClientHello) ?? [])).Distinct()).Count().IsEqualTo(3);

		static ServerHello HelloRetryRequest(DtlsConfiguration clientContext, DtlsConfiguration serverContext)
		{
			using DtlsEngine client = new(clientContext);
			using DtlsEngine server = new(serverContext);
			client.Handshake([], out _);
			Receive(server, SessionPump.Drain(client));
			return ReadServerHello(SessionPump.Drain(server).Single()) ?? throw new InvalidOperationException("No HelloRetryRequest.");
		}
	}

	[Test]
	[Covers("9147-5.5-5")]
	[Covers("9849-7.1-7")]
	[Arguments("accepted")]
	[Arguments("stale")]
	[Arguments("grease")]
	[Arguments("none")]
	public async Task RetransmittedClientHello_GetsTheSameHelloRetryRequest(string ech)
	{
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions(groups: [TlsKeyExchangeGroup.X25519]));
		DtlsClientOptions clientOptions = ClientOptions(ech switch
		{
			"accepted" => ConfigList,
			"stale" => TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7, maximumNameLength: 32)]),
			_ => ReadOnlyMemory<byte>.Empty
		});
		clientOptions.UseEncryptedClientHelloGrease = ech is not "none";
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);

		// RFC 9147, Section 3.1: the server answers the retransmission with its HelloRetryRequest again, made anew as it keeps no state, and Section 5.5 forbids changing its bytes.
		// The cookie, and where ECH is rejected the bytes in place of the confirmation, are the same for the same ClientHello, so the HelloRetryRequest repeats whether the server accepted ECH or not (RFC 9849, Section 10.10.4).
		// Keys that rotate between the two answers give another cookie, so a difference is tried once more.
		(string first, string second) = HelloRetryRequests(clientContext, serverContext);
		if (first != second)
		{
			(first, second) = HelloRetryRequests(clientContext, serverContext);
		}

		await Assert.That(second).IsEqualTo(first);

		static (string First, string Second) HelloRetryRequests(DtlsConfiguration clientContext, DtlsConfiguration serverContext)
		{
			ManualTimeProvider time = new();
			using DtlsEngine client = new(clientContext, new DtlsEngineOptions { TimeProvider = time });
			using DtlsEngine server = new(serverContext);
			client.Handshake([], out _);
			List<byte[]> hello = SessionPump.Drain(client);
			time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer."));
			client.HandleTimeout();
			List<byte[]> helloAgain = SessionPump.Drain(client);
			Receive(server, hello);
			ServerHello first = ReadServerHello(SessionPump.Drain(server).Single()) ?? throw new InvalidOperationException("No HelloRetryRequest.");
			Receive(server, helloAgain);
			ServerHello second = ReadServerHello(SessionPump.Drain(server).Single()) ?? throw new InvalidOperationException("No HelloRetryRequest.");
			return (Convert.ToHexString(first.Encode()), Convert.ToHexString(second.Encode()));
		}
	}

	[Test]
	[Covers("9849-6.1.5-2")]
	[Covers("9849-7.1.1-1")]
	[CoversIndirectly("9180-9.7.1-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SecondClientHelloOuter_WithoutTheCookie_OpensWithTheEchTheSessionKept(TestProtocol protocol)
	{
		// RFC 9849, Section 6.1.5: the cookie belongs to the second ClientHelloInner, and a client may leave it out of the second ClientHelloOuter.
		// The session that sent the HelloRetryRequest kept the accepted ECH, opens the ClientHelloOuter with it and takes the cookie from the ClientHelloInner.
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), ProtocolTestBase.WithCookie(protocol, SharedServerOptions(RetryGroups(protocol), [Key]), cookieRequired: true));
		byte[] first = peers.Start().Single();
		(ClientHello firstOuter, byte[] firstBody) = ReadClientHelloWithBody(protocol, first);
		(_, _, TestHpkeContext context) = Open(firstOuter, firstBody);
		List<byte[]> second;
		using (context)
		{
			byte[] sent = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, [first])).Single();
			second = [WithoutOuterCookie(protocol, sent, context)];
		}

		Drive(peers, second);

		await Assert.That(ReadClientHelloWithBody(protocol, second[0]).Hello.FindExtension(ExtensionType.Cookie)).IsNull();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(SecretName);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9147-5.11-1")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task ClientHelloOf12ThatStartsOverAfterAHelloRetryRequest_ForgetsTheEchOfTheClientHelloAnswered(bool echAccepted)
	{
		// A DTLS server of both versions answers a ClientHello of DTLS 1.3, with an ECH that it accepts or none, with a HelloRetryRequest, and keeps the accepted ECH for the second ClientHelloOuter.
		// The client abandons that handshake and starts over with DTLS 1.2, which looks to the server like a new handshake with epoch 0 (RFC 9147, Section 5.11), so its second ClientHello, after the HelloVerifyRequest, is no ClientHelloOuter.
		DtlsServerOptions serverOptions = SharedServerOptions([TlsKeyExchangeGroup.X25519], [Key]);
		DtlsClientOptions abandonedOptions = ClientOptions(echAccepted ? ConfigList : default, DtlsProtocols.Dtls13);
		abandonedOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		using ProtocolPeers abandoned = new(TestProtocol.Dtls13, abandonedOptions, serverOptions);
		bool retried = abandoned.DeliverTo(abandoned.Server, abandoned.Start()).Count is not 0 && !abandoned.Server.IsHandshakeComplete;
		bool keptEch = abandoned.Server.IsEncryptedClientHelloAccepted;
		DtlsClientOptions restartedOptions = ClientOptions(default, DtlsProtocols.Dtls12);
		using DtlsConfiguration restartedConfiguration = DtlsConfiguration.CreateClient(restartedOptions);
		ManualTimeProvider time = new();
		using DtlsEngine restarted = new(restartedConfiguration, new DtlsEngineOptions { TimeProvider = time });
		restarted.Handshake([], out _);
		// The first record number of the new client is that of the abandoned ClientHello, which the server takes for a copy; its retransmission has the next.
		time.Advance(TimeSpan.FromSeconds(1));
		restarted.HandleTimeout();

		new SessionPump(restarted, (DtlsEngine)abandoned.Server).Handshake();

		await Assert.That(retried).IsTrue();
		await Assert.That(keptEch).IsEqualTo(echAccepted);
		await Assert.That(abandoned.Server.IsEncryptedClientHelloAccepted).IsFalse();
		await Assert.That(abandoned.Server.NegotiatedProtocol).IsEqualTo(TestProtocol.Dtls12);
		await Assert.That(restarted.IsHandshakeComplete).IsTrue();
	}

	[Test]
	public async Task MinimalClientHelloOuter_LeavesTheVersionToTheClientHelloInner()
	{
		// RFC 9849, Section 7.1: the server decides on ECH before it negotiates anything else, so a ClientHelloOuter that offers DTLS 1.2 alone still carries a ClientHelloInner of DTLS 1.3, for a session and for VerifyClientHello, which answers with a HelloRetryRequest.
		DtlsServerOptions options = SharedServerOptions(groups: [TlsKeyExchangeGroup.X25519], keys: [Key]);
		options.CookieRequired = false;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(options);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		client.Handshake([], out _);
		byte[] minimal = ResealIntoMinimalOuter(SessionPump.Drain(client).Single());
		byte[] response = new byte[1024];
		DtlsClientHelloStatus status = serverContext.VerifyClientHello(minimal, Address, response, out _);
		Receive(server, [minimal]);
		Complete(client, server);

		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
		await Assert.That((HandshakeType)response[RecordProtection.Dtls12HeaderSize]).IsEqualTo(HandshakeType.ServerHello);
		await Assert.That(server.NegotiatedProtocol).IsEqualTo(DtlsProtocols.Dtls13);
		await Assert.That(client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(server.IsEncryptedClientHelloAccepted).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9849-5-5")]
	[Covers("9849-7.2-1")]
	[Arguments(TestProtocol.Tls, false, TlsKeyExchangeGroup.X25519, false)]
	[Arguments(TestProtocol.Tls, false, TlsKeyExchangeGroup.Secp256r1, false)]
	[Arguments(TestProtocol.Tls, false, TlsKeyExchangeGroup.X25519, true)]
	[Arguments(TestProtocol.Tls, false, TlsKeyExchangeGroup.Secp256r1, true)]
	[Arguments(TestProtocol.Dtls, true, TlsKeyExchangeGroup.X25519, false)]
	[Arguments(TestProtocol.Dtls, false, TlsKeyExchangeGroup.Secp256r1, false)]
	[Arguments(TestProtocol.Dtls, false, TlsKeyExchangeGroup.X25519, false)]
	[Arguments(TestProtocol.Dtls, true, TlsKeyExchangeGroup.X25519, true)]
	[Arguments(TestProtocol.Dtls, false, TlsKeyExchangeGroup.Secp256r1, true)]
	public async Task Backend_ConfirmsTheClientHelloInnerThatAClientFacingServerPassesOn(TestProtocol protocol, bool cookieRequired, TlsKeyExchangeGroup preferred, bool declared)
	{
		// Split mode: a client-facing server, played by the test, decrypts each ClientHelloOuter and passes the ClientHelloInner on to a backend without ECH keys, which confirms ECH to the client (RFC 9849, Section 7.2), in a HelloRetryRequest too (Section 7.2.1), whether or not it is declared a backend.
		// The backend may request a DTLS cookie alone, request another key share, or accept the first ClientHello.
		// The selected groups keep each DTLS ClientHello in one datagram for forwarding.
		DtlsServerOptions backendOptions = new() { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)], KeyExchangeGroups = [preferred, TlsKeyExchangeGroup.X25519], IsEncryptedClientHelloBackend = declared };
		using ProtocolPeers peers = new(protocol, ClientOptions(ConfigList, protocol), ProtocolTestBase.WithCookie(protocol, backendOptions, cookieRequired));
		TestHpkeContext? context = null;
		try
		{
			List<byte[]> toServer = peers.Start();
			for (int round = 0; round < 16 && !(peers.Client.IsHandshakeComplete && peers.Server.IsHandshakeComplete); ++round)
			{
				List<byte[]> passed = [];
				foreach (byte[] sent in toServer)
				{
					passed.Add(PassOn(protocol, sent, ref context));
				}

				toServer = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, passed));
			}
		}
		finally
		{
			context?.Dispose();
		}

		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(SecretName);
		// The backend confirmed what it did not decrypt, and keeps no ClientHelloOuter, which never reached it.
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsFalse();
		await Assert.That(peers.Server.GetClientHelloOuterLength()).IsEqualTo(0);
		await Assert.That(peers.Server.TryGetClientHelloOuterBytes(new byte[4096], out _)).IsFalse();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientHelloOuter_ReachesNeitherTheSelectorNorTheTransportOfABackend(TestProtocol protocol, CancellationToken cancellationToken)
	{
		// Split mode: the client-facing server decrypted the ClientHelloOuter and passed the ClientHelloInner on to a backend without keys of its own, which confirms ECH (RFC 9849, Section 7.2).
		// A client stands in for the client-facing server here, with the inner encrypted_client_hello in its ClientHello, which the backend takes for the ClientHelloInner.
		// The backend asks for no cookie and no other key share, so that no HelloRetryRequest confirms ECH to a client that offered none.
		ReadOnlyMemory<byte> selectedOuter = new byte[1];
		ReadOnlyMemory<byte> selected = default;
		DtlsServerOptions backendOptions = ProtocolTestBase.WithCookie(protocol, new DtlsServerOptions { IsEncryptedClientHelloBackend = true, KeyExchangeGroups = [TlsKeyExchangeGroup.X25519] }, cookieRequired: false);
		DtlsServerOptions secretOptions = ProtocolTestBase.WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)], KeyExchangeGroups = [TlsKeyExchangeGroup.X25519] }, cookieRequired: false);
		using TlsConfigurationBase secretConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, secretOptions);
		using TlsConfigurationBase backend = ProtocolTransports.CreateRoutingServer(protocol, backendOptions, (clientHello, _) =>
		{
			selectedOuter = clientHello.ClientHelloOuterBytes;
			selected = clientHello.ClientHelloBytes;
			return ValueTask.FromResult<TlsConfigurationBase?>(clientHello.ServerName is SecretName ? secretConfiguration : null);
		});
		DtlsClientOptions clientOptions = ClientOptions(ReadOnlyMemory<byte>.Empty, protocol);
		clientOptions.UseEncryptedClientHelloGrease = false;
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		await using ProtocolTransports transports = new(protocol, clientConfiguration, backend);
		transports.Client.WithCore(core => core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Insert(extensions, new Extension(ExtensionType.EncryptedClientHello, EchClientHello.InnerExtension)), protocol.IsStream));
		await transports.HandshakeAsync(cancellationToken);
		byte[] hello = transports.Server.ClientHello.ToArray();

		// The ClientHello as the backend received it, the ClientHelloInner, is the one that the handshake went on with, and the backend saw no ClientHelloOuter, which it gives neither the selector nor the application, as a server without ECH.
		await Assert.That(selectedOuter.Length).IsEqualTo(0);
		await Assert.That(transports.Server.ClientHelloOuter.Length).IsEqualTo(0);
		await Assert.That(ClientHello.Parse(hello, protocol.IsStream).FindExtension(ExtensionType.EncryptedClientHello)).IsNotNull();
		await Assert.That(Convert.ToHexString(selected.Span)).IsEqualTo(Convert.ToHexString(hello));
		await Assert.That(transports.Client.RemoteCertificate?.Thumbprint).IsEqualTo(SecretCertificate.Thumbprint);
	}

	[Test]
	[Covers("9849-7-3")]
	[Arguments(TestProtocol.Tls, false)]
	[Arguments(TestProtocol.Tls, true)]
	[Arguments(TestProtocol.Dtls, false)]
	[Arguments(TestProtocol.Dtls, true)]
	public async Task DeclaredBackend_RefusesAClientHelloOuterWithIllegalParameter(TestProtocol protocol, bool grease)
	{
		// RFC 9849, Section 7: a backend of split mode, which clients reach only through the client-facing server, refuses the outer encrypted_client_hello, a GREASE one included, in a session and, in DTLS, in VerifyClientHello.
		// A server not declared a backend ignores it.
		DtlsServerOptions options = new() { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)], IsEncryptedClientHelloBackend = true };
		using ProtocolPeers peers = new(protocol, ClientOptions(grease ? default : ConfigList, protocol), options);
		byte[] hello = peers.Start().Single();
		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, [hello]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		if (!protocol.IsStream)
		{
			using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(options);
			byte[] response = new byte[64];
			DtlsClientHelloStatus status = serverContext.VerifyClientHello(hello, Address, response, out _);

			await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Rejected);
			await Assert.That((TlsAlertDescription)response[RecordProtection.Dtls12HeaderSize + 1]).IsEqualTo(TlsAlertDescription.IllegalParameter);
		}
	}

	[Test]
	[Arguments("keys")]
	[Arguments("DTLS 1.2")]
	public async Task DeclaredBackend_IsRefusedWithKeysOrWithoutDtls13(string flaw)
	{
		// A server with ECH keys is the client-facing server, not a backend; a backend serves DTLS 1.3.
		DtlsServerOptions options = new()
		{
			ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)],
			IsEncryptedClientHelloBackend = true,
			EncryptedClientHelloKeys = flaw is "keys" ? new TlsEncryptedClientHelloKeyRing([Key]) : null,
			EnabledProtocols = flaw is "keys" ? DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13 : DtlsProtocols.Dtls12
		};

		await Assert.That(() => DtlsConfiguration.CreateServer(options)).Throws<ArgumentException>();
	}

	[Test]
	[Covers("9849-7.2-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Backend_KeepsTheDowngradeSentinelWhenItNegotiates12(TestProtocol protocol)
	{
		// RFC 9849, Section 7.2: a backend that negotiates 1.2 does not confirm, which would overwrite the downgrade sentinel (RFC 9846, Section 4.2.3).
		DtlsServerOptions backendOptions = ProtocolTestBase.WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)] }, cookieRequired: false);
		using ProtocolPeers peers = new(protocol, ClientOptions(default, protocol.WithVersions(DtlsProtocols.Dtls12)), backendOptions);
		byte[] edited = ConformanceHandshake.EditClientHello(protocol, peers.Start().Single(), hello => With(hello, extensions: Insert(hello.Extensions, new Extension(ExtensionType.EncryptedClientHello, EchClientHello.InnerExtension))));

		List<byte[]> answer = peers.DeliverTo(peers.Server, [edited]);
		ServerHello? serverHello = ConformanceHandshake.ReadServerHello(protocol, answer[0]);

		await Assert.That(serverHello?.LegacyVersion).IsEqualTo(ProtocolVersion.Version12(protocol.IsStream));
		await Assert.That(serverHello?.HasDowngradeSentinel).IsTrue();
	}

	[Test]
	[Covers("9147-5.5-2")]
	[Arguments("listener")]
	[Arguments("transport")]
	public async Task StatelessAnswerLongerThanTheDatagramMtu_IsRefusedWhenTheServerIsMade(string server)
	{
		// Each stateless response to a ClientHello without a cookie must fit in a single datagram within DatagramMtu.
		// With ECH keys, the cookie of a HelloRetryRequest holds the enc of the ClientHelloOuter, which a P-521 key makes 133 bytes: such an answer would never go out, and the client would time out.
		// The ring may take such a key later, so 331 bytes are needed with any key, X25519 here.
		using DtlsConfiguration configuration = DtlsConfiguration.CreateServer(SharedServerOptions(keys: [Key]));
		DtlsEngineOptions small = new() { DatagramMtu = 330 };
		DtlsEngineOptions enough = new() { DatagramMtu = 331 };
		(IDatagramTransport _, IDatagramTransport inner) = ChannelDatagramTransport.CreatePair();

		Func<DtlsEngineOptions, IAsyncDisposable> create = server is "listener"
			? options => DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), configuration, new DtlsListenerOptions { EngineOptions = options })
			: options => new DtlsTransport(inner, configuration, options);
		ArgumentOutOfRangeException? failure = await Assert.That(() => create(small)).Throws<ArgumentOutOfRangeException>();
		await using IAsyncDisposable made = create(enough);

		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsEngineOptions.DatagramMtu));
		await Assert.That(failure?.Message).Contains("at least 331");
	}

	[Test]
	[Covers("9147-5.5-2")]
	[Arguments("listener")]
	[Arguments("transport")]
	public async Task StatelessAnswerLongerThanTheDatagramMtu_IsRefusedWhenTheApplicationSetsTheMtu(string server, CancellationToken cancellationToken)
	{
		// A server answers the ClientHello of a client that starts over from the address of a connection in one datagram, which crosses the connection's path: the application may lower the MTU of the connection as path MTU discovery finds a smaller path, but not below what the longest answer takes, by the rule that holds when the server is made.
		using DtlsConfiguration configuration = DtlsConfiguration.CreateServer(SharedServerOptions(keys: [Key]));
		using DtlsConfiguration clientConfiguration = DtlsConfiguration.CreateClient(ClientOptions(ConfigList, DtlsProtocols.Dtls13));
		await using DtlsListener? listener = server is "listener" ? DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), configuration) : null;
		(IDatagramTransport clientInner, IDatagramTransport serverInner) = ChannelDatagramTransport.CreatePair();
		await using DtlsTransport client = listener is not null
			? await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientConfiguration, cancellationToken: cancellationToken)
			: new DtlsTransport(clientInner, clientConfiguration);
		await using DtlsTransport connection = listener is not null ? await listener.AcceptAsync(cancellationToken) : new DtlsTransport(serverInner, configuration);
		if (listener is null)
		{
			await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), connection.HandshakeAsync(cancellationToken).AsTask());
		}

		ArgumentOutOfRangeException? failure = await Assert.That(() => connection.DatagramMtu = 330).Throws<ArgumentOutOfRangeException>();
		int kept = connection.DatagramMtu;
		connection.DatagramMtu = 331;

		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsEngineOptions.DatagramMtu));
		await Assert.That(failure?.Message).Contains("at least 331");
		await Assert.That(kept).IsEqualTo(new DtlsEngineOptions().DatagramMtu);
		await Assert.That(connection.DatagramMtu).IsEqualTo(331);
	}

	[Test]
	[Covers("9147-5.5-2")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task LongestStatelessHelloRetryRequest_FitsTheDatagramMtuThatTheServerTakes(bool echAccepted)
	{
		// The longest answer: a HelloRetryRequest that asks for secp256r1, under TLS_AES_256_GCM_SHA384, with the ECH state of a P-521 key, accepted or rejected alike (RFC 9849, Section 10.10.4).
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate(PublicName, 9, maximumNameLength: 32, kem: TlsHpkeKem.DhKemP521);
		DtlsServerOptions serverOptions = SharedServerOptions([TlsKeyExchangeGroup.Secp256r1], [key]);
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_256_GCM_SHA384];
		using DtlsConfiguration server = DtlsConfiguration.CreateServer(serverOptions);
		TlsEncryptedClientHelloKey stale = TlsEncryptedClientHelloKey.Generate(PublicName, 9, maximumNameLength: 32, kem: TlsHpkeKem.DhKemP521);
		using DtlsConfiguration clientConfiguration = DtlsConfiguration.CreateClient(ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([echAccepted ? key : stale]), DtlsProtocols.Dtls13));
		using DtlsEngine client = new(clientConfiguration, new DtlsEngineOptions { DatagramMtu = 4096 });
		client.Handshake([], out _);
		byte[] hello = SessionPump.Drain(client).Single();
		// The least DatagramMtu that a listener or a server transport with ECH keys takes, which VerifyClientHello documents.
		byte[] answer = new byte[331];

		DtlsClientHelloStatus status = server.VerifyClientHello(hello, Address, answer, out int written);

		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
		await Assert.That(written).IsEqualTo(answer.Length);
	}

	[Test]
	[CoversIndirectly("9849-6.1.5-3")]
	[CoversIndirectly("9849-7.1.1-1")]
	[Timeout(30_000)]
	public async Task Listener_AcceptsEncryptedClientHelloThroughItsStatelessCookieExchange(CancellationToken cancellationToken)
	{
		// DtlsListener answers the first ClientHello with VerifyClientHello, which decrypts it and keeps ECH in the cookie (RFC 9849, Section 7.1.1).
		DtlsServerOptions options = ServerOptions();
		options.ServerConfigurationSelector = (hello, _) => ValueTask.FromResult<DtlsConfiguration?>(hello.ServerName switch
		{
			SecretName => SecretContext,
			PublicName => PublicContext,
			_ => null
		});
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(options);
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));

		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		await Assert.That(client.ConnectionInfo?.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(server.ConnectionInfo?.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(client.ConnectionInfo?.RemoteCertificate?.Thumbprint).IsEqualTo(SecretCertificate.Thumbprint);

		// A client with a stale config gets the retry configs in the exception of ConnectAsync.
		using DtlsConfiguration staleContext = DtlsConfiguration.CreateClient(ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)])));
		Exception? failure = null;
		try
		{
			await using DtlsTransport stale = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, staleContext, cancellationToken: cancellationToken);
		}
		catch (TlsException exception)
		{
			failure = exception;
		}

		await Assert.That((failure as TlsException)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(Convert.ToHexString((failure as TlsException)?.EncryptedClientHelloRetryConfigList.ToArray() ?? [])).IsEqualTo(Convert.ToHexString(ConfigList));
	}

	[Test]
	[Covers("9846-4.3.4-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Accepted_TakesTheCertificateAuthoritiesOfTheClientHelloInner(TestProtocol protocol)
	{
		X500DistinguishedName inner = new("CN=Inner Root, O=Example");
		X500DistinguishedName outer = new("CN=Outer Root, O=Example");
		string? atSelection = null;
		string? serverName = null;
		// A server that takes the client's X25519 key share and asks for no cookie, so that the first ClientHello gets to the selection.
		using ProtocolPeers peers = new(protocol, ClientOptions(ConfigList, protocol), ServerOptions(protocol, cookieRequired: false, groups: [TlsKeyExchangeGroup.X25519]))
		{
			SelectConfiguration = server =>
			{
				atSelection = string.Join(",", server.GetAcceptableIssuers()?.Select(static name => Convert.ToHexString(name.Span)) ?? []);
				serverName = server.TargetHostName;
				return Select(server);
			}
		};
		// Each ClientHello names a CA of its own, as a client may give the public name other CAs than the server it hides.
		byte[] sent = Reseal(protocol, peers.Start().Single(), encoded => EditEncodedHello(encoded, hello => With(hello, extensions: [.. hello.Extensions, Authorities(inner)]), protocol.IsStream), extensions => [.. extensions, Authorities(outer)]);

		_ = peers.DeliverTo(peers.Server, [sent]);
		byte[] received = new byte[peers.Server.GetClientHelloLength()];
		_ = peers.Server.TryGetClientHelloBytes(received, out _);
		byte[]? kept = ClientHello.Parse(received, protocol.IsStream).FindExtension(ExtensionType.CertificateAuthorities);

		// The CAs of the ClientHelloInner that the handshake goes on with, whose server name selects the configuration, as the ClientHello that the server keeps lists them, rather than those of the ClientHelloOuter.
		await Assert.That(serverName).IsEqualTo(SecretName);
		await Assert.That(atSelection).IsEqualTo(Convert.ToHexString(inner.RawData));
		await Assert.That(kept is null ? null : string.Join(",", ExtensionCodec.ParseCertificateAuthorities(kept).Select(Convert.ToHexString))).IsEqualTo(atSelection);

		static Extension Authorities(X500DistinguishedName name)
		{
			return new Extension(ExtensionType.CertificateAuthorities, ExtensionCodec.WriteCertificateAuthorities([name.RawData]));
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.TlsPipe13, true)]
	[Arguments(TestProtocol.TlsPipe13, false)]
	public async Task ClientHelloOuter_ReachesTheSelectorAndTheServersTransportOnlyOnceEchIsAccepted(TestProtocol protocol, bool accepted, CancellationToken cancellationToken)
	{
		ReadOnlyMemory<byte> selectedOuter = default;
		ReadOnlyMemory<byte> selected = default;
		using TlsConfigurationBase routingContext = ProtocolTransports.CreateRoutingServer(protocol, ServerOptions(protocol), (clientHello, _) =>
		{
			selectedOuter = clientHello.ClientHelloOuterBytes;
			selected = clientHello.ClientHelloBytes;
			return ValueTask.FromResult<TlsConfigurationBase?>(clientHello.ServerName switch
			{
				SecretName => SecretConfiguration(protocol),
				PublicName => PublicConfiguration(protocol),
				_ => null
			});
		});
		// A client with the server's config, or without one, which sends GREASE ECH and the server name in the clear.
		using TlsConfigurationBase clientContext = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(accepted ? ConfigList : ReadOnlyMemory<byte>.Empty, protocol));

		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, clientContext, routingContext, cancellationToken);
		byte[] outer = transports.Server.ClientHelloOuter.ToArray();
		byte[] received = transports.Server.ClientHello.ToArray();
		ClientHello? parsed = accepted ? ClientHello.Parse(outer, protocol.IsStream) : null;

		// The ClientHello is the one that the handshake went on with, whose server name selected the configuration: the ClientHelloInner once ECH is accepted, beside the ClientHelloOuter that the network saw, which names the public name; otherwise the ClientHello as received, and nothing else.
		await Assert.That(Convert.ToHexString(received)).IsEqualTo(Convert.ToHexString(selected.Span));
		await Assert.That(ClientHello.Parse(received, protocol.IsStream).FindExtension(ExtensionType.ServerName) is { } serverName ? ExtensionCodec.ParseServerName(serverName) : null).IsEqualTo(SecretName);
		await Assert.That(outer.Length is not 0).IsEqualTo(accepted);
		await Assert.That(Convert.ToHexString(outer)).IsEqualTo(Convert.ToHexString(selectedOuter.Span));
		await Assert.That(parsed?.FindExtension(ExtensionType.ServerName) is { } name ? ExtensionCodec.ParseServerName(name) : null).IsEqualTo(accepted ? PublicName : null);
		await Assert.That(parsed?.FindExtension(ExtensionType.EncryptedClientHello) is not null).IsEqualTo(accepted);
		await Assert.That(Convert.ToHexString(selected.Span) != Convert.ToHexString(outer)).IsTrue();
		await Assert.That(transports.Client.RemoteCertificate?.Thumbprint).IsEqualTo(SecretCertificate.Thumbprint);
	}

	[Test]
	[Arguments(TestProtocol.Tls, "accepted")]
	[Arguments(TestProtocol.Tls, "accepted after a HelloRetryRequest")]
	[Arguments(TestProtocol.Tls, "rejected")]
	[Arguments(TestProtocol.Tls, "GREASE")]
	[Arguments(TestProtocol.Tls, "none")]
	[Arguments(TestProtocol.Dtls, "accepted")]
	[Arguments(TestProtocol.Dtls, "accepted after a HelloRetryRequest")]
	[Arguments(TestProtocol.Dtls, "rejected")]
	[Arguments(TestProtocol.Dtls, "GREASE")]
	[Arguments(TestProtocol.Dtls, "none")]
	public async Task ClientHelloOuter_IsTheLastOneThatTheClientSent_OnlyOnceTheServerAcceptsEch(TestProtocol protocol, string ech)
	{
		bool accepted = ech.StartsWith("accepted", StringComparison.Ordinal);
		DtlsClientOptions clientOptions = ClientOptions(ech switch
		{
			"rejected" => TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]),
			"GREASE" or "none" => ReadOnlyMemory<byte>.Empty,
			_ => ConfigList
		}, protocol);
		clientOptions.UseEncryptedClientHelloGrease = ech is not "none";
		// The rejected config has the config_id of the server's key, but a key that the server does not hold, so it does not decrypt.
		// In DTLS the server answers the first ClientHello with a HelloRetryRequest for its cookie, and in TLS the retrying server for its group.
		using ProtocolPeers peers = Peers(protocol, clientOptions, ech is "accepted after a HelloRetryRequest" ? RetryingServerOptions(protocol) : ServerOptions(protocol));
		List<byte[]> sent = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ClientHello)
			{
				sent.Add(body);
			}

			return body;
		};
		if (ech is "rejected")
		{
			RunToFailure(peers);
		}
		else
		{
			peers.Handshake();
		}

		byte[] outer = new byte[peers.Server.GetClientHelloOuterLength()];
		bool copied = peers.Server.TryGetClientHelloOuterBytes(outer, out _);
		byte[] hello = new byte[peers.Server.GetClientHelloLength()];
		peers.Server.TryGetClientHelloBytes(hello, out _);

		// Once accepted, the last ClientHelloOuter, as sent, beside the ClientHelloInner that the handshake goes on with; otherwise the ClientHello as sent is the one that the handshake goes on with, and no second one is kept.
		// A client holds none.
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsEqualTo(accepted);
		await Assert.That(sent.Count).IsEqualTo(ech is "accepted after a HelloRetryRequest" || !protocol.IsStream ? 2 : 1);
		await Assert.That(copied).IsEqualTo(accepted);
		await Assert.That(Convert.ToHexString(outer)).IsEqualTo(accepted ? Convert.ToHexString(sent[^1]) : "");
		await Assert.That(Convert.ToHexString(hello) == Convert.ToHexString(sent[^1])).IsEqualTo(!accepted);
		await Assert.That(peers.Client.GetClientHelloOuterLength()).IsEqualTo(0);
		await Assert.That(peers.Client.TryGetClientHelloOuterBytes(new byte[4096], out _)).IsFalse();
	}

	[Test]
	public async Task SecondClientHelloWithoutTheCookie_IsRefusedWithoutDecrypting()
	{
		// The server rejected the ECH of a stale config and asked for a cookie.
		// A missing retry cookie triggers illegal_parameter before ECH decryption (RFC 9147, Section 5.1 and RFC 9849, Section 7.1), even though this ClientHelloOuter uses the current config.
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions(groups: [TlsKeyExchangeGroup.X25519]));
		using DtlsConfiguration staleContext = DtlsConfiguration.CreateClient(ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)])));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine stale = new(staleContext);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		stale.Handshake([], out _);
		Receive(server, SessionPump.Drain(stale));
		await Assert.That(ReadServerHello(SessionPump.Drain(server).Single())?.IsHelloRetryRequest).IsTrue();
		client.Handshake([], out _);
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");
		byte[] second = ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, 1, initial.Body, initial.RecordSequence + 1);

		await Assert.That(Refusal(() => Receive(server, [second]))).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(server.IsEncryptedClientHelloAccepted).IsFalse();
	}

	[Test]
	[Covers("9849-7.1-8")]
	public async Task RetryConfigs_MustEachFitBesideTheLongestOtherExtensions()
	{
		// RFC 9849, Section 5 places one ECHConfigList in EncryptedExtensions, with a two-byte vector length and four-byte extension header.
		// The 65535-byte extension budget reserves up to 320 bytes for ALPN with a 255-byte name (262), nine supported groups (24), both certificate types (10), record_size_limit (6), max_fragment_length (5), server_name (4) and use_srtp (9).
		// This leaves 65209 bytes for a retry config.
		// The configs together may take more, as the server sends only those that fit.
		// Changing only config_id produces distinct configs for the set.
		byte[] fitting = ConfigOfLength(7, EchKeySnapshot.MaxRetryConfigLength);
		byte[] tooLong = ConfigOfLength(7, EchKeySnapshot.MaxRetryConfigLength + 1);

		using TlsEncryptedClientHelloKeyRing fits = new([new TlsEncryptedClientHelloKey(fitting, Key.PrivateKey), new TlsEncryptedClientHelloKey(ConfigOfLength(8, EchKeySnapshot.MaxRetryConfigLength), Key.PrivateKey)]);
		ArgumentException? refused = await Assert.That(() => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(tooLong, Key.PrivateKey)])).ThrowsExactly<ArgumentException>();
		// A config that the server keeps without sending it may take what an ECHConfig holds.
		using TlsEncryptedClientHelloKeyRing kept = new([Key, new TlsEncryptedClientHelloKey(tooLong, Key.PrivateKey, isRetryConfig: false)]);

		await Assert.That(EchKeySnapshot.MaxRetryConfigLength).IsEqualTo(65209);
		await Assert.That(fitting.Length).IsEqualTo(65209);
		await Assert.That(fits.Count).IsEqualTo(2);
		await Assert.That(refused?.ParamName).IsEqualTo("keys");
		await Assert.That(kept.Count).IsEqualTo(2);
	}

	[Test]
	[Covers("9849-7.1-8")]
	[Arguments(TestProtocol.Tls13, 8170)]
	[Arguments(TestProtocol.Tls13, 8172)]
	[Arguments(TestProtocol.Dtls13, 8170)]
	[Arguments(TestProtocol.Dtls13, 8172)]
	public async Task RetryConfigsThatDoNotAllFitBesideTheOtherExtensions_GoAsManyAsFit(TestProtocol protocol, int extensions)
	{
		// The first two configs total 65506 or 65522 bytes.
		// ALPN, record_size_limit and the server_name acknowledgment take 19 more.
		// With the ECHConfigList framing the shorter pair fits at 65531 bytes, but the longer pair exceeds 65535 at 65547 bytes, so the ring sends the first and third in order.
		EchConfig config = EchConfig.Parse(Key.Config.Span);
		byte[] Padded(byte configId)
		{
			return EchConfig.Encode(configId, HpkeKem.X25519.Id, config.PublicKey, config.CipherSuites, 0, PublicName, [.. Enumerable.Range(0x1000, extensions).Select(static type => (ushort)type)]);
		}

		byte[] first = Padded(7);
		byte[] second = Padded(8);
		TlsEncryptedClientHelloKey third = TlsEncryptedClientHelloKey.Generate(PublicName, 9);
		using TlsEncryptedClientHelloKeyRing ring = new([new TlsEncryptedClientHelloKey(first, Key.PrivateKey), new TlsEncryptedClientHelloKey(second, Key.PrivateKey), third]);
		DtlsServerOptions serverOptions = new() { EncryptedClientHelloKeys = ring, ServerCertificateContexts = [TestCredentials.Context(SharedCertificate)], ApplicationProtocols = [SslApplicationProtocol.Http2] };
		DtlsClientOptions clientOptions = ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]), protocol);
		clientOptions.ApplicationProtocols = [SslApplicationProtocol.Http2];
		// In DTLS, datagrams that hold records of 2^14 bytes, so that the flight goes in one transmission of at most ten records, whose rest would otherwise follow the ACKs of a timer that the pump does not run (RFC 9147, Section 5.8.3).
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions, protocol.IsStream ? null : new DtlsEngineOptions { DatagramMtu = 65507 });

		(Exception? failure, _) = RunToFailure(peers);

		byte[] expected = EchConfig.EncodeList(extensions is 8170 ? [first, second] : [first, third.Config.ToArray()]);
		await Assert.That(AsDtlsException(failure)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(Convert.ToHexString(AsDtlsException(failure)?.EncryptedClientHelloRetryConfigList.ToArray() ?? [])).IsEqualTo(Convert.ToHexString(expected));
	}

	/// <summary>An ECHConfig of the public key of <see cref="EncryptedClientHelloTestBase.Key" /> that takes exactly <paramref name="length" /> bytes: empty extensions, and a public name for the rest.</summary>
	private byte[] ConfigOfLength(byte configId, int length)
	{
		EchConfig config = EchConfig.Parse(Key.Config.Span);
		byte[] Encode(string publicName, int extensions)
		{
			return EchConfig.Encode(configId, HpkeKem.X25519.Id, config.PublicKey, config.CipherSuites, 0, publicName, [.. Enumerable.Range(0x1000, extensions).Select(static type => (ushort)type)]);
		}

		int rest = length - Encode("a.example", 0).Length;
		byte[] encoded = Encode(new string('a', 1 + (rest % 4)) + ".example", rest / 4);
		return encoded.Length == length ? encoded : throw new InvalidOperationException($"The config takes {encoded.Length} bytes.");
	}

	[Test]
	public async Task DecryptionLimiter_LeavesAClientHelloOuterUnansweredUntilItGrantsAPermit()
	{
		// RFC 9849, Section 10.10.3: the server decrypts the ClientHelloOuter before the cookie proves the address, which a spoofed address is enough to make it do.
		// The limiter grants each such decryption; a ClientHello it refuses gets no answer, and its retransmission one once it grants.
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions(groups: [TlsKeyExchangeGroup.X25519]));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = new(clientContext);
		client.Handshake([], out _);
		byte[] first = SessionPump.Drain(client).Single();
		ManualRateLimiter limiter = new();
		byte[] response = new byte[1500];

		DtlsClientHelloStatus dropped = serverContext.VerifyClientHello(first, Address, response, out int unwritten, limiter, out bool throttled);

		await Assert.That(dropped).IsEqualTo(DtlsClientHelloStatus.Invalid);
		await Assert.That(throttled).IsTrue();
		await Assert.That(unwritten).IsEqualTo(0);

		limiter.Permits = 1;
		DtlsClientHelloStatus answered = serverContext.VerifyClientHello(first, Address, response, out int written, limiter, out throttled);

		await Assert.That(answered).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
		await Assert.That(throttled).IsFalse();
		await Assert.That(limiter.Permits).IsEqualTo(0);

		// The second ClientHello carries the cookie, which proves the address; the session decrypts it, and the limiter is not asked.
		SessionPump.Receive(client, [response[..written]]);
		DtlsClientHelloStatus accepted = serverContext.VerifyClientHello(SessionPump.Drain(client).Single(), Address, response, out _, limiter, out throttled);

		await Assert.That(accepted).IsEqualTo(DtlsClientHelloStatus.Accepted);
		await Assert.That(throttled).IsFalse();
		await Assert.That(limiter.Attempts).IsEqualTo(2);
	}

	[Test]
	[Arguments("no ECH")]
	[Arguments("other config_id")]
	public async Task DecryptionLimiter_IsNotAskedForAClientHelloThatIsNotDecrypted(string offer)
	{
		// Only a ClientHelloOuter that names the config_id and cipher suite of a key is decrypted; the others are answered whatever the limiter grants.
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions());
		DtlsClientOptions options = ClientOptions(offer is "no ECH" ? ReadOnlyMemory<byte>.Empty : TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 8)]));
		// GREASE ECH draws its config_id at random, which may be the key's.
		options.UseEncryptedClientHelloGrease = false;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(options);
		using DtlsEngine client = new(clientContext);
		client.Handshake([], out _);
		ManualRateLimiter limiter = new();

		DtlsClientHelloStatus status = serverContext.VerifyClientHello(SessionPump.Drain(client).Single(), Address, new byte[1500], out _, limiter, out bool throttled);

		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
		await Assert.That(throttled).IsFalse();
		await Assert.That(limiter.Attempts).IsEqualTo(0);
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task DecryptionLimiterWhosePermitsComeBackWithTheirLeases_GrantsNoOtherUntilTheDecryptionAndItsAnswerEnd(bool answerThrows)
	{
		// A ConcurrencyLimiter, whose permits come back as their leases are disposed, bounds the decryptions that run at once, also of listeners that share it.
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ServerOptions(groups: [TlsKeyExchangeGroup.X25519]));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = new(clientContext);
		client.Handshake([], out _);
		byte[] first = SessionPump.Drain(client).Single();
		using ConcurrencyLimiter limiter = new(new ConcurrencyLimiterOptions { PermitLimit = 1, QueueLimit = 0 });
		// The answer takes the keys of its cookie once the ClientHelloOuter was decrypted: what another decryption would get from the limiter then.
		bool? anotherGranted = null;
		ContextSettings settings = serverContext.AcquireSettings();
		CookieProtector cookies = settings.Cookies ?? throw new InvalidOperationException("A server configuration issues cookies.");
		cookies.KeysTaken = () =>
		{
			using RateLimitLease other = limiter.AttemptAcquire();
			anotherGranted ??= other.IsAcquired;
			if (answerThrows)
			{
				throw new InvalidOperationException("The test fails the answer.");
			}
		};
		DtlsClientHelloStatus? status = null;
		Exception? error = null;
		try
		{
			status = serverContext.VerifyClientHello(first, Address, new byte[1500], out _, limiter, out _);
		}
		catch (InvalidOperationException exception)
		{
			error = exception;
		}
		finally
		{
			cookies.KeysTaken = null;
			settings.Release();
		}

		// The permit was held until the decryption and the answer that it goes into ended, so that no other decryption got one meanwhile, and came back then, whether the answer was written or threw.
		await Assert.That(anotherGranted).IsFalse();
		await Assert.That(limiter.GetStatistics()?.CurrentAvailablePermits).IsEqualTo(1);
		await Assert.That(status).IsEqualTo(answerThrows ? null : DtlsClientHelloStatus.CookieRequested);
		await Assert.That(error?.Message).IsEqualTo(answerThrows ? "The test fails the answer." : null);
	}

	[Test]
	[Timeout(30_000)]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Listener_WarnsOfTheDecryptionLimiterThatThrows_ThoughTheClockFailedTheRoutingBefore(bool sameException, CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsServerOptions options = ServerOptions();
		options.LoggerFactory = loggerFactory;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(options);
		// The limiter throws an ObjectDisposedException, as one that the application disposed does, which the listener's own disposal does not explain; or the very exception that the clock threw, as code that keeps one for a service that went away may.
		ClockFailure clockFailure = new();
		Exception limiterFailure = sameException ? clockFailure : new ObjectDisposedException(nameof(ThrowingRateLimiter));
		FailingClock time = new() { Failure = () => clockFailure };
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions
		{
			EncryptedClientHelloDecryptionLimiter = new ThrowingRateLimiter(limiterFailure),
			EngineOptions = new DtlsEngineOptions { TimeProvider = time }
		});
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		// The first fragment of a ClientHello that spans datagrams, which the listener's reassembly reads the clock for, and a ClientHello with ECH whole in one datagram, which asks the limiter for a permit before its cookie.
		using DtlsEngine fragmenting = new(clientContext, new DtlsEngineOptions { DatagramMtu = 256 });
		fragmenting.Handshake([], out _);
		byte[] fragment = SessionPump.Drain(fragmenting)[0];
		using DtlsEngine client = new(clientContext);
		client.Handshake([], out _);
		byte[] hello = SessionPump.Drain(client)[0];
		using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));

		bool clockLogged;
		time.Fails = true;
		try
		{
			await udp.SendAsync(fragment, listener.LocalEndPoint, cancellationToken);
			clockLogged = await LoggedAsync(log, 1, cancellationToken);
		}
		finally
		{
			time.Fails = false;
		}

		await udp.SendAsync(hello, listener.LocalEndPoint, cancellationToken);
		bool limiterLogged = await LoggedAsync(log, 2, cancellationToken);
		await udp.SendAsync(hello, listener.LocalEndPoint, cancellationToken);
		bool loggedAgain = await LoggedAsync(log, 3, cancellationToken);

		// Each component of the application's that fails the routing is warned of once, told by what it threw within that routing alone: the clock as the reassembly reads it, and then the limiter, which a failure of the clock before does not hide; the limiter's second failure comes at Debug.
		List<LogEntry> failed = log.WithId(209);
		await Assert.That(clockLogged).IsTrue();
		await Assert.That(limiterLogged).IsTrue();
		await Assert.That(loggedAgain).IsTrue();
		await Assert.That(failed.Count).IsEqualTo(3);
		await Assert.That(failed[0].Exception).IsSameReferenceAs(clockFailure);
		await Assert.That(failed[1].Exception).IsSameReferenceAs(limiterFailure);
		await Assert.That(failed[2].Exception).IsSameReferenceAs(limiterFailure);
		await Assert.That(string.Join(",", failed.Select(static entry => entry.Level))).IsEqualTo("Warning,Warning,Debug");
	}

	[Test]
	[Timeout(30_000)]
	public async Task Listener_WarnsOfTheDecryptionLimiterThatThrowsAnObjectDisposedException_AlsoOnceDisposingBegan(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsServerOptions options = ServerOptions();
		options.LoggerFactory = loggerFactory;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(options);
		ObjectDisposedException disposed = new(nameof(ThrowingRateLimiter));
		TaskCompletionSource<Task> disposing = new(TaskCreationOptions.RunContinuationsAsynchronously);
		DtlsListener? started = null;
		// A limiter that has the listener's disposal begin as it is asked for a permit, and then throws as a limiter that the application disposed does, as code that ends the service as the limiter goes away may.
		ThrowingRateLimiter limiter = new(disposed, () => disposing.TrySetResult((started ?? throw new InvalidOperationException("No listener.")).DisposeAsync().AsTask()));
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions { EncryptedClientHelloDecryptionLimiter = limiter });
		started = listener;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = new(clientContext);
		client.Handshake([], out _);
		using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));

		await udp.SendAsync(SessionPump.Drain(client)[0], listener.LocalEndPoint, cancellationToken);
		await (await disposing.Task.WaitAsync(cancellationToken)).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
		bool logged = await LoggedAsync(log, 1, cancellationToken);

		// The limiter's ObjectDisposedException is its failure, which the listener warns of, also once DisposeAsync began: only the configuration that the application disposes with the listener is the end of the service, which the routing tells where it reads it.
		await Assert.That(logged).IsTrue();
		LogEntry failed = await Assert.That(log.WithId(209)).HasSingleItem();
		await Assert.That(failed.Exception).IsSameReferenceAs(disposed);
		await Assert.That(failed.Level).IsEqualTo(LogLevel.Warning);
	}

	/// <summary>Whether the listener logged <paramref name="count" /> datagrams that it could not route (event 209) within five seconds.</summary>
	private static async Task<bool> LoggedAsync(CapturingLoggerProvider log, int count, CancellationToken cancellationToken)
	{
		for (int attempt = 0; attempt < 250 && log.WithId(209).Count < count; ++attempt)
		{
			await Task.Delay(20, cancellationToken);
		}

		return log.WithId(209).Count >= count;
	}

	/// <summary>
	/// A rate limiter that throws <paramref name="failure" /> whenever it is asked for a permit, as one that the application disposed does, once it ran <paramref name="throwing" />, if any.
	/// </summary>
	private sealed class ThrowingRateLimiter(Exception failure, Action? throwing = null) : RateLimiter
	{
		public override TimeSpan? IdleDuration => null;

		public override RateLimiterStatistics? GetStatistics()
		{
			return null;
		}

		protected override RateLimitLease AttemptAcquireCore(int permitCount)
		{
			throwing?.Invoke();
			throw failure;
		}

		protected override ValueTask<RateLimitLease> AcquireAsyncCore(int permitCount, CancellationToken cancellationToken)
		{
			throw failure;
		}
	}

	[Test]
	[Timeout(30_000)]
	public async Task Listener_DropsTheClientHelloThatItsDecryptionLimiterRefuses(CancellationToken cancellationToken)
	{
		CapturingLoggerProvider log = new();
		using ILoggerFactory loggerFactory = log.CreateFactory();
		DtlsServerOptions options = ServerOptions();
		options.LoggerFactory = loggerFactory;
		options.ServerConfigurationSelector = (hello, _) => ValueTask.FromResult<DtlsConfiguration?>(hello.ServerName switch
		{
			SecretName => SecretContext,
			PublicName => PublicContext,
			_ => null
		});
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(options);
		ManualRateLimiter limiter = new();
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, new DtlsListenerOptions { EncryptedClientHelloDecryptionLimiter = limiter });
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		DtlsEngineOptions sessionOptions = new() { InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(100) };

		Task<DtlsTransport> connecting = DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, sessionOptions, cancellationToken).AsTask();
		while (log.WithId(211).Count is 0)
		{
			await Task.Delay(20, cancellationToken);
		}

		// The listener answered nothing, so the client waits and sends the ClientHello again, which a permit lets through.
		bool waiting = !connecting.IsCompleted;
		limiter.Permits = 1;
		await using DtlsTransport client = await connecting;
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);

		await Assert.That(waiting).IsTrue();
		await Assert.That(client.ConnectionInfo?.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(limiter.Permits).IsEqualTo(0);
		LogEntry dropped = log.WithId(211)[0];
		await Assert.That(dropped.Category).IsEqualTo("Tls.DtlsListener");
		await Assert.That(dropped.Level).IsEqualTo(LogLevel.Debug);
		await Assert.That(dropped["RemoteEndPoint"]?.ToString()).IsEqualTo(server.RemoteEndPoint?.ToString());
	}

	[Test]
	[Covers("9849-4.2-2")]
	[Covers("9849-7.1-8")]
	[CoversIndirectly("9180-7.1.2-1")]
	[RunsTls]
	[RunsDtls]
	[Arguments("private key")]
	[Arguments("cipher suite")]
	[Arguments("no retry config")]
	[Arguments("DTLS 1.2")]
	[Arguments("TLS 1.2")]
	[Arguments("mandatory extension")]
	[Arguments("extension twice")]
	[Arguments("public name")]
	[Arguments("KEM")]
	[Arguments("public key length")]
	[Arguments("private key length")]
	[Arguments("private key beyond the order")]
	public async Task UnusableKey_IsRefusedWhenTheRingTakesIt(string flaw)
	{
		TlsEncryptedClientHelloKey other = TlsEncryptedClientHelloKey.Generate(PublicName, 8);
		TlsEncryptedClientHelloKey p256 = TlsEncryptedClientHelloKey.Generate(PublicName, 8, kem: TlsHpkeKem.DhKemP256);
		EchConfig config = EchConfig.Parse(Key.Config.Span);
		// The ring, which servers of either protocol take, checks every key as it takes it, so that a set it refuses leaves it as it was; the configuration of either protocol checks only that it serves 1.3.
		Func<object> refused = flaw switch
		{
			"private key" => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(Key.Config, other.PrivateKey)]),
			"cipher suite" => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(EchConfig.Encode(1, HpkeKem.X25519.Id, config.PublicKey, [new EchCipherSuite(Hpke.HkdfSha256, 0x7777)], 0, PublicName), Key.PrivateKey)]),
			"no retry config" => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(Key.Config, Key.PrivateKey, isRetryConfig: false)]),
			"DTLS 1.2" => () => DtlsConfiguration.CreateServer(new DtlsServerOptions { EnabledProtocols = DtlsProtocols.Dtls12, EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([Key]) }),
			"TLS 1.2" => () => TlsConfiguration.CreateServer(new TlsServerOptions { EnabledProtocols = TlsProtocols.Tls12, EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([Key]) }),
			"mandatory extension" => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(WithExtension(Key.Config.ToArray(), 0xFAFA), Key.PrivateKey)]),
			"extension twice" => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(EchConfig.Encode(1, HpkeKem.X25519.Id, config.PublicKey, config.CipherSuites, 0, PublicName, [0x2A2A, 0x2A2A]), Key.PrivateKey)]),
			// ML-KEM-768 of the drafts of post-quantum HPKE; an X25519 key under the kem_id of P-256; and keys of P-256 one byte short, or equal to the order n.
			"KEM" => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(EchConfig.Encode(1, 0x0041, new byte[1184], config.CipherSuites, 0, PublicName), Key.PrivateKey)]),
			"public key length" => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(EchConfig.Encode(1, (ushort)TlsHpkeKem.DhKemP256, config.PublicKey, config.CipherSuites, 0, PublicName), Key.PrivateKey)]),
			"private key length" => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(p256.Config, p256.PrivateKey.Slice(1))]),
			"private key beyond the order" => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(p256.Config, Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"))]),
			_ => () => new TlsEncryptedClientHelloKeyRing([new TlsEncryptedClientHelloKey(EchConfig.Encode(1, HpkeKem.X25519.Id, config.PublicKey, config.CipherSuites, 0, "192.0.2.1"), Key.PrivateKey)])
		};

		await Assert.That(refused).Throws<ArgumentException>();
	}

	[Test]
	[Covers("9849-4.2-4")]
	[Covers("9849-6.2.2-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Generate_GreasesTheConfigWithAReservedExtension(TestProtocol protocol)
	{
		// RFC 9849, Section 6.2.2: a server greases its configs with an extension of a type reserved for it whose high-order bit is clear (Section 11.3), which clients ignore.
		EchConfig config = EchConfig.Parse(Key.Config.Span);
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), ServerOptions(protocol));

		peers.Handshake();

		await Assert.That(config.ExtensionTypes).HasSingleItem();
		await Assert.That(config.ExtensionTypes[0] is 0x0000 or 0x1A1A or 0x2A2A or 0x3A3A or 0x4A4A or 0x5A5A or 0x6A6A or 0x7A7A).IsTrue();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Covers("7748-5-5")]
	[Covers("7748-5-6")]
	[Covers("9180-7.1.2-2")]
	[RunsTls]
	[RunsDtls]
	[Arguments(TlsHpkeKem.DhKemP256)]
	[Arguments(TlsHpkeKem.DhKemP384)]
	[Arguments(TlsHpkeKem.DhKemP521)]
	[Arguments(TlsHpkeKem.DhKemX25519)]
	[Arguments(TlsHpkeKem.DhKemX448)]
	public async Task Generate_SerializesThePrivateKeyOfTheConfigsPublicKey(TlsHpkeKem kem)
	{
		// RFC 9180, Section 7.1.2: an X25519 or X448 private key is serialized clamped (RFC 7748, Section 5), and a scalar of a NIST curve within [0, n - 1], as the KEM takes it back; its public key is the config's.
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate(PublicName, 3, kem: kem);
		EchConfig config = EchConfig.Parse(key.Config.Span);
		HpkeKem hpkeKem = config.Kem ?? throw new InvalidOperationException("Not a KEM of the library.");
		byte[] publicKey = new byte[hpkeKem.PublicKeyLength];

		await Assert.That(config.KemId).IsEqualTo((ushort)kem);
		await Assert.That(key.PrivateKey.Length).IsEqualTo(hpkeKem.PrivateKeyLength);
		await Assert.That(hpkeKem.TryGetPublicKey(key.PrivateKey.Span, publicKey)).IsTrue();
		await Assert.That(Convert.ToHexString(publicKey)).IsEqualTo(Convert.ToHexString(config.PublicKey));
		if (kem is TlsHpkeKem.DhKemX25519)
		{
			await Assert.That(key.PrivateKey.Span[0] & 7).IsEqualTo(0);
			await Assert.That(key.PrivateKey.Span[^1] & 0xC0).IsEqualTo(0x40);
		}
		else if (kem is TlsHpkeKem.DhKemX448)
		{
			await Assert.That(key.PrivateKey.Span[0] & 3).IsEqualTo(0);
			await Assert.That(key.PrivateKey.Span[^1] & 0x80).IsEqualTo(0x80);
		}

		using TlsEncryptedClientHelloKeyRing ring = new([key]);
	}

	[Test]
	[Covers("9180-9.3-1")]
	[Covers("9180-9.3-2")]
	[Arguments(TlsHpkeKem.DhKemP256, "0001:0001,0001:0002,0001:0003")]
	[Arguments(TlsHpkeKem.DhKemP384, "0002:0002,0002:0003")]
	[Arguments(TlsHpkeKem.DhKemP521, "0003:0002,0003:0003")]
	[Arguments(TlsHpkeKem.DhKemX25519, "0001:0001,0001:0002,0001:0003")]
	[Arguments(TlsHpkeKem.DhKemX448, "0003:0002,0003:0003")]
	public async Task Generate_PairsTheKemWithAKdfOfItsSecurityLevel(TlsHpkeKem kem, string suites)
	{
		// RFC 9180, Section 9.3: each cipher suite of the config takes the KDF in the KEM's name, as strong as the KEM, and the stronger KEMs leave out AES-128-GCM, whose key would lower them; X25519 is the default.
		EchConfig config = EchConfig.Parse(TlsEncryptedClientHelloKey.Generate(PublicName, 3, kem: kem).Config.Span);

		await Assert.That(EchConfig.Parse(Key.Config.Span).KemId).IsEqualTo((ushort)TlsHpkeKem.DhKemX25519);
		await Assert.That(string.Join(",", config.CipherSuites.Select(static suite => $"{suite.Kdf:X4}:{suite.Aead:X4}"))).IsEqualTo(suites);
	}

	/// <summary>The alert the server of <paramref name="protocol" /> refuses the client's first ClientHello with, as <paramref name="edit" /> rewrites it.</summary>
	private TlsAlertDescription? FirstClientHelloRefusal(TestProtocol protocol, Func<byte[], byte[]> edit)
	{
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), ServerOptions(protocol));
		byte[] edited = edit(peers.Start().Single());
		return ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, [edited]));
	}

	/// <summary>
	/// The alert the server of <paramref name="protocol" /> refuses the client's second ClientHello with, after a HelloRetryRequest that accepted ECH, as <paramref name="edit" /> rewrites it.
	/// </summary>
	private TlsAlertDescription? SecondClientHelloRefusal(TestProtocol protocol, Func<byte[], byte[]> edit)
	{
		// The HelloRetryRequest asks for the cookie alone in DTLS, so that the second ClientHello stays in one datagram, and for a key share in TLS.
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), RetryingServerOptions(protocol));
		(_, byte[] second) = FirstAndSecondClientHello(peers);
		byte[] edited = edit(second);
		return ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, [edited]));
	}

	/// <summary>
	/// What a client-facing server passes on to the backend: the ClientHelloInner in place of each ClientHelloOuter, which the HPKE context of the first opens, and everything else unchanged.
	/// </summary>
	private byte[] PassOn(TestProtocol protocol, byte[] sent, ref TestHpkeContext? context)
	{
		if (!StartsWithClientHello(protocol, sent))
		{
			return sent;
		}

		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, sent);
		ClientHello inner;
		if (context is null)
		{
			(inner, _, context) = Open(outer, body);
		}
		else
		{
			EchClientHello ech = EchClientHello.Parse(outer.FindExtension(ExtensionType.EncryptedClientHello) ?? []);
			if (!context.TryOpen(EncryptedClientHello.OuterAdditionalData(body, protocol.IsStream), ech.Payload, out byte[]? encoded))
			{
				throw new InvalidOperationException("The second ClientHelloOuter does not decrypt.");
			}

			inner = EncryptedClientHello.DecodeInner(encoded, outer).Hello;
		}

		return ConformanceHandshake.EditClientHelloBody(protocol, sent, _ => inner.Encode());
	}

	/// <summary>
	/// Whether what a client of <paramref name="protocol" /> sent starts with a ClientHello: a datagram whose first record holds one whole, or TLS bytes whose first handshake record, after any ChangeCipherSpec, starts with one.
	/// </summary>
	private static bool StartsWithClientHello(TestProtocol protocol, byte[] sent)
	{
		if (!protocol.IsStream)
		{
			return ClientHelloVerifier.TryParse(sent) is not null;
		}

		return ConformanceHandshake.TlsRecords([sent]).SkipWhile(static record => record.Type is ContentType.ChangeCipherSpec).FirstOrDefault() is { Type: ContentType.Handshake, Payload: [(byte)HandshakeType.ClientHello, ..] };
	}
}
