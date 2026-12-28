using CryptoBase.X509;
using System.Net.Security;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// What the client's ClientHelloOuter carries beside the ClientHelloInner (RFC 9849, Sections 5.1, 6.1 and 10.5), and the second ClientHelloOuter that answers a HelloRetryRequest, sealed with the same HPKE context (Section 6.1.5; RFC 9180, Section 9.7.1), over TLS and DTLS.
/// </summary>
public class Rfc9849EchClientHelloOuterTests : EncryptedClientHelloTestBase
{
	[Test]
	[Covers("9849-6.1-9")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ReferencedExtensions_KeepTheOrderOfTheClientHelloInner(TestProtocol protocol)
	{
		(ClientHello outer, _, byte[] encoded) = FirstClientHello(protocol, ClientOptions(ConfigList, protocol));
		List<ushort> referenced = EchClientHello.ParseOuterExtensions(ClientHello.Parse(encoded, out _, protocol.IsStream).FindExtension(ExtensionType.EchOuterExtensions) ?? []);

		// RFC 9849, Section 6.1: the extensions that the ClientHelloOuter repeats for ech_outer_extensions to reference come in the order of the ClientHelloInner, which ech_outer_extensions lists them in.
		await Assert.That(referenced).Count().IsGreaterThanOrEqualTo(2);
		await Assert.That(outer.Extensions.Select(static extension => extension.Type).Where(referenced.Contains)).IsSequenceEqualTo(referenced);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ApplicationProtocols_GoInTheClientHelloOuterForTheClientHelloInnerToReference(TestProtocol protocol)
	{
		// RFC 9849, Section 6.1.3: the length of the ALPN extension may tell the application profile.
		// By default the ClientHelloOuter offers the same protocols, and the EncodedClientHelloInner references them rather than carrying them, so their length shows nothing beyond the ClientHelloOuter.
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.ApplicationProtocols = [new SslApplicationProtocol("secret-proto"), new SslApplicationProtocol("other-proto")];
		(ClientHello outer, ClientHello inner, byte[] encoded) = FirstClientHello(protocol, options);
		ClientHello encodedHello = ClientHello.Parse(encoded, out _, protocol.IsStream);

		await Assert.That(encodedHello.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation)).IsNull();
		await Assert.That(EchClientHello.ParseOuterExtensions(encodedHello.FindExtension(ExtensionType.EchOuterExtensions) ?? [])).Contains((ushort)ExtensionType.ApplicationLayerProtocolNegotiation);
		await Assert.That(outer.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) ?? []).IsSequenceEqualTo(inner.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) ?? []);
	}

	[Test]
	[Covers("9849-6.1.3-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task InnerApplicationProtocols_PadToTheLongestListOfTheProfiles(TestProtocol protocol)
	{
		// Two application profiles keep their protocols out of the same ClientHelloOuter, and their own lists differ in length by more than the 32-byte steps of the rest of the padding hide.
		List<SslApplicationProtocol> longest = [new SslApplicationProtocol("a-protocol-name-that-takes-forty-bytes!!")];
		int shortUnpadded = EncodedLength([new SslApplicationProtocol("p")], null);
		int longUnpadded = EncodedLength(longest, null);
		int shortPadded = EncodedLength([new SslApplicationProtocol("p")], longest);
		int longPadded = EncodedLength(longest, longest);

		// RFC 9849, Section 6.1.3: "Clients SHOULD pad this extension by rounding up to the total size of the longest ALPN extension across all application profiles", so that the encrypted ClientHello is as long whichever profile the client uses.
		await Assert.That(longUnpadded).IsGreaterThan(shortUnpadded);
		await Assert.That(shortPadded).IsEqualTo(longPadded);

		int EncodedLength(List<SslApplicationProtocol> protocols, List<SslApplicationProtocol>? longestProtocols)
		{
			DtlsClientOptions options = ClientOptions(ConfigList, protocol);
			options.ApplicationProtocols = protocols;
			options.EncryptedClientHelloOuterApplicationProtocols = [new SslApplicationProtocol("h3")];
			options.EncryptedClientHelloLongestApplicationProtocols = longestProtocols;
			return FirstClientHello(protocol, options).Encoded.Length;
		}
	}

	[Test]
	[Covers("9849-6.2.1-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task GreaseEch_CountsTheApplicationProtocolsPadding(TestProtocol protocol)
	{
		List<SslApplicationProtocol> longest = [new SslApplicationProtocol("a-protocol-name-that-takes-forty-bytes!!")];

		int plain = GreasePayloadLength(null);
		int padded = GreasePayloadLength(longest);

		// GREASE ECH stands for a ClientHelloInner that pads its ALPN extension to the longest list, so its payload grows with that padding too.
		await Assert.That(padded).IsGreaterThan(plain);

		int GreasePayloadLength(List<SslApplicationProtocol>? longestProtocols)
		{
			DtlsClientOptions options = new() { TargetHost = SecretName, ApplicationProtocols = [new SslApplicationProtocol("p")], EncryptedClientHelloLongestApplicationProtocols = longestProtocols, EnabledProtocols = protocol.Versions };
			ClientHello hello = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single()).Hello;
			return EchClientHello.Parse(hello.FindExtension(ExtensionType.EncryptedClientHello) ?? []).Payload.Length;
		}
	}

	[Test]
	[Covers("9849-6.2.1-1")]
	[Covers("9849-6.1.3-3")]
	[MatrixDataSource]
	public async Task GreaseEch_IsAsLongAsRealEch_ForEveryNameLength([Matrix(TestProtocol.Tls, TestProtocol.Tls13, TestProtocol.Dtls, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool trustAnchors)
	{
		// A config whose maximum_name_length is zero, as GREASE ECH takes it to be, so that only the ClientHelloInner sizes either payload.
		byte[] configList = TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7, maximumNameLength: 0)]);
		List<string> differences = [];
		for (int length = 1; length <= 63; ++length)
		{
			string name = $"{new string('a', length)}.example";
			int real = PayloadLength(name, configList);
			int grease = PayloadLength(name, default);
			if (real != grease)
			{
				differences.Add($"{name.Length}: {real} and {grease}");
			}
		}

		// RFC 9849, Section 6.2.1: GREASE ECH has the length of the ClientHelloInner that the client would encrypt, padded as Section 6.1.3 pads it, so that an observer cannot tell it from real ECH (Section 10.10.4).
		// The test names straddle 32-byte padding boundaries.
		await Assert.That(differences).IsEmpty();

		int PayloadLength(string name, ReadOnlyMemory<byte> configs)
		{
			DtlsClientOptions options = ClientOptions(configs, protocol);
			options.TargetHost = name;
			// More bytes than the padding could hide: real ECH shows none of them, and the ClientHello with GREASE ECH all.
			options.RequestedTrustAnchorIds = trustAnchors ? [.. Enumerable.Range(1, 10).Select(static number => TrustAnchorId.Parse($"32473.{number}"))] : null;
			ClientHello hello = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single()).Hello;
			return EchClientHello.Parse(hello.FindExtension(ExtensionType.EncryptedClientHello) ?? []).Payload.Length;
		}
	}

	[Test]
	[Covers("9846-4.7.1-2")]
	[MatrixDataSource]
	public async Task TicketThatLeavesEchNoRoom_IsNotOffered([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] EchRoom room)
	{
		DtlsClientOptions clientOptions = ClientOptions(ConfigList, protocol);
		clientOptions.EncryptedClientHelloLongestApplicationProtocols = ResumptionTests.EchRoomLongestApplicationProtocols(room);
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions(protocol));
		ProtocolPeers.CacheTicket13(clientConfiguration, SecretName, ResumptionTests.EchRoomTicketLength(room, CipherSuiteInfo.Find((ushort)TlsCipherSuite.TLS_AES_128_GCM_SHA256) ?? throw new InvalidOperationException()));
		using ProtocolPeers peers = Peers(protocol, clientConfiguration, serverConfiguration);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		// RFC 9846, Section 4.7.1: a ticket that the ClientHelloInner, the payload that seals it or the ClientHelloOuter has no room for is not offered, and the client does a full handshake with ECH rather than fail with internal_error.
		byte[] body = sent.First(static message => message.Type is HandshakeType.ClientHello).Body;
		ClientHello outer = ClientHello.Parse(body, protocol.IsStream);
		(ClientHello inner, _, TestHpkeContext context) = Open(outer, body);
		context.Dispose();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Client.IsResumed).IsFalse();
		await Assert.That(inner.FindExtension(ExtensionType.PreSharedKey)).IsNull();
		await Assert.That(outer.FindExtension(ExtensionType.PreSharedKey)).IsNull();
	}

	[Test]
	[Covers("9849-10.5-6")]
	[Covers("9849-10.5-9")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHelloOuter_OffersWhatAClientHelloWithoutEchWould(TestProtocol protocol)
	{
		// Both use the library's order, so the test holds in a run that permutes ClientHellos without a set layout (PermutedClientHellos).
		// With a permuted layout, each draws an order of its own (ClientHelloLayoutEchTests).
		DtlsClientOptions echOptions = ClientOptions(ConfigList, protocol);
		echOptions.ApplicationProtocols = [new SslApplicationProtocol("secret-proto")];
		echOptions.ClientHelloLayout = new TlsClientHelloLayout();
		DtlsClientOptions greaseOptions = ClientOptions(default, protocol);
		greaseOptions.ApplicationProtocols = [new SslApplicationProtocol("secret-proto")];
		greaseOptions.ClientHelloLayout = new TlsClientHelloLayout();
		(ClientHello outer, ClientHello inner, _) = FirstClientHello(protocol, echOptions);
		ClientHello plain = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, greaseOptions).Single()).Hello;

		// RFC 9849, Section 10.5: the ClientHelloOuter carries the extensions of a ClientHello without ECH, those of 1.2 included, with the encrypted_client_hello where GREASE ECH goes, so it looks like such a ClientHello.
		// The values that do not depend on the true server name are those of the ClientHelloInner.
		await Assert.That(Types(outer)).IsEqualTo(Types(plain));
		foreach (ExtensionType type in (ExtensionType[])[ExtensionType.SupportedGroups, ExtensionType.KeyShare, ExtensionType.SignatureAlgorithmsCert, ExtensionType.ApplicationLayerProtocolNegotiation])
		{
			await Assert.That(outer.FindExtension(type) ?? []).IsSequenceEqualTo(inner.FindExtension(type) ?? []);
		}

		await Assert.That(outer.FindExtension(ExtensionType.ExtendedMasterSecret)).IsNotNull();
		// A TLS client sends the session ID of middlebox compatibility mode with ECH as without it.
		await Assert.That(outer.SessionId.Length).IsEqualTo(plain.SessionId.Length);

		static string Types(ClientHello hello)
		{
			return string.Join(",", hello.Extensions.Select(static extension => Grease.IsReserved(extension.Type) ? "GREASE" : $"{extension.Type}"));
		}
	}

	[Test]
	[Covers("6066-8-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task StatusRequest_GoesInBothClientHellos(TestProtocol protocol)
	{
		using TestStaplingChain chain = new();
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.CertificateValidator = chain.Validator();

		(ClientHello outer, ClientHello inner, _) = FirstClientHello(protocol, options);

		// A validator that checks a stapled response has the client ask for OCSP in the ClientHelloInner, and alike in the ClientHelloOuter: a server that rejects ECH authenticates as the public name with a certificate too, and a ClientHelloOuter without the request would stand out.
		await Assert.That(inner.FindExtension(ExtensionType.StatusRequest)).IsSequenceEqualTo((byte[])[1, 0, 0, 0, 0]);
		await Assert.That(outer.FindExtension(ExtensionType.StatusRequest)).IsSequenceEqualTo((byte[])[1, 0, 0, 0, 0]);
	}

	[Test]
	[Covers("6066-8-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task StatusRequest_GoesInBothSecondClientHellos(TestProtocol protocol)
	{
		using TestStaplingChain chain = new(SecretName);
		byte[] response = chain.Response();
		TestValidators.Recording validator = new(chain.Validator());
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.CertificateValidator = validator;
		DtlsServerOptions serverOptions = RetryingServerOptions(protocol);
		serverOptions.ServerCertificateContexts = [chain.Context(response)];
		using ProtocolPeers peers = new(protocol, options, serverOptions);
		(_, byte[] second) = FirstAndSecondClientHello(peers);

		Drive(peers, [second]);

		// The ClientHellos that answer the HelloRetryRequest ask for OCSP as the first ones do: the ClientHelloOuter, and the ClientHelloInner, which the server goes on with, and to which it staples the response that reaches the validator.
		await Assert.That(ReadClientHelloWithBody(protocol, second).Hello.FindExtension(ExtensionType.StatusRequest)).IsSequenceEqualTo((byte[])[1, 0, 0, 0, 0]);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(validator.Contexts.Single().StapledOcspResponse).IsSequenceEqualTo(response);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.2-C1")]
	[Covers("9849-10.5-5")]
	[Covers("9849-10.5-8")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task TrustAnchors_GoInTheClientHelloInnersAlone(TestProtocol protocol)
	{
		const string trustAnchors = "00050481FD5901";
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.RequestedTrustAnchorIds = [TrustAnchorId.Parse("32473.1")];
		(_, ClientHello inner, byte[] encoded) = FirstClientHello(protocol, options);
		ClientHello encodedHello = ClientHello.Parse(encoded, out _, protocol.IsStream);
		using ProtocolPeers peers = Peers(protocol, options, RetryingServerOptions(protocol));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		// RFC 9849, Section 10.5: which trust anchors a client asks for can tell which server it means, as those do that it learned from an earlier connection to it, so no ClientHelloOuter shows them, and ech_outer_extensions has none to reference.
		List<ClientHello> outers = ClientHellos(protocol, sent);
		await Assert.That(outers).Count().IsEqualTo(2);
		await Assert.That(outers).All(static outer => outer.FindExtension(ExtensionType.TrustAnchors) is null);
		await Assert.That(ConformanceHandshake.Hex(inner.FindExtension(ExtensionType.TrustAnchors))).IsEqualTo(trustAnchors);
		await Assert.That(ConformanceHandshake.Hex(encodedHello.FindExtension(ExtensionType.TrustAnchors))).IsEqualTo(trustAnchors);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.GetPeerAdvertisedTrustAnchorIds()).IsSequenceEqualTo(options.RequestedTrustAnchorIds);
	}

	[Test]
	[Covers("9849-10.5-6")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task InitialKeyShares_GoInBothClientHellos_AndTheServerTakesTheLaterOne(TestProtocol protocol)
	{
		// Two ECDHE key shares keep the ClientHelloOuter in one datagram; the server takes secp256r1 without a HelloRetryRequest.
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1];
		(ClientHello outer, ClientHello inner, _) = FirstClientHello(protocol, options);
		using ProtocolPeers peers = Peers(protocol, options, ServerOptions(protocol, cookieRequired: false, groups: [TlsKeyExchangeGroup.Secp256r1]));

		peers.Handshake();

		// RFC 9849, Section 10.5: the key shares do not depend on the true server name, so the ClientHelloOuter carries those of the ClientHelloInner, which the server answers.
		await Assert.That(outer.FindExtension(ExtensionType.KeyShare) ?? []).IsSequenceEqualTo(inner.FindExtension(ExtensionType.KeyShare) ?? []);
		await Assert.That(ExtensionCodec.ParseClientKeyShares(inner.FindExtension(ExtensionType.KeyShare) ?? []).Select(static share => (TlsKeyExchangeGroup)share.Group)).IsSequenceEqualTo([TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.Secp256r1]);
		await Assert.That((peers.Client.IsEncryptedClientHelloAccepted, peers.Client.Core.KeyExchangeGroup)).IsEqualTo((true, TlsKeyExchangeGroup.Secp256r1));
		await Assert.That(ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0])?.IsHelloRetryRequest).IsFalse();
	}

	[Test]
	[Covers("9849-10.5-8")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerName_IsNeverCompressed_EvenWhenItIsThePublicName(TestProtocol protocol)
	{
		// RFC 9849, Section 10.5: server_name matches the ClientHelloOuter only when the client connects to the public name itself, so compressing it then would show in the length of the payload.
		// Which extensions are compressed does not depend on the name.
		// Both in the library's order, which keeps the order of the references the same too (see ClientHelloOuter_OffersWhatAClientHelloWithoutEchWould).
		DtlsClientOptions publicOptions = ClientOptions(ConfigList, protocol);
		publicOptions.TargetHost = PublicName;
		publicOptions.ClientHelloLayout = new TlsClientHelloLayout();
		DtlsClientOptions secretOptions = ClientOptions(ConfigList, protocol);
		secretOptions.ClientHelloLayout = new TlsClientHelloLayout();
		(ClientHello outer, _, byte[] encoded) = FirstClientHello(protocol, publicOptions);
		(_, _, byte[] secretEncoded) = FirstClientHello(protocol, secretOptions);
		ClientHello encodedHello = ClientHello.Parse(encoded, out _, protocol.IsStream);
		List<ushort> referenced = EchClientHello.ParseOuterExtensions(encodedHello.FindExtension(ExtensionType.EchOuterExtensions) ?? []);
		List<ushort> secretReferenced = EchClientHello.ParseOuterExtensions(ClientHello.Parse(secretEncoded, out _, protocol.IsStream).FindExtension(ExtensionType.EchOuterExtensions) ?? []);

		await Assert.That(referenced).DoesNotContain((ushort)ExtensionType.ServerName);
		await Assert.That(referenced).IsSequenceEqualTo(secretReferenced);
		await Assert.That(ExtensionCodec.ParseServerName(outer.FindExtension(ExtensionType.ServerName) ?? [])).IsEqualTo(PublicName);
		await Assert.That(ExtensionCodec.ParseServerName(encodedHello.FindExtension(ExtensionType.ServerName) ?? [])).IsEqualTo(PublicName);
	}

	[Test]
	[Covers("9849-6.1.1-2")]
	[Covers("9849-6.1.5-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SecondClientHelloOuter_KeepsTheConfigAndCipherSuiteOfTheFirst(TestProtocol protocol)
	{
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), SharedServerOptions(RetryGroups(protocol), [Key]));
		(byte[] first, byte[] second, TestHpkeContext context) = OpenFirstAndSecondClientHello(peers);
		context.Dispose();
		EchClientHello firstEch = EchClientHello.Parse(ReadClientHelloWithBody(protocol, first).Hello.FindExtension(ExtensionType.EncryptedClientHello) ?? []);
		(ClientHello secondOuter, byte[] secondBody) = ReadClientHelloWithBody(protocol, second);
		EchClientHello secondEch = EchClientHello.Parse(secondOuter.FindExtension(ExtensionType.EncryptedClientHello) ?? []);
		Drive(peers, [second]);

		// RFC 9849, Section 6.1.1: the second ClientHelloOuter names the config and cipher suite of the first; its enc is empty (Section 6.1.5).
		await Assert.That(secondEch.ConfigId).IsEqualTo(firstEch.ConfigId);
		await Assert.That(secondEch.CipherSuite).IsEqualTo(firstEch.CipherSuite);
		await Assert.That(firstEch.Enc.Length).IsEqualTo(HpkeKem.X25519.PublicKeyLength);
		await Assert.That(secondEch.Enc.Length).IsEqualTo(0);
		// Section 6.1.5: it is a complete ClientHello, which parses as one and which the server goes on with.
		await Assert.That(ClientHello.Parse(secondBody, protocol.IsStream).FindExtension(ExtensionType.SupportedVersions)).IsNotNull();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Covers("9849-6.1.5-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SecondClientHelloOuter_CarriesTheCookieThatTheClientHelloInnerReferences(TestProtocol protocol)
	{
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), RetryingServerOptions(protocol));
		(_, byte[] second, TestHpkeContext context) = OpenFirstAndSecondClientHello(peers);
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, second);
		byte[] encoded;
		using (context)
		{
			encoded = context.TryOpen(EncryptedClientHello.OuterAdditionalData(body, protocol.IsStream), EchClientHello.Parse(outer.FindExtension(ExtensionType.EncryptedClientHello) ?? []).Payload, out byte[]? opened)
				? opened
				: throw new InvalidOperationException("The second ClientHelloOuter does not decrypt.");
		}

		ClientHello encodedHello = ClientHello.Parse(encoded, out _, protocol.IsStream);
		ClientHello inner = EncryptedClientHello.DecodeInner(encoded, outer).Hello;

		// RFC 9849, Section 6.1.5: the cookie of the HelloRetryRequest, which a TLS server sends as a DTLS one does, belongs to the second ClientHelloInner; the client copies it into the ClientHelloOuter and references it from the EncodedClientHelloInner.
		await Assert.That(outer.FindExtension(ExtensionType.Cookie)).IsNotNull();
		await Assert.That(outer.FindExtension(ExtensionType.Cookie) ?? []).IsSequenceEqualTo(inner.FindExtension(ExtensionType.Cookie) ?? []);
		await Assert.That(encodedHello.FindExtension(ExtensionType.Cookie)).IsNull();
		await Assert.That(EchClientHello.ParseOuterExtensions(encodedHello.FindExtension(ExtensionType.EchOuterExtensions) ?? [])).Contains((ushort)ExtensionType.Cookie);
	}

	[Test]
	[Covers("9180-9.7.1-1")]
	[Covers("9180-9.7.1-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SecondClientHelloInner_IsTheSecondMessageOfTheHpkeContext(TestProtocol protocol)
	{
		// RFC 9180, Section 9.7.1: ciphertexts are opened in the order they were sealed.
		// The client seals the second ClientHelloInner as the second message of the context, and the server opens it as such: the same EncodedClientHelloInner sealed as the first message, as by a client that started the sequence over, is decrypt_error.
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), RetryingServerOptions(protocol));
		(_, byte[] second, TestHpkeContext context) = OpenFirstAndSecondClientHello(peers);
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, second);
		byte[] payload = EchClientHello.Parse(outer.FindExtension(ExtensionType.EncryptedClientHello) ?? []).Payload;
		byte[] additionalData = EncryptedClientHello.OuterAdditionalData(body, protocol.IsStream);
		using (context)
		{
			context.SequenceNumber = 0;
			bool opensAsFirst = context.TryOpen(additionalData, payload, out _);
			context.SequenceNumber = 1;
			bool opensAsSecond = context.TryOpen(additionalData, payload, out byte[]? encoded);

			await Assert.That(opensAsFirst).IsFalse();
			await Assert.That(opensAsSecond).IsTrue();

			context.SequenceNumber = 0;
			byte[] reordered = [.. body];
			EncryptedClientHello.WritePayload(reordered, context.Seal(additionalData, encoded ?? []), protocol.IsStream);
			second = ConformanceHandshake.EditClientHelloBody(protocol, second, _ => reordered);
		}

		await Assert.That(ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Server, [second]))).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("9180-9.7.1-4")]
	public async Task StatelessServer_OpensTheSecondClientHelloOuterAsTheSecondMessage()
	{
		// RFC 9180, Section 9.7.1: a recipient must tell when a message of the context went missing.
		// VerifyClientHello opens the first ClientHelloOuter and keeps nothing but the cookie, so the session sees only the second; the cookie tells it that the first message was taken, and it opens the second as the second message of the context.
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(SharedServerOptions([TlsKeyExchangeGroup.X25519], [Key]));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = new(clientContext);
		byte[] response = new byte[1500];
		client.Handshake([], out _);
		DtlsClientHelloStatus first = serverContext.VerifyClientHello(SessionPump.Drain(client).Single(), Address, response, out int written);
		SessionPump.Receive(client, [response[..written]]);
		byte[] second = SessionPump.Drain(client).Single();
		DtlsClientHelloStatus status = serverContext.VerifyClientHello(second, Address, response, out _);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { RemoteAddress = Address });
		Receive(server, [second]);
		Complete(client, server);

		await Assert.That(first).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Accepted);
		await Assert.That(client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(server.TargetHostName).IsEqualTo(SecretName);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task FailedHandshake_DiscardsTheHpkeContext(TestProtocol protocol)
	{
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), ServerOptions(protocol));
		peers.Start();
		bool heldForASecondClientHello = peers.Client.Core.HoldsEncryptedClientHelloContext;
		byte[] alert;
		if (protocol.IsStream)
		{
			alert = [(byte)ContentType.Alert, 3, 3, 0, 2, 2, (byte)TlsAlertDescription.HandshakeFailure];
		}
		else
		{
			alert = new byte[RecordProtection.Dtls12HeaderSize + 2];
			RecordProtection.WriteDtls12Header(alert, ContentType.Alert, ProtocolVersion.Dtls12, 0, 2);
			alert[^2] = 2;
			alert[^1] = (byte)TlsAlertDescription.HandshakeFailure;
		}

		// RFC 9846, Section 6: a connection that fails forgets its secrets, the context among them.
		// Until then the client keeps it, to seal a second ClientHelloInner after a HelloRetryRequest; a fatal alert before the ServerHello ends the handshake.
		await Assert.That(() => peers.DeliverTo(peers.Client, [alert])).Throws<TlsException>();
		await Assert.That(heldForASecondClientHello).IsTrue();
		await Assert.That(peers.Client.Core.HoldsEncryptedClientHelloContext).IsFalse();
	}

	[Test]
	[Covers("9180-9.7.1-5")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.TlsPipe)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HandshakeThatLosesItsPeer_DiscardsTheHpkeContext(TestProtocol protocol, CancellationToken cancellationToken)
	{
		if (protocol.IsStream)
		{
			// The stream or the pipe under the client ends once its ClientHello went out, before the server answers.
			await using ProtocolTransports transports = new(protocol, ClientOptions(ConfigList, protocol), ServerOptions(protocol));
			ProtocolTransport client = transports.Client;
			Task<Exception?> handshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(cancellationToken));
			for (int attempt = 0; attempt < 500 && client.Sent.Length is 0; ++attempt)
			{
				await Task.Delay(20, cancellationToken);
			}

			bool sent = client.Sent.Length is not 0;
			bool heldForASecondClientHello = HoldsContext(client);
			client.EndInnerTransport();
			Exception? loss = await handshake;

			// RFC 9180, Section 9.7.1: once the peer is lost, so is the context that would have sealed a second ClientHelloInner.
			// It goes as the handshake fails, before the application disposes of the client.
			await Assert.That(sent).IsTrue();
			await Assert.That(heldForASecondClientHello).IsTrue();
			await Assert.That(loss).IsTypeOf<IOException>();
			await Assert.That(HoldsContext(client)).IsFalse();
			return;
		}

		ManualTimeProvider time = new();
		DtlsEngineOptions engineOptions = new() { TimeProvider = time };
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), ServerOptions(protocol), engineOptions);
		peers.Start();
		DtlsEngine dtls = (DtlsEngine)peers.Client;
		bool held = dtls.Core.HoldsEncryptedClientHelloContext;

		// Nothing reaches the server: the client resends its ClientHello once its timer fires, and gives the handshake up at its deadline.
		TimeSpan retransmission = dtls.GetNextTimeout() ?? throw new InvalidOperationException("The client set no timer for its ClientHello.");
		time.Advance(retransmission);
		dtls.HandleTimeout();
		int resent = SessionPump.Drain(dtls).Count;
		bool heldAfterTheResend = dtls.Core.HoldsEncryptedClientHelloContext;
		time.Advance(engineOptions.HandshakeTimeout - retransmission);
		Exception? timeout = ProtocolTransports.Capture(dtls.HandleTimeout);

		// RFC 9180, Section 9.7.1: a resend recovers what may have been lost, so the context stays for a second ClientHelloInner; the deadline is the loss that nothing recovers, and the context goes with it.
		await Assert.That(held).IsTrue();
		await Assert.That(resent).IsGreaterThan(0);
		await Assert.That(heldAfterTheResend).IsTrue();
		await Assert.That((timeout as TlsException)?.Error).IsEqualTo(TlsError.HandshakeTimeout);
		await Assert.That(dtls.Core.HoldsEncryptedClientHelloContext).IsFalse();

		static bool HoldsContext(ProtocolTransport end)
		{
			bool holds = false;
			end.WithCore(core => holds = core.HoldsEncryptedClientHelloContext);
			return holds;
		}
	}

	[Test]
	[MatrixDataSource]
	public async Task ClientHelloState_GoesOnceTheHandshakeCompletes([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool grease)
	{
		// A ticket that the server cannot open, which the ClientHelloInner offers and a GREASE pre_shared_key stands for in the ClientHelloOuter, or which goes beside GREASE ECH.
		DtlsClientOptions options = ClientOptions(grease ? default : ConfigList, protocol);
		options.RequestedTrustAnchorIds = [];
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, options);
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions(protocol));
		ProtocolPeers.CacheTicket13(clientConfiguration, SecretName, 100);
		using ProtocolPeers peers = Peers(protocol, clientConfiguration, serverConfiguration);
		List<byte[]> firstFlight = peers.Start();
		bool heldForTheServer = peers.Client.Core.HoldsClientHelloState;

		Drive(peers, firstFlight);

		// The ClientHelloInner, its transcript, the encodings kept for a second ClientHelloOuter, the GREASE identities, GREASE ECH and the trust anchors asked for serve the ClientHellos and the server's answer to them alone; the public name stays, as the application reads it.
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsEqualTo(!grease);
		await Assert.That(heldForTheServer).IsTrue();
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();
		await Assert.That(peers.Client.EncryptedClientHelloPublicName).IsEqualTo(grease ? null : PublicName);
	}

	/// <summary>The first ClientHelloOuter of a client of <paramref name="protocol" /> with <paramref name="options" />, the ClientHelloInner it carries, and its EncodedClientHelloInner.</summary>
	private (ClientHello Outer, ClientHello Inner, byte[] Encoded) FirstClientHello(TestProtocol protocol, DtlsClientOptions options)
	{
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single());
		(ClientHello inner, byte[] encoded, TestHpkeContext context) = Open(outer, body);
		context.Dispose();
		return (outer, inner, encoded);
	}

	/// <summary>
	/// Sends the client's first ClientHello to the server, which answers with a HelloRetryRequest, and returns that ClientHelloOuter, the second one that answers the HelloRetryRequest, each as it went over the wire, and the HPKE context that opened the first, which opens the second next; the server has not received the second.
	/// </summary>
	private (byte[] First, byte[] Second, TestHpkeContext Context) OpenFirstAndSecondClientHello(ProtocolPeers peers)
	{
		(byte[] first, byte[] second) = FirstAndSecondClientHello(peers);
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(peers.Protocol, first);
		(_, _, TestHpkeContext context) = Open(outer, body);
		return (first, second, context);
	}
}
