using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.HandshakeEdits;
using Hpke = Tls.Crypto.Hpke;

namespace Tls.Tests.Conformance;

/// <summary>Encrypted Client Hello (RFC 9849) between this library's client and server, over TLS and DTLS: acceptance, rejection and GREASE.</summary>
public class Rfc9849EncryptedClientHelloTests : EncryptedClientHelloTestBase
{
	/// <summary>
	/// Sends the client's first ClientHello to the server, which answers with a HelloRetryRequest, after <paramref name="delay" />, and returns the bodies of that ClientHello and of the one that answers the HelloRetryRequest, and the second as it went over the wire; the server has not received it.
	/// </summary>
	private static (byte[] First, byte[] Second, List<byte[]> SecondSent) AnswerAfter(ProtocolPeers peers, ManualTimeProvider time, TimeSpan delay)
	{
		List<byte[]> hellos = [];
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ClientHello)
			{
				hellos.Add(body);
			}

			return body;
		};
		List<byte[]> first = peers.Start();
		time.Advance(delay);
		List<byte[]> secondSent = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, first));
		return (hellos[0], hellos[1], secondSent);
	}

	[Test]
	[Covers("9849-5-5")]
	[Covers("9849-6.1-13")]
	[Covers("9849-9-1")]
	[Covers("9849-10.5-1")]
	[Covers("9849-10.5-2")]
	[CoversIndirectly("9849-6.1.1-2")]
	[CoversIndirectly("9849-6.1.5-1")]
	[CoversIndirectly("9849-6.1.5-3")]
	[CoversIndirectly("9849-7.1-2")]
	[CoversIndirectly("9180-9.7.1-1")]
	[CoversIndirectly("9180-9.7.1-2")]
	[Arguments(TestProtocol.Tls, false, null)]
	[Arguments(TestProtocol.Tls, false, TlsKeyExchangeGroup.Secp256r1)]
	[Arguments(TestProtocol.Dtls, true, null)]
	[Arguments(TestProtocol.Dtls, false, null)]
	[Arguments(TestProtocol.Dtls, false, TlsKeyExchangeGroup.X25519)]
	public async Task Accepted_HandshakesWithTheClientHelloInner(TestProtocol protocol, bool cookieRequired, TlsKeyExchangeGroup? group)
	{
		// DTLS initially shares only X25519 to fit one datagram.
		// TLS also shares X25519MLKEM768, so a retry depends on the requested group or the DTLS cookie policy.
		bool retried = protocol.IsStream ? group is TlsKeyExchangeGroup.Secp256r1 : cookieRequired || group is null;
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), ServerOptions(protocol, cookieRequired, group is { } only ? [only] : null));

		peers.Handshake();

		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Client.EncryptedClientHelloPublicName).IsEqualTo(PublicName);
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(SecretName);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(SecretCertificate.Thumbprint);
		// Only the public name appears in cleartext on the wire.
		await Assert.That(peers.ClientSent).DoesNotContain(static sent => sent.AsSpan().IndexOf("secret.example"u8) >= 0);
		await Assert.That(ExtensionCodec.ParseServerName(ReadClientHelloWithBody(protocol, peers.ClientSent[0]).Hello.FindExtension(ExtensionType.ServerName) ?? [])).IsEqualTo(PublicName);
		await Assert.That(ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0])?.IsHelloRetryRequest).IsEqualTo(retried);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9849-5-1")]
	[Covers("9849-5.1-1")]
	[Covers("9849-5.1-2")]
	[Covers("9849-5.1-3")]
	[Covers("9849-5.1-5")]
	[Covers("9849-6.1-3")]
	[Covers("9849-6.1-5")]
	[Covers("9849-6.1-6")]
	[Covers("9849-6.1-7")]
	[Covers("9849-6.1-8")]
	[Covers("9849-6.1-10")]
	[Covers("9849-6.1-11")]
	[Covers("9849-6.1-12")]
	[Covers("9849-6.1.3-2")]
	[Covers("9849-6.1.3-3")]
	[Covers("9849-10.5-4")]
	[Covers("9849-10.5-7")]
	[Covers("9849-10.11-1")]
	[CoversIndirectly("9849-5.1-4")]
	[CoversIndirectly("9849-6.1-4")]
	[CoversIndirectly("9849-6.1-9")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHelloInner_Offers13AloneUnderItsOwnRandom(TestProtocol protocol)
	{
		(ClientHello outer, byte[] outerBody) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, ClientOptions(ConfigList, protocol)).Single());
		(ClientHello inner, byte[] encoded, TestHpkeContext context) = Open(outer, outerBody);
		context.Dispose();

		// The ClientHelloInner offers 1.3 and its suites alone, carries the inner encrypted_client_hello and the server name, and has a random of its own; the ClientHelloOuter also offers 1.2.
		ushort version13 = ProtocolVersion.Version13(protocol.IsStream);
		ushort version12 = ProtocolVersion.Version12(protocol.IsStream);
		await Assert.That(string.Join(",", ExtensionCodec.ParseUInt16List(inner.FindExtension(ExtensionType.SupportedVersions) ?? [], lengthSize: 1))).IsEqualTo($"{version13}");
		await Assert.That(string.Join(",", ExtensionCodec.ParseUInt16List(outer.FindExtension(ExtensionType.SupportedVersions) ?? [], lengthSize: 1))).IsEqualTo($"{version13},{version12}");
		await Assert.That(inner.CipherSuites).All(static suite => CipherSuiteInfo.Find(suite) is { Protocol: Versions.V13 });
		await Assert.That(outer.CipherSuites).Any(static suite => CipherSuiteInfo.Find(suite) is { Protocol: Versions.V12 });
		await Assert.That(Convert.ToHexString(inner.FindExtension(ExtensionType.EncryptedClientHello) ?? [])).IsEqualTo("01");
		await Assert.That(inner.FindExtension(ExtensionType.EchOuterExtensions) is null && outer.FindExtension(ExtensionType.EchOuterExtensions) is null).IsTrue();
		await Assert.That(ExtensionCodec.ParseServerName(inner.FindExtension(ExtensionType.ServerName) ?? [])).IsEqualTo(SecretName);
		// The ClientHelloOuter copies the other fields of the ClientHelloInner, but not its random; a TLS client sends the session ID of middlebox compatibility mode in both, and a DTLS client none.
		await Assert.That(inner.Random).IsNotEquivalentTo(outer.Random, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(inner.SessionId).IsEquivalentTo(outer.SessionId, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(outer.SessionId.Length).IsEqualTo(protocol.IsStream ? 32 : 0);
		await Assert.That(inner.LegacyVersion).IsEqualTo(outer.LegacyVersion);
		await Assert.That(outer.LegacyVersion).IsEqualTo(version12);
		await Assert.That(Convert.ToHexString(inner.Cookie)).IsEqualTo(Convert.ToHexString(outer.Cookie));
		await Assert.That(Convert.ToHexString(inner.CompressionMethods)).IsEqualTo(Convert.ToHexString(outer.CompressionMethods));
		// The extensions of 1.2 go in the ClientHelloOuter alone.
		await Assert.That(inner.FindExtension(ExtensionType.ExtendedMasterSecret)).IsNull();
		await Assert.That(outer.FindExtension(ExtensionType.ExtendedMasterSecret)).IsNotNull();
		// The key share, which the two share, goes once, in the ClientHelloOuter: the EncodedClientHelloInner references it with ech_outer_extensions.
		ClientHello encodedHello = ClientHello.Parse(encoded, out int length, protocol.IsStream);
		await Assert.That(encodedHello.FindExtension(ExtensionType.KeyShare)).IsNull();
		await Assert.That(EchClientHello.ParseOuterExtensions(encodedHello.FindExtension(ExtensionType.EchOuterExtensions) ?? [])).Contains((ushort)ExtensionType.KeyShare);
		await Assert.That(Convert.ToHexString(inner.FindExtension(ExtensionType.KeyShare) ?? [])).IsEqualTo(Convert.ToHexString(outer.FindExtension(ExtensionType.KeyShare) ?? []));
		// The EncodedClientHelloInner leaves legacy_session_id empty, which the server takes from the ClientHelloOuter (RFC 9849, Section 5.1).
		await Assert.That(encodedHello.SessionId).IsEmpty();
		// The name is padded to the 32 bytes of maximum_name_length, then the whole to a multiple of 32 bytes, with zeros.
		await Assert.That(encoded.Length % 32).IsEqualTo(0);
		await Assert.That(encoded.Length - length).IsGreaterThanOrEqualTo(32 - SecretName.Length);
		await Assert.That(encoded.AsSpan(length).ContainsAnyExcept((byte)0)).IsFalse();
	}

	[Test]
	[Covers("9849-6.1-14")]
	[Covers("9849-6.1-15")]
	[Covers("9849-6.1-16")]
	[Covers("9849-6.1.2-1")]
	[Covers("9849-10.5-3")]
	[Covers("9849-10.5-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Accepted_ResumesWithTheTicketInTheClientHelloInner(TestProtocol protocol)
	{
		// X25519 alone, so that the ClientHello the client remembers the group for stays in one datagram.
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(ConfigList, protocol), ServerOptions(protocol, groups: [TlsKeyExchangeGroup.X25519]));
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using (ProtocolPeers first = Peers(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration, options))
		{
			first.Handshake();
		}

		using ProtocolPeers peers = Peers(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration, options);
		peers.Handshake();
		(ClientHello outer, byte[] outerBody) = ReadClientHelloWithBody(protocol, peers.ClientSent[0]);
		(ClientHello inner, _, TestHpkeContext context) = Open(outer, outerBody);
		context.Dispose();
		(List<PskIdentity> innerIdentities, _, _) = ExtensionCodec.ParseClientPreSharedKey(inner.FindExtension(ExtensionType.PreSharedKey) ?? []);
		(List<PskIdentity> outerIdentities, _, _) = ExtensionCodec.ParseClientPreSharedKey(outer.FindExtension(ExtensionType.PreSharedKey) ?? []);

		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		// The ticket goes in the ClientHelloInner; the ClientHelloOuter carries a random identity of the same length (RFC 9849, Section 6.1.2).
		await Assert.That(outerIdentities.Single().Identity.Length).IsEqualTo(innerIdentities.Single().Identity.Length);
		await Assert.That(outerIdentities.Single().Identity).IsNotEquivalentTo(innerIdentities.Single().Identity, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(Convert.ToHexString(outer.FindExtension(ExtensionType.PskKeyExchangeModes) ?? [])).IsEqualTo(Convert.ToHexString(inner.FindExtension(ExtensionType.PskKeyExchangeModes) ?? []));
	}

	[Test]
	[Covers("9849-6.1.2-1")]
	[CoversIndirectly("9849-6.1-14")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Accepted_UpdatesTheGreasePskOfTheSecondClientHelloOuterAsAReal(TestProtocol protocol)
	{
		// After HelloRetryRequest the client recomputes ages and binders for retained PSK identities and may remove identities incompatible with the selected cipher suite (RFC 9846, Section 4.2.2).
		// The GREASE pre_shared_key of the ClientHelloOuter does the same (RFC 9849, Section 6.1.2), or the difference would tell an observer that it is no real one.
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(ConfigList, protocol), RetryingServerOptions(protocol));
		ManualTimeProvider time = new();
		DtlsEngineOptions options = new() { TimeProvider = time };
		using (ProtocolPeers first = Peers(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration, options))
		{
			first.Handshake();
		}

		using ProtocolPeers peers = Peers(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration, options);
		(byte[] firstHello, byte[] secondHello, List<byte[]> secondSent) = AnswerAfter(peers, time, TimeSpan.FromMilliseconds(250));
		(ClientHello inner, _, TestHpkeContext context) = Open(ClientHello.Parse(firstHello, protocol.IsStream), firstHello);
		context.Dispose();
		(List<PskIdentity> innerIdentities, _, _) = ExtensionCodec.ParseClientPreSharedKey(inner.FindExtension(ExtensionType.PreSharedKey) ?? []);
		(List<PskIdentity> firstIdentities, List<byte[]> firstBinders, _) = ExtensionCodec.ParseClientPreSharedKey(ClientHello.Parse(firstHello, protocol.IsStream).FindExtension(ExtensionType.PreSharedKey) ?? []);
		(List<PskIdentity> secondIdentities, List<byte[]> secondBinders, _) = ExtensionCodec.ParseClientPreSharedKey(ClientHello.Parse(secondHello, protocol.IsStream).FindExtension(ExtensionType.PreSharedKey) ?? []);
		Drive(peers, secondSent);

		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(innerIdentities.Single().Identity).IsNotEquivalentTo(firstIdentities.Single().Identity, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(Convert.ToHexString(secondIdentities.Single().Identity)).IsEqualTo(Convert.ToHexString(firstIdentities.Single().Identity));
		await Assert.That(secondIdentities.Single().ObfuscatedTicketAge).IsEqualTo(unchecked(firstIdentities.Single().ObfuscatedTicketAge + 250));
		await Assert.That(secondBinders.Single()).IsNotEquivalentTo(firstBinders.Single(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9849-6.1.2-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Rejected_UpdatesTheGreasePskOfTheSecondClientHelloOuterAsAReal(TestProtocol protocol)
	{
		// After a HelloRetryRequest that rejected ECH, nothing is encrypted again, but the GREASE pre_shared_key changes as a real one would (RFC 9846, Section 4.2.2).
		// The PSK imported for the hash that the HelloRetryRequest's suite does not use is dropped.
		// The other keeps its identity, with its age advanced by the time between the two ClientHellos and a new binder.
		DtlsClientOptions clientOptions = ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]), protocol);
		clientOptions.PskIdentity = "device-1"u8.ToArray();
		clientOptions.PskKey = RandomNumberGenerator.GetBytes(32);
		clientOptions.UsePskImporter = true;
		ManualTimeProvider time = new();
		using ProtocolPeers peers = Peers(protocol, clientOptions, RetryingServerOptions(protocol), new DtlsEngineOptions { TimeProvider = time });

		(byte[] firstHello, byte[] secondHello, _) = AnswerAfter(peers, time, TimeSpan.FromMilliseconds(250));
		(List<PskIdentity> firstIdentities, List<byte[]> firstBinders, _) = ExtensionCodec.ParseClientPreSharedKey(ClientHello.Parse(firstHello, protocol.IsStream).FindExtension(ExtensionType.PreSharedKey) ?? []);
		(List<PskIdentity> secondIdentities, List<byte[]> secondBinders, _) = ExtensionCodec.ParseClientPreSharedKey(ClientHello.Parse(secondHello, protocol.IsStream).FindExtension(ExtensionType.PreSharedKey) ?? []);
		int kept = firstIdentities.FindIndex(identity => identity.Identity.AsSpan().SequenceEqual(secondIdentities.Single().Identity));

		// The rejection repeats the encrypted_client_hello of the first ClientHelloOuter.
		await Assert.That(Convert.ToHexString(ClientHello.Parse(secondHello, protocol.IsStream).FindExtension(ExtensionType.EncryptedClientHello) ?? [])).IsEqualTo(Convert.ToHexString(ClientHello.Parse(firstHello, protocol.IsStream).FindExtension(ExtensionType.EncryptedClientHello) ?? []));
		await Assert.That(firstIdentities).Count().IsEqualTo(2);
		await Assert.That(kept).IsGreaterThanOrEqualTo(0);
		await Assert.That(secondIdentities.Single().ObfuscatedTicketAge).IsEqualTo(unchecked(firstIdentities[kept].ObfuscatedTicketAge + 250));
		await Assert.That(secondBinders.Single().Length).IsEqualTo(firstBinders[kept].Length);
		await Assert.That(secondBinders.Single()).IsNotEquivalentTo(firstBinders[kept], EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Covers("9849-10.5-1")]
	[Covers("9849-10.5-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task RememberedKeyExchangeGroup_StaysOutOfTheClientHelloOuter(TestProtocol protocol)
	{
		// The server prefers a group that the client sends no key share of at first, X25519MLKEM768 in DTLS, whose client sends one of X25519 alone, and secp256r1 in TLS, whose client sends one of X25519MLKEM768 too, and asks for it with a HelloRetryRequest.
		// A group remembered for the true server name would go into the key share that the ClientHelloOuter shows on the next visit, and tell observers that the client had connected to that name before (RFC 9849, Section 10.5), so a client that offers ECH sends the key shares it is configured with each time.
		(TlsKeyExchangeGroup preferred, string initial) = protocol.IsStream ? (TlsKeyExchangeGroup.Secp256r1, "X25519MLKEM768,X25519") : (TlsKeyExchangeGroup.X25519MLKEM768, "X25519");
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(ConfigList, protocol), ProtocolTestBase.WithCookie(protocol, SharedServerOptions(protocol.IsStream ? [preferred] : null, [Key]), cookieRequired: false));
		List<string> shares = [];
		for (int visit = 0; visit < 2; ++visit)
		{
			using ProtocolPeers peers = Peers(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration);
			peers.Handshake();
			await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
			await Assert.That(peers.Client.Core.KeyExchangeGroup).IsEqualTo(preferred);
			await Assert.That(ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0])?.IsHelloRetryRequest).IsTrue();
			ClientHello outer = ReadClientHelloWithBody(protocol, peers.ClientSent[0]).Hello;
			shares.Add(string.Join(',', ExtensionCodec.ParseClientKeyShares(outer.FindExtension(ExtensionType.KeyShare) ?? []).Select(static share => (TlsKeyExchangeGroup)share.Group)));
		}

		await Assert.That(string.Join(';', shares)).IsEqualTo($"{initial};{initial}");
	}

	[Test]
	[Covers("9849-10.5-5")]
	[Arguments(TestProtocol.Tls, "")]
	[Arguments(TestProtocol.Tls, "public-proto")]
	[Arguments(TestProtocol.Dtls, "")]
	[Arguments(TestProtocol.Dtls, "public-proto")]
	public async Task OuterApplicationProtocols_GoInTheClientHelloOuterAlone(TestProtocol protocol, string outer)
	{
		// RFC 9849, Section 10.5: a client that treats its application protocols as sensitive keeps them out of the ClientHelloOuter, which offers other ones or none; the ClientHelloInner then carries its own ALPN rather than referencing the outer one, and the server, which accepts ECH, negotiates from it.
		DtlsServerOptions serverOptions = SharedServerOptions([TlsKeyExchangeGroup.X25519], [Key]);
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("secret-proto"), new SslApplicationProtocol("public-proto")];
		DtlsClientOptions clientOptions = ClientOptions(ConfigList, protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("secret-proto")];
		clientOptions.EncryptedClientHelloOuterApplicationProtocols = outer.Length is 0 ? [] : [new SslApplicationProtocol(outer)];
		using ProtocolPeers peers = Peers(protocol, clientOptions, serverOptions);
		peers.Handshake();
		(ClientHello outerHello, byte[] outerBody) = ReadClientHelloWithBody(protocol, peers.ClientSent[0]);
		(ClientHello inner, byte[] encoded, TestHpkeContext context) = Open(outerHello, outerBody);
		context.Dispose();
		ClientHello encodedHello = ClientHello.Parse(encoded, out _, protocol.IsStream);

		await Assert.That(Names(outerHello)).IsEqualTo(outer);
		await Assert.That(Names(inner)).IsEqualTo("secret-proto");
		await Assert.That(Names(encodedHello)).IsEqualTo("secret-proto");
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Client.NegotiatedApplicationProtocol.ToString()).IsEqualTo("secret-proto");
		await Assert.That(peers.Server.NegotiatedApplicationProtocol.ToString()).IsEqualTo("secret-proto");

		static string Names(ClientHello hello)
		{
			return hello.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) is { } alpn ? string.Join(',', ExtensionCodec.ParseApplicationProtocols(alpn)) : "";
		}
	}

	[Test]
	[Covers("9849-10.5-5")]
	[Arguments(TestProtocol.Tls, "")]
	[Arguments(TestProtocol.Tls, "public-proto")]
	[Arguments(TestProtocol.Dtls, "")]
	[Arguments(TestProtocol.Dtls, "public-proto")]
	public async Task Rejected_NegotiatesTheApplicationProtocolsOfTheClientHelloOuter(TestProtocol protocol, string outer)
	{
		// A server that rejects ECH answers the ClientHelloOuter, selecting from its protocols, if any; the client takes that answer, authenticates the server for the public name and fails as after any rejection.
		DtlsServerOptions serverOptions = SharedServerOptions([TlsKeyExchangeGroup.X25519], [Key]);
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("public-proto")];
		DtlsClientOptions clientOptions = ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]), protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("secret-proto")];
		clientOptions.EncryptedClientHelloOuterApplicationProtocols = outer.Length is 0 ? [] : [new SslApplicationProtocol(outer)];
		using ProtocolPeers peers = Peers(protocol, clientOptions, serverOptions);

		(Exception? clientFailure, _) = RunToFailure(peers);

		await Assert.That(AsDtlsException(clientFailure)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(SharedCertificate.Thumbprint);
		await Assert.That(peers.Server.NegotiatedApplicationProtocol.ToString()).IsEqualTo(outer);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task PaddedInnerApplicationProtocols_AreNegotiatedAsOthersAre(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = SharedServerOptions([TlsKeyExchangeGroup.X25519], [Key]);
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("secret-proto"), new SslApplicationProtocol("public-proto")];
		DtlsClientOptions clientOptions = ClientOptions(ConfigList, protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("secret-proto")];
		clientOptions.EncryptedClientHelloOuterApplicationProtocols = [new SslApplicationProtocol("public-proto")];
		clientOptions.EncryptedClientHelloLongestApplicationProtocols = [new SslApplicationProtocol("a-protocol-name-that-takes-forty-bytes!!")];
		using ProtocolPeers peers = Peers(protocol, clientOptions, serverOptions);
		peers.Handshake();

		// The ALPN extension of the ClientHelloInner, 4 + 2 + 13 bytes, pads to that of the longest list, 4 + 2 + 41 bytes, with zeros after the ClientHelloInner, which the server takes as any padding (InnerApplicationProtocols_PadToTheLongestListOfTheProfiles checks the length); it accepts ECH and negotiates the protocol of the ClientHelloInner.
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Server.NegotiatedApplicationProtocol.ToString()).IsEqualTo("secret-proto");
	}

	[Test]
	[MatrixDataSource]
	public async Task EchApplicationProtocols_AreCheckedAsApplicationProtocolsAre(
		[Matrix(nameof(DtlsClientOptions.EncryptedClientHelloOuterApplicationProtocols), nameof(DtlsClientOptions.EncryptedClientHelloLongestApplicationProtocols))] string option,
		[Matrix(false, true)] bool greased)
	{
		SslApplicationProtocol invalid = greased ? new SslApplicationProtocol([0x0A, 0x0A]) : default;
		DtlsClientOptions options = ClientOptions(ConfigList);
		if (option is nameof(DtlsClientOptions.EncryptedClientHelloOuterApplicationProtocols))
		{
			options.EncryptedClientHelloOuterApplicationProtocols = [invalid];
		}
		else
		{
			options.EncryptedClientHelloLongestApplicationProtocols = [invalid];
		}

		await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentException>().WithParameterName(option);
	}

	[Test]
	[Covers("9849-5-6")]
	[Covers("9849-6.1.6-6")]
	[Covers("9849-6.1.6-7")]
	[Covers("9849-6.1.6-10")]
	[Covers("9849-6.1.7-1")]
	[Covers("9849-6.1.7-6")]
	[Covers("9849-7.1.1-4")]
	[CoversIndirectly("9849-5-3")]
	[CoversIndirectly("9849-7.1-6")]
	[CoversIndirectly("9849-7.1-8")]
	[CoversIndirectly("9849-8.1.1-1")]
	[Arguments(TestProtocol.Tls, false)]
	[Arguments(TestProtocol.Dtls, true)]
	[Arguments(TestProtocol.Dtls, false)]
	public async Task Rejected_FailsWithTheRetryConfigsOnceThePublicNameIsAuthenticated(TestProtocol protocol, bool cookieRequired)
	{
		// The client holds a stale config, of a key the server no longer has; in DTLS the server asks for a cookie first, or not.
		TlsEncryptedClientHelloKey stale = TlsEncryptedClientHelloKey.Generate(PublicName, 7);
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions(protocol, cookieRequired));
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([stale]), protocol));
		using ProtocolPeers peers = Peers(protocol, clientConfiguration, serverConfiguration);

		(Exception? clientFailure, Exception? serverFailure) = RunToFailure(peers);

		// RFC 9849, Section 6.1.6: the server authenticated for the public name, so the client aborts with ech_required and hands over the retry configs.
		TlsException? rejection = clientFailure as TlsException;
		await Assert.That(rejection?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(rejection?.Alert).IsEqualTo(TlsAlertDescription.EchRequired);
		await Assert.That(Convert.ToHexString(rejection?.EncryptedClientHelloRetryConfigList.ToArray() ?? [])).IsEqualTo(Convert.ToHexString(ConfigList));
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(PublicCertificate.Thumbprint);
		await Assert.That(peers.Client.IsHandshakeComplete).IsFalse();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(PublicName);
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsFalse();
		// The client sent its Finished before the alert, so the server's side of the handshake completed first.
		await Assert.That(peers.Server.IsHandshakeComplete).IsTrue();
		await Assert.That((serverFailure as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.EchRequired);
		await Assert.That((serverFailure as TlsException)?.Error).IsEqualTo(TlsError.AlertReceived);

		using TlsConfigurationBase retryConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(rejection?.EncryptedClientHelloRetryConfigList ?? default, protocol));
		using ProtocolPeers retry = Peers(protocol, retryConfiguration, serverConfiguration);
		retry.Handshake();
		await Assert.That(retry.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Covers("9849-6.1.7-1")]
	[MatrixDataSource]
	public async Task StapledResponseAndTimestamps_AreCheckedForTheNameThatTheServerAuthenticates([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix(true, false)] bool accepted)
	{
		// The server's certificate names both, and it staples a response and sends timestamps for it to either ClientHello, both of which ask for them.
		// A client of a stale config, of a key that the server does not have, has the server go on with the ClientHelloOuter.
		using TestStaplingChain chain = new(PublicName, SecretName);
		using TestLog log = new();
		byte[] response = chain.Response();
		TlsCertificateContext context = chain.Context(response);
		context.UpdateSignedCertificateTimestampList(TestLog.List(log.Sign(chain.Leaf.RawData)));
		TestValidators.Recording validator = new(chain.Validator());
		byte[] configList = accepted ? ConfigList : TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]);
		DtlsClientOptions clientOptions = ClientOptions(configList, protocol);
		clientOptions.CertificateValidator = validator;
		TlsSignedCertificateTimestampContext? timestamps = null;
		clientOptions.SignedCertificateTimestampValidationCallback = received =>
		{
			timestamps = received;
			return true;
		};
		DtlsServerOptions serverOptions = ProtocolTestBase.WithCookie(protocol, new DtlsServerOptions { ServerCertificateContexts = [context], EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([Key]) }, cookieRequired: false);
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);

		(Exception? clientFailure, Exception? serverFailure) = RunToFailure(peers);

		// The validator checks the response, and the callback the timestamps, with the certificate for secret.example once ECH is accepted, and for public.example once it is not (9849-6.1.7-1), after which the client fails with ech_required as it would without them (RFC 9849, Section 6.1.6).
		await Assert.That(validator.Contexts.Single().HostName).IsEqualTo(accepted ? SecretName : PublicName);
		await Assert.That(Convert.ToHexString(validator.Contexts.Single().StapledOcspResponse.Span)).IsEqualTo(Convert.ToHexString(response));
		await Assert.That(timestamps?.HostName).IsEqualTo(accepted ? SecretName : PublicName);
		await Assert.That(timestamps?.ExtensionTimestamps.Single().VerifySignature(log.PublicKey, timestamps.Certificate)).IsTrue();
		if (accepted)
		{
			await Assert.That(clientFailure).IsNull();
			await Assert.That(serverFailure).IsNull();
		}
		else
		{
			await Assert.That((clientFailure as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.EchRequired);
		}
	}

	[Test]
	[Covers("9849-6.1.6-1")]
	[Covers("9849-6.1.6-2")]
	[Covers("9849-6.1.7-1")]
	[Covers("9849-6.1.7-2")]
	[Covers("9849-6.1.7-4")]
	[Covers("9849-6.1.6-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Rejected_RefusesACertificateThatDoesNotNameThePublicName(TestProtocol protocol)
	{
		TlsEncryptedClientHelloKey stale = TlsEncryptedClientHelloKey.Generate(PublicName, 7);
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions(protocol));
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([stale]), protocol));
		// The server answers the public name with the certificate of the secret name, which the client trusts but which does not name the public name.
		using TlsConfigurationBase secretForAnyName = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)], AllowUnrecognizedServerName = true });
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration) { SelectedConfiguration = secretForAnyName };

		AuthenticationException? failure = await Assert.That(peers.Handshake).ThrowsExactly<AuthenticationException>();

		// RFC 9849, Section 6.1.7: the certificate must be valid for the public name, so this is a certificate failure, not ech_required.
		// Section 6.1.6: nor is it the rejection without retry configs that disables ECH; the configuration goes on offering its config.
		await Assert.That(AsDtlsException(failure)?.Alert).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		await Assert.That(AsDtlsException(failure)?.Error).IsNotEqualTo(TlsError.EncryptedClientHelloRejected);
		using ProtocolPeers next = new(protocol, clientConfiguration, serverConfiguration);
		ClientHello hello = ReadClientHelloWithBody(protocol, next.Start().Single()).Hello;
		await Assert.That(next.Client.EncryptedClientHelloPublicName).IsEqualTo(PublicName);
		await Assert.That(EchClientHello.Parse(hello.FindExtension(ExtensionType.EncryptedClientHello) ?? []).ConfigId).IsEqualTo((byte)7);
	}

	[Test]
	[Covers("9849-6.1.6-1")]
	[Covers("9849-6.1.6-2")]
	[Covers("9849-6.1.7-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Rejected_RefusesARawPublicKey(TestProtocol serverProtocol)
	{
		// RFC 9849, Section 6.1.7: once the server rejected ECH, what it authenticated with must be valid for the public name.
		// A raw public key names nobody, so the client fails as for a certificate that does not name the host, before its callback sees the key, and the retry configs of a server that nobody authenticated do not reach the application.
		// The client offers both versions, the server those of its argument.
		using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		DtlsServerOptions serverOptions = new() { ServerRawPublicKeys = [TestCredentials.Key(serverKey)], EnabledProtocols = serverProtocol.Versions, KeyExchangeGroups = [TlsKeyExchangeGroup.X25519] };
		if (serverProtocol.Versions is DtlsProtocols.Dtls13)
		{
			serverOptions.EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([Key]);
		}

		DtlsClientOptions clientOptions = ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)]));
		clientOptions.ServerCertificateTypes = [TlsCertificateType.RawPublicKey];
		bool asked = false;
		clientOptions.RawPublicKeyValidationCallback = (_, _) =>
		{
			asked = true;
			return true;
		};
		using ProtocolPeers peers = Peers(serverProtocol, clientOptions, serverOptions);

		(Exception? clientFailure, _) = RunToFailure(peers);

		await Assert.That(clientFailure).IsTypeOf<AuthenticationException>();
		await Assert.That(AsDtlsException(clientFailure)?.Alert).IsEqualTo(TlsAlertDescription.CertificateUnknown);
		await Assert.That(AsDtlsException(clientFailure)?.EncryptedClientHelloRetryConfigList.IsEmpty).IsTrue();
		await Assert.That(asked).IsFalse();
	}

	[Test]
	[Covers("9849-6.1.7-1")]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	public async Task Rejected_RefusesA12PskSuite_BeforeTheIdentityGoesOut(TestProtocol serverProtocol, TlsCipherSuite suite)
	{
		// A server of 1.2 knows no ECH and takes a 1.2 PSK suite that the ClientHelloOuter offers, as one with a GREASE ECH would.
		// RFC 9849, Section 6.1.7: the client must then authenticate the server for the public name by its certificate, which a PSK suite never sends, so it refuses the ServerHello before its ClientKeyExchange names the identity in the clear, which only the ClientHelloInner carried, encrypted.
		byte[] identity = "device-of-the-inner-hello"u8.ToArray();
		byte[] key = RandomNumberGenerator.GetBytes(32);
		int resolved = 0;
		DtlsServerOptions serverOptions = new()
		{
			EnabledProtocols = serverProtocol.Versions,
			CipherSuites = [suite],
			PskKeyResolver = (_, _) =>
			{
				++resolved;
				return ValueTask.FromResult<ReadOnlyMemory<byte>?>(key);
			}
		};
		DtlsClientOptions clientOptions = ClientOptions(ConfigList);
		clientOptions.PskIdentity = identity;
		clientOptions.PskKey = key;
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, suite];
		using ProtocolPeers peers = Peers(serverProtocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		(Exception? clientFailure, _) = RunToFailure(peers);

		await Assert.That(AsDtlsException(clientFailure)?.Alert).IsEqualTo(TlsAlertDescription.HandshakeFailure);
		await Assert.That(AsDtlsException(clientFailure)?.EncryptedClientHelloRetryConfigList.IsEmpty).IsTrue();
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.ClientKeyExchange);
		await Assert.That(peers.ClientSent).DoesNotContain(bytes => bytes.AsSpan().IndexOf(identity) >= 0);
		await Assert.That(resolved).IsEqualTo(0);
	}

	[Test]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TestProtocol.Dtls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	public async Task Grease_KeepsThe12PskSuites(TestProtocol serverProtocol, TlsCipherSuite suite)
	{
		// A client that sends GREASE ECH has no server name to hide, and its ClientHello offers what the ClientHelloOuter of real ECH does: a server of 1.2 that takes one of its PSK suites completes the handshake with the PSK.
		byte[] key = RandomNumberGenerator.GetBytes(32);
		DtlsServerOptions serverOptions = new() { EnabledProtocols = serverProtocol.Versions, CipherSuites = [suite], PskKeyResolver = (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(key) };
		DtlsClientOptions clientOptions = ClientOptions(default);
		clientOptions.PskIdentity = "device-1"u8.ToArray();
		clientOptions.PskKey = key;
		clientOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, suite];
		using ProtocolPeers peers = Peers(serverProtocol, clientOptions, serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		await Assert.That(sent).Contains(message => message.Type is HandshakeType.ClientHello && ClientHello.Parse(message.Body, serverProtocol.IsStream).FindExtension(ExtensionType.EncryptedClientHello) is not null);
		await Assert.That(peers.Client.NegotiatedCipherSuite).IsEqualTo(suite);
	}

	[Test]
	[Covers("9849-6.1.7-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Rejected_AnswersACertificateRequestWithNoCertificate(TestProtocol protocol)
	{
		TlsEncryptedClientHelloKey stale = TlsEncryptedClientHelloKey.Generate(PublicName, 7);
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		using TlsConfigurationBase requesting = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(PublicCertificate)], ClientCertificateRequested = true });
		DtlsClientOptions clientOptions = ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([stale]), protocol);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(clientCertificate)];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions(protocol)) { SelectedConfiguration = requesting };
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		Exception? failure = ProtocolTransports.Capture(peers.Handshake);

		// RFC 9849, Section 6.1.7: the client sends an empty Certificate to a server that rejected ECH, and no CertificateVerify.
		await Assert.That(AsDtlsException(failure)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(CertificateMessage.Parse13(Single(sent, HandshakeType.Certificate)).Chain).IsEmpty();
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.CertificateVerify);
	}

	[Test]
	[Covers("9849-5-6")]
	[Covers("9849-6.1.6-6")]
	[Covers("9849-6.1.6-8")]
	[CoversIndirectly("9849-8.1.1-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerWithoutEch_FailsTheHandshakeWithoutRetryConfigs(TestProtocol serverProtocol)
	{
		// A server that knows no ECH, of 1.2 or 1.3, goes on with the ClientHelloOuter and sends no retry configs, which disables ECH.
		// The client offers both versions.
		using ProtocolPeers peers = Peers(serverProtocol, ClientOptions(ConfigList), new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(PublicCertificate)], EnabledProtocols = serverProtocol.Versions });

		(Exception? clientFailure, Exception? serverFailure) = RunToFailure(peers);

		await Assert.That(AsDtlsException(clientFailure)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(AsDtlsException(clientFailure)?.EncryptedClientHelloRetryConfigList.IsEmpty).IsTrue();
		await Assert.That(AsDtlsException(serverFailure)?.Alert).IsEqualTo(TlsAlertDescription.EchRequired);
		await Assert.That(peers.Server.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(PublicCertificate.Thumbprint);
	}

	[Test]
	[Covers("9849-8.1.1-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Rejected_NeverFallsBackToAClientHelloInTheClear(TestProtocol serverProtocol)
	{
		// A server of 1.3 that holds another key, or one of 1.2 that knows no ECH, rejects ECH.
		// The server of 1.3 asks for a cookie in DTLS and for a key share the client did not send in TLS, and the DTLS server of 1.2 for a cookie, so the client sends a second ClientHello after the rejection; a TLS server of 1.2 has no HelloVerifyRequest, and its client sends one.
		// RFC 9849, Section 8.1.1: none of them goes unencrypted; each is a ClientHelloOuter of the config, and nothing the client sends names the server it means to reach.
		DtlsServerOptions serverOptions = serverProtocol.Versions is DtlsProtocols.Dtls13 ? (serverProtocol.IsStream ? RetryingServerOptions(serverProtocol) : ServerOptions(serverProtocol))
			: new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(PublicCertificate)], EnabledProtocols = serverProtocol.Versions };
		using ProtocolPeers peers = Peers(serverProtocol, ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7)])), serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		(Exception? clientFailure, _) = RunToFailure(peers);
		List<ClientHello> hellos = ClientHellos(serverProtocol, sent);

		await Assert.That(sent).DoesNotContain(static message => message.Body.AsSpan().IndexOf("secret.example"u8) >= 0);
		await Assert.That(peers.ClientSent).DoesNotContain(static bytes => bytes.AsSpan().IndexOf("secret.example"u8) >= 0);
		await Assert.That(hellos).Count().IsEqualTo(serverProtocol is TestProtocol.Tls12 ? 1 : 2);
		await Assert.That(hellos).All(static hello => hello.FindExtension(ExtensionType.EncryptedClientHello) is { } ech && EchClientHello.Parse(ech) is { Type: EchClientHelloType.Outer, ConfigId: 7 });
		await Assert.That(hellos).All(static hello => ExtensionCodec.ParseServerName(hello.FindExtension(ExtensionType.ServerName) ?? []) is PublicName);
		await Assert.That(AsDtlsException(clientFailure)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
	}

	[Test]
	[Covers("9849-6.1.7-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task Rejected_KeepsNoTicketOfTheServer(TestProtocol serverProtocol)
	{
		// A server of 1.2 knows no ECH and goes on with the ClientHelloOuter, whose empty session_ticket asks for a ticket, so it sends a NewSessionTicket before its Finished.
		// RFC 9849, Section 6.1.7: the client, which authenticated the server for the public name, ignores it.
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(serverProtocol, ClientOptions(ConfigList));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(serverProtocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(PublicCertificate)], EnabledProtocols = serverProtocol.Versions });
		using ProtocolPeers peers = Peers(serverProtocol, clientConfiguration, serverConfiguration);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

		(Exception? clientFailure, _) = RunToFailure(peers);

		await Assert.That(AsDtlsException(clientFailure)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(NewSessionTicketMessage.Parse12(Single(sent, HandshakeType.NewSessionTicket)).Ticket.Length).IsGreaterThan(0);
		await Assert.That(ProtocolPeers.CachedTickets(clientConfiguration)).IsEqualTo(0);
	}

	[Test]
	[Covers("9849-6.1-4")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task TicketOf12_IsNotOfferedWithEch(TestProtocol protocol)
	{
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(ConfigList, protocol));
		CacheTicketOf12(protocol, clientConfiguration);
		(ClientHello outer, byte[] outerBody) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(clientConfiguration).Single());
		(ClientHello inner, _, TestHpkeContext context) = Open(outer, outerBody);
		context.Dispose();

		// RFC 9849, Section 6.1: the ClientHelloInner offers no session of 1.2, and the ClientHelloOuter, which offers 1.2, asks for a ticket as a client without one does, as the ticket is tied to the true server name (Section 10.5).
		// A TLS client sends the random session ID of middlebox compatibility mode, and no session ID of the session.
		await Assert.That(inner.FindExtension(ExtensionType.SessionTicket)).IsNull();
		await Assert.That(outer.FindExtension(ExtensionType.SessionTicket)?.Length).IsEqualTo(0);
		await Assert.That(outer.SessionId.Length).IsEqualTo(protocol.IsStream ? 32 : 0);
	}

	[Test]
	[Covers("9849-6.2.1-6")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Grease_ResumesASessionOf12EstablishedWithoutEch(TestProtocol protocol)
	{
		// RFC 9849, Section 6.2.1: a client that sends GREASE ECH may offer to resume a session established without ECH, one of 1.2 included.
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(default, protocol), new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)], EnabledProtocols = DtlsProtocols.Dtls12 });
		endpoints.Connect().Dispose();

		using ProtocolPeers peers = endpoints.Connect();
		ClientHello hello = ReadClientHelloWithBody(protocol, peers.ClientSent[0]).Hello;

		await Assert.That(EchClientHello.Parse(hello.FindExtension(ExtensionType.EncryptedClientHello) ?? []).Type).IsEqualTo(EchClientHelloType.Outer);
		await Assert.That(hello.FindExtension(ExtensionType.SessionTicket)?.Length ?? 0).IsGreaterThan(0);
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls12));
	}

	[Test]
	[Covers("9849-6.2.1-1")]
	[Covers("9849-6.2.1-2")]
	[Covers("9849-6.2.1-5")]
	[CoversIndirectly("9849-7.1-6")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Grease_IsSentWithoutAConfigAndRepeatedAfterAHelloRetryRequest(TestProtocol protocol)
	{
		// A HelloRetryRequest for the cookie alone in DTLS, so that the second ClientHello stays in one datagram, and for another key share in TLS.
		using ProtocolPeers peers = Peers(protocol, ClientOptions(default, protocol), RetryingServerOptions(protocol));

		peers.Handshake();
		List<ClientHello> hellos = [.. peers.ClientSent.Take(2).Select(sent => ReadClientHelloWithBody(protocol, sent).Hello)];
		EchClientHello grease = EchClientHello.Parse(hellos[0].FindExtension(ExtensionType.EncryptedClientHello) ?? []);

		// RFC 9849, Section 6.2.1: an outer extension with a supported cipher suite, a valid X25519 key and a payload as long as a padded ClientHelloInner and its tag; the second ClientHello repeats it.
		// A server with keys rejects it and sends retry configs, which the client drops.
		await Assert.That(grease.Type).IsEqualTo(EchClientHelloType.Outer);
		await Assert.That(grease.CipherSuite.IsSupported).IsTrue();
		await Assert.That(grease.Enc.Length).IsEqualTo(32);
		await Assert.That((grease.Payload.Length - Hpke.TagLength) % 32).IsEqualTo(0);
		await Assert.That(Convert.ToHexString(hellos[1].FindExtension(ExtensionType.EncryptedClientHello) ?? [])).IsEqualTo(Convert.ToHexString(hellos[0].FindExtension(ExtensionType.EncryptedClientHello) ?? []));
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsFalse();
		await Assert.That(peers.Client.EncryptedClientHelloPublicName).IsNull();
		await Assert.That(peers.Server.TargetHostName).IsEqualTo(SecretName);
	}

	[Test]
	[Arguments(DtlsTestBase.AllProtocols, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	public async Task Grease_IsNotSentWhenTurnedOffOrWithoutDtls13(DtlsProtocols protocols, bool grease)
	{
		// ECH is for DTLS 1.3 (RFC 9849, Section 1), so a client that offers DTLS 1.2 alone sends no GREASE ECH either.
		DtlsClientOptions options = ClientOptions(default, protocols);
		options.UseEncryptedClientHelloGrease = grease;
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(options);
		using DtlsEngine client = new(clientContext);
		client.Handshake([], out _);

		await Assert.That(ReadClientHello(SessionPump.Drain(client).Single()).FindExtension(ExtensionType.EncryptedClientHello)).IsNull();
	}

	/// <summary>
	/// Puts a ticket of 1.2 for secret.example, from a handshake of <paramref name="protocol" /> without ECH, in the cache of <paramref name="clientConfiguration" />.
	/// </summary>
	private void CacheTicketOf12(TestProtocol protocol, TlsConfigurationBase clientConfiguration)
	{
		using ProtocolEndpoints plain = new(protocol, ClientOptions(default, protocol.WithVersions(DtlsProtocols.Dtls12)), new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)], EnabledProtocols = DtlsProtocols.Dtls12 });
		plain.Connect().Dispose();

		ContextSettings source = plain.ClientConfiguration.AcquireSettings();
		ContextSettings target = clientConfiguration.AcquireSettings();
		try
		{
			ClientTicket ticket = source.ClientTickets?.Take(SecretName, DateTimeOffset.UtcNow) ?? throw new InvalidOperationException("No ticket.");
			if (ticket.Protocol is not Versions.V12)
			{
				throw new InvalidOperationException("Not a ticket of 1.2.");
			}

			(target.ClientTickets ?? throw new InvalidOperationException("No ticket cache.")).Add(SecretName, ticket, TimeProvider.System);
		}
		finally
		{
			target.Release();
			source.Release();
		}
	}
}
