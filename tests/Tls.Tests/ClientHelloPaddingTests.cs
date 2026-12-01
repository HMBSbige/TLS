using Tls.Protocol;
using Tls.Tests.Conformance;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests;

/// <summary>
/// The padding extension (RFC 7685) of TlsClientHelloLayout.PaddedLength over TLS and DTLS: how long it makes a ClientHello, where it goes, and that the binders, a second ClientHello and Encrypted Client Hello take it as RFC 9846, RFC 6347 and RFC 9849 have them.
/// </summary>
public class ClientHelloPaddingTests : ProtocolTestBase
{
	[Test]
	[Covers("7685-3-1")]
	[Covers("7685-3-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PaddedLength_PadsTheClientHelloWithZerosToTheLength(TestProtocol protocol)
	{
		int unpadded = ClientHelloFingerprint.MessageLength(FirstClientHello(protocol, ClientOptions(protocol)));
		DtlsClientOptions options = Padded(protocol, unpadded + 100);
		ClientHello hello = FirstClientHello(protocol, options);
		using ProtocolPeers peers = new(protocol, options, ServerOptions());

		peers.Handshake();

		// RFC 7685, Section 3: the client "MUST fill the padding extension completely with zero bytes"; the handshake message, its header included, takes the length exactly, and the padding goes last, as nothing is resumed.
		byte[] padding = hello.FindExtension(ExtensionType.Padding) ?? [];
		await Assert.That(ClientHelloFingerprint.MessageLength(hello)).IsEqualTo(unpadded + 100);
		await Assert.That((padding.Length, padding.AsSpan().IndexOfAnyExcept((byte)0))).IsEqualTo((100 - Extension.HeaderSize, -1));
		await Assert.That(hello.Extensions[^1].Type).IsEqualTo((ushort)ExtensionType.Padding);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("7685-3-1")]
	[Arguments(TestProtocol.Tls, 0, -1)]
	[Arguments(TestProtocol.Tls, -100, -1)]
	[Arguments(TestProtocol.Tls, 1, 4)]
	[Arguments(TestProtocol.Tls, 3, 4)]
	[Arguments(TestProtocol.Tls, 4, 4)]
	[Arguments(TestProtocol.Tls, 5, 5)]
	[Arguments(TestProtocol.Dtls, 0, -1)]
	[Arguments(TestProtocol.Dtls, 2, 4)]
	[Arguments(TestProtocol.Dtls, 4, 4)]
	[Arguments(TestProtocol.Dtls, 9, 9)]
	public async Task ClientHelloShortOfTheLength_TakesAPaddingOfFourBytesAtLeast(TestProtocol protocol, int shortfall, int added)
	{
		int unpadded = ClientHelloFingerprint.MessageLength(FirstClientHello(protocol, ClientOptions(protocol)));
		ClientHello hello = FirstClientHello(protocol, Padded(protocol, Math.Max(1, unpadded + shortfall)));

		// RFC 7685, Section 4: "it's not possible for an extension to take less than four bytes of space", so one to three bytes short go past the length; a ClientHello as long, or longer, carries no padding.
		await Assert.That(ClientHelloFingerprint.MessageLength(hello) - unpadded).IsEqualTo(Math.Max(0, added));
		await Assert.That(hello.FindExtension(ExtensionType.Padding) is not null).IsEqualTo(added > 0);
	}

	[Test]
	[Covers("7685-3-1")]
	[Covers("9846-4.3-9")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ResumingClientHello_PutsThePaddingBeforePreSharedKey_WhoseBindersCoverIt(TestProtocol protocol)
	{
		DtlsClientOptions options = Padded(protocol, 3000);
		using ProtocolEndpoints endpoints = new(protocol, options, ServerOptions());
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			first.Handshake();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);
		peers.Handshake();
		ClientHello hello = ClientHellos(protocol, sent)[0];

		// The binders cover the ClientHello up to them (RFC 9846, Section 4.3.11), so the server, which resumes, took them over the padding too; the ClientHello takes the length with pre_shared_key in it.
		List<ushort> types = ClientHelloFingerprint.ExtensionTypes(hello);
		await Assert.That((types[^2], types[^1])).IsEqualTo(((ushort)ExtensionType.Padding, (ushort)ExtensionType.PreSharedKey));
		await Assert.That(ClientHelloFingerprint.MessageLength(hello)).IsEqualTo(3000);
		await Assert.That(peers.Client.IsResumed).IsTrue();
	}

	[Test]
	[Covers("9846-4.2.2-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SecondClientHello_IsPaddedAnew(TestProtocol protocol)
	{
		// The server takes secp256r1 alone, whose key share of 65 bytes replaces the 32 of X25519 in the second ClientHello, with a cookie too.
		DtlsServerOptions server = ServerOptions();
		server.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, Padded(protocol, 2600), server);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		// RFC 9846, Section 4.2.2 allows the client to adjust padding after a HelloRetryRequest.
		List<ClientHello> hellos = ClientHellos(protocol, sent);
		await Assert.That(string.Join(",", hellos.Select(ClientHelloFingerprint.MessageLength))).IsEqualTo("2600,2600");
		await Assert.That(hellos[1].FindExtension(ExtensionType.Padding)?.Length).IsNotEqualTo(hellos[0].FindExtension(ExtensionType.Padding)?.Length);
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.1-6")]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloAfterAHelloVerifyRequest_KeepsItsPadding(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, Padded(protocol, 600), WithCookie(protocol, ServerOptions(), cookieRequired: true));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		// RFC 6347, Section 4.2.1: the ClientHello that answers a HelloVerifyRequest repeats the first but for the cookie, which makes it longer.
		List<ClientHello> hellos = ClientHellos(protocol, sent);
		ClientHello second = hellos[1];
		await Assert.That(ClientHelloFingerprint.MessageLength(second)).IsEqualTo(600 + second.Cookie.Length);
		second.Cookie = [];
		await Assert.That(Convert.ToHexString(second.Encode())).IsEqualTo(Convert.ToHexString(hellos[0].Encode()));
	}

	[Test]
	[Covers("7685-3-3")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task Server_DoesNotEchoThePadding(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, Padded(protocol, 2000), WithCookie(protocol, ServerOptions(), cookieRequired: false));
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// RFC 7685, Section 3: "The server MUST NOT echo the extension."
		await Assert.That(answered).IsNotEmpty();
		await Assert.That(answered.Select(static extension => extension.Type)).DoesNotContain((ushort)ExtensionType.Padding);
	}

	[Test]
	[Covers("9846-4.3-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerHelloThatEchoesThePadding_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		// A DTLS ClientHello of 1000 bytes still goes in one datagram, and secp256r1 alone leaves a server no hybrid to ask for, so that a ServerHello answers the first ClientHello.
		DtlsClientOptions options = Padded(protocol, protocol.IsStream ? 2000 : 1000);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using ProtocolPeers peers = new(protocol, options, WithCookie(protocol, ServerOptions(), cookieRequired: false));

		TlsAlertDescription? alert = ClientRefusal(peers, hello => hello.IsHelloRetryRequest ? null : HandshakeEdits.With(hello, extensions: [.. hello.Extensions, new Extension(ExtensionType.Padding, new byte[8])]));

		// RFC 7685, Section 3 and RFC 9846, Table 1 put padding in the ClientHello alone, and RFC 9846, Section 4.3 refuses a known extension in another message with illegal_parameter, though the ClientHello carried it.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Arguments(TestProtocol.Tls, false)]
	[Arguments(TestProtocol.Dtls, true)]
	public async Task Padding_GoesWhereTheLayoutPutsIt_AndStaysLastWhenPermuted(TestProtocol protocol, bool permuted)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = true;
		options.AllowResumption = false;
		options.ClientHelloLayout = permuted
			? new TlsClientHelloLayout { PermuteExtensions = true, PaddedLength = 2000 }
			: new TlsClientHelloLayout { ExtensionOrder = [TlsClientHelloExtension.ServerName, TlsClientHelloExtension.Padding], PaddedLength = 2000 };
		for (int i = 0; i < 8; ++i)
		{
			ClientHello hello = FirstClientHello(protocol, options);
			string order = ClientHelloFingerprint.Order(hello);

			// The listed padding goes where the list puts it; a permutation leaves it after the second GREASE extension, last as nothing is resumed.
			await Assert.That(order).Matches(permuted ? "^GREASE,.*,GREASE,Padding$" : "^GREASE,ServerName,Padding,.*,GREASE$");
			await Assert.That(ClientHelloFingerprint.MessageLength(hello)).IsEqualTo(2000);
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls, 0, 65535)]
	[Arguments(TestProtocol.Tls, 65536, 65535)]
	[Arguments(TestProtocol.Dtls, -1, 16129)]
	[Arguments(TestProtocol.Dtls, 16130, 16129)]
	[Arguments(TestProtocol.Dtls12, 16130, 16129)]
	[Arguments(TestProtocol.Dtls13, 16385, 16384)]
	public async Task PaddedLengthOutOfRange_IsRefused(TestProtocol protocol, int length, int longest)
	{
		// The TLS configuration caps the padded ClientHello at 65,535 bytes.
		// The DTLS stateless verifier accepts one record (2^14 bytes), with 255 bytes reserved for a retry cookie when DTLS 1.2 is enabled (RFC 6347, Section 4.2.1).
		await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, Padded(protocol, length))).IsEqualTo((typeof(ArgumentOutOfRangeException), nameof(TlsClientHelloLayout.PaddedLength)));
		await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, Padded(protocol, longest))).IsNull();
		await Assert.That(SignatureAlgorithmOptionTests.Refused(protocol, Padded(protocol, 1))).IsNull();
	}

	internal static TlsClientHelloLayout? Layout(ClientHelloPadding padding)
	{
		return padding switch
		{
			ClientHelloPadding.None => null,
			ClientHelloPadding.PaddedLength => new TlsClientHelloLayout { PaddedLength = 512 },
			_ => throw new ArgumentOutOfRangeException(nameof(padding))
		};
	}

	private DtlsClientOptions Padded(TestProtocol protocol, int length)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = length };
		return options;
	}
}

public enum ClientHelloPadding
{
	None,

	/// <summary>Targets 512 bytes as described in RFC 7685, Section 4.</summary>
	PaddedLength
}

/// <summary>The padding of the ClientHelloOuter of Encrypted Client Hello, which ClientHelloOuterAAD holds (RFC 9849, Section 5.2), and none of the ClientHelloInner.</summary>
public class ClientHelloPaddingEchTests : EncryptedClientHelloTestBase
{
	[Test]
	[Covers("7685-3-1")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHelloOuter_IsPaddedBeforeItIsSealed_AndTheClientHelloInnerIsNot(TestProtocol protocol)
	{
		// 120 bytes more than the ClientHelloOuter takes, which keeps a DTLS one in a datagram.
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		int length = ClientHelloFingerprint.MessageLength(ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single()).Hello) + 120;
		options.ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = length };
		DtlsClientOptions greaseOptions = ClientOptions(default, protocol);
		greaseOptions.ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = length };
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single());
		(ClientHello inner, _, TestHpkeContext context) = Open(outer, body);
		context.Dispose();
		ClientHello grease = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, greaseOptions).Single()).Hello;
		using ProtocolPeers peers = Peers(protocol, options, ServerOptions(protocol, cookieRequired: false));

		peers.Handshake();

		// The payload opened with the ClientHelloOuter, padding included, as its AAD (RFC 9849, Section 5.2); the ClientHelloInner has no padding of RFC 7685, and a ClientHello with GREASE ECH is padded as the ClientHelloOuter is.
		await Assert.That(ClientHelloFingerprint.MessageLength(outer)).IsEqualTo(length);
		await Assert.That(outer.FindExtension(ExtensionType.Padding)).IsNotNull();
		await Assert.That(inner.FindExtension(ExtensionType.Padding)).IsNull();
		await Assert.That(ClientHelloFingerprint.MessageLength(grease)).IsEqualTo(length);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ClientHelloOuterLongEnough_TakesNoPadding_WhereverTheLayoutPutsIt(TestProtocol protocol)
	{
		// Padding listed first, ahead of encrypted_client_hello, comes out of a ClientHelloOuter that is longer than the length already.
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.ClientHelloLayout = new TlsClientHelloLayout { ExtensionOrder = [TlsClientHelloExtension.Padding, TlsClientHelloExtension.ServerName], PaddedLength = 100 };
		(ClientHello outer, byte[] body) = ReadClientHelloWithBody(protocol, ProtocolPeers.FirstFlight(protocol, options).Single());
		(_, _, TestHpkeContext context) = Open(outer, body);
		context.Dispose();
		using ProtocolPeers peers = Peers(protocol, options, ServerOptions(protocol, cookieRequired: false));

		peers.Handshake();

		await Assert.That(outer.FindExtension(ExtensionType.Padding)).IsNull();
		await Assert.That(outer.Extensions[0].Type).IsEqualTo((ushort)ExtensionType.ServerName);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Covers("9846-4.2.2-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SecondClientHelloOuter_IsPaddedAnew_AndTheServerOpensIt(TestProtocol protocol)
	{
		// The server asks in TLS for another key share and in DTLS for a cookie, so a second ClientHelloOuter, sealed with the same HPKE context, answers.
		DtlsClientOptions options = ClientOptions(ConfigList, protocol);
		options.ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = protocol.IsStream ? 2600 : 1100 };
		using ProtocolPeers peers = Peers(protocol, options, SharedServerOptions(RetryGroups(protocol), [Key]));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		peers.Handshake();

		// RFC 9846, Section 4.2.2 lets the second ClientHello change the length of the padding, and the server opened it with ClientHelloOuterAAD, which holds the new padding (RFC 9849, Section 5.2).
		List<ClientHello> hellos = ClientHellos(protocol, sent);
		await Assert.That(string.Join(",", hellos.Select(ClientHelloFingerprint.MessageLength))).IsEqualTo(protocol.IsStream ? "2600,2600" : "1100,1100");
		await Assert.That(hellos[1].FindExtension(ExtensionType.Padding)?.Length).IsNotEqualTo(hellos[0].FindExtension(ExtensionType.Padding)?.Length);
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Covers("9846-4.2.2-2")]
	[Covers("9846-4.3-9")]
	[MatrixDataSource]
	public async Task PermutedAndPaddedClientHellos_AnswerACookie_WithEchAndAResumptionOrNot(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(false, true)] bool ech,
		[Matrix(false, true)] bool resumes)
	{
		// The DTLS HelloRetryRequest asks only for a cookie.
		// The TLS retry requests both a cookie and a secp256r1 share, which disabling RememberKeyExchangeGroups keeps out of the initial resumption offer.
		// Without an ECHConfig the client sends GREASE ECH.
		int length = protocol.IsStream ? 2600 : 1100;
		DtlsClientOptions options = ClientOptions(ech ? ConfigList : default, protocol);
		options.UseGrease = true;
		options.RememberKeyExchangeGroups = false;
		TlsClientHelloLayout layout = TlsClientHelloLayout.CreatePermuted();
		layout.PaddedLength = length;
		options.ClientHelloLayout = layout;
		using ProtocolEndpoints endpoints = new(protocol, options, RetryingServerOptions(protocol));
		if (resumes)
		{
			using ProtocolPeers first = Peers(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration);
			first.Handshake();
		}

		using ProtocolPeers peers = Peers(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);
		peers.Handshake();
		List<ClientHello> hellos = ClientHellos(protocol, sent);

		// Each ClientHello takes the length with the padding after the second GREASE extension, and pre_shared_key, real or GREASE, after it (RFC 9846, Section 4.3.11); the second carries the cookie, wherever the permutation put it, and is padded anew (Section 4.2.2).
		// The server opened both ClientHelloOuters with the padding in ClientHelloOuterAAD (RFC 9849, Section 5.2), and resumed from the ClientHelloInner.
		await Assert.That(hellos).Count().IsEqualTo(2);
		foreach (ClientHello hello in hellos)
		{
			await Assert.That(ClientHelloFingerprint.MessageLength(hello)).IsEqualTo(length);
			await Assert.That(ClientHelloFingerprint.Order(hello)).Matches(resumes ? "^GREASE,.*,GREASE,Padding,PreSharedKey$" : "^GREASE,.*,GREASE,Padding$");
		}

		await Assert.That(hellos[1].FindExtension(ExtensionType.Cookie)).IsNotNull();
		await Assert.That(peers.Client.IsHandshakeComplete).IsTrue();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsEqualTo(ech);
		await Assert.That(peers.Client.IsResumed).IsEqualTo(resumes);
	}

	[Test]
	[Covers("9846-4.2.2-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task SecondClientHelloOfARejectedEch_IsPaddedAnew(TestProtocol protocol)
	{
		// A stale config, of a key the server no longer has, and a server that answers with a HelloRetryRequest, which rejects ECH, so the second ClientHello is the ClientHelloOuter alone, with the encrypted_client_hello of the first.
		int length = protocol.IsStream ? 2600 : 1100;
		TlsEncryptedClientHelloKey stale = TlsEncryptedClientHelloKey.Generate(PublicName, 7);
		DtlsClientOptions options = ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([stale]), protocol);
		options.ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = length };
		using ProtocolPeers peers = Peers(protocol, options, RetryingServerOptions(protocol));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		(Exception? clientFailure, _) = RunToFailure(peers);

		// Both take the length, and the server went on with the second up to the point where the client, which authenticated the public name, aborts with ech_required (RFC 9849, Section 6.1.6).
		List<ClientHello> hellos = ClientHellos(protocol, sent);
		await Assert.That(string.Join(",", hellos.Select(ClientHelloFingerprint.MessageLength))).IsEqualTo($"{length},{length}");
		await Assert.That(hellos[1].FindExtension(ExtensionType.Cookie)).IsNotNull();
		await Assert.That(Convert.ToHexString(hellos[1].FindExtension(ExtensionType.EncryptedClientHello) ?? [])).IsEqualTo(Convert.ToHexString(hellos[0].FindExtension(ExtensionType.EncryptedClientHello) ?? []));
		await Assert.That((clientFailure as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.EchRequired);
	}
}
