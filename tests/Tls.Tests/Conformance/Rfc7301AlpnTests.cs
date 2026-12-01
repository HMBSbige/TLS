using System.Net.Security;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>ALPN protocol names (RFC 7301, Section 3.1) and the client's check of the server's choice (RFC 9325, Section 3.8), over TLS and DTLS.</summary>
public class Rfc7301AlpnTests : ProtocolTestBase
{
	private static readonly SslApplicationProtocol Coap = new("coap"u8.ToArray());

	[Test]
	[Covers("7301-3.1-3")]
	[Covers("8701-3.2-2")]
	[MatrixDataSource]
	public async Task EmptyOrGreaseProtocolName_CannotBeConfigured([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix("", "0A0A", "7A7A", "FAFA")] string name)
	{
		// The empty name is default(SslApplicationProtocol), which the constructor does not make.
		SslApplicationProtocol refused = name.Length is 0 ? default : new(Convert.FromHexString(name));
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [Coap, refused];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [refused, Coap];

		// 7301-3.1-3: "Empty strings MUST NOT be included".
		// 8701-3.2-2: "Servers MUST NOT negotiate any GREASE value when offered in a ClientHello", and a server that listed one would select it from a greased offer; a client would send it beside its own GREASE identifier.
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, clientOptions)).Throws<ArgumentException>();
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, serverOptions)).Throws<ArgumentException>();
	}

	[Test]
	[Covers("7301-3.1-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ProtocolsOfAllLengthsThatNoExtensionHolds_CannotBeConfigured(TestProtocol protocol)
	{
		// 256 names of 255 bytes each, each of which may be configured: their ProtocolNameList takes 65536 bytes, more than its 16-bit length tells.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [.. Enumerable.Range(0, 256).Select(static i => new SslApplicationProtocol(i.ToString("D3") + new string('a', 252)))];

		ArgumentException? failure = await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, clientOptions)).Throws<ArgumentException>();

		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.ApplicationProtocols));
	}

	[Test]
	[Covers("7301-3.1-2")]
	[MatrixDataSource]
	public async Task ProtocolNameListThatNoClientHelloHolds_CannotBeConfigured([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol,
		[Matrix(null, TlsGreaseFields.All, TlsGreaseFields.All & ~TlsGreaseFields.ApplicationProtocols)] TlsGreaseFields? greaseFields,
		[Matrix(nameof(DtlsClientOptions.ApplicationProtocols), nameof(DtlsClientOptions.EncryptedClientHelloOuterApplicationProtocols), nameof(DtlsClientOptions.EncryptedClientHelloLongestApplicationProtocols))] string option)
	{
		// The 65,535-byte ClientHello extensions vector must fit the ALPN header and list length.
		// When GREASE goes into the list, it holds a 2-byte GREASE identifier and its length byte as well; a layout that puts GREASE elsewhere leaves the list that room.
		bool greased = greaseFields?.HasFlag(TlsGreaseFields.ApplicationProtocols) is true;
		int longest = ushort.MaxValue - Extension.HeaderSize - 2 - (greased ? 3 : 0);
		DtlsClientOptions fitting = GreasedOptions(protocol, greaseFields);
		SetProtocols(fitting, option, ProtocolNameList(longest));
		DtlsClientOptions overlong = GreasedOptions(protocol, greaseFields);
		SetProtocols(overlong, option, ProtocolNameList(longest + 1));

		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(protocol, fitting);
		ArgumentException? failure = await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, overlong)).Throws<ArgumentException>();

		await Assert.That(failure?.ParamName).IsEqualTo(option);
		await Assert.That(Extension.HeaderSize + ExtensionCodec.WriteApplicationProtocols(ProtocolNameList(longest)).Length + (greased ? 3 : 0)).IsEqualTo(ushort.MaxValue);
	}

	[Test]
	[Covers("7301-3.1-2")]
	[Covers("9846-6-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ProtocolNameListThatLeavesTheClientHelloNoRoom_FailsTheHandshakeAtItsStart_WithNothingSent(TestProtocol protocol)
	{
		// A list whose extension takes all 2^16-1 bytes of the extensions of a ClientHello, which the configuration takes, as it measures each list alone, and which leaves the other extensions no room; and a ticket for the server name, which the handshake takes.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = ProtocolNameList(ushort.MaxValue - Extension.HeaderSize - 2);
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, clientOptions);
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		byte[] ticketSecret = [.. Enumerable.Repeat((byte)0xA5, 32)];
		ProtocolPeers.CacheTicket13(clientConfiguration, "localhost", 100, ticketSecret);
		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration);

		TlsException? failure = await Assert.That(() => peers.Client.Handshake([], out _)).Throws<TlsException>();

		// The handshake fails at once, as an error of this side's own, and sends nothing, neither a ClientHello nor an alert, to a server that has not heard of the client.
		// The session forgets its key shares, what the ClientHello needed and the ticket it took (RFC 9846, Section 6), has no timer left, and throws the same failure from then on, rather than wait for a server that it never wrote to.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.InternalError);
		await Assert.That(failure?.Alert).IsNull();
		await Assert.That(failure?.Message).Contains("ClientHello");
		await Assert.That(peers.Client.HasPendingOutput).IsFalse();
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
		await Assert.That(peers.Client.Core.HoldsEphemeralKey).IsFalse();
		await Assert.That(peers.Client.Core.HoldsClientHelloState).IsFalse();
		await Assert.That(peers.Client.Core.GetNextDeadline()).IsNull();
		await Assert.That(ticketSecret.All(static value => value is 0)).IsTrue();
		await Assert.That(ProtocolPeers.CachedTickets(clientConfiguration)).IsEqualTo(0);
		TlsException? again = await Assert.That(() => peers.Client.Handshake([], out _)).Throws<TlsException>();
		await Assert.That(again).IsSameReferenceAs(failure);
	}

	[Test]
	[Covers("7301-3.1-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ServerProtocolsOfAllLengths_SelectOne(TestProtocol protocol)
	{
		// The server sends the one name it selects, so its list may be longer than a ProtocolNameList holds.
		List<SslApplicationProtocol> names = [.. Enumerable.Range(0, 300).Select(static i => new SslApplicationProtocol(i.ToString("D3") + new string('a', 252)))];
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [names[^1]];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = names;

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();

		await Assert.That(peers.Client.NegotiatedApplicationProtocol).IsEqualTo(names[^1]);
		await Assert.That(peers.Server.NegotiatedApplicationProtocol).IsEqualTo(names[^1]);
	}

	[Test]
	[Covers("8701-3.2-2")]
	[MatrixDataSource]
	public async Task NameLikeAGreaseIdentifier_CanBeConfigured([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix("0A1A", "0B0B", "0A0A0A", "0A")] string name)
	{
		SslApplicationProtocol like = new(Convert.FromHexString(name));
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [like];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [like];

		// RFC 8701, Section 2 reserves the sixteen two-byte identifiers {0x?A,0x?A} alone.
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Handshake();
		await Assert.That(peers.Client.NegotiatedApplicationProtocol).IsEqualTo(like);
		await Assert.That(peers.Server.NegotiatedApplicationProtocol).IsEqualTo(like);
	}

	[Test]
	[Covers("7301-3.1-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHelloWithAnEmptyProtocolName_IsRefusedWithDecodeError(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.EnabledProtocols = protocol.Versions;
		serverOptions.ApplicationProtocols = [Coap];
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		// ProtocolNameList with "coap" and an empty name.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => [.. extensions, new Extension(ExtensionType.ApplicationLayerProtocolNegotiation, [0, 6, 4, (byte)'c', (byte)'o', (byte)'a', (byte)'p', 0])], protocol.IsStream);

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 7301-3.1-3: opaque ProtocolName<1..2^8-1>, so an empty one is a malformed extension (RFC 9846, Section 4.3: decode_error).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("7301-3.1-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LongestProtocolName_IsSentWhole(TestProtocol protocol)
	{
		SslApplicationProtocol longest = new(Enumerable.Repeat((byte)'x', 255).ToArray());
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [longest];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [longest];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		byte[]? offered = null;
		peers.Client.Core.OutgoingMessageFilter = (type, body) =>
		{
			offered = type is HandshakeType.ClientHello ? ClientHello.Parse(body, protocol.IsStream).FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) : offered;
			return body;
		};

		peers.Handshake();

		// 7301-3.1-4: "byte strings MUST NOT be truncated": the list holds the one 255-byte name, which both sides then agree on.
		await Assert.That(Hex(offered)).IsEqualTo("0100FF" + string.Concat(Enumerable.Repeat("78", 255)));
		await Assert.That(peers.Client.NegotiatedApplicationProtocol).IsEqualTo(longest);
		await Assert.That(peers.Server.NegotiatedApplicationProtocol).IsEqualTo(longest);
	}

	[Test]
	[Covers("7301-3.1-7")]
	[Covers("9325-3.8-3")]
	[Arguments(TestProtocol.Tls12, "h3")]
	[Arguments(TestProtocol.Tls13, "h3")]
	[Arguments(TestProtocol.Tls12, "coap,h3")]
	[Arguments(TestProtocol.Tls13, "coap,coap")]
	[Arguments(TestProtocol.Dtls12, "h3")]
	[Arguments(TestProtocol.Dtls13, "h3")]
	[Arguments(TestProtocol.Dtls12, "coap,h3")]
	[Arguments(TestProtocol.Dtls13, "coap,coap")]
	public async Task ServerSelectingAProtocolOutsideTheOffer_IsRefused(TestProtocol protocol, string selected)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [Coap];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [Coap];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		// The answer names a protocol the client did not offer, or more than the one protocol it must (RFC 7301, Section 3.1).
		Extension answer = new(ExtensionType.ApplicationLayerProtocolNegotiation, ExtensionCodec.WriteApplicationProtocols(selected.Split(',').Select(static name => new SslApplicationProtocol(name))));
		peers.Server.Core.OutgoingMessageFilter = EditAnswer(extensions => Replace(extensions, answer));

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 9325-3.8-3: "Clients SHOULD abort the handshake if the server acknowledges the ALPN extension but does not select a protocol from the client list."
		// 7301-3.1-7: the answer's "ProtocolNameList" "MUST contain exactly one "ProtocolName"", and either fault is illegal_parameter.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	/// <summary>Distinct names whose ProtocolNameList, without its length, takes <paramref name="length" /> bytes: names of 255 bytes, and a shorter one last.</summary>
	private static List<SslApplicationProtocol> ProtocolNameList(int length)
	{
		List<SslApplicationProtocol> names = [];
		for (int i = 0; length > 0; ++i)
		{
			int name = Math.Min(byte.MaxValue, length - 1);
			names.Add(new SslApplicationProtocol(i.ToString("D5").PadRight(name, 'a')));
			length -= 1 + name;
		}

		return names;
	}

	/// <summary>Client options that send GREASE into <paramref name="greaseFields" />, or send none for null.</summary>
	private DtlsClientOptions GreasedOptions(TestProtocol protocol, TlsGreaseFields? greaseFields)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.UseGrease = greaseFields is not null;
		options.ClientHelloLayout = greaseFields is { } fields ? new TlsClientHelloLayout { GreaseFields = fields } : null;
		return options;
	}

	private static void SetProtocols(DtlsClientOptions options, string option, List<SslApplicationProtocol> names)
	{
		switch (option)
		{
			case nameof(DtlsClientOptions.ApplicationProtocols):
				options.ApplicationProtocols = names;
				break;
			case nameof(DtlsClientOptions.EncryptedClientHelloOuterApplicationProtocols):
				options.EncryptedClientHelloOuterApplicationProtocols = names;
				break;
			case nameof(DtlsClientOptions.EncryptedClientHelloLongestApplicationProtocols):
				options.EncryptedClientHelloLongestApplicationProtocols = names;
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(option));
		}
	}
}
