using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// GREASE values (RFC 8701, Section 2) from a peer: a server and a client ignore them where the peer offers them (Sections 3.2 and 4.2), and refuse them where the peer selects them (Sections 3.1 and 4.1), over TLS and DTLS.
/// </summary>
public class Rfc8701GreaseFromPeerTests : DtlsTestBase
{
	private static readonly SslApplicationProtocol Coap = new("coap");

	// GREASE values of RFC 8701, Section 2, a different one for each list; the two extension types differ, as Section 5 requires within one extensions block.
	private const ushort GreaseSuite = 0x0A0A;
	private const ushort GreaseGroup = 0x2A2A;
	private const ushort GreaseScheme = 0x3A3A;
	private const ushort GreaseVersion = 0x4A4A;
	private const ushort FirstGreaseExtension = 0x6A6A;
	private const ushort SecondGreaseExtension = 0x7A7A;
	private const ushort SelectedGreaseScheme = 0x8A8A;
	private const byte GreasePskMode = 0x0B;
	private static readonly byte[] GreaseAlpn = [0x5A, 0x5A];

	private readonly X509Certificate2 _clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();

	[After(Test)]
	public void DisposeClientCertificate()
	{
		_clientCertificate.Dispose();
	}

	[Test]
	[Covers("8701-3.2-1")]
	[Covers("8701-3.2-2")]
	[Covers("8701-3.2-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientHelloWithGreaseValues_CompletesWithoutAnsweringThem(TestProtocol protocol)
	{
		// The client offers both versions, so that its ClientHello holds every list that GREASE goes in; the server takes one version.
		DtlsClientOptions clientOptions = ClientOptions(protocol.WithVersions(AllProtocols));
		clientOptions.ApplicationProtocols = [Coap];
		DtlsServerOptions serverOptions = ServerOptions(protocol.Versions);
		serverOptions.ApplicationProtocols = [Coap];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<ClientHello> offered = [];
		peers.Client.Core.OutgoingMessageFilter = EditClientHello(hello =>
		{
			ClientHello greased = WithGrease(hello);
			offered.Add(greased);
			return greased;
		}, protocol.IsStream);
		List<(HandshakeType Type, byte[] Body)> answered = HandshakeEdits.RecordMessages(peers.Server);

		peers.Handshake();
		// The stateless HelloRetryRequest and HelloVerifyRequest go out without the filter, so the ServerHellos are read off the wire as well.
		List<ServerHello> serverHellos = [.. WireServerHellos(peers), .. answered.Where(static message => message.Type is HandshakeType.ServerHello).Select(static message => ServerHello.Parse(message.Body))];
		List<ushort> values = [.. serverHellos.SelectMany(AnsweredValues), .. answered.SelectMany(static message => AnsweredValues(message.Type, message.Body))];

		// 8701-3.2-1 and 8701-3.2-3: the server ignores the GREASE suite, extensions, group, key share, signature algorithms, version, PSK mode and ALPN identifier, and negotiates with the rest.
		// 8701-3.2-2: nothing it answers with is a GREASE value.
		// A DTLS server asks for a cookie first.
		ClientHello last = offered[^1];
		await Assert.That(offered).Count().IsGreaterThanOrEqualTo(protocol.IsStream ? 1 : 2);
		await Assert.That(last.CipherSuites[0]).IsEqualTo(GreaseSuite);
		await Assert.That(ExtensionCodec.ParseClientKeyShares(last.FindExtension(ExtensionType.KeyShare) ?? [])[0].Group).IsEqualTo(GreaseGroup);
		await Assert.That(ExtensionCodec.ParseUInt16List(last.FindExtension(ExtensionType.SupportedVersions) ?? [], lengthSize: 1)[0]).IsEqualTo(GreaseVersion);
		await Assert.That(ExtensionCodec.ParseByteList(last.FindExtension(ExtensionType.PskKeyExchangeModes) ?? [])[0]).IsEqualTo(GreasePskMode);
		await Assert.That(ExtensionCodec.ParseApplicationProtocols(last.FindExtension(ExtensionType.ApplicationLayerProtocolNegotiation) ?? [])[0].Protocol).IsSequenceEqualTo(GreaseAlpn);
		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(peers.Server.NegotiatedApplicationProtocol).IsEqualTo(Coap);
		await Assert.That(serverHellos).IsNotEmpty();
		await Assert.That(values.Where(IsGrease)).IsEmpty();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("8701-4.1-5")]
	[Covers("8701-4.1-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task MessageOf13WithAGreaseExtension_IsRefusedWithUnsupportedExtension(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: true));
		// The filter sees the client's Certificate before it is compressed.
		peers.Client.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.Certificate ? Rfc8701GreaseTests.WithFirstEntryExtension(body, new Extension(FirstGreaseExtension, [])) : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 8701-4.1-6: the server fails the connection for a GREASE value in "Any Certificate extension in TLS 1.3".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnsupportedExtension);
	}

	[Test]
	[Covers("8701-4.1-5")]
	[Covers("8701-4.1-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientSignatureWithAGreaseScheme_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: true));
		peers.Client.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.CertificateVerify ? new SignedData(SelectedGreaseScheme, SignedData.Parse(body).Signature).Encode() : body;

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 8701-4.1-7: "The signature algorithm in a client CertificateVerify signature".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8701-4.2-1")]
	[Covers("8701-4.2-2")]
	[Covers("8701-4.2-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateRequestWithGreaseValues_IsAnswered(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: true));
		int requests = 0;
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.CertificateRequest)
			{
				return body;
			}

			++requests;
			return protocol.Versions is DtlsProtocols.Dtls12 ? WithGrease12(CertificateRequestMessage.Parse12(body)) : WithGrease13(body);
		};
		List<(HandshakeType Type, byte[] Body)> answer = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();
		ushort signedWith = SignedData.Parse(HandshakeEdits.Single(answer, HandshakeType.CertificateVerify)).Scheme;

		// 8701-4.2-1, 8701-4.2-3: the client ignores the GREASE signature algorithms and extension, and the unknown certificate type of 1.2, and answers with its certificate; 8701-4.2-2: it signs with a scheme of its own.
		await Assert.That(requests).IsEqualTo(1);
		await Assert.That(IsGrease(signedWith)).IsFalse();
		await Assert.That(signedWith).IsEqualTo((ushort)0x0403);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	/// <summary>
	/// The ServerHellos and HelloRetryRequests that a server sent, read off the wire: in DTLS, those that start a datagram, and in TLS, those before its first ChangeCipherSpec (<see cref="PlaintextMessages(TestProtocol, IEnumerable{byte[]})" />).
	/// </summary>
	private static IEnumerable<ServerHello> WireServerHellos(ProtocolPeers peers)
	{
		return peers.Protocol.IsStream
			? PlaintextMessages(peers.Protocol, peers.ServerSent).Where(static message => message.Type is HandshakeType.ServerHello).Select(static message => ServerHello.Parse(message.Body))
			: peers.ServerSent.Select(HandshakeEdits.ReadServerHello).OfType<ServerHello>();
	}

	/// <summary>Whether a value is one that RFC 8701, Section 2 reserves: {0x?A, 0x?A} with both nibbles the same.</summary>
	private static bool IsGrease(ushort value)
	{
		return (value & 0x0F0F) is 0x0A0A && value >> 12 == (value >> 4 & 0xF);
	}

	/// <summary>A ClientHello with a GREASE value at the head of each list that RFC 8701, Section 3.1 names, and two GREASE extensions.</summary>
	private static ClientHello WithGrease(ClientHello hello)
	{
		List<Extension> extensions = [new Extension(FirstGreaseExtension, [])];
		foreach (Extension extension in hello.Extensions)
		{
			extensions.Add((ExtensionType)extension.Type switch
			{
				ExtensionType.SupportedGroups => new Extension(extension.Type, ExtensionCodec.WriteUInt16List([GreaseGroup, .. ExtensionCodec.ParseUInt16List(extension.Data)])),
				// The key_exchange of a GREASE share "MAY be any value", and key_exchange<1..2^16-1> needs a byte.
				ExtensionType.KeyShare => new Extension(extension.Type, ExtensionCodec.WriteClientKeyShares([new KeyShareEntry(GreaseGroup, new byte[1]), .. ExtensionCodec.ParseClientKeyShares(extension.Data)])),
				ExtensionType.SignatureAlgorithms or ExtensionType.SignatureAlgorithmsCert => new Extension(extension.Type, ExtensionCodec.WriteUInt16List([GreaseScheme, .. ExtensionCodec.ParseUInt16List(extension.Data)])),
				ExtensionType.SupportedVersions => new Extension(extension.Type, ExtensionCodec.WriteUInt16List([GreaseVersion, .. ExtensionCodec.ParseUInt16List(extension.Data, lengthSize: 1)], lengthSize: 1)),
				ExtensionType.PskKeyExchangeModes => new Extension(extension.Type, ExtensionCodec.WriteByteList([GreasePskMode, .. ExtensionCodec.ParseByteList(extension.Data)])),
				ExtensionType.ApplicationLayerProtocolNegotiation => new Extension(extension.Type, ExtensionCodec.WriteApplicationProtocols([new SslApplicationProtocol(GreaseAlpn), .. ExtensionCodec.ParseApplicationProtocols(extension.Data)])),
				_ => extension
			});
		}

		if (Extension.Find(extensions, ExtensionType.PskKeyExchangeModes) is null)
		{
			extensions = HandshakeEdits.Insert(extensions, new Extension(ExtensionType.PskKeyExchangeModes, ExtensionCodec.WriteByteList([GreasePskMode, ExtensionCodec.PskDheKeyExchange])));
		}

		// Before pre_shared_key, which stays last (RFC 9846, Section 4.3.11).
		extensions = HandshakeEdits.Insert(extensions, new Extension(SecondGreaseExtension, [0]));
		return With(hello, extensions: extensions, cipherSuites: [GreaseSuite, .. hello.CipherSuites]);
	}

	/// <summary>The cipher suite, extension types and selected values of a ServerHello or HelloRetryRequest.</summary>
	private static IEnumerable<ushort> AnsweredValues(ServerHello hello)
	{
		yield return hello.CipherSuite;
		foreach (Extension extension in hello.Extensions)
		{
			yield return extension.Type;
			// The selected version, and the group of the key share, which starts both the ServerHello's and the HelloRetryRequest's.
			if ((ExtensionType)extension.Type is ExtensionType.SupportedVersions or ExtensionType.KeyShare)
			{
				yield return (ushort)(extension.Data[0] << 8 | extension.Data[1]);
			}
		}
	}

	/// <summary>The extension types, groups and signature schemes that the server's other handshake messages carry.</summary>
	private static IEnumerable<ushort> AnsweredValues(HandshakeType type, byte[] body)
	{
		switch (type)
		{
			case HandshakeType.EncryptedExtensions:
				foreach (Extension extension in HandshakeEdits.ExtensionsOf(type, body))
				{
					yield return extension.Type;
					if ((ExtensionType)extension.Type is ExtensionType.SupportedGroups or ExtensionType.SignatureAlgorithms or ExtensionType.SignatureAlgorithmsCert)
					{
						foreach (ushort value in ExtensionCodec.ParseUInt16List(extension.Data))
						{
							yield return value;
						}
					}
					else if ((ExtensionType)extension.Type is ExtensionType.ApplicationLayerProtocolNegotiation)
					{
						byte[] name = ExtensionCodec.ParseApplicationProtocols(extension.Data).Single().Protocol.ToArray();
						yield return name.Length is 2 ? (ushort)(name[0] << 8 | name[1]) : (ushort)0;
					}
				}

				break;
			case HandshakeType.ServerKeyExchange:
				(ushort group, _, _, SignedData? signature, _) = KeyExchangeMessages.ParseServerKeyExchange(body, psk: false);
				yield return group;
				yield return signature?.Scheme ?? 0;
				break;
			case HandshakeType.CertificateVerify:
				yield return SignedData.Parse(body).Scheme;
				break;
		}
	}

	/// <summary>
	/// A 1.2 CertificateRequest with an unassigned certificate type and a GREASE signature algorithm at the head of their lists (RFC 5246, Section 7.4.4).
	/// RFC 8701 reserves no ClientCertificateType; 0x0B is one that the registry leaves unassigned.
	/// </summary>
	private static byte[] WithGrease12(CertificateRequestMessage request)
	{
		BufferWriter writer = new(256);
		writer.WriteVector8([0x0B, .. request.CertificateTypes ?? []]);
		writer.WriteBytes(ExtensionCodec.WriteUInt16List([GreaseScheme, .. request.SignatureSchemes.Select(static scheme => (ushort)scheme)]));
		writer.WriteBytes(ExtensionCodec.WriteCertificateAuthorities(request.CertificateAuthorities ?? []));
		return writer.ToArray();
	}

	/// <summary>A 1.3 CertificateRequest with GREASE signature algorithms and a GREASE extension, as RFC 8701, Section 4.1 lets a server send.</summary>
	private static byte[] WithGrease13(byte[] body)
	{
		List<Extension> extensions = [new Extension(FirstGreaseExtension, [1, 2, 3])];
		foreach (Extension extension in HandshakeEdits.ExtensionsOf(HandshakeType.CertificateRequest, body))
		{
			extensions.Add((ExtensionType)extension.Type is ExtensionType.SignatureAlgorithms or ExtensionType.SignatureAlgorithmsCert
				? new Extension(extension.Type, ExtensionCodec.WriteUInt16List([GreaseScheme, .. ExtensionCodec.ParseUInt16List(extension.Data)]))
				: extension);
		}

		BufferWriter writer = new(256);
		writer.WriteVector8(body.AsSpan(1, body[0]));
		Extension.WriteList(writer, extensions);
		return writer.ToArray();
	}
}
