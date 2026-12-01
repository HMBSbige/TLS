using CryptoBase.Hpke;
using CryptoBase.X509;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>
/// A client-facing server for public.example that serves secret.example behind it with Encrypted Client Hello (RFC 9849), and a client of secret.example that trusts both names.
/// </summary>
/// <remarks>
/// The TLS server requires no cookie, as a stream has proven the client's address, and so sends a HelloRetryRequest only for a key share it lacks.
/// A TLS client first sends X25519MLKEM768 and X25519 shares, while a DTLS client sends X25519 alone so that its ClientHello fits one datagram.
/// So <see cref="RetryingServerOptions" /> asks a TLS client for another group, and a DTLS client for the cookie alone.
/// </remarks>
public abstract class EncryptedClientHelloTestBase : IDisposable
{
	protected const string PublicName = "public.example";

	protected const string SecretName = "secret.example";

	private TlsConfigurationBase? _publicTls;
	private TlsConfigurationBase? _secretTls;

	protected EncryptedClientHelloTestBase()
	{
		PublicContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(PublicCertificate)] });
		SecretContext = DtlsConfiguration.CreateServer(new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)] });
	}

	protected X509Certificate2 PublicCertificate { get; } = CreateCertificate(PublicName);

	protected X509Certificate2 SecretCertificate { get; } = CreateCertificate(SecretName);

	/// <summary>
	/// A certificate for both names, for a server that needs no context selected.
	/// Its subject differs from the public certificate's, as both are trusted.
	/// On Linux, X509Chain uses OpenSSL, which looks up issuer candidates by name and key identifiers, and these certificates have no key identifiers.
	/// With one subject for both, OpenSSL may select the other certificate first and then reject this one.
	/// </summary>
	protected X509Certificate2 SharedCertificate { get; } = TestCertificateFactory.CreateEcdsaSelfSigned("CN=ECH Shared", static names =>
	{
		names.AddDnsName(PublicName);
		names.AddDnsName(SecretName);
	});

	/// <summary>The key of the server's ECHConfig, a retry config with maximum_name_length 32.</summary>
	protected TlsEncryptedClientHelloKey Key { get; } = TlsEncryptedClientHelloKey.Generate(PublicName, 7, maximumNameLength: 32);

	protected byte[] ConfigList => TlsEncryptedClientHelloKey.CreateConfigList([Key]);

	protected DtlsConfiguration PublicContext { get; }

	protected DtlsConfiguration SecretContext { get; }

	public void Dispose()
	{
		PublicContext.Dispose();
		SecretContext.Dispose();
		_publicTls?.Dispose();
		_secretTls?.Dispose();
		PublicCertificate.Dispose();
		SecretCertificate.Dispose();
		SharedCertificate.Dispose();
		GC.SuppressFinalize(this);
	}

	/// <summary>A routing server with the ECH key, which selects its context by the server name it goes on with.</summary>
	protected DtlsServerOptions ServerOptions(bool cookieRequired = true, List<TlsKeyExchangeGroup>? groups = null, List<TlsEncryptedClientHelloKey>? keys = null)
	{
		return new DtlsServerOptions { CookieRequired = cookieRequired, KeyExchangeGroups = groups, EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing(keys ?? [Key]) };
	}

	/// <summary>Configures the ECH server for <paramref name="protocol" /> and applies <paramref name="cookieRequired" /> to DTLS.</summary>
	protected DtlsServerOptions ServerOptions(TestProtocol protocol, bool cookieRequired = true, List<TlsKeyExchangeGroup>? groups = null, List<TlsEncryptedClientHelloKey>? keys = null)
	{
		DtlsServerOptions options = new() { KeyExchangeGroups = groups, EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing(keys ?? [Key]) };
		return ProtocolTestBase.WithCookie(protocol, options, cookieRequired);
	}

	/// <summary>
	/// Forces HelloRetryRequest with a DTLS cookie or a missing TLS secp256r1 share while keeping each DTLS ClientHello within one datagram.
	/// </summary>
	protected DtlsServerOptions RetryingServerOptions(TestProtocol protocol, List<TlsEncryptedClientHelloKey>? keys = null)
	{
		return ServerOptions(protocol, groups: RetryGroups(protocol), keys: keys);
	}

	protected static List<TlsKeyExchangeGroup> RetryGroups(TestProtocol protocol)
	{
		return [protocol.IsStream ? TlsKeyExchangeGroup.Secp256r1 : TlsKeyExchangeGroup.X25519];
	}

	/// <summary>Uses <see cref="SharedCertificate" /> for both names and enables ECH when keys are supplied.</summary>
	protected DtlsServerOptions SharedServerOptions(List<TlsKeyExchangeGroup>? groups = null, List<TlsEncryptedClientHelloKey>? keys = null)
	{
		return new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SharedCertificate)], KeyExchangeGroups = groups, EncryptedClientHelloKeys = keys is null ? null : new TlsEncryptedClientHelloKeyRing(keys) };
	}

	/// <summary>A client of secret.example that trusts the three certificates and offers ECH with <paramref name="configList" />.</summary>
	protected DtlsClientOptions ClientOptions(ReadOnlyMemory<byte> configList, DtlsProtocols protocols = DtlsTestBase.AllProtocols)
	{
		return new DtlsClientOptions { TargetHost = SecretName, CertificateValidator = TrustingAll(), EncryptedClientHelloConfigList = configList, EnabledProtocols = protocols };
	}

	/// <inheritdoc cref="ClientOptions(ReadOnlyMemory{byte}, DtlsProtocols)" />
	protected DtlsClientOptions ClientOptions(ReadOnlyMemory<byte> configList, TestProtocol protocol)
	{
		return ClientOptions(configList, protocol.Versions);
	}

	protected TlsConfigurationBase PublicConfiguration(TestProtocol protocol)
	{
		return protocol.IsStream ? _publicTls ??= ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(PublicCertificate)] }) : PublicContext;
	}

	protected TlsConfigurationBase SecretConfiguration(TestProtocol protocol)
	{
		return protocol.IsStream ? _secretTls ??= ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(SecretCertificate)] }) : SecretContext;
	}

	/// <summary>Validates through the platform with the three certificates, and <paramref name="others" />, as the only trust anchors.</summary>
	protected ICertificateValidator TrustingAll(params X509Certificate2[] others)
	{
		return TestValidators.Trusting([SecretCertificate, PublicCertificate, SharedCertificate, .. others]);
	}

	protected DtlsConfiguration? Select(DtlsEngine session)
	{
		return session.TargetHostName switch
		{
			SecretName => SecretContext,
			PublicName => PublicContext,
			_ => null
		};
	}

	internal SessionPump Pump(DtlsEngine client, DtlsEngine server)
	{
		return new SessionPump(client, server) { SelectConfiguration = Select };
	}

	internal TlsConfigurationBase? Select(TlsEngineBase server)
	{
		TestProtocol protocol = server is TlsEngine ? TestProtocol.Tls : TestProtocol.Dtls;
		return server.TargetHostName switch
		{
			SecretName => SecretConfiguration(protocol),
			PublicName => PublicConfiguration(protocol),
			_ => null
		};
	}

	/// <summary>Peers before their handshake, whose server selects its configuration by name.</summary>
	internal ProtocolPeers Peers(TestProtocol protocol, DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, DtlsEngineOptions? engineOptions = null)
	{
		return new ProtocolPeers(protocol, clientOptions, serverOptions, engineOptions) { SelectConfiguration = Select };
	}

	/// <inheritdoc cref="Peers(TestProtocol, DtlsClientOptions, DtlsServerOptions, DtlsEngineOptions?)" />
	internal ProtocolPeers Peers(TestProtocol protocol, TlsConfigurationBase clientConfiguration, TlsConfigurationBase serverConfiguration, DtlsEngineOptions? engineOptions = null)
	{
		return new ProtocolPeers(protocol, clientConfiguration, serverConfiguration, engineOptions) { SelectConfiguration = Select };
	}

	/// <summary>Returns the client and server exceptions in that order after delivering any failure alert, or two nulls on success.</summary>
	internal static (Exception? Client, Exception? Server) RunToFailure(ProtocolPeers peers)
	{
		Exception? failure = ProtocolTransports.Capture(peers.Handshake);
		if (failure is null)
		{
			return (null, null);
		}

		bool clientFailed = peers.Client.Core.IsFaulted;
		TlsEngineBase failed = clientFailed ? peers.Client : peers.Server;
		TlsEngineBase other = clientFailed ? peers.Server : peers.Client;
		Exception? second = ProtocolTransports.Capture(() => peers.DeliverTo(other, peers.Drain(failed)));
		return clientFailed ? (failure, second) : (second, failure);
	}

	/// <summary>Delivers what each peer sends to the other, from <paramref name="toServer" /> on, until neither sends more or 32 rounds have passed.</summary>
	internal static void Drive(ProtocolPeers peers, List<byte[]> toServer)
	{
		for (int round = 0; round < 32 && toServer.Count is not 0; ++round)
		{
			List<byte[]> toClient = peers.DeliverTo(peers.Server, toServer);
			toServer = peers.DeliverTo(peers.Client, toClient);
			if (toClient.Count is 0 && peers.Client.IsHandshakeComplete && peers.Server.IsHandshakeComplete)
			{
				break;
			}
		}
	}

	/// <summary>
	/// Starts the handshake and returns the client's first ClientHello and the second, which answers the HelloRetryRequest and which the server has not received.
	/// </summary>
	internal static (byte[] First, byte[] Second) FirstAndSecondClientHello(ProtocolPeers peers)
	{
		byte[] first = peers.Start().Single();
		List<byte[]> retry = peers.DeliverTo(peers.Server, [first]);
		if (ConformanceHandshake.ReadServerHello(peers.Protocol, retry[0])?.IsHelloRetryRequest is not true)
		{
			throw new InvalidOperationException("No HelloRetryRequest.");
		}

		return (first, peers.DeliverTo(peers.Client, retry).Single());
	}

	internal static async Task AssertRoundTripAsync(ProtocolPeers peers)
	{
		(byte[] atServer, byte[] atClient) = peers.Exchange("ping"u8);
		await Assert.That(atServer).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(atClient).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	/// <inheritdoc cref="RunToFailure(ProtocolPeers)" />
	protected (Exception? Client, Exception? Server) RunToFailure(DtlsEngine client, DtlsEngine server)
	{
		Exception? failure = ProtocolTransports.Capture(() => Pump(client, server).Handshake());
		if (failure is null)
		{
			return (null, null);
		}

		bool clientFailed = client.Core.IsFaulted;
		DtlsEngine failed = clientFailed ? client : server;
		DtlsEngine other = clientFailed ? server : client;
		Exception? second = ProtocolTransports.Capture(() => SessionPump.Receive(other, SessionPump.Drain(failed)));
		return clientFailed ? (failure, second) : (second, failure);
	}

	/// <summary>The address of a DTLS client, which binds the cookies that a server issues to it.</summary>
	protected static SocketAddress Address => new IPEndPoint(IPAddress.Loopback, 5684).Serialize();

	/// <summary>The first ClientHello of a new client of the configuration: its bytes in TLS, or in DTLS its datagram, large enough to take it whole.</summary>
	protected static byte[] FirstHello(TlsConfigurationBase clientConfiguration)
	{
		if (clientConfiguration is not DtlsConfiguration dtls)
		{
			return ProtocolPeers.FirstFlight(clientConfiguration).Single();
		}

		using DtlsEngine client = new(dtls, new DtlsEngineOptions { DatagramMtu = 4096 });
		client.Handshake([], out _);
		return SessionPump.Drain(client).Single();
	}

	/// <summary>The stateless answer of VerifyClientHello to a first ClientHello, as DtlsListener sends it.</summary>
	protected static byte[] Answer(DtlsConfiguration serverContext, byte[] clientHello, RateLimiter? echDecryptionLimiter = null)
	{
		byte[] response = new byte[4096];
		DtlsClientHelloStatus status = echDecryptionLimiter is null
			? serverContext.VerifyClientHello(clientHello, Address, response, out int written)
			: serverContext.VerifyClientHello(clientHello, Address, response, out written, echDecryptionLimiter, out _);
		return status is DtlsClientHelloStatus.CookieRequested ? response.AsSpan(0, written).ToArray() : throw new InvalidOperationException($"VerifyClientHello returned {status}.");
	}

	protected static void Complete(DtlsEngine client, DtlsEngine server)
	{
		for (int round = 0; round < 16 && !(client.IsHandshakeComplete && server.IsHandshakeComplete); ++round)
		{
			Receive(client, SessionPump.Drain(server));
			Receive(server, SessionPump.Drain(client));
		}
	}

	protected static async Task AssertRoundTripAsync(DtlsEngine client, DtlsEngine server)
	{
		await Assert.That(SessionPump.Read(server, SessionPump.Write(client, "ping"u8))).IsEquivalentTo("ping"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(SessionPump.Read(client, SessionPump.Write(server, "pong"u8))).IsEquivalentTo("pong"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	protected static TlsException? AsDtlsException(Exception? exception)
	{
		return exception as TlsException ?? (exception as AuthenticationException)?.InnerException as TlsException;
	}

	/// <summary>Opens a ClientHelloOuter with the server's key, as a client-facing server does (RFC 9849, Section 7.1).</summary>
	/// <returns>The ClientHelloInner, its EncodedClientHelloInner, and an HPKE context that opens the next ClientHelloOuter and seals as the client would.</returns>
	internal (ClientHello Inner, byte[] Encoded, TestHpkeContext Context) Open(ClientHello outer, byte[] outerBody)
	{
		EchClientHello extension = EchClientHello.Parse(outer.FindExtension(ExtensionType.EncryptedClientHello) ?? throw new InvalidOperationException("No encrypted_client_hello."));
		EchConfig config = EchConfig.Parse(Key.Config.Span);
		TestHpkeContext context = TestHpkeContext.Create(Key.PrivateKey.Span, extension.Enc, extension.CipherSuite, config.HpkeInfo) ?? throw new InvalidOperationException("enc is no X25519 key.");
		if (!context.TryOpen(EncryptedClientHello.OuterAdditionalData(outerBody, outer.IsStream), extension.Payload, out byte[]? encoded))
		{
			throw new InvalidOperationException("The ClientHelloOuter does not decrypt.");
		}

		return (EncryptedClientHello.DecodeInner(encoded, outer).Hello, encoded, context);
	}

	/// <summary>
	/// Seals the EncodedClientHelloInner, edited by <paramref name="editEncoded" />, into the ClientHelloOuter that starts what a client sent, with a fresh enc, as a faulty client would.
	/// </summary>
	/// <remarks>
	/// <paramref name="sent" /> is a datagram in DTLS, bytes in TLS, whose first record holds the ClientHello whole.
	/// <paramref name="editOuter" /> rewrites the extensions of the ClientHelloOuter before it is sealed; encrypted_client_hello must stay among them.
	/// </remarks>
	internal byte[] Reseal(TestProtocol protocol, byte[] sent, Func<byte[], byte[]> editEncoded, Func<List<Extension>, List<Extension>>? editOuter = null)
	{
		return ConformanceHandshake.EditClientHelloBody(protocol, sent, outerBody =>
		{
			ClientHello outer = ClientHello.Parse(outerBody, protocol.IsStream);
			(_, byte[] encoded, TestHpkeContext opened) = Open(outer, outerBody);
			opened.Dispose();
			byte[] edited = editEncoded(encoded);
			EchClientHello original = EchClientHello.Parse(outer.FindExtension(ExtensionType.EncryptedClientHello) ?? throw new InvalidOperationException());
			EchConfig config = EchConfig.Parse(Key.Config.Span);
			using HpkeSenderContext sender = (config.Kem ?? throw new InvalidOperationException()).SetupBaseSender(config.PublicKey, original.CipherSuite.Kdf, original.CipherSuite.Aead, config.HpkeInfo, out byte[] enc) ?? throw new InvalidOperationException();
			Extension placeholder = new(ExtensionType.EncryptedClientHello, EchClientHello.EncodeOuter(original.CipherSuite, original.ConfigId, enc, new byte[edited.Length + Hpke.TagLength]));
			byte[] body = With(outer, extensions: Replace(editOuter?.Invoke(outer.Extensions) ?? outer.Extensions, placeholder)).Encode();
			EncryptedClientHello.WritePayload(body, Hpke.Seal(sender, body, edited), protocol.IsStream);
			return body;
		});
	}

	/// <summary>
	/// Seals the whole ClientHelloInner of a datagram, with a fresh enc, into a ClientHelloOuter that offers DTLS 1.2 alone and carries nothing but encrypted_client_hello, as a client may (RFC 9849, Section 6.1).
	/// </summary>
	internal byte[] ResealIntoMinimalOuter(byte[] datagram)
	{
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(datagram) ?? throw new InvalidOperationException("Not a ClientHello.");
		(ClientHello inner, _, TestHpkeContext opened) = Open(initial.Hello, initial.Body);
		opened.Dispose();
		EchClientHello original = EchClientHello.Parse(initial.Hello.FindExtension(ExtensionType.EncryptedClientHello) ?? throw new InvalidOperationException());
		EchConfig config = EchConfig.Parse(Key.Config.Span);
		using HpkeSenderContext sender = (config.Kem ?? throw new InvalidOperationException()).SetupBaseSender(config.PublicKey, original.CipherSuite.Kdf, original.CipherSuite.Aead, config.HpkeInfo, out byte[] enc) ?? throw new InvalidOperationException();
		byte[] encoded = EncryptedClientHello.CompressInner(inner, inner.Extensions.Count, 0).Encode();
		Extension placeholder = new(ExtensionType.EncryptedClientHello, EchClientHello.EncodeOuter(original.CipherSuite, original.ConfigId, enc, new byte[encoded.Length + Hpke.TagLength]));
		byte[] body = new ClientHello { Random = initial.Hello.Random, CipherSuites = initial.Hello.CipherSuites, Extensions = [placeholder] }.Encode();
		EncryptedClientHello.WritePayload(body, Hpke.Seal(sender, body, encoded));
		return ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, initial.MessageSequence, body, initial.RecordSequence);
	}

	/// <summary>
	/// Takes the cookie out of a second ClientHelloOuter, as a client may leave it to the ClientHelloInner (RFC 9849, Section 6.1.5), and seals the whole second ClientHelloInner with the client's HPKE context, which <paramref name="context" /> opened the first one with.
	/// <paramref name="sent" /> is a datagram in DTLS, bytes in TLS, whose first record (after any ChangeCipherSpec) holds the ClientHello whole.
	/// </summary>
	internal static byte[] WithoutOuterCookie(TestProtocol protocol, byte[] sent, TestHpkeContext context)
	{
		return ConformanceHandshake.EditClientHelloBody(protocol, sent, outerBody =>
		{
			ClientHello outer = ClientHello.Parse(outerBody, protocol.IsStream);
			EchClientHello ech = EchClientHello.Parse(outer.FindExtension(ExtensionType.EncryptedClientHello) ?? throw new InvalidOperationException());
			context.SequenceNumber = 1;
			if (!context.TryOpen(EncryptedClientHello.OuterAdditionalData(outerBody, protocol.IsStream), ech.Payload, out byte[]? encoded))
			{
				throw new InvalidOperationException("The second ClientHelloOuter does not decrypt.");
			}

			ClientHello inner = EncryptedClientHello.DecodeInner(encoded, outer).Hello;
			byte[] whole = EncryptedClientHello.CompressInner(inner, inner.Extensions.Count, 0).Encode();
			Extension placeholder = new(ExtensionType.EncryptedClientHello, EchClientHello.EncodeOuter(ech.CipherSuite, ech.ConfigId, [], new byte[whole.Length + Hpke.TagLength]));
			byte[] body = With(outer, extensions: Replace(Without(outer.Extensions, ExtensionType.Cookie), placeholder)).Encode();
			context.SequenceNumber = 1;
			EncryptedClientHello.WritePayload(body, context.Seal(body, whole), protocol.IsStream);
			return body;
		});
	}

	/// <summary>
	/// The EncodedClientHelloInner <paramref name="encoded" /> with its ClientHello rewritten by <paramref name="edit" /> and padded as before.
	/// <paramref name="stream" /> tells whether the ClientHello is a TLS one, without the cookie field of DTLS.
	/// </summary>
	internal static byte[] EditEncodedHello(byte[] encoded, Func<ClientHello, ClientHello> edit, bool stream = false)
	{
		ClientHello hello = ClientHello.Parse(encoded, out int length, stream);
		byte[] edited = edit(hello).Encode();
		return [.. edited, .. new byte[encoded.Length - length]];
	}

	/// <summary>An ECHConfig with an empty extension of <paramref name="type" /> appended.</summary>
	internal static byte[] WithExtension(byte[] config, ushort type)
	{
		// The extensions end the contents, after config_id, kem_id, public_key, cipher_suites, maximum_name_length and public_name.
		BufferReader reader = new(config.AsSpan(4));
		reader.ReadUInt8();
		reader.ReadUInt16();
		reader.ReadVector16();
		reader.ReadVector16();
		reader.ReadUInt8();
		reader.ReadVector8();
		int start = 4 + reader.Position;
		byte[] extensions = [.. config.AsSpan(start + 2), (byte)(type >> 8), (byte)type, 0, 0];
		byte[] contents = [.. config.AsSpan(4, start - 4), (byte)(extensions.Length >> 8), (byte)extensions.Length, .. extensions];
		return [EchConfig.CurrentVersion >> 8, EchConfig.CurrentVersion & 0xFF, (byte)(contents.Length >> 8), (byte)contents.Length, .. contents];
	}

	internal static (ClientHello Hello, byte[] Body) ReadClientHelloWithBody(byte[] datagram)
	{
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(datagram) ?? throw new InvalidOperationException("Not a ClientHello.");
		return (initial.Hello, initial.Body);
	}

	/// <summary>
	/// The ClientHello that starts what a client sent, and its body.
	/// <paramref name="sent" /> is a datagram in DTLS; in TLS the bytes of one turn, whose handshake records start with it after any ChangeCipherSpec of middlebox compatibility mode (RFC 9846, Appendix E.4).
	/// </summary>
	internal static (ClientHello Hello, byte[] Body) ReadClientHelloWithBody(TestProtocol protocol, byte[] sent)
	{
		if (!protocol.IsStream)
		{
			return ReadClientHelloWithBody(sent);
		}

		List<byte> handshake = [];
		foreach (TlsRecord record in ConformanceHandshake.TlsRecords([sent]))
		{
			if (record.Type is ContentType.Handshake)
			{
				handshake.AddRange(record.Payload);
			}
			else if (record.Type is not ContentType.ChangeCipherSpec || handshake.Count is not 0)
			{
				break;
			}
		}

		int length = handshake.Count >= 4 && handshake[0] is (byte)HandshakeType.ClientHello ? handshake[1] << 16 | handshake[2] << 8 | handshake[3] : throw new InvalidOperationException("Not a ClientHello.");
		byte[] body = [.. handshake.GetRange(4, length)];
		return (ClientHello.Parse(body, stream: true), body);
	}

	private static X509Certificate2 CreateCertificate(string name)
	{
		return TestCertificateFactory.CreateEcdsaSelfSigned($"CN={name}", names => names.AddDnsName(name));
	}
}
