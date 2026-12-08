using CryptoBase.Abstractions.Signatures;
using CryptoBase.X509;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.TlsPeers;

namespace Tls.Tests;

/// <summary>The features that TLS shares with DTLS on the core: TLS 1.2, resumption, external PSKs, raw public keys, Encrypted Client Hello and post-handshake authentication.</summary>
[RunsTls]
public class TlsFeatureTests : IDisposable
{
	private static readonly byte[] PskIdentity = "client-1"u8.ToArray();
	private static readonly byte[] PskKey = RandomNumberGenerator.GetBytes(32);

	private readonly X509Certificate2 _cert = TestCertificateFactory.CreateEcdsaSelfSigned();

	public void Dispose()
	{
		_cert.Dispose();
		GC.SuppressFinalize(this);
	}

	private TlsClientOptions ClientOptions(TlsProtocols protocols = TlsProtocols.Tls12 | TlsProtocols.Tls13)
	{
		return new TlsClientOptions { EnabledProtocols = protocols, TargetHost = "localhost", CertificateValidator = TestValidators.Trusting(_cert) };
	}

	private TlsServerOptions ServerOptions(TlsProtocols protocols = TlsProtocols.Tls12 | TlsProtocols.Tls13)
	{
		return new TlsServerOptions { EnabledProtocols = protocols, ServerCertificateContexts = [TestCredentials.Context(_cert)] };
	}

	private static bool ResolvePsk(TlsEngine engine, TlsEngineStatus status)
	{
		if (status is not TlsEngineStatus.NeedsPreSharedKey)
		{
			return false;
		}

		if (engine.PskIdentity.Span.SequenceEqual(PskIdentity))
		{
			engine.SetPreSharedKey(PskKey);
		}
		else
		{
			engine.RejectPreSharedKey();
		}

		return true;
	}

	/// <summary>Connects a new pair of engines and exchanges data once, which also delivers the server's tickets to the client.</summary>
	private static async Task<(bool ClientResumed, bool ServerResumed, TlsProtocols Protocol)> ConnectOnceAsync(TlsConfiguration clientConfiguration, TlsConfiguration serverConfiguration)
	{
		using TlsEngine client = new(clientConfiguration);
		using TlsEngine server = new(serverConfiguration);
		TlsWire toServer = new();
		TlsWire toClient = new();
		Connect(client, server, toServer, toClient);
		(byte[] atServer, byte[] atClient) = Exchange(client, server, toServer, toClient, "data"u8);
		await Assert.That(Encoding.ASCII.GetString(atServer)).IsEqualTo("data");
		await Assert.That(Encoding.ASCII.GetString(atClient)).IsEqualTo("data");
		return (client.IsResumed, server.IsResumed, client.NegotiatedProtocol);
	}

	[Test]
	[Arguments(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)]
	[Arguments(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)]
	[Arguments(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)]
	[Arguments(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM)]
	[Arguments(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8)]
	public async Task Tls12_CompletesAndCarriesData(TlsCipherSuite suite)
	{
		TlsClientOptions clientOptions = ClientOptions(TlsProtocols.Tls12);
		clientOptions.CipherSuites = [suite];
		TlsServerOptions serverOptions = ServerOptions();
		serverOptions.CipherSuites = [suite];
		using EnginePair pair = new(clientOptions, serverOptions);
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;

		pair.Connect();
		(byte[] atServer, byte[] atClient) = Exchange(client, server, toServer, toClient, "ping"u8);

		await Assert.That(client.NegotiatedProtocol).IsEqualTo(TlsProtocols.Tls12);
		await Assert.That(server.NegotiatedProtocol).IsEqualTo(TlsProtocols.Tls12);
		await Assert.That(client.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(client.UsesExtendedMainSecret).IsTrue();
		await Assert.That(Encoding.ASCII.GetString(atServer)).IsEqualTo("ping");
		await Assert.That(Encoding.ASCII.GetString(atClient)).IsEqualTo("ping");
	}

	[Test]
	public async Task Tls12_WithRsaCertificateAndClientCertificate_Completes()
	{
		using X509Certificate2 rsa = TestCertificateFactory.CreateRsaSelfSigned();
		using X509Certificate2 clientCert = TestCertificateFactory.CreateEcdsaSelfSigned();
		TlsClientOptions clientOptions = new() { EnabledProtocols = TlsProtocols.Tls12, TargetHost = "localhost", CertificateValidator = TestValidators.Trusting(rsa), ClientCertificateContexts = [TestCredentials.Context(clientCert)] };
		TlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(rsa)], ClientCertificateRequired = true, CertificateValidator = TestValidators.Trusting(clientCert) };
		using EnginePair pair = new(clientOptions, serverOptions);

		pair.Connect();

		await Assert.That(pair.Client.NegotiatedCipherSuite.ToString()).StartsWith("TLS_ECDHE_RSA_");
		await Assert.That(pair.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCert.Thumbprint);
	}

	[Test]
	[Covers("5746-4.2-1")]
	[Covers("5746-4.2-2")]
	[Covers("5246-7.4.1.1-3")]
	public async Task Tls12_Renegotiation_IsRefusedWithAWarning()
	{
		using EnginePair pair = new(ClientOptions(TlsProtocols.Tls12), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		pair.Connect();
		while (server.TryDequeueAlert(out _))
		{
		}

		// A HelloRequest, protected as the server's handshake records are.
		toClient.Add(Protect(server, ContentType.Handshake, [0, 0, 0, 0]));
		(TlsEngineStatus status, _) = Receive(client, toClient);
		toServer.Take(client);
		toServer.Add(Send(client, "still open"u8));
		byte[] data = ReceiveData(server, toServer);

		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(server.TryDequeueAlert(out TlsAlert alert)).IsTrue();
		await Assert.That(alert.Level).IsEqualTo(TlsAlertLevel.Warning);
		await Assert.That(alert.Description).IsEqualTo(TlsAlertDescription.NoRenegotiation);
		await Assert.That(Encoding.ASCII.GetString(data)).IsEqualTo("still open");
	}

	/// <summary>A record under the engine's application keys, whatever its content, as a faulty peer, or one that renegotiates, writes it.</summary>
	private static byte[] Protect(TlsEngine engine, ContentType type, byte[] content)
	{
		WriteEpochs epochs = ProtocolTestBase.WriteEpochsOf(engine.Core);
		byte[] record = new byte[content.Length + 64];
		int length = epochs.Write((epochs.Application ?? throw new InvalidOperationException("No application keys.")).Epoch, type, content, record, out _);
		return record.AsSpan(0, length).ToArray();
	}

	[Test]
	public async Task Tls12_ClientOffering13_TakesTls12FromATls12Server()
	{
		using EnginePair pair = new(ClientOptions(), ServerOptions(TlsProtocols.Tls12));

		pair.Connect();

		await Assert.That(pair.Client.NegotiatedProtocol).IsEqualTo(TlsProtocols.Tls12);
	}

	[Test]
	[Arguments(TlsProtocols.Tls13)]
	[Arguments(TlsProtocols.Tls12)]
	public async Task Resumption_ResumesTheSecondConnection(TlsProtocols protocols)
	{
		using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(ClientOptions(protocols));
		using TlsConfiguration serverConfiguration = TlsConfiguration.CreateServer(ServerOptions());

		(bool firstClient, bool firstServer, _) = await ConnectOnceAsync(clientConfiguration, serverConfiguration);
		(bool secondClient, bool secondServer, TlsProtocols protocol) = await ConnectOnceAsync(clientConfiguration, serverConfiguration);

		await Assert.That(firstClient || firstServer).IsFalse();
		await Assert.That(secondClient).IsTrue();
		await Assert.That(secondServer).IsTrue();
		await Assert.That(protocol).IsEqualTo(protocols);
	}

	[Test]
	[Arguments(TlsProtocols.Tls13, TlsCipherSuite.TLS_AES_128_GCM_SHA256)]
	[Arguments(TlsProtocols.Tls12, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)]
	[Arguments(TlsProtocols.Tls12, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256)]
	public async Task ExternalPsk_AuthenticatesBothSides(TlsProtocols protocols, TlsCipherSuite suite)
	{
		TlsClientOptions clientOptions = new() { EnabledProtocols = protocols, PskIdentity = PskIdentity, PskKey = PskKey, CipherSuites = [suite] };
		TlsServerOptions serverOptions = new() { CipherSuites = [suite], PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null) };
		using EnginePair pair = new(clientOptions, serverOptions);
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;

		pair.Connect(ResolvePsk);
		(byte[] atServer, _) = Exchange(client, server, toServer, toClient, "psk"u8);

		await Assert.That(client.NegotiatedProtocol).IsEqualTo(protocols);
		await Assert.That(client.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(Convert.ToHexString(server.PskIdentity.Span)).IsEqualTo(Convert.ToHexString(PskIdentity));
		await Assert.That(client.GetRemoteCertificate()).IsNull();
		await Assert.That(Encoding.ASCII.GetString(atServer)).IsEqualTo("psk");
	}

	[Test]
	public async Task ExternalPsk_ThroughTheImporter_Authenticates()
	{
		TlsClientOptions clientOptions = new() { EnabledProtocols = TlsProtocols.Tls13, PskIdentity = PskIdentity, PskKey = PskKey, UsePskImporter = true };
		TlsServerOptions serverOptions = new() { EnabledProtocols = TlsProtocols.Tls13, UsePskImporter = true, PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null) };
		using EnginePair pair = new(clientOptions, serverOptions);

		pair.Connect(ResolvePsk);

		await Assert.That(Convert.ToHexString(pair.Server.PskIdentity.Span)).IsEqualTo(Convert.ToHexString(PskIdentity));
	}

	[Test]
	[Arguments(TlsProtocols.Tls13)]
	[Arguments(TlsProtocols.Tls12)]
	public async Task RawPublicKeys_AuthenticateBothSides(TlsProtocols protocols)
	{
		using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		ISignatureKey server = TestCredentials.Key(serverKey);
		ISignatureKey clientSigner = TestCredentials.Key(clientKey);
		TlsClientOptions clientOptions = new()
		{
			EnabledProtocols = protocols,
			ServerCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = Pin(server),
			ClientRawPublicKeys = [clientSigner]
		};
		TlsServerOptions serverOptions = new()
		{
			ServerRawPublicKeys = [server],
			ClientCertificateRequired = true,
			ClientCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = Pin(clientSigner)
		};
		using EnginePair pair = new(clientOptions, serverOptions);

		pair.Connect();

		await Assert.That(pair.Client.NegotiatedProtocol).IsEqualTo(protocols);
		await Assert.That(pair.Client.GetRemoteRawPublicKey()).IsNotNull();
		await Assert.That(pair.Server.GetRemoteRawPublicKey()).IsNotNull();
	}

	private static TlsRawPublicKeyValidationCallback Pin(ISignatureKey expected)
	{
		byte[] pinned = new byte[expected.SubjectPublicKeyInfoLength];
		_ = expected.ExportSubjectPublicKeyInfo(pinned);
		return (key, _) => key.Encoded.Span.SequenceEqual(pinned);
	}

	[Test]
	public async Task EncryptedClientHello_HidesTheServerName()
	{
		using X509Certificate2 shared = EchCertificate();
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate("public.example", 7);
		TlsClientOptions clientOptions = new() { TargetHost = "secret.example", CertificateValidator = TestValidators.Trusting(shared), EncryptedClientHelloConfigList = TlsEncryptedClientHelloKey.CreateConfigList([key]) };
		TlsServerOptions serverOptions = new() { ServerCertificateContexts = [TestCredentials.Context(shared)], EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([key]) };
		using EnginePair pair = new(clientOptions, serverOptions);
		(TlsEngine client, TlsEngine server, TlsWire toServer, _) = pair;
		client.Handshake([], out _);
		toServer.Take(client);
		byte[] clientHello = toServer.Peek();

		pair.Connect();

		await Assert.That(client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(server.TargetHostName).IsEqualTo("secret.example");
		await Assert.That(Encoding.ASCII.GetString(clientHello).Contains("secret.example", StringComparison.Ordinal)).IsFalse();
	}

	/// <summary>A server with ECH keys and a client that offers ECH to it, the client with a certificate for a server that requires one.</summary>
	private static EnginePair EchPair(X509Certificate2 shared, X509Certificate2 clientCert, Action<TlsClientOptions, TlsServerOptions>? change = null)
	{
		TlsEncryptedClientHelloKey key = TlsEncryptedClientHelloKey.Generate("public.example", 7);
		TlsClientOptions clientOptions = new()
		{
			TargetHost = "secret.example",
			CertificateValidator = TestValidators.Trusting(shared),
			EncryptedClientHelloConfigList = TlsEncryptedClientHelloKey.CreateConfigList([key]),
			ClientCertificateContexts = [TestCredentials.Context(clientCert)]
		};
		TlsServerOptions serverOptions = new()
		{
			ServerCertificateContexts = [TestCredentials.Context(shared)],
			EncryptedClientHelloKeys = new TlsEncryptedClientHelloKeyRing([key]),
			ClientCertificateRequired = true,
			CertificateValidator = TestValidators.Trusting(clientCert)
		};
		change?.Invoke(clientOptions, serverOptions);
		return new EnginePair(clientOptions, serverOptions);
	}

	private static X509Certificate2 EchCertificate()
	{
		return TestCertificateFactory.CreateEcdsaSelfSigned("CN=ECH", static names =>
		{
			names.AddDnsName("public.example");
			names.AddDnsName("secret.example");
		});
	}

	/// <summary>The flights of a handshake: the server's first, the client's, and the server's tickets.</summary>
	private static (byte[] ServerFlight, byte[] ClientFlight, byte[] Tickets) Flights(TlsEngine client, TlsEngine server)
	{
		TlsWire toServer = new();
		TlsWire toClient = new();
		client.Handshake([], out _);
		toServer.Take(client);
		Step(server, toServer);
		toClient.Take(server);
		byte[] serverFlight = toClient.Peek();
		Step(client, toClient);
		toServer.Take(client);
		byte[] clientFlight = toServer.Peek();
		Step(server, toServer);
		toClient.Take(server);
		return (serverFlight, clientFlight, toClient.Peek());
	}

	/// <summary>The lengths of the TLSInnerPlaintexts of the protected records in <paramref name="bytes" />, under a cipher with a 16-byte tag.</summary>
	private static List<int> InnerLengths(byte[] bytes)
	{
		List<int> lengths = [];
		for (int offset = 0; offset + 5 <= bytes.Length; offset += 5 + (bytes[offset + 3] << 8 | bytes[offset + 4]))
		{
			if (bytes[offset] is (byte)ContentType.ApplicationData)
			{
				lengths.Add((bytes[offset + 3] << 8 | bytes[offset + 4]) - 16);
			}
		}

		return lengths;
	}

	[Test]
	[Covers("9846-5.4-1")]
	[Covers("9846-5.4-2")]
	[Covers("9849-10.11-1")]
	public async Task EncryptedClientHello_PadsTheRecordsWithSensitiveLengths_ToSteps()
	{
		using X509Certificate2 shared = EchCertificate();
		using X509Certificate2 clientCert = TestCertificateFactory.CreateEcdsaSelfSigned();
		using EnginePair padding = EchPair(shared, clientCert);
		using EnginePair plain = EchPair(shared, clientCert, static (client, server) =>
		{
			client.UseEncryptedClientHelloPadding = false;
			server.UseEncryptedClientHelloPadding = false;
		});

		(byte[] serverFlight, byte[] clientFlight, byte[] tickets) = Flights(padding.Client, padding.Server);
		(byte[] plainServerFlight, byte[] plainClientFlight, _) = Flights(plain.Client, plain.Server);
		List<int> padded = [.. InnerLengths(serverFlight), .. InnerLengths(clientFlight), .. InnerLengths(tickets)];

		await Assert.That(padding.Client.IsEncryptedClientHelloAccepted && plain.Client.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(padding.Server.IsHandshakeComplete && padding.Client.IsHandshakeComplete).IsTrue();
		await Assert.That(InnerLengths(tickets)).IsNotEmpty();
		await Assert.That(padded).All(static length => length % StreamRecordWriter.PaddingBlock is 0);
		// Padding adds less than one block to the same messages, give or take the few bytes by which the length of an ECDSA signature varies.
		await Assert.That(InnerLengths(serverFlight).Sum() - InnerLengths(plainServerFlight).Sum()).IsBetween(-2, StreamRecordWriter.PaddingBlock + 2);
		await Assert.That(InnerLengths(clientFlight).Sum() - InnerLengths(plainClientFlight).Sum()).IsBetween(-2, StreamRecordWriter.PaddingBlock + 2);
	}

	[Test]
	[Arguments(null)]
	[Arguments(512)]
	public async Task EncryptedClientHello_ServerPadsItsFlightToTheLengthItIsGiven(int? recordSizeLimit)
	{
		using X509Certificate2 shared = EchCertificate();
		using X509Certificate2 clientCert = TestCertificateFactory.CreateEcdsaSelfSigned();
		using EnginePair pair = EchPair(shared, clientCert, (client, server) =>
		{
			client.RecordSizeLimit = recordSizeLimit;
			server.EncryptedClientHelloPaddedFlightLength = 6000;
		});

		(byte[] serverFlight, _, _) = Flights(pair.Client, pair.Server);
		List<int> inner = InnerLengths(serverFlight);
		int onTheWire = inner.Sum(static length => 5 + length + 16);

		await Assert.That(pair.Client.IsHandshakeComplete && pair.Server.IsHandshakeComplete).IsTrue();
		if (recordSizeLimit is { } limit)
		{
			await Assert.That(onTheWire).IsGreaterThanOrEqualTo(6000);
			await Assert.That(inner).All(length => length <= limit);
		}
		else
		{
			await Assert.That(onTheWire).IsEqualTo(6000);
		}
	}

	[Test]
	public async Task EncryptedClientHelloPaddedFlightLength_IsCheckedWhenTheConfigurationIsCreated()
	{
		await Assert.That(() => TlsConfiguration.CreateServer(new TlsServerOptions { EncryptedClientHelloPaddedFlightLength = 0 })).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => TlsConfiguration.CreateServer(new TlsServerOptions { EncryptedClientHelloPaddedFlightLength = 65537 })).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => TlsConfiguration.CreateServer(new TlsServerOptions { EncryptedClientHelloPaddedFlightLength = 4096, UseEncryptedClientHelloPadding = false })).Throws<ArgumentException>();
	}

	[Test]
	public async Task GreasedServer_IsAnsweredAndItsTicketsResume()
	{
		using X509Certificate2 clientCert = TestCertificateFactory.CreateEcdsaSelfSigned();
		TlsClientOptions clientOptions = ClientOptions(TlsProtocols.Tls13);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(clientCert)];
		TlsServerOptions serverOptions = ServerOptions();
		serverOptions.UseGrease = true;
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = TestValidators.Trusting(clientCert);
		using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(clientOptions);
		using TlsConfiguration serverConfiguration = TlsConfiguration.CreateServer(serverOptions);
		List<(HandshakeType Type, byte[] Body)> sent = [];
		bool resumed;
		using (TlsEngine client = new(clientConfiguration))
		using (TlsEngine server = new(serverConfiguration))
		{
			server.Core.OutgoingMessageFilter = (type, body) =>
			{
				sent.Add((type, body));
				return body;
			};
			TlsWire toServer = new();
			TlsWire toClient = new();
			Connect(client, server, toServer, toClient);
			Exchange(client, server, toServer, toClient, "data"u8);
		}

		(resumed, _, _) = await ConnectOnceAsync(clientConfiguration, serverConfiguration);
		byte[] request = sent.Find(static message => message.Type is HandshakeType.CertificateRequest).Body;
		byte[] ticket = sent.Find(static message => message.Type is HandshakeType.NewSessionTicket).Body;

		// The first extension, after the context and the length of the list, has a reserved type, and a reserved scheme leads signature_algorithms.
		await Assert.That(Grease.IsReserved((ushort)(request[1 + request[0] + 2] << 8 | request[1 + request[0] + 3]))).IsTrue();
		await Assert.That(Grease.IsReserved(CertificateRequestMessage.Parse13(request).SignatureSchemes[0])).IsTrue();
		// The ticket's only extension, the last five bytes: its reserved type, a length of 1 and one byte.
		await Assert.That(Grease.IsReserved((ushort)(ticket[^5] << 8 | ticket[^4]))).IsTrue();
		await Assert.That(resumed).IsTrue();
	}

	[Test]
	[Covers("9846-4.7.2-1")]
	[Covers("9846-4.7.2-3")]
	public async Task PostHandshakeAuthentication_DeliversTheClientCertificate()
	{
		using X509Certificate2 clientCert = TestCertificateFactory.CreateEcdsaSelfSigned();
		TlsClientOptions clientOptions = ClientOptions(TlsProtocols.Tls13);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(clientCert)];
		TlsServerOptions serverOptions = ServerOptions();
		serverOptions.CertificateValidator = TestValidators.Trusting(clientCert);
		using EnginePair pair = new(clientOptions, serverOptions);
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		pair.Connect();
		Exchange(client, server, toServer, toClient, "before"u8);
		Certificate? before = server.GetRemoteCertificate();

		server.RequestClientCertificate();
		toClient.Take(server);
		(TlsEngineStatus clientStatus, _) = Receive(client, toClient);
		toServer.Take(client);
		(TlsEngineStatus serverStatus, _) = Receive(server, toServer);
		server.AcceptWithDefaultValidation();
		(byte[] atServer, _) = Exchange(client, server, toServer, toClient, "after"u8);

		await Assert.That(before).IsNull();
		await Assert.That(clientStatus).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(serverStatus).IsEqualTo(TlsEngineStatus.NeedsCertificateValidation);
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(clientCert.Thumbprint);
		await Assert.That(Encoding.ASCII.GetString(atServer)).IsEqualTo("after");
	}

	[Test]
	[Covers("9846-4.2.3-10")]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	public async Task ConnectionId_IsNeitherOfferedNorAnswered(TlsProtocols protocols)
	{
		using EnginePair pair = new(ClientOptions(protocols), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		List<ushort> offered = [];
		// The ClientHello carries what a client that took them for TLS extensions would add: an empty connection_id, and rrc beside it (RFC 9146, Section 3, and RFC 9853, Section 3).
		client.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is not HandshakeType.ClientHello)
			{
				return body;
			}

			ClientHello hello = ClientHello.Parse(body, stream: true);
			offered.AddRange(hello.Extensions.Select(static extension => extension.Type));
			List<Extension> extensions = Conformance.HandshakeEdits.Insert(Conformance.HandshakeEdits.Insert(hello.Extensions, new Extension(ExtensionType.ConnectionId, [0])), new Extension(ExtensionType.ReturnRoutabilityCheck, []));
			return Conformance.HandshakeEdits.With(hello, extensions: extensions).Encode();
		};
		List<ushort> answered = [];
		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ServerHello or HandshakeType.EncryptedExtensions)
			{
				answered.AddRange(Conformance.HandshakeEdits.ExtensionsOf(type, body).Select(static extension => extension.Type));
			}

			return body;
		};

		pair.Connect();

		// connection_id "is not applicable to TLS" (RFC 9146, Section 10.2), nor rrc, which goes only beside it (RFC 9853, Section 3): a TLS client offers neither, and a TLS server leaves both unanswered, as any extension it does not know.
		// 9846-4.2.3-10: so the ServerHello of TLS 1.3 carries only the extensions that establish the cryptographic context and negotiate the version.
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(protocols);
		await Assert.That(offered).Contains((ushort)ExtensionType.SignatureAlgorithms);
		await Assert.That(offered.Intersect([(ushort)ExtensionType.ConnectionId, (ushort)ExtensionType.ReturnRoutabilityCheck])).IsEmpty();
		await Assert.That(answered).Contains((ushort)ExtensionType.RecordSizeLimit);
		await Assert.That(answered.Intersect([(ushort)ExtensionType.ConnectionId, (ushort)ExtensionType.ReturnRoutabilityCheck])).IsEmpty();
		(byte[] atServer, byte[] atClient) = Exchange(client, server, toServer, toClient, "data"u8);
		await Assert.That(Encoding.ASCII.GetString(atServer)).IsEqualTo("data");
		await Assert.That(Encoding.ASCII.GetString(atClient)).IsEqualTo("data");
	}

	private static List<byte> RecordTypes(byte[] bytes)
	{
		List<byte> types = [];
		for (int offset = 0; offset + 5 <= bytes.Length; offset += 5 + (bytes[offset + 3] << 8 | bytes[offset + 4]))
		{
			types.Add(bytes[offset]);
		}

		return types;
	}

	[Test]
	[Covers("9846-4.2.2-9")]
	[Covers("9846-E.4-1")]
	public async Task MiddleboxCompatibility_BothSidesSendADummyChangeCipherSpec_BeforeTheirProtectedRecords()
	{
		using EnginePair pair = new(ClientOptions(TlsProtocols.Tls13), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		client.Handshake([], out _);
		toServer.Take(client);
		byte[] clientHello = toServer.Peek();
		Step(server, toServer);
		toClient.Take(server);
		byte[] serverFlight = toClient.Peek();
		Step(client, toClient);
		toServer.Take(client);
		byte[] clientFlight = toServer.Peek();

		// The legacy_session_id length follows the record header, handshake header, legacy_version and random.
		await Assert.That((int)clientHello[5 + 4 + 2 + 32]).IsEqualTo(32);
		// The server's ServerHello, its dummy ChangeCipherSpec, then protected records; the client's dummy ChangeCipherSpec, then protected records.
		await Assert.That(string.Join(',', RecordTypes(serverFlight).Distinct())).IsEqualTo("22,20,23");
		await Assert.That(string.Join(',', RecordTypes(clientFlight).Distinct())).IsEqualTo("20,23");
	}

	[Test]
	[Covers("9846-5-1")]
	public async Task UnprotectedChangeCipherSpecsDuringTheHandshake_AreDropped()
	{
		using EnginePair pair = new(ClientOptions(TlsProtocols.Tls13), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		byte[] changeCipherSpec = [(byte)ContentType.ChangeCipherSpec, 3, 3, 0, 1, 1];

		// One after the ClientHello; two more after the ServerHello, beside the server's dummy one, before its protected records; one more before the client's dummy one and its Finished.
		// None comes after the Finished of the peer that reads it.
		client.Handshake([], out _);
		toServer.Take(client);
		toServer.Add(changeCipherSpec);
		Step(server, toServer);
		byte[] serverFlight = TlsWire.Drain(server);
		int serverHello = 5 + (serverFlight[3] << 8 | serverFlight[4]);
		toClient.Add(serverFlight.AsSpan(0, serverHello));
		toClient.Add(changeCipherSpec);
		toClient.Add(changeCipherSpec);
		toClient.Add(serverFlight.AsSpan(serverHello));
		Step(client, toClient);
		toServer.Add(changeCipherSpec);
		toServer.Take(client);
		pair.Connect();
		(byte[] atServer, byte[] atClient) = Exchange(client, server, toServer, toClient, "data"u8);

		// RFC 9846, Section 5: a change_cipher_spec record between the first ClientHello and the peer's Finished is dropped "without further processing".
		await Assert.That(serverFlight[0]).IsEqualTo((byte)ContentType.Handshake);
		await Assert.That(client.NegotiatedProtocol).IsEqualTo(TlsProtocols.Tls13);
		await Assert.That(Encoding.ASCII.GetString(atServer)).IsEqualTo("data");
		await Assert.That(Encoding.ASCII.GetString(atClient)).IsEqualTo("data");
	}

	[Test]
	[Covers("9846-5-2")]
	[Covers("9846-5-4")]
	[Arguments("of another value")]
	[Arguments("before the ClientHello")]
	[Arguments("after the Finished")]
	public async Task ChangeCipherSpecOutOfItsPlace_EndsTheConnectionWithUnexpectedMessage(string place)
	{
		using EnginePair pair = new(ClientOptions(TlsProtocols.Tls13), ServerOptions());
		(TlsEngine client, TlsEngine server, TlsWire toServer, TlsWire toClient) = pair;
		byte[] changeCipherSpec = [(byte)ContentType.ChangeCipherSpec, 3, 3, 0, 1, 1];
		Action deliver;
		switch (place)
		{
			case "of another value":
				// Before the server's flight, where a ChangeCipherSpec of 0x01 is dropped (UnprotectedChangeCipherSpecsDuringTheHandshake_AreDropped).
				client.Handshake([], out _);
				toServer.Take(client);
				Step(server, toServer);
				toClient.Add([(byte)ContentType.ChangeCipherSpec, 3, 3, 0, 1, 2]);
				toClient.Take(server);
				deliver = () => Step(client, toClient);
				break;
			case "before the ClientHello":
				toServer.Add(changeCipherSpec);
				deliver = () => Step(server, toServer);
				break;
			default:
				pair.Connect();
				toClient.Add(changeCipherSpec);
				deliver = () => Receive(client, toClient);
				break;
		}

		TlsException? exception = Assert.Throws<TlsException>(deliver);

		// 9846-5-2: "An implementation which receives any other change_cipher_spec value [...] MUST abort the handshake with an "unexpected_message" alert"; 9846-5-4: "If an implementation detects a change_cipher_spec record received before the first ClientHello message or after the peer's Finished message, it MUST be treated as an unexpected record type", which ends the connection with unexpected_message (RFC 9846, Section 5).
		await Assert.That(exception?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-5-6")]
	[Covers("5246-6-2")]
	public async Task RecordOfAnUnknownType_EndsTheConnectionAtItsFirstByte()
	{
		using TlsConfiguration serverConfiguration = TlsConfiguration.CreateServer(ServerOptions());
		using TlsEngine server = new(serverConfiguration);

		TlsException? exception = Assert.Throws<TlsException>(() => server.Handshake("G"u8, out _));

		await Assert.That(exception?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Arguments(TlsProtocols.Tls13)]
	[Arguments(TlsProtocols.Tls12)]
	[Covers("8449-4-6")]
	public async Task RecordLongerThanTheAdvertisedLimit_EndsTheConnectionWithRecordOverflow(TlsProtocols protocols)
	{
		TlsClientOptions clientOptions = ClientOptions(protocols);
		clientOptions.RecordSizeLimit = 512;
		using EnginePair pair = new(clientOptions, ServerOptions());
		(TlsEngine client, TlsEngine server, _, TlsWire toClient) = pair;
		pair.Connect();
		toClient.Add(Protect(server, ContentType.ApplicationData, new byte[1000]));

		TlsException? exception = Assert.Throws<TlsException>(() => Receive(client, toClient));

		await Assert.That(server.MaxApplicationDataSize).IsLessThanOrEqualTo(512);
		await Assert.That(exception?.Alert).IsEqualTo(TlsAlertDescription.RecordOverflow);
	}

	[Test]
	[Covers("9846-5.4-4")]
	public async Task EmptyAlertRecord_EndsTheConnectionWithUnexpectedMessage()
	{
		using EnginePair pair = new(ClientOptions(TlsProtocols.Tls13), ServerOptions());
		(TlsEngine client, TlsEngine server, _, TlsWire toClient) = pair;
		pair.Connect();
		toClient.Add(Protect(server, ContentType.Alert, []));

		TlsException? exception = Assert.Throws<TlsException>(() => Receive(client, toClient));

		await Assert.That(exception?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}
}
