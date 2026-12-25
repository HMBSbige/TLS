using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>record_size_limit (RFC 8449, Section 4) in both versions, and its precedence over max_fragment_length (Section 5).</summary>
public class Rfc8449RecordSizeLimitTests : DtlsTestBase
{
	/// <summary>One AES-128-GCM suite per version, so that the plaintext of a protected record follows from its length.</summary>
	private static readonly List<TlsCipherSuite> GcmSuites = [TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_128_GCM_SHA256];

	[Test]
	[Covers("8449-4-2")]
	[Covers("8449-4-8")]
	[Arguments(TestProtocol.Tls, null, 16385)]
	[Arguments(TestProtocol.Tls13, null, 16385)]
	[Arguments(TestProtocol.Tls12, null, 16384)]
	[Arguments(TestProtocol.Tls, 64, 64)]
	[Arguments(TestProtocol.Tls12, 16385, 16384)]
	[Arguments(TestProtocol.Dtls, null, 16385)]
	[Arguments(TestProtocol.Dtls13, null, 16385)]
	[Arguments(TestProtocol.Dtls12, null, 16384)]
	[Arguments(TestProtocol.Dtls, 64, 64)]
	[Arguments(TestProtocol.Dtls12, 16385, 16384)]
	public async Task ClientHello_AdvertisesTheLimit_EvenWithoutANeedToLimitRecords(TestProtocol protocol, int? option, int advertised)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.RecordSizeLimit = option;

		ClientHello hello = FirstClientHello(protocol, options);

		// 8449-4-8: "Endpoints SHOULD advertise the "record_size_limit" extension, even if they have no need to limit the size of records"; 8449-4-2: no value above the protocol-defined maximum, 2^14 + 1 in 1.3 and 2^14 in 1.2.
		await Assert.That(Hex(hello.FindExtension(ExtensionType.RecordSizeLimit))).IsEqualTo(advertised.ToString("X4"));
		await Assert.That(hello.FindExtension(ExtensionType.MaxFragmentLength)).IsNull();
	}

	[Test]
	[Covers("8449-4-2")]
	[Covers("8449-4-8")]
	[Arguments(TestProtocol.Tls12, 16384)]
	[Arguments(TestProtocol.Tls13, 16385)]
	[Arguments(TestProtocol.Dtls12, 16384)]
	[Arguments(TestProtocol.Dtls13, 16385)]
	public async Task Server_AnswersWithItsLimit_InTheServerHelloOrEncryptedExtensions(TestProtocol protocol, int maximum)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		bool encryptedExtensions = protocol.Versions is DtlsProtocols.Dtls13;
		List<Extension> serverHello = [];
		List<Extension> encrypted = [];
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ServerHello)
			{
				serverHello.AddRange(ServerHello.Parse(body).Extensions);
			}
			else if (type is HandshakeType.EncryptedExtensions)
			{
				encrypted.AddRange(Extension.ParseList(body.AsSpan(2)));
			}

			return body;
		};

		peers.Handshake();

		// RFC 8449, Section 4: "In TLS 1.3, the server sends the "record_size_limit" extension in the EncryptedExtensions message"; 1.2 answers in the ServerHello.
		// The server advertises the maximum of the version it negotiated.
		await Assert.That(Hex(Extension.Find(encryptedExtensions ? encrypted : serverHello, ExtensionType.RecordSizeLimit))).IsEqualTo(maximum.ToString("X4"));
		await Assert.That(Extension.Find(encryptedExtensions ? serverHello : encrypted, ExtensionType.RecordSizeLimit)).IsNull();
		await Assert.That(peers.Client.RemoteRecordSizeLimit).IsEqualTo(maximum);
		await Assert.That(peers.Server.RemoteRecordSizeLimit).IsEqualTo(encryptedExtensions ? 16385 : 16384);
	}

	[Test]
	[Covers("8449-5-1")]
	[MatrixDataSource]
	public async Task ServerIgnoresMaxFragmentLength_EvenWhenMalformed(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix] bool withLimit,
		[Matrix] bool malformed)
	{
		DtlsClientOptions client = ClientOptions(protocol);
		client.RecordSizeLimit = 2000;
		using ProtocolPeers peers = new(protocol, client, ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => WithMaxFragmentLength(extensions, withLimit, malformed ? [] : [1]), protocol.IsStream);
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// RFC 8449, Section 5 requires ignoring max_fragment_length beside record_size_limit. The server ignores it on its own too.
		await Assert.That(Extension.Find(answered, ExtensionType.MaxFragmentLength)).IsNull();
		await Assert.That(peers.Server.RemoteRecordSizeLimit).IsEqualTo(withLimit ? 2000 : null);
		await Assert.That(peers.Client.RemoteRecordSizeLimit is not null).IsEqualTo(withLimit);
		await Assert.That(peers.Server.MaxApplicationDataSize).IsGreaterThan(512);
	}

	[Test]
	[Covers("8449-5-2")]
	[Covers("8449-5-3")]
	[MatrixDataSource]
	public async Task MaxFragmentLengthInTheAnswer_IsRefused(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix] bool withLimit)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = EditAnswer(extensions => WithMaxFragmentLength(extensions, withLimit, [1]));

		// RFC 8449, Section 5: both answers together are an illegal_parameter. On its own max_fragment_length is an unsolicited extension.
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(withLimit ? TlsAlertDescription.IllegalParameter : TlsAlertDescription.UnsupportedExtension);
	}

	private static List<Extension> WithMaxFragmentLength(List<Extension> extensions, bool withLimit, byte[] data)
	{
		return [new Extension(ExtensionType.MaxFragmentLength, data), .. withLimit ? extensions : Without(extensions, ExtensionType.RecordSizeLimit)];
	}

	[Test]
	[Covers("8449-4-1")]
	[MatrixDataSource]
	public async Task ProtectedRecords_StayWithinThePeersLimit([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(64, 200)] int limit)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptionsWithCertificate(clientCertificate, protocol);
		clientOptions.CipherSuites = GcmSuites;
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.RecordSizeLimit = limit;
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };

		pump.Handshake();
		int largest = client.MaxApplicationDataSize;
		byte[] datagram = client.WriteRecord(new byte[largest]);

		// 8449-4-1: "an endpoint MUST NOT generate a protected record with plaintext that is larger than the RecordSizeLimit value it receives from its peer"; in DTLS 1.3 the limit covers the content type (RFC 8449, Section 4), so the content gets one byte less.
		// The client's Certificate, CertificateVerify and Finished are protected in DTLS 1.3 and go in fragments; its DTLS 1.2 Finished is protected too.
		await Assert.That(server.RemoteRecordSizeLimit).IsEqualTo(protocol is DtlsProtocols.Dtls13 ? 16385 : 16384);
		await Assert.That(client.RemoteRecordSizeLimit).IsEqualTo(limit);
		await Assert.That(largest).IsEqualTo(protocol is DtlsProtocols.Dtls13 ? limit - 1 : limit);
		List<int> plaintexts = ProtectedPlaintextLengths([.. pump.ClientDatagrams, datagram], protocol);
		await Assert.That(plaintexts).Count().IsGreaterThan(protocol is DtlsProtocols.Dtls13 ? 2 : 1);
		await Assert.That(plaintexts.Max()).IsEqualTo(limit);
		await Assert.That(() => client.Write(new byte[largest + 1], new byte[2048], out _)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(SessionPump.Read(server, datagram).Length).IsEqualTo(largest);
	}

	[Test]
	[Covers("8449-4-1")]
	public async Task MinimumLimitBothWays_HoldsTheAcksToo()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.RecordSizeLimit = 64;
		clientOptions.CipherSuites = GcmSuites;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.RecordSizeLimit = 64;
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };

		// The server's flight takes more records than one transmission carries, so the rest follows the client's ACKs (RFC 9147, Section 5.8.3).
		client.Handshake([], out _);
		for (int round = 0; round < 16 && !(client.IsHandshakeComplete && server.IsHandshakeComplete); ++round)
		{
			pump.Exchange();
		}

		// 8449-4-1: the ACKs are protected records too, so each lists only as many record numbers as 64 bytes hold.
		await Assert.That(client.IsHandshakeComplete && server.IsHandshakeComplete).IsTrue();
		await Assert.That(ProtectedPlaintextLengths(pump.ServerDatagrams, DtlsProtocols.Dtls13)).Count().IsGreaterThan(10);
		await Assert.That(ProtectedPlaintextLengths(pump.ServerDatagrams, DtlsProtocols.Dtls13).Max()).IsLessThanOrEqualTo(64);
		await Assert.That(ProtectedPlaintextLengths(pump.ClientDatagrams, DtlsProtocols.Dtls13).Max()).IsLessThanOrEqualTo(64);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	public async Task UnprotectedRecords_AreNotSubjectToTheLimit()
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateRsaSelfSigned();
		DtlsServerOptions serverOptions = ServerOptionsTrusting(clientCertificate, required: true);
		serverOptions.RecordSizeLimit = 64;
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(clientCertificate, DtlsProtocols.Dtls12));
		using DtlsEngine server = ServerEngine(serverOptions);
		SessionPump pump = new(client, server);

		pump.Handshake();

		// RFC 8449, Section 4: "Unprotected messages are not subject to this limit": the client's DTLS 1.2 Certificate goes in one epoch 0 record.
		await Assert.That(client.RemoteRecordSizeLimit).IsEqualTo(64);
		await Assert.That(PlaintextMessages(pump.ClientDatagrams)).Any(static message => message.Type is HandshakeType.Certificate && message.Body.Length > 64);
	}

	[Test]
	[Covers("8449-4-11")]
	public async Task SmallRecords_ShareADatagram()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.RecordSizeLimit = 128;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine();
		SessionPump pump = new(client, server);

		pump.Handshake();

		// 8449-4-11: the limit "does not affect PMTU discovery"; an endpoint "that sends small records is still able to send multiple records in a single UDP datagram".
		// The server's DTLS 1.3 flight after its ServerHello is protected, and goes in records within 128 bytes, several to a datagram of DatagramMtu; without the limit it would take one record.
		await Assert.That(server.DatagramMtu).IsEqualTo(1200);
		await Assert.That(pump.ServerDatagrams.Max(datagram => RecordCount(datagram))).IsGreaterThan(2);
		await Assert.That(pump.ServerDatagrams.Max(static datagram => datagram.Length)).IsGreaterThan(200);
	}

	[Test]
	[Covers("8449-4-7")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task RecordBeyondTheOwnLimit_IsDiscardedWithoutAnAlert(DtlsProtocols protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.RecordSizeLimit = 64;
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine(serverOptions);
		new SessionPump(client, server).Handshake();
		int largest = protocol is DtlsProtocols.Dtls13 ? 63 : 64;
		byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];

		// The client protects records past the server's limit as a faulty peer would.
		TlsEngineStatus status = server.Read(client.Core.ProtectRecord(ContentType.ApplicationData, new byte[largest + 1]), buffer, out _, out int written);

		// 8449-4-7: "a DTLS endpoint that receives a record larger than its advertised limit MAY either generate a fatal "record_overflow" alert or discard the record".
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(written).IsEqualTo(0);
		await Assert.That(server.Core.IsFaulted).IsFalse();
		await Assert.That(server.HasPendingOutput).IsFalse();
		await Assert.That(SessionPump.Read(server, client.Core.ProtectRecord(ContentType.ApplicationData, new byte[largest])).Length).IsEqualTo(largest);
	}

	[Test]
	[Covers("8449-4-6")]
	[Covers("8449-4-7")]
	[MatrixDataSource]
	public async Task RecordsOpenedBeforeTheEncryptedExtensions_AreHeldToTheLimitThatTheyAnswer(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(16385, 100)] int serverRecordLimit)
	{
		using ProtocolEndpoints endpoints = new(protocol, LongApplicationProtocolClientOptions(protocol), LongApplicationProtocolServerOptions());
		LeaveATicket(endpoints);
		using ProtocolPeers peers = endpoints.CreatePeers();
		// The server takes the client's limit of 64 bytes, but resumes in records of its own size: one record for its EncryptedExtensions and Finished, or records of 100 bytes, over which the EncryptedExtensions spans.
		// No record that comes after the one that ends the EncryptedExtensions is longer than the limit, which the client holds them to as they come.
		peers.Server.Core.OutgoingMessageFilter = IgnoringTheClientsLimit(peers.Server, serverRecordLimit, answer: true);

		TlsAlertDescription? refusal = Refusal(peers, peers.Client);

		// RFC 8449, Section 4 applies the negotiated limit to records protected with keys from that handshake, including records opened before EncryptedExtensions confirmed the limit.
		// 8449-4-6: a TLS endpoint answers record_overflow; 8449-4-7 lets a DTLS one discard such a record or answer so, and one that it authenticated and processed can no longer be discarded.
		List<int> lengths = ServerProtectedPlaintextLengths(peers);
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.RecordOverflow);
		await Assert.That(lengths[0]).IsGreaterThan(64);
		await Assert.That(lengths.Count > 1).IsEqualTo(serverRecordLimit is 100);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RecordsOfAServerThatDoesNotAnswerTheLimit_AreHeldToNone(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, LongApplicationProtocolClientOptions(protocol), LongApplicationProtocolServerOptions());
		LeaveATicket(endpoints);
		using ProtocolPeers peers = endpoints.CreatePeers();
		peers.Server.Core.OutgoingMessageFilter = IgnoringTheClientsLimit(peers.Server, 16385, answer: false);

		peers.Handshake();

		// RFC 8449, Section 4: "If this extension is not negotiated, endpoints can send records of any size permitted by the protocol": a server that does not answer the limit holds its records to none, those that came before its EncryptedExtensions included, nor do those after it.
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Client.RemoteRecordSizeLimit).IsNull();
		await Assert.That(ServerProtectedPlaintextLengths(peers)[0]).IsGreaterThan(64);
		await Assert.That(peers.Read(peers.Client, peers.Server.WriteRecord(new byte[500])).Length).IsEqualTo(500);
	}

	[Test]
	[Covers("8449-4-1")]
	public async Task DtlsInnerPlaintextWithAConnectionId_CountsTheContentType()
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.RecordSizeLimit = 100;
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { ConnectionId = new byte[] { 1, 2, 3, 4 } });

		new SessionPump(client, server).Handshake();

		// RFC 8449, Section 4: in DTLS 1.2 the limit covers "all input to compression and encryption", which with a connection ID is the DTLSInnerPlaintext with its content type (RFC 9146, Section 5).
		await Assert.That(client.PeerConnectionId.Length).IsEqualTo(4);
		await Assert.That(client.MaxApplicationDataSize).IsEqualTo(99);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("8449-4-10")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LimitBelow64FromTheClient_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Replace(extensions, new Extension(ExtensionType.RecordSizeLimit, [0, 63])), protocol.IsStream);

		// 8449-4-10: "An endpoint MUST treat receipt of a smaller value as a fatal error and generate an "illegal_parameter" alert."
		await Assert.That(Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8449-4-4")]
	[Covers("8449-4-10")]
	[Arguments(TestProtocol.Tls12, 63)]
	[Arguments(TestProtocol.Tls13, 63)]
	[Arguments(TestProtocol.Tls12, 16385)]
	[Arguments(TestProtocol.Tls13, 16386)]
	[Arguments(TestProtocol.Dtls12, 63)]
	[Arguments(TestProtocol.Dtls13, 63)]
	[Arguments(TestProtocol.Dtls12, 16385)]
	[Arguments(TestProtocol.Dtls13, 16386)]
	public async Task ServerLimitBelow64OrAboveTheMaximum_IsRefusedWithIllegalParameter(TestProtocol protocol, int limit)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = EditAnswer(extensions => Replace(extensions, new Extension(ExtensionType.RecordSizeLimit, RecordSizeExtensions.WriteRecordSizeLimit(limit))));

		// 8449-4-10 for a value below 64; 8449-4-4: "A client MAY abort the handshake with an "illegal_parameter" alert if the record_size_limit extension includes a value greater than the maximum record size permitted by the negotiated protocol version".
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8449-4-3")]
	[Covers("8449-4-5")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientLimitAboveTheMaximum_IsAcceptedByTheServer(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		// A datagram as large as UDP takes, so that only the protocol limit bounds the server's records in DTLS; TLS has no datagrams.
		using ProtocolPeers peers = endpoints.CreatePeers(null, protocol.IsStream ? null : new DtlsEngineOptions { DatagramMtu = EngineCore.MaxDatagramMtu });
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Replace(extensions, new Extension(ExtensionType.RecordSizeLimit, [0xff, 0xff])), protocol.IsStream);

		peers.Handshake();

		// 8449-4-3: "A server MUST NOT enforce this restriction; a client might advertise a higher limit that is enabled by an extension or version the server does not understand."
		// 8449-4-5: "an endpoint MUST NOT send records larger than the protocol-defined limit".
		await Assert.That(peers.Server.RemoteRecordSizeLimit).IsEqualTo(0xffff);
		await Assert.That(peers.Server.MaxApplicationDataSize).IsEqualTo(DtlsEngine.MaxPlaintextRecordSize);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task LimitNotNegotiated_BoundsNoRecords(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.RecordSizeLimit = 64;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.RecordSizeLimit = 64;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		// The server never sees the client's limit, so it answers with none.
		client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Without(extensions, ExtensionType.RecordSizeLimit));

		new SessionPump(client, server).Handshake();
		byte[] message = new byte[500];

		// RFC 8449, Section 4: "If this extension is not negotiated, endpoints can send records of any size permitted by the protocol or other negotiated extensions": the server sends 500 bytes, which the client takes although it advertised 64, and the client is held to nothing either.
		await Assert.That(client.RemoteRecordSizeLimit).IsNull();
		await Assert.That(server.RemoteRecordSizeLimit).IsNull();
		await Assert.That(server.MaxApplicationDataSize).IsGreaterThan(500);
		await Assert.That(client.MaxApplicationDataSize).IsGreaterThan(500);
		await Assert.That(SessionPump.Read(client, server.WriteRecord(message)).Length).IsEqualTo(500);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task Resumption_NegotiatesTheLimitAgain(DtlsProtocols protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.RecordSizeLimit = 300;
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using (DtlsEngine firstClient = new(clientContext))
		using (DtlsEngine firstServer = new(serverContext))
		{
			new SessionPump(firstClient, firstServer).Handshake();
		}

		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		List<Extension> answered = CaptureServerExtensions(server);
		new SessionPump(client, server).Handshake();

		// RFC 8449, Section 4: "During renegotiation or resumption, the record size limit is renegotiated."
		await Assert.That(client.IsResumed).IsTrue();
		await Assert.That(Hex(Extension.Find(answered, ExtensionType.RecordSizeLimit))).IsEqualTo("012C");
		await Assert.That(client.RemoteRecordSizeLimit).IsEqualTo(300);
		await Assert.That(client.MaxApplicationDataSize).IsEqualTo(protocol is DtlsProtocols.Dtls13 ? 299 : 300);
	}

	[Test]
	[Covers("8449-4-1")]
	public async Task LimitAfterAKeyUpdate_StillHolds()
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.RecordSizeLimit = 100;
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(serverOptions, new DtlsEngineOptions { TimeProvider = time });
		SessionPump pump = new(client, server) { Time = time };
		pump.Handshake();

		client.Core.UpdateKeys();
		pump.Exchange();

		// RFC 8449, Section 4: "Records are subject to the limits that were set in the handshake that produces the keys": the epochs after a KeyUpdate come from the same handshake.
		await Assert.That(client.MaxApplicationDataSize).IsEqualTo(99);
		await Assert.That(SessionPump.Read(server, client.WriteRecord(new byte[99])).Length).IsEqualTo(99);
	}

	[Test]
	[Covers("8449-4-2")]
	[Covers("8449-4-9")]
	[MatrixDataSource]
	public async Task Option_OutsideTheRange_IsRefused([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix(63, 16386)] int limit)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.RecordSizeLimit = limit;
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.RecordSizeLimit = limit;

		// 8449-4-9: "Endpoints MUST NOT send a "record_size_limit" extension with a value smaller than 64"; 8449-4-2: nor one above the maximum.
		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, clientOptions)).Throws<ArgumentOutOfRangeException>();
		await Assert.That(() => ProtocolPeers.CreateServerConfiguration(protocol, serverOptions)).Throws<ArgumentOutOfRangeException>();
	}

	/// <summary>An application protocol of 200 bytes, which brings the EncryptedExtensions that answers it past a record of 64 bytes, or of 100.</summary>
	private static readonly SslApplicationProtocol LongApplicationProtocol = new(new string('p', 200));

	/// <summary>Options of a client that advertises a record_size_limit of 64 bytes and offers <see cref="LongApplicationProtocol" />.</summary>
	private DtlsClientOptions LongApplicationProtocolClientOptions(TestProtocol protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.RecordSizeLimit = 64;
		options.ApplicationProtocols = [LongApplicationProtocol];
		return options;
	}

	private DtlsServerOptions LongApplicationProtocolServerOptions()
	{
		DtlsServerOptions options = ServerOptions();
		options.ApplicationProtocols = [LongApplicationProtocol];
		return options;
	}

	/// <summary>
	/// A message filter of a server that, as a faulty one would, protects its flight in records of up to <paramref name="limit" /> bytes whatever limit the client advertised, and answers that limit in its EncryptedExtensions or not.
	/// </summary>
	/// <remarks>
	/// A server that answers the limit holds what it sends after the handshake, such as its tickets, to the limit again, so that only the records of its handshake flight are past it.
	/// </remarks>
	private static Func<HandshakeType, byte[], byte[]> IgnoringTheClientsLimit(TlsEngineBase server, int limit, bool answer)
	{
		RecordSizeLimit? clientLimit = null;
		return (type, body) =>
		{
			WriteEpochs epochs = WriteEpochsOf(server.Core);
			if (type is HandshakeType.EncryptedExtensions)
			{
				// The flight goes out once all its messages are in it, under the limit of that moment.
				clientLimit = epochs.Limit;
				epochs.Limit = new RecordSizeLimit(limit);
				return answer ? body : EncodeExtensions(Without(Extension.ParseList(body.AsSpan(2)), ExtensionType.RecordSizeLimit));
			}

			if (answer && type is HandshakeType.NewSessionTicket && clientLimit is { } kept)
			{
				epochs.Limit = kept;
			}

			return body;
		};
	}

	/// <summary>
	/// Runs a first handshake of <paramref name="endpoints" />, whose server takes no limit and answers none, so that the client keeps a ticket to resume with: a DTLS server flight held to 64 bytes takes more records than one transmission carries, the rest of which go out at an ACK timer that the pump does not run.
	/// </summary>
	private static void LeaveATicket(ProtocolEndpoints endpoints)
	{
		using ProtocolPeers first = endpoints.CreatePeers();
		first.Server.Core.OutgoingMessageFilter = IgnoringTheClientsLimit(first.Server, 16385, answer: false);
		first.Handshake();
	}

	/// <summary>The plaintext lengths of the protected records that the server of 1.3 sent, TLSInnerPlaintext or DTLSInnerPlaintext under a tag of 16 bytes.</summary>
	private static List<int> ServerProtectedPlaintextLengths(ProtocolPeers peers)
	{
		return peers.Protocol.IsStream
			? [.. TlsRecords(peers.ServerSent).Where(static record => record.Type is ContentType.ApplicationData).Select(static record => record.Payload.Length - 16)]
			: ProtectedPlaintextLengths(peers.ServerSent, DtlsProtocols.Dtls13);
	}

	/// <summary>The number of records in a datagram without connection IDs.</summary>
	internal static int RecordCount(ReadOnlySpan<byte> datagram)
	{
		int count = 0;
		while (RecordFramer.TryRead(datagram, 0, out RawRecord record))
		{
			++count;
			datagram = datagram.Slice(record.Length);
		}

		return count;
	}

	/// <summary>The plaintext lengths of the protected records in datagrams under <see cref="GcmSuites" />: DTLSInnerPlaintext in DTLS 1.3.</summary>
	private static List<int> ProtectedPlaintextLengths(IEnumerable<byte[]> datagrams, DtlsProtocols protocol)
	{
		List<int> lengths = [];
		foreach (byte[] datagram in datagrams)
		{
			for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
			{
				if (record.IsUnified)
				{
					lengths.Add(record.Payload.Length - 16);
				}
				else if (record.Epoch is not 0 && protocol is DtlsProtocols.Dtls12)
				{
					// The explicit nonce and the tag of AES-GCM.
					lengths.Add(record.Payload.Length - 24);
				}
			}
		}

		return lengths;
	}
}
