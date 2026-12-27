using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using TUnit.Assertions.Enums;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>The authentication messages and post-handshake client authentication (RFC 9846, Sections 4.4, 4.5 and 4.7.2), over TLS and DTLS.</summary>
public class Rfc9846AuthenticationTests : DtlsTestBase
{
	private readonly X509Certificate2 _clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();

	[After(Test)]
	public void DisposeClientCertificate()
	{
		_clientCertificate.Dispose();
	}

	[Test]
	[Covers("9846-4.4.2-3")]
	[CoversIndirectly("9846-4.4.2-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateRequestContexts_AreEmptyInTheHandshakeAndFreshAfterIt(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: true));
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);
		peers.Handshake();

		peers.Server.RequestClientCertificate();
		peers.DeliverPending();
		peers.Server.RequestClientCertificate();
		peers.DeliverPending();
		List<byte[]> contexts = [.. sent.Where(static message => message.Type is HandshakeType.CertificateRequest).Select(static message => new BufferReader(message.Body).ReadVector8().ToArray())];

		// 9846-4.4.2-3: "The certificate_request_context MUST be unique within the scope of this connection", and is empty in the main handshake (9846-4.4.2-4).
		// 9846-4.4.2-5 recommends unpredictable post-handshake contexts.
		// The server draws eight random bytes per context, and the test checks a minimum length of eight and distinct values.
		await Assert.That(contexts).Count().IsEqualTo(3);
		await Assert.That(contexts[0]).IsEmpty();
		await Assert.That(contexts[1].Length).IsGreaterThanOrEqualTo(8);
		await Assert.That(contexts[2].Length).IsGreaterThanOrEqualTo(8);
		await Assert.That(contexts[1]).IsNotEquivalentTo(contexts[2], EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9846-4.4.2-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HandshakeCertificateRequestWithAContext_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: true));
		// A one-byte certificate_request_context violates the empty-context rule for the main handshake.
		peers.Server.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.CertificateRequest ? [1, 0x55, .. body.AsSpan(1)] : body;

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Client);

		// 9846-4.4.2-4: "This field SHALL be zero length unless used for the post-handshake authentication exchanges described in Section 4.7.2."
		// The client holds the server to it, as it does for the server's Certificate, rather than echo the context.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8701-4.2-1")]
	[Covers("8701-4.2-3")]
	[Covers("9846-4.4.2-7")]
	[Covers("9846-9.3-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateRequestWithAnUnknownExtension_IsAnswered(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: true));
		peers.Server.Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.CertificateRequest ? WithCertificateRequestExtension(body, new Extension(0x1234, [1, 2, 3])) : body;

		peers.Handshake();

		// 9846-4.4.2-7: "Clients MUST ignore unrecognized extensions."
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9846-4.4.2-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PostHandshakeCertificateRequestWithAnUnknownExtension_IsAnswered(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: false));
		peers.Handshake();
		List<(HandshakeType Type, byte[] Body)> answer = RecordMessages(peers.Client);

		// A request of context 2a with signature_algorithms of ecdsa_secp256r1_sha256 and an extension of unknown type 0x1234.
		// The test writes it rather than rewrite one of RequestClientCertificate, whose transcript the server keeps as it encoded it, so it delivers it to the client alone.
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.CertificateRequest, [1, 0x2a, 0, 15, 0, 13, 0, 4, 0, 2, 4, 3, 0x12, 0x34, 0, 3, 1, 2, 3]);
		peers.DeliverTo(peers.Client, peers.Drain(peers.Server));

		// 9846-4.4.2-7: "Clients MUST ignore unrecognized extensions.", in the request of Section 4.7.2 as in that of the handshake: the client answers with its certificate under the request's context.
		await Assert.That(peers.Client.Core.IsFaulted).IsFalse();
		await Assert.That(answer.Select(static message => message.Type)).IsSequenceEqualTo([HandshakeType.Certificate, HandshakeType.CertificateVerify, HandshakeType.Finished]);
		await Assert.That(answer[0].Body.AsMemory(0, 2)).IsSequenceEqualTo([(byte)1, (byte)0x2a]);
		await Assert.That(answer[0].Body.Length).IsGreaterThan(_clientCertificate.RawDataMemory.Length);
	}

	[Test]
	[Covers("9846-4.4.2-9")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResumedSession_MayRequestAClientCertificate(TestProtocol protocol)
	{
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptionsTrusting(_clientCertificate, required: false));
		using (ProtocolPeers first = new(protocol, clientConfiguration, serverConfiguration))
		{
			first.Handshake();
		}

		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration);
		peers.Handshake();
		peers.Server.RequestClientCertificate();
		peers.DeliverPending();

		// 9846-4.4.2-9: servers resuming with a PSK do not send a CertificateRequest in the main handshake, "though they MAY send it in post-handshake authentication (see Section 4.7.2) provided that the client has sent the "post_handshake_auth" extension".
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9846-4.4.2-10")]
	[MatrixDataSource]
	public async Task ServerAskingForClientCertificates_AuthenticatesAnExternalPskClientByThePskAlone([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix] bool required)
	{
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(Cert)];
		serverOptions.ClientCertificateRequested = true;
		serverOptions.ClientCertificateRequired = required;
		serverOptions.CertificateValidator = Trusting(_clientCertificate);
		DtlsClientOptions pskClientOptions = new()
		{
			PskIdentity = "device-1"u8.ToArray(),
			PskKey = PskKey,
			ClientCertificateContexts = [TestCredentials.Context(_clientCertificate)]
		};
		using TlsConfigurationBase pskClientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, pskClientOptions);
		using TlsConfigurationBase certificateClientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol.WithVersions(DtlsProtocols.Dtls13)));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		using ProtocolPeers psk = new(protocol, pskClientConfiguration, serverConfiguration);
		using ProtocolPeers certificate = new(protocol, certificateClientConfiguration, serverConfiguration);
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(psk.Server);

		psk.Handshake();
		// The same server in a certificate handshake, with a client that has no certificate to send.
		TlsAlertDescription? refusal = ConformanceHandshake.Refusal(certificate, certificate.Server);

		// 9846-4.4.2-10: "servers which are authenticating with an external PSK MUST NOT send the CertificateRequest message in the main handshake", not even when they require client certificates, which they then do in certificate handshakes alone (RFC 9846, Section 4.5.1.3).
		await Assert.That(psk.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls13));
		await Assert.That(sent).DoesNotContain(static message => message.Type is HandshakeType.CertificateRequest or HandshakeType.Certificate);
		await Assert.That(psk.Client.GetRemoteCertificate()).IsNull();
		await Assert.That(psk.Server.GetRemoteCertificate()).IsNull();
		await AssertRoundTripAsync(psk);
		await Assert.That(refusal).IsEqualTo(required ? TlsAlertDescription.CertificateRequired : null);
	}

	[Test]
	[RunsTls]
	[Covers("9846-4-2")]
	[Covers("9846-F.1-1")]
	public async Task CertificateRequestInAHandshakeOfTlsThatAnExternalPskAuthenticates_IsRefusedWithUnexpectedMessage()
	{
		using TlsPskOnlyConnection connection = new();
		ProtocolPeers peers = connection.Peers;
		byte[] hellos = ClearRecords(peers.DeliverTo(peers.Server, peers.Start()));
		// The EncryptedExtensions that the server sent, with a CertificateRequest after it, in the first record under the server's handshake keys.
		byte[] messages = [.. TlsHandshakeMessage(HandshakeType.EncryptedExtensions, Single(connection.ServerMessages, HandshakeType.EncryptedExtensions)), .. TlsHandshakeMessage(HandshakeType.CertificateRequest, EmptyContextCertificateRequest())];

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [hellos, connection.ServerHandshakeKeys.Seal(ContentType.Handshake, messages, 0)]));

		// 9846-F.1-1: "implementations MUST NOT combine external PSKs with certificate-based authentication of either the client or server": once the ServerHello takes the PSK, the client waits for the server's Finished alone, and refuses a CertificateRequest, which Section 4.4.2 forbids the server to send then, as a message out of order (9846-4-2).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-4-2")]
	[Covers("9846-F.1-1")]
	public async Task CertificateRequestInAHandshakeOfDtlsThatAnExternalPskAuthenticates_IsRefusedWithUnexpectedMessage()
	{
		using PskOnlyConnection connection = new();
		DtlsEngine client = connection.Client;
		client.Handshake([], out _);
		// The pump resolves NeedsPreSharedKey with the server's PskKeyResolver.
		List<byte[]> flight = new SessionPump(client, connection.Server).DeliverTo(connection.Server, SessionPump.Drain(client));
		if (!RecordFramer.TryRead(flight[0], 0, out RawRecord serverHello))
		{
			throw new InvalidOperationException("The flight does not start with a record.");
		}

		client.Handshake(flight[0].AsSpan(0, serverHello.Length), out _);
		// The EncryptedExtensions that the server sent, at the message_seq after the ServerHello's, with a CertificateRequest after it, in the first record under the server's handshake keys.
		byte[] messages = [.. DtlsHandshakeMessage(HandshakeType.EncryptedExtensions, 1, Single(connection.ServerMessages, HandshakeType.EncryptedExtensions)), .. DtlsHandshakeMessage(HandshakeType.CertificateRequest, 2, EmptyContextCertificateRequest())];

		TlsAlertDescription? alert = Refusal(() => client.Handshake(connection.ServerHandshakeKeys.Seal(ContentType.Handshake, messages, 0), out _));

		// 9846-F.1-1, as over TLS.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-4-2")]
	[Covers("9846-4.5.2-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientCertificateWithoutCertificateVerify_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptionsTrusting(_clientCertificate, required: true));
		// The client sends an empty Certificate, which the test replaces, so that the client never signs.
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? CertificateMessage.Encode13([], [_clientCertificate.RawData]) : body;

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		// 9846-4.5.2-3: the CertificateVerify comes "immediately after the Certificate message and immediately prior to the Finished message".
		// A server that took the Finished in its place would complete a handshake that requires a certificate with a client that proved to hold the key of none.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("5246-7.4-1")]
	[Covers("9846-4-2")]
	[Covers("9846-4.5.2-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CertificateVerifyAfterAnEmptyCertificate_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptionsTrusting(_clientCertificate, required: false);
		serverOptions.ClientCertificateRequested = true;
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), serverOptions);
		byte[] empty = protocol.Versions is DtlsProtocols.Dtls12 ? CertificateMessage.Encode12([]) : CertificateMessage.Encode13([], []);
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.Certificate ? empty : body;

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		// The server has no key to verify the signature with, which is the client's fault and no internal_error.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[RunsTls]
	[Covers("9846-4-2")]
	public async Task ClientFinishedInPlaceOfTheRequestedCertificate_IsRefusedWithUnexpectedMessage()
	{
		using ProtocolPeers peers = Aes128Peers(ServerOptionsTrusting(_clientCertificate, required: true));
		peers.DeliverTo(peers.Server, peers.Start());
		TlsTrafficKeys keys = new(HandshakeContextOf(peers.Server).ClientHandshakeSecret ?? throw new InvalidOperationException("The server has no handshake secret."));

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Server, [keys.Seal(ContentType.Handshake, TlsHandshakeMessage(HandshakeType.Finished, new byte[32]), 0)]));

		// A client without a certificate says so with an empty Certificate, which a server that requires one refuses with certificate_required (RFC 9846, Section 4.5.1.3).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[RunsTls]
	[Covers("9846-4-2")]
	[Covers("9846-4.5.2-3")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task ServerFinishedWithoutCertificateVerify_IsRefusedWithUnexpectedMessage(bool withCertificate)
	{
		using ProtocolPeers peers = Aes128Peers(ServerOptions());
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);
		byte[] hellos = ClearRecords(peers.DeliverTo(peers.Server, peers.Start()));
		TlsTrafficKeys keys = new(HandshakeContextOf(peers.Server).ServerHandshakeSecret ?? throw new InvalidOperationException("The server has no handshake secret."));
		HandshakeType[] flight = withCertificate ? [HandshakeType.EncryptedExtensions, HandshakeType.Certificate, HandshakeType.Finished] : [HandshakeType.EncryptedExtensions, HandshakeType.Finished];
		byte[] messages = [.. flight.SelectMany(type => TlsHandshakeMessage(type, Single(sent, type)))];

		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [hellos, keys.Seal(ContentType.Handshake, messages, 0)]));

		// Whoever answers the ClientHello can make a Finished, so the client does not get as far as one before the CertificateVerify proves who that is.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-4.5.1-12")]
	[MatrixDataSource]
	public async Task ChainWithExtraneousCertificatesInAnyOrder_IsAccepted([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool fromServer)
	{
		using X509Certificate2 unrelated = TestCertificateFactory.CreateEcdsaSelfSigned();
		(X509Certificate2 root, X509Certificate2 upper, X509Certificate2 lower, X509Certificate2 leaf) = IssueChainOfTwoIntermediates();
		using (root)
		using (upper)
		using (lower)
		using (leaf)
		{
			// Leaf first as required, then a certificate that certifies nothing here, the root, and the intermediates from the root down, the reverse of the order each certifies the one before.
			byte[] certificate = CertificateMessage.Encode13([], [leaf.RawData, unrelated.RawData, root.RawData, upper.RawData, lower.RawData]);
			DtlsClientOptions clientOptions = fromServer
				? new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(root), EnabledProtocols = protocol.Versions }
				: ClientOptionsWithCertificate(leaf, protocol);
			DtlsServerOptions serverOptions = fromServer ? ServerOptions() : ServerOptionsTrusting(root, required: true);
			if (fromServer)
			{
				serverOptions.ServerCertificateContexts = [TestCredentials.Context(leaf)];
			}

			using ProtocolPeers peers = new(protocol, clientOptions, serverOptions) { ClientCertificate = fromServer ? null : TestCredentials.Context(leaf) };
			TlsEngineBase sender = fromServer ? peers.Server : peers.Client;
			TlsEngineBase receiver = fromServer ? peers.Client : peers.Server;
			// The sender's context holds the leaf alone, so that only the Certificate message can bring the intermediates.
			sender.Core.OutgoingMessageFilter = (message, body) => message is HandshakeType.Certificate ? certificate : body;

			peers.Handshake();

			// 9846-4.5.1-12: "all implementations SHOULD be prepared to handle potentially extraneous certificates and arbitrary orderings from any TLS version", the server for a client's chain as well as the client for the server's.
			await Assert.That(receiver.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
		}
	}

	[Test]
	[Covers("9846-4.5.1-10")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerChain_IsSentLeafFirstWithEachCertificateCertifyingThePrevious(TestProtocol protocol)
	{
		(X509Certificate2 root, X509Certificate2 intermediate, X509Certificate2 leaf) = IssueChain();
		using (root)
		using (intermediate)
		using (leaf)
		{
			// The context sends the chain as given, and refuses one in which a certificate does not follow the one it certifies.
			DtlsServerOptions serverOptions = ServerOptions();
			await Assert.That(() => TestCredentials.Context(leaf, [root, intermediate])).Throws<ArgumentException>();
			serverOptions.ServerCertificateContexts = [TestCredentials.Context(leaf, [intermediate, root])];
			using ProtocolPeers peers = new(protocol, new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(root), EnabledProtocols = protocol.Versions }, serverOptions);
			List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);

			peers.Handshake();
			List<X509Certificate2> chain = [.. CertificateMessage.Parse13(Single(sent, HandshakeType.Certificate), []).Chain.Select(static der => X509CertificateLoader.LoadCertificate(der))];

			// 9846-4.5.1-10: "Each following certificate SHOULD directly certify the one immediately preceding it", after the sender's own certificate, which comes first (Section 4.5.1).
			await Assert.That(chain).Count().IsGreaterThanOrEqualTo(2);
			await Assert.That(chain[0].Thumbprint).IsEqualTo(leaf.Thumbprint);
			for (int i = 1; i < chain.Count; ++i)
			{
				await Assert.That(chain[i].SubjectName.Name).IsEqualTo(chain[i - 1].IssuerName.Name);
			}

			chain.ForEach(static certificate => certificate.Dispose());
		}
	}

	[Test]
	[Covers("9846-4.3.3-17")]
	[Covers("9846-4.5.1.2-10")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task TrustAnchorSignedWithSha1_IsAccepted(TestProtocol protocol)
	{
		// A root that signs itself with ECDSA and SHA-1, and the server's certificate that it signs with SHA-256.
		using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		TestCertificateFactory.SignatureGenerator sha1 = new(rootKey, TestCertificateFactory.AlgorithmIdentifier("1.2.840.10045.4.1", nullParameters: false), data => rootKey.SignData(data, HashAlgorithmName.SHA1, DSASignatureFormat.Rfc3279DerSequence));
		X500DistinguishedName rootName = new($"CN=Test SHA-1 Root {Guid.NewGuid():N}");
		using X509Certificate2 root = TestCertificateFactory.Create(rootName.Name, new PublicKey(rootKey), rootName, sha1);
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(leafKey), root.SubjectName, X509SignatureGenerator.CreateForECDsa(rootKey));
		using X509Certificate2 leaf = TestCertificateFactory.WithPrivateKey(issued, leafKey);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(leaf)];
		using ProtocolPeers peers = new(protocol, new DtlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(root), EnabledProtocols = protocol.Versions }, serverOptions);

		peers.Handshake();

		// 9846-4.5.1.2-10: "Certificates that are self-signed or certificates that are expected to be trust anchors are not validated as part of the chain and therefore MAY be signed with any algorithm", SHA-1 included, which a certificate of the chain may not be signed with.
		await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(leaf.Thumbprint);
	}

	[Test]
	[Covers("9846-4.5.3-1")]
	[Covers("9846-4.5.3-2")]
	[MatrixDataSource]
	public async Task FinishedThatDoesNotVerify_IsRefusedWithDecryptError([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix] bool fromServer)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		(fromServer ? peers.Server : peers.Client).Core.OutgoingMessageFilter = static (message, body) => message is HandshakeType.Finished ? [(byte)(body[0] ^ 1), .. body.AsSpan(1)] : body;

		TlsAlertDescription? alert = Refusal(() => peers.Handshake());

		// 9846-4.5.3-1: "Recipients of Finished messages MUST verify that the contents are correct", so a Finished with one bit flipped does not pass.
		// 9846-4.5.3-2: "if incorrect MUST terminate the connection with a "decrypt_error" alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Covers("9846-4.5.3-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RecordsAfterTheFinished_AreUnderTheApplicationTrafficKeys(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Server);
		peers.Handshake();
		peers.DeliverPending();
		// The server's NewSessionTicket followed its Finished; then application data both ways.
		byte[] ticket = peers.ServerSent[^1];
		byte[] ping = peers.Client.WriteRecord("ping"u8);
		byte[] pong = peers.Server.WriteRecord("pong"u8);

		// 9846-4.5.3-4: "Any records following a Finished message MUST be encrypted under the appropriate application traffic key"; those keys are epoch 3 (RFC 9147, Section 6.1).
		await Assert.That(sent.Select(static message => message.Type).SkipWhile(static type => type is not HandshakeType.Finished).Skip(1)).Contains(HandshakeType.NewSessionTicket);
		if (!protocol.IsStream)
		{
			// The unified header of DTLS 1.3 carries the low bits of the epoch (RFC 9147, Section 4).
			await Assert.That(EpochBits(ticket)).IsEqualTo(3UL);
			await Assert.That(EpochBits(ping)).IsEqualTo(3UL);
			await Assert.That(EpochBits(pong)).IsEqualTo(3UL);
			return;
		}

		// A TLS record carries no epoch: the records go as application_data (RFC 9846, Section 5.2), and the peer opens each with its read keys of epoch 3, which records under the handshake keys would fail.
		List<TlsRecord> ticketRecords = ConformanceHandshake.TlsRecords([ticket]);
		await Assert.That(ticketRecords).IsNotEmpty();
		await Assert.That(ticketRecords).All(static record => record.Type is ContentType.ApplicationData);
		await Assert.That(StreamReadKeys(peers.Client).Epoch).IsEqualTo(3UL);
		await Assert.That(ConformanceHandshake.TlsRecords([ping, pong])).All(static record => record.Type is ContentType.ApplicationData);
		await Assert.That(peers.Read(peers.Server, ping)).IsSequenceEqualTo("ping"u8.ToArray());
		await Assert.That(StreamReadKeys(peers.Server).Epoch).IsEqualTo(3UL);
		await Assert.That(peers.Read(peers.Client, pong)).IsSequenceEqualTo("pong"u8.ToArray());
		await Assert.That(StreamReadKeys(peers.Client).Epoch).IsEqualTo(3UL);
	}

	[Test]
	[Covers("9846-4.7.2-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task DeclinedPostHandshakeRequest_IsAnsweredWithAnEmptyCertificateAndFinished(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: false));
		peers.Handshake();
		List<(HandshakeType Type, byte[] Body)> answer = RecordMessages(peers.Client);

		// A request that lists only rsa_pss_rsae_sha256, which the client's ECDSA key cannot make.
		// It goes outside RequestClientCertificate, so the server takes the answer for an unexpected message; only the answer counts here.
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.CertificateRequest, new CertificateRequestMessage { Context = [1, 2, 3, 4, 5, 6, 7, 8], SignatureSchemes = [TlsSignatureScheme.RsaPssRsaeSha256] }.Encode13());
		peers.DeliverTo(peers.Client, peers.Drain(peers.Server));

		// 9846-4.7.2-4: a client that declines "MUST send a Certificate message containing no certificates followed by Finished."
		await Assert.That(answer.Select(static message => message.Type)).IsSequenceEqualTo([HandshakeType.Certificate, HandshakeType.Finished]);
		(byte[] context, List<byte[]> chain, _) = CertificateMessage.Parse13(answer[0].Body, []);
		await Assert.That(context).IsSequenceEqualTo((byte[])[1, 2, 3, 4, 5, 6, 7, 8]);
		await Assert.That(chain).IsEmpty();
	}

	[Test]
	[Covers("9846-4.7.2-5")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PostHandshakeAnswer_IsConsecutiveBesideAKeyUpdate(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: false));
		peers.Handshake();
		List<(HandshakeType Type, byte[] Body)> sent = RecordMessages(peers.Client);

		// The client answers the request and the KeyUpdate it asks for at the same time.
		peers.Server.RequestClientCertificate();
		peers.Server.Core.UpdateKeys(requestPeerUpdate: true);
		peers.DeliverPending();
		string types = string.Join(",", sent.Select(static message => message.Type));

		// 9846-4.7.2-5: "All of the client's messages for a given response MUST appear consecutively on the wire with no intervening messages of other type or from other responses."
		await Assert.That(types).Contains("Certificate,CertificateVerify,Finished");
		await Assert.That(types).Contains("KeyUpdate");
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
	}

	[Test]
	[Covers("9846-4.7.2-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task PostHandshakeCertificateRequestWithoutPostHandshakeAuth_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		// A client without a certificate does not send post_handshake_auth.
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Handshake();

		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.CertificateRequest, new CertificateRequestMessage { Context = [1, 2, 3, 4, 5, 6, 7, 8], SignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256] }.Encode13());
		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server)));

		// 9846-4.7.2-6: "A client that receives a post-handshake CertificateRequest message without having sent the "post_handshake_auth" extension MUST send an "unexpected_message" fatal alert."
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-4.7.2-7")]
	public async Task PostHandshakeAnswer_IsTakenAfterOtherMessages()
	{
		using DtlsEngine client = ClientEngine(ClientOptionsWithCertificate(_clientCertificate, DtlsProtocols.Dtls13));
		using DtlsEngine server = ServerEngine(ServerOptionsTrusting(_clientCertificate, required: false));
		SessionPump pump = new(client, server);
		pump.Handshake();

		server.RequestClientCertificate();
		SessionPump.Receive(client, SessionPump.Drain(server));
		List<byte[]> answer = SessionPump.Drain(client);
		// Application data both ways, and the server's KeyUpdate with the client's ACK, come before the answer.
		await AssertRoundTripAsync(client, server);
		server.Core.UpdateKeys();
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
		await AssertRoundTripAsync(client, server);
		SessionPump.Receive(server, answer);
		pump.Exchange();

		// 9846-4.7.2-7: "servers MUST be prepared for some delay, including receiving an arbitrary number of other messages between sending the CertificateRequest and receiving a response."
		await Assert.That(server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9846-4.7.2-7")]
	[Arguments(TestProtocol.Tls13)]
	public async Task PostHandshakeAnswer_IsTakenAfterOtherMessagesOverTls(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: false));
		peers.Handshake();

		// A stream keeps the order of the records, so the client sends application data before it reads the request, and the server a KeyUpdate after it, which the client reads with the request; only then does the client answer.
		peers.Server.RequestClientCertificate();
		byte[] request = peers.Drain(peers.Server).Single();
		peers.DeliverTo(peers.Server, [peers.Client.WriteRecord("ping"u8)]);
		peers.Server.Core.UpdateKeys();
		List<byte[]> answer = peers.DeliverTo(peers.Client, [request, .. peers.Drain(peers.Server)]);
		peers.DeliverTo(peers.Server, answer);

		// 9846-4.7.2-7: "servers MUST be prepared for some delay, including receiving an arbitrary number of other messages between sending the CertificateRequest and receiving a response."
		await Assert.That(answer).IsNotEmpty();
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	/// <summary>Issues an ECDSA root, an intermediate under it and a localhost leaf with its private key under the intermediate.</summary>
	/// <remarks>The CA names are unique, so that the platform's chain engine cannot mix them up with the CAs of other tests.</remarks>
	private static (X509Certificate2 Root, X509Certificate2 Intermediate, X509Certificate2 Leaf) IssueChain()
	{
		using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		X500DistinguishedName rootName = new($"CN=Test Root {Guid.NewGuid():N}");
		X509Certificate2 root = TestCertificateFactory.Create(rootName.Name, new PublicKey(rootKey), rootName, X509SignatureGenerator.CreateForECDsa(rootKey));
		X509Certificate2 intermediate = TestCertificateFactory.Create($"CN=Test Intermediate {Guid.NewGuid():N}", new PublicKey(intermediateKey), rootName, X509SignatureGenerator.CreateForECDsa(rootKey));
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(leafKey), intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(intermediateKey));
		return (root, intermediate, TestCertificateFactory.WithPrivateKey(issued, leafKey));
	}

	/// <summary>A root, an intermediate it issues, a second intermediate that one issues, and a leaf with its private key that the second issues.</summary>
	private static (X509Certificate2 Root, X509Certificate2 Upper, X509Certificate2 Lower, X509Certificate2 Leaf) IssueChainOfTwoIntermediates()
	{
		using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa upperKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa lowerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		X500DistinguishedName rootName = new($"CN=Test Root {Guid.NewGuid():N}");
		X509Certificate2 root = TestCertificateFactory.Create(rootName.Name, new PublicKey(rootKey), rootName, X509SignatureGenerator.CreateForECDsa(rootKey));
		X509Certificate2 upper = TestCertificateFactory.Create($"CN=Test Upper Intermediate {Guid.NewGuid():N}", new PublicKey(upperKey), rootName, X509SignatureGenerator.CreateForECDsa(rootKey));
		X509Certificate2 lower = TestCertificateFactory.Create($"CN=Test Lower Intermediate {Guid.NewGuid():N}", new PublicKey(lowerKey), upper.SubjectName, X509SignatureGenerator.CreateForECDsa(upperKey));
		using X509Certificate2 issued = TestCertificateFactory.Create("CN=localhost", new PublicKey(leafKey), lower.SubjectName, X509SignatureGenerator.CreateForECDsa(lowerKey));
		return (root, upper, lower, TestCertificateFactory.WithPrivateKey(issued, leafKey));
	}

	/// <summary>The low epoch bits of the DTLS 1.3 record that starts a datagram.</summary>
	private static ulong EpochBits(byte[] datagram)
	{
		return RecordFramer.TryRead(datagram, 0, out RawRecord record) && record.IsUnified ? record.Epoch : throw new InvalidOperationException("No DTLS 1.3 record.");
	}

	/// <summary>Peers of TLS 1.3 that agree on TLS_AES_128_GCM_SHA256, whose records <see cref="TlsTrafficKeys" /> makes.</summary>
	private ProtocolPeers Aes128Peers(DtlsServerOptions serverOptions)
	{
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		return new ProtocolPeers(TestProtocol.Tls13, ClientOptions(TestProtocol.Tls13), serverOptions);
	}

	/// <summary>The records of a TLS 1.3 server's flight before the protected ones: the ServerHello, and the ChangeCipherSpec of middlebox compatibility mode.</summary>
	private static byte[] ClearRecords(List<byte[]> flight)
	{
		byte[] sent = [.. flight.SelectMany(static bytes => bytes)];
		return sent.AsSpan(0, TlsRecords([sent]).TakeWhile(static record => record.Type is not ContentType.ApplicationData).Sum(static record => TlsRecord.HeaderLength + record.Payload.Length)).ToArray();
	}

	/// <summary>The body of a CertificateRequest of the handshake: an empty certificate_request_context, and signature_algorithms.</summary>
	private static byte[] EmptyContextCertificateRequest()
	{
		return new CertificateRequestMessage { Context = [], SignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256] }.Encode13();
	}

	/// <summary>A TLS handshake message: its type, the 24-bit length of its body, and the body (RFC 9846, Section 4).</summary>
	private static byte[] TlsHandshakeMessage(HandshakeType type, byte[] body)
	{
		return [(byte)type, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];
	}

	/// <summary>A DTLS handshake message whole in one fragment, after the header of RFC 9147, Section 5.2.</summary>
	private static byte[] DtlsHandshakeMessage(HandshakeType type, ushort sequence, byte[] body)
	{
		byte[] message = new byte[HandshakeMessage.HeaderSize + body.Length];
		HandshakeMessage.WriteHeader(message, type, body.Length, sequence, 0, body.Length);
		body.CopyTo(message.AsSpan(HandshakeMessage.HeaderSize));
		return message;
	}
}
