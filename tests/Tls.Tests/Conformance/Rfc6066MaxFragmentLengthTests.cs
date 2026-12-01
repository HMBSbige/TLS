using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>max_fragment_length (RFC 6066, Section 4), alone and beside record_size_limit (RFC 8449, Section 5), in TLS and DTLS.</summary>
public class Rfc6066MaxFragmentLengthTests : DtlsTestBase
{
	/// <summary>One AES-128-GCM suite per version, so that the content of a protected record follows from its length.</summary>
	private static readonly List<TlsCipherSuite> GcmSuites = [TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_128_GCM_SHA256];

	[Test]
	[Covers("6066-4-1")]
	[Covers("6066-4-2")]
	[Covers("8449-5-4")]
	[Arguments(TestProtocol.Tls, 512, "01")]
	[Arguments(TestProtocol.Tls, 1024, "02")]
	[Arguments(TestProtocol.Tls, 2048, "03")]
	[Arguments(TestProtocol.Tls, 4096, "04")]
	[Arguments(TestProtocol.Dtls, 512, "01")]
	[Arguments(TestProtocol.Dtls, 1024, "02")]
	[Arguments(TestProtocol.Dtls, 2048, "03")]
	[Arguments(TestProtocol.Dtls, 4096, "04")]
	public async Task ClientHello_AsksForTheLength_AndAdvertisesItAsRecordSizeLimit(TestProtocol protocol, int length, string code)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.MaxFragmentLength = length;

		ClientHello hello = FirstClientHello(protocol, options);

		// 6066-4-1: "clients MAY include an extension of type "max_fragment_length""; 6066-4-2: its data is a MaxFragmentLength, 2^9(1) to 2^12(4).
		// RFC 8449, Section 5 lets a client that depends on small records go on advertising it; record_size_limit carries the length too, for servers that ignore max_fragment_length beside it.
		await Assert.That(Hex(hello.FindExtension(ExtensionType.MaxFragmentLength))).IsEqualTo(code);
		await Assert.That(Hex(hello.FindExtension(ExtensionType.RecordSizeLimit))).IsEqualTo(length.ToString("X4"));
	}

	[Test]
	[Covers("6066-4-3")]
	[Covers("6066-4-4")]
	[Covers("6066-4-7")]
	[Covers("7925-15-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerAcceptsTheLength_AndBothSidesFragmentToIt(TestProtocol protocol)
	{
		const int length = 512;
		using X509Certificate2 serverCertificate = TestCertificateFactory.CreateRsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(serverCertificate);
		clientOptions.CipherSuites = GcmSuites;
		// No hybrid key share, so that no ClientHello, which goes before the length is negotiated, is longer than it.
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519];
		clientOptions.MaxFragmentLength = length;
		ManualTimeProvider time = new();
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(serverCertificate)] }, new DtlsEngineOptions { TimeProvider = time });
		peers.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(protocol.IsStream);
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();
		byte[] fromClient = peers.Write(peers.Client, new byte[peers.Client.MaxApplicationDataSize]);
		byte[] fromServer = peers.Write(peers.Server, new byte[peers.Server.MaxApplicationDataSize]);

		// 6066-4-3, 6066-4-4: the server accepts with the same MaxFragmentLength, in the EncryptedExtensions in 1.3.
		// 6066-4-7: both sides "MUST immediately begin fragmenting messages (including handshake messages) to ensure that no fragment larger than the negotiated length is sent": the server's RSA Certificate, unprotected in 1.2, and the application data stay within the length.
		await Assert.That(Hex(Extension.Find(answered, ExtensionType.MaxFragmentLength))).IsEqualTo(Hex(RecordSizeExtensions.WriteMaxFragmentLength(length)));
		await Assert.That(Extension.Find(answered, ExtensionType.RecordSizeLimit)).IsNull();
		await Assert.That(peers.Client.NegotiatedMaxFragmentLength).IsEqualTo(length);
		await Assert.That(peers.Server.NegotiatedMaxFragmentLength).IsEqualTo(length);
		await Assert.That(peers.Client.RemoteRecordSizeLimit).IsNull();
		// In 1.3 the content type stays within the length too (RFC 9846, Section 5.4).
		int content = protocol.Versions is DtlsProtocols.Dtls13 ? length - 1 : length;
		await Assert.That(peers.Client.MaxApplicationDataSize).IsEqualTo(content);
		await Assert.That(peers.Server.MaxApplicationDataSize).IsEqualTo(content);
		await Assert.That(serverCertificate.RawData.Length).IsGreaterThan(length);
		List<int> serverContent = ContentLengths(peers.ServerSent.Append(fromServer), protocol);
		List<int> clientContent = ContentLengths(peers.ClientSent.Append(fromClient), protocol);
		await Assert.That(serverContent.Max()).IsEqualTo(content);
		await Assert.That(clientContent.Max()).IsEqualTo(content);
		await Assert.That(peers.Read(peers.Server, fromClient).Length).IsEqualTo(content);
		await Assert.That(peers.Read(peers.Client, fromServer).Length).IsEqualTo(content);
	}

	[Test]
	[Covers("8449-5-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ServerReceivingBoth_IgnoresMaxFragmentLength(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 512;
		clientOptions.RecordSizeLimit = 2000;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// RFC 8449, Section 5: "A server that supports the "record_size_limit" extension MUST ignore a "max_fragment_length" that appears in a ClientHello if both extensions appear."
		await Assert.That(Extension.Find(answered, ExtensionType.MaxFragmentLength)).IsNull();
		await Assert.That(Extension.Find(answered, ExtensionType.RecordSizeLimit)).IsNotNull();
		await Assert.That(peers.Server.NegotiatedMaxFragmentLength).IsNull();
		await Assert.That(peers.Client.NegotiatedMaxFragmentLength).IsNull();
		await Assert.That(peers.Server.RemoteRecordSizeLimit).IsEqualTo(2000);
		await Assert.That(peers.Server.MaxApplicationDataSize).IsGreaterThan(512);
		await Assert.That(peers.Client.MaxApplicationDataSize).IsGreaterThan(512);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task LengthTheServerDeclines_NoLongerBoundsTheClient(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 512;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		// A server of neither extension: the client offers no record_size_limit, and the answer drops max_fragment_length.
		peers.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(protocol.IsStream);
		peers.Server.Core.OutgoingMessageFilter = EditAnswer(static extensions => Without(extensions, ExtensionType.MaxFragmentLength));

		peers.Handshake();

		// 6066-4-3: the server MAY accept; one that does not leaves the records at the protocol maximum, so the client's own bound from its ClientHello goes.
		await Assert.That(peers.Client.NegotiatedMaxFragmentLength).IsNull();
		await Assert.That(peers.Client.MaxApplicationDataSize).IsGreaterThan(512);
	}

	[Test]
	[Covers("6066-4-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientAskingForTheLength_KeepsItsClientHelloWithinIt(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 512;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(protocol.IsStream);

		peers.Handshake();

		// The X25519MLKEM768 share exceeds 1 KB before max_fragment_length is negotiated.
		// TLS sends it in the initial ClientHello and DTLS sends it after the server requests it.
		// A server that accepted the length may hold that ClientHello to it already, and a ClientHello may always go in fragments.
		await Assert.That(PlaintextRecordLengths(protocol, peers.ClientSent)).Count().IsGreaterThan(2);
		await Assert.That(PlaintextRecordLengths(protocol, peers.ClientSent).Max()).IsEqualTo(512);
		await Assert.That(peers.Client.NegotiatedKeyExchangeGroup).IsEqualTo(TlsKeyExchangeGroup.X25519MLKEM768);
		await Assert.That(peers.Client.NegotiatedMaxFragmentLength).IsEqualTo(512);
	}

	[Test]
	[Covers("6066-4-2")]
	[Covers("6066-4-5")]
	[MatrixDataSource]
	public async Task ValueOutsideTheEnum_IsRefusedWithIllegalParameter([Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix((byte)0, (byte)5)] byte value)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => [.. Without(extensions, ExtensionType.RecordSizeLimit), new Extension(ExtensionType.MaxFragmentLength, [value])], protocol.IsStream);

		// 6066-4-5: "If a server receives a maximum fragment length negotiation request for a value other than the allowed values, it MUST abort the handshake with an "illegal_parameter" alert."
		await Assert.That(Refusal(peers, peers.Server)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8449-5-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task InvalidValueBesideRecordSizeLimit_IsIgnored(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => [new Extension(ExtensionType.MaxFragmentLength, [9]), .. extensions], protocol.IsStream);

		peers.Handshake();

		// RFC 8449, Section 5: the server "MUST ignore a "max_fragment_length"" beside record_size_limit, whatever it holds.
		await Assert.That(peers.Server.NegotiatedMaxFragmentLength).IsNull();
		await Assert.That(peers.Server.RemoteRecordSizeLimit).IsNotNull();
	}

	[Test]
	[Covers("6066-4-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AnswerThatDiffersFromTheRequest_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 512;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(protocol.IsStream);
		peers.Server.Core.OutgoingMessageFilter = EditAnswer(static extensions => Replace(extensions, new Extension(ExtensionType.MaxFragmentLength, [2])));

		// 6066-4-6: "if a client receives a maximum fragment length negotiation response that differs from the length it requested, it MUST also abort the handshake with an "illegal_parameter" alert."
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("8449-5-2")]
	[Covers("8449-5-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AnswerWithBothExtensions_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 512;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		peers.Server.Core.OutgoingMessageFilter = EditAnswer(static extensions => [.. extensions, new Extension(ExtensionType.MaxFragmentLength, [1])]);

		// RFC 8449, Section 5: "A client MUST treat receipt of both "max_fragment_length" and "record_size_limit" as a fatal error, and it SHOULD generate an "illegal_parameter" alert."
		await Assert.That(Refusal(peers, peers.Client)).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("6066-4-8")]
	[Covers("6066-4-9")]
	[Covers("6066-11.2-C1")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ProtectedRecordBeyondTheLength_IsDiscardedWithoutAnAlert(DtlsProtocols protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 512;
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine();
		client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(stream: false);
		new SessionPump(client, server).Handshake();
		byte[] buffer = new byte[DtlsEngine.MaxPlaintextRecordSize];
		// In DTLS 1.3 the inner content type counts toward the length (RFC 9846, Section 5.4 and RFC 9147, Section 4).
		int full = protocol is DtlsProtocols.Dtls13 ? 511 : 512;

		TlsEngineStatus status = client.Read(server.Core.ProtectRecord(ContentType.ApplicationData, new byte[full + 1]), buffer, out _, out int written);

		// RFC 6066, Section 4 accounts for record protection overhead when detecting oversized records and discourages DTLS record_overflow alerts before authentication.
		// The record is dropped unopened, without an alert, and one of the full length is taken.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(written).IsEqualTo(0);
		await Assert.That(client.Core.IsFaulted).IsFalse();
		await Assert.That(client.HasPendingOutput).IsFalse();
		await Assert.That(SessionPump.Read(client, server.Core.ProtectRecord(ContentType.ApplicationData, new byte[full])).Length).IsEqualTo(full);
	}

	[Test]
	[Covers("6066-4-8")]
	[Covers("6066-11.2-C1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task ProtectedTlsRecordBeyondTheLength_GetsRecordOverflowUnopened(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 512;
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		peers.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(stream: true);
		peers.Handshake();
		// In 1.3 the inner content type counts toward the length (RFC 9846, Section 5.4).
		int full = protocol.Versions is DtlsProtocols.Dtls13 ? 511 : 512;
		byte[] within = peers.Server.Core.ProtectRecord(ContentType.ApplicationData, new byte[full]);
		byte[] beyond = peers.Server.Core.ProtectRecord(ContentType.ApplicationData, new byte[full + 1]);
		// A corrupt tag distinguishes rejection by size from an attempted decryption.
		beyond[^1] ^= 1;

		int read = peers.Read(peers.Client, within).Length;
		TlsAlertDescription? alert = Refusal(() => peers.Read(peers.Client, beyond));
		TlsAlertDescription? received = Refusal(() => peers.DeliverTo(peers.Server, peers.Drain(peers.Client)));

		// RFC 6066, Section 4 requires the TLS receiver to send record_overflow before decryption when the ciphertext exceeds the bound for the negotiated fragment length and record protection.
		// 6066-11.2-C1: a record of the full length is taken.
		await Assert.That(peers.Client.NegotiatedMaxFragmentLength).IsEqualTo(512);
		await Assert.That(read).IsEqualTo(full);
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.RecordOverflow);
		await Assert.That(received).IsEqualTo(TlsAlertDescription.RecordOverflow);
	}

	[Test]
	[Covers("6066-4-8")]
	public async Task UnprotectedRecordBeyondTheLength_IsDiscarded()
	{
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls12);
		clientOptions.MaxFragmentLength = 512;
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(clientOptions, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(stream: false);
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		byte[] hello = SessionPump.Drain(client).Single();
		SessionPump.Receive(server, [hello]);
		await Assert.That(SessionPump.Drain(server)).IsNotEmpty();
		// Past the half of the retransmission timer by which the server paces its answers to repeated flights, and short of its own timer.
		time.Advance(TimeSpan.FromMilliseconds(600));
		byte[] fragments = hello.AsSpan(13, BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(11))).ToArray();
		List<byte> longer = [];
		while (longer.Count <= 512)
		{
			longer.AddRange(fragments);
		}

		SessionPump.Receive(server, [Repeated(hello, 10, [.. longer])]);

		// 6066-4-8: once the server accepted the length, an unprotected record beyond it "MUST" be discarded, here without the record_overflow alert, which 6066-4-9 keeps for records that passed authentication.
		// The repeated ClientHello in it goes unanswered, while the same ClientHello in a record within the length has the server repeat its flight.
		await Assert.That(server.HasPendingOutput).IsFalse();
		await Assert.That(server.Core.IsFaulted).IsFalse();
		SessionPump.Receive(server, [Repeated(hello, 11, fragments)]);
		await Assert.That(server.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("6066-4-8")]
	[Arguments(TestProtocol.Tls12)]
	public async Task UnprotectedTlsRecordBeyondTheLength_GetsRecordOverflow(TestProtocol protocol)
	{
		// An RSA certificate is longer than the length.
		using X509Certificate2 serverCertificate = TestCertificateFactory.CreateRsaSelfSigned();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(serverCertificate);
		clientOptions.MaxFragmentLength = 512;
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(serverCertificate)] });
		peers.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(stream: true);
		List<WireMessage> flight = PlaintextMessages(protocol, peers.DeliverTo(peers.Server, peers.Start()));
		// The server's flight again, its ServerHello in a record of its own and the rest in one record, as a server that ignored the length it accepted would send them.
		byte[] rest = [.. flight.Skip(1).SelectMany(static message => (byte[])[(byte)message.Type, (byte)(message.Body.Length >> 16), (byte)(message.Body.Length >> 8), (byte)message.Body.Length, .. message.Body])];

		TlsAlertDescription? afterTheServerHello = Refusal(() => peers.DeliverTo(peers.Client, [EncodePlaintextMessage(protocol, HandshakeType.ServerHello, flight[0].Body)]));
		TlsAlertDescription? alert = Refusal(() => peers.DeliverTo(peers.Client, [[(byte)ContentType.Handshake, 3, 3, (byte)(rest.Length >> 8), (byte)rest.Length, .. rest]]));

		// 6066-4-8: once the client took the length from the ServerHello, a record beyond it, unprotected too, "MUST" be discarded with a record_overflow alert; it would be within the protocol maximum.
		await Assert.That(flight[0].Type).IsEqualTo(HandshakeType.ServerHello);
		await Assert.That(flight.Select(static message => message.Type)).Contains(HandshakeType.Certificate);
		await Assert.That(rest.Length).IsBetween(513, StreamRecords.MaxPlaintextLength);
		await Assert.That(afterTheServerHello).IsNull();
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.RecordOverflow);
	}

	/// <summary>
	/// A filter of the ClientHello of a client of RFC 6066 alone, without the record_size_limit beside max_fragment_length, which RFC 8449, Section 5 has a server take instead.
	/// </summary>
	private static Func<HandshakeType, byte[], byte[]> MaxFragmentLengthAlone(bool stream)
	{
		return EditClientHelloExtensions(static extensions => Without(extensions, ExtensionType.RecordSizeLimit), stream);
	}

	/// <summary>The first record of <paramref name="datagram" /> with its sequence number advanced by <paramref name="later" /> and <paramref name="payload" /> in it.</summary>
	private static byte[] Repeated(byte[] datagram, int later, ReadOnlySpan<byte> payload)
	{
		byte[] record = new byte[13 + payload.Length];
		datagram.AsSpan(0, 5).CopyTo(record);
		ulong sequence = (ulong)BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(5)) << 32 | BinaryPrimitives.ReadUInt32BigEndian(datagram.AsSpan(7));
		ulong number = sequence + (ulong)later;
		BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(5), (ushort)(number >> 32));
		BinaryPrimitives.WriteUInt32BigEndian(record.AsSpan(7), (uint)number);
		BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(11), (ushort)payload.Length);
		payload.CopyTo(record.AsSpan(13));
		return record;
	}

	[Test]
	[Covers("6066-1.1-4")]
	[Covers("6066-4-7")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumedSessionOf12_KeepsTheLengthWithoutAnAnswer(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 1024;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, ServerOptions());
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			first.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(protocol.IsStream);
			first.Handshake();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		peers.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(protocol.IsStream);
		List<Extension> answered = CaptureServerExtensions(peers.Server);
		peers.Handshake();

		// 6066-1.1-4: a server resuming "MUST ignore the extensions and send a server hello containing none of the extension types"; RFC 6066, Section 4: "The negotiated length applies for the duration of the session including session resumptions."
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(Extension.Find(answered, ExtensionType.MaxFragmentLength)).IsNull();
		await Assert.That(peers.Client.NegotiatedMaxFragmentLength).IsEqualTo(1024);
		await Assert.That(peers.Server.NegotiatedMaxFragmentLength).IsEqualTo(1024);
		await Assert.That(peers.Client.MaxApplicationDataSize).IsEqualTo(1024);
		await Assert.That(peers.Server.MaxApplicationDataSize).IsEqualTo(1024);
	}

	[Test]
	[Covers("6066-1.1-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumedServerHelloThatAnswersMaxFragmentLength_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 1024;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, ServerOptions());
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			first.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(protocol.IsStream);
			first.Handshake();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		peers.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(protocol.IsStream);
		// The answer of the full handshake, 2 for 1024 bytes, which the ServerHello that resumes must not repeat.
		peers.Server.Core.OutgoingMessageFilter = EditServerHelloExtensions(static extensions => [.. extensions, new Extension(ExtensionType.MaxFragmentLength, [2])]);

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 6066-1.1-4: a server resuming "MUST ignore the extensions and send a server hello containing none of the extension types".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumptionAskingForAnotherLength_IsAFullHandshake(TestProtocol protocol)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.MaxFragmentLength = 1024;
		using ProtocolEndpoints endpoints = new(protocol, clientOptions, ServerOptions());
		using (ProtocolPeers first = endpoints.CreatePeers())
		{
			first.Client.Core.OutgoingMessageFilter = MaxFragmentLengthAlone(protocol.IsStream);
			first.Handshake();
		}

		using ProtocolPeers peers = endpoints.CreatePeers();
		// The client offers the ticket of a 1024-byte session and asks for nothing.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Without(Without(extensions, ExtensionType.RecordSizeLimit), ExtensionType.MaxFragmentLength), protocol.IsStream);
		peers.Handshake();

		// RFC 6066, Section 4: the length lasts for the session and its resumptions, so a request without it starts a new session.
		await Assert.That(peers.Server.IsResumed).IsFalse();
		await Assert.That(peers.Server.NegotiatedMaxFragmentLength).IsNull();
		await Assert.That(peers.Client.NegotiatedMaxFragmentLength).IsNull();
	}

	[Test]
	[MatrixDataSource]
	public async Task Option_OtherThanTheFourLengths_IsRefused([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix(0, 256, 513, 8192, 16384)] int length)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.MaxFragmentLength = length;

		await Assert.That(() => ProtocolPeers.CreateClientConfiguration(protocol, options)).Throws<ArgumentOutOfRangeException>();
	}

	/// <summary>The lengths of the unprotected handshake records that a peer of <paramref name="protocol" /> sent, as <see cref="ProtocolPeers.ClientSent" /> gives them.</summary>
	/// <remarks>In TLS, those before its first ChangeCipherSpec, after which a peer of 1.2 protects its records with their own type.</remarks>
	private static List<int> PlaintextRecordLengths(TestProtocol protocol, IEnumerable<byte[]> sent)
	{
		List<int> lengths = [];
		if (protocol.IsStream)
		{
			lengths.AddRange(TlsRecords(sent).TakeWhile(static record => record.Type is not ContentType.ChangeCipherSpec).Where(static record => record.Type is ContentType.Handshake).Select(static record => record.Payload.Length));
			return lengths;
		}

		foreach (byte[] datagram in sent)
		{
			for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
			{
				if (!record.IsUnified && record.Epoch is 0)
				{
					lengths.Add(record.Payload.Length);
				}
			}
		}

		return lengths;
	}

	/// <summary>
	/// The content lengths of the records that a peer of <paramref name="protocol" /> sent under <see cref="GcmSuites" />: unprotected records whole, protected records of 1.2 less the explicit nonce and the tag, those of 1.3 less the tag and the content type.
	/// </summary>
	/// <remarks>
	/// A DTLS record shows whether it is protected by its epoch or its unified header.
	/// A TLS record of 1.3 is protected when its type is application_data, and one of 1.2 when it follows the ChangeCipherSpec of its sender (RFC 5246, Section 7.1).
	/// </remarks>
	private static List<int> ContentLengths(IEnumerable<byte[]> sent, TestProtocol protocol)
	{
		bool version13 = protocol.Versions is DtlsProtocols.Dtls13;
		List<int> lengths = [];
		if (protocol.IsStream)
		{
			bool protectedRecords = false;
			foreach (TlsRecord record in TlsRecords(sent))
			{
				lengths.Add(version13 ? record.Payload.Length - (record.Type is ContentType.ApplicationData ? 17 : 0) : record.Payload.Length - (protectedRecords ? 24 : 0));
				protectedRecords |= record.Type is ContentType.ChangeCipherSpec;
			}

			return lengths;
		}

		foreach (byte[] datagram in sent)
		{
			for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
			{
				lengths.Add(record.IsUnified ? record.Payload.Length - 17 : record.Epoch is 0 ? record.Payload.Length : record.Payload.Length - (version13 ? 0 : 24));
			}
		}

		return lengths;
	}
}
