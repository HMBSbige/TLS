using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Connections;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;
using static Tls.Tests.Conformance.StreamFlights;

namespace Tls.Tests.Conformance;

/// <summary>
/// What TLS records hold and say: the records of a handshake message with nothing between them, the version of each record, and application data over several records (RFC 9846, Section 5.1 and Appendix E.5).
/// DTLS frames its handshake messages and records otherwise (RFC 9147, Sections 4 and 5.5).
/// </summary>
public class Rfc9846StreamRecordTests : DtlsTestBase
{
	private static readonly TlsRecord ChangeCipherSpec = new(ContentType.ChangeCipherSpec, ProtocolVersion.Tls12, [1]);

	[Test]
	[Covers("9846-5.1-3")]
	[Covers("9846-5.1-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task HandshakeMessageOverSeveralRecords_HasNoOtherRecordBetweenThem(TestProtocol protocol)
	{
		// Records of the 512 bytes of the client's max_fragment_length, which a server that gets no record_size_limit holds its unprotected records to (RFC 6066, Section 4), and which the hybrid key share of the ServerHello of 1.3, and the RSA certificate of 1.2, do not fit in.
		using X509Certificate2 rsa = TestCertificateFactory.CreateRsaSelfSigned();
		DtlsClientOptions clientOptions = new()
		{
			TargetHost = "localhost",
			CertificateValidator = Trusting(rsa),
			EnabledProtocols = protocol.Versions,
			InitialKeyShareGroups = [TlsKeyExchangeGroup.X25519MLKEM768],
			MaxFragmentLength = 512
		};
		using ProtocolPeers peers = new(protocol, clientOptions, new DtlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(rsa)] });
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Without(extensions, ExtensionType.RecordSizeLimit), stream: true);

		peers.Handshake();
		(int split, string interleaved) = SplitMessages(TlsRecords(peers.ServerSent));

		// 9846-5.1-3: "Handshake messages MUST NOT be interleaved with other record types"; 9846-5.1-4: "if a handshake message is split over two or more records, there MUST NOT be any other records between them".
		// The server's unprotected messages go over several records here, and the ChangeCipherSpec of middlebox compatibility mode that follows the ServerHello of 1.3 comes after its last record.
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(split).IsGreaterThan(0);
		await Assert.That(interleaved).IsEmpty();
	}

	[Test]
	[Covers("9846-5.1-3")]
	[Covers("9846-5.1-4")]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Tls13, false)]
	public async Task RecordBetweenTheRecordsOfAHandshakeMessage_IsRefusedWithUnexpectedMessage(TestProtocol protocol, bool between)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<TlsRecord> flight = TlsRecords(peers.DeliverTo(peers.Server, peers.Start()));
		// The ServerHello, which its record holds whole, goes over two records here, and a record that the client otherwise takes at this point of the handshake goes between them or after them: a ChangeCipherSpec, which the client drops (RFC 9846, Section 5).
		// TLS 1.2 lets records of other types come between the records of a handshake message (RFC 5246, Section 6.2.1), which Rfc5246RecordInterleavingTests checks.
		TlsRecord serverHello = flight[0];
		int half = serverHello.Payload.Length / 2;
		TlsRecord head = serverHello with { Payload = serverHello.Payload[..half] };
		TlsRecord tail = serverHello with { Payload = serverHello.Payload[half..] };
		byte[] edited = Encode(between ? [head, ChangeCipherSpec, tail, .. flight.Skip(1)] : [head, tail, ChangeCipherSpec, .. flight.Skip(1)]);

		TlsAlertDescription? alert = Refusal(() => Complete(peers, peers.DeliverTo(peers.Client, [edited])));

		// 9846-5.1-4: "if a handshake message is split over two or more records, there MUST NOT be any other records between them", so the client ends the handshake at the record that interrupts the ServerHello, and takes the same record after it.
		await Assert.That(serverHello.Type).IsEqualTo(ContentType.Handshake);
		await Assert.That((HandshakeType)serverHello.Payload[0]).IsEqualTo(HandshakeType.ServerHello);
		await Assert.That(alert).IsEqualTo(between ? TlsAlertDescription.UnexpectedMessage : null);
		await Assert.That(peers.Client.IsHandshakeComplete).IsEqualTo(!between);
	}

	[Test]
	[Covers("9846-5.1-16")]
	[Covers("9846-5.1-20")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Tls, false)]
	[Arguments(TestProtocol.Tls, true)]
	public async Task RecordsOfTheInitialClientHello_SayTls10_AndEveryOtherRecordTls12(TestProtocol protocol, bool helloRetryRequest)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.KeyExchangeGroups = helloRetryRequest ? [TlsKeyExchangeGroup.Secp256r1] : null;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		peers.Handshake();
		peers.Exchange("data"u8);
		List<TlsRecord> initial = TlsRecords([peers.ClientSent[0]]);
		List<TlsRecord> later = TlsRecords(peers.ClientSent.Skip(1));

		// The initial ClientHello records use 0x0301, and all later records, including those carrying a second ClientHello, use 0x0303 (RFC 9846, Section 5.1).
		await Assert.That(initial).IsNotEmpty();
		await Assert.That(initial).All(static record => record.Type is ContentType.Handshake && record.Version is ProtocolVersion.Tls10);
		await Assert.That(PlaintextMessages(protocol, [peers.ClientSent[0]]).Single().Type).IsEqualTo(HandshakeType.ClientHello);
		await Assert.That(later).IsNotEmpty();
		await Assert.That(later).All(static record => record.Version is ProtocolVersion.Tls12);
		await Assert.That(TlsRecords(peers.ServerSent)).All(static record => record.Version is ProtocolVersion.Tls12);
		await Assert.That(ReadServerHello(protocol, peers.ServerSent[0])?.IsHelloRetryRequest).IsEqualTo(helloRetryRequest);
	}

	[Test]
	[Covers("9846-E.5-11")]
	[MatrixDataSource]
	public async Task UnprotectedRecordsOfAVersionBeforeSsl30_AreReadAsAnyOther(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13)] TestProtocol protocol,
		[Matrix((ushort)0x0000, (ushort)0x0002, (ushort)0x0200, (ushort)0x02FF)] ushort version)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		byte[] clientHello = WithRecordVersion(peers.Start()[0], version);
		// The unprotected records of the server's first flight: all of it in 1.2, and in 1.3 the ServerHello and the ChangeCipherSpec, whereas the protected records after them authenticate their headers (RFC 9846, Section 5.2).
		byte[] serverFlight = WithRecordVersion(peers.DeliverTo(peers.Server, [clientHello])[0], version, plaintextOnly: true);

		Complete(peers, peers.DeliverTo(peers.Client, [serverFlight]));

		// 9846-E.5-11: "Implementations SHOULD NOT accept any records with a version less than 0x0300 (but may inadvertently do so if the record version number is ignored completely)".
		// The library ignores it completely, as RFC 9846, Section 5.1 requires of legacy_record_version, so both sides read such records as any other and the handshake completes.
		await Assert.That(TlsRecords([clientHello])).All(record => record.Version == version);
		await Assert.That(TlsRecords([serverFlight]).Count(record => record.Version == version)).IsEqualTo(protocol is TestProtocol.Tls12 ? TlsRecords([serverFlight]).Count : 2);
		await Assert.That(peers.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9846-5.1-14")]
	[Arguments(TlsProtocols.Tls12)]
	[Arguments(TlsProtocols.Tls13)]
	[RunsTls]
	public async Task WriteLongerThanARecord_GoesInSeveralRecords_AndArrivesWhole(TlsProtocols protocol, CancellationToken cancellationToken)
	{
		using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(Cert), EnabledProtocols = protocol });
		using TlsConfiguration serverConfiguration = TlsConfiguration.CreateServer(new TlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(Cert)] });
		(NetworkStream clientTcp, NetworkStream serverTcp) = await TcpStreams.ConnectAsync(cancellationToken);
		RecordingStream recording = new(clientTcp);
		// Records start at one TCP segment and grow, and are full past the first 128 KiB, as long as the clock does not move.
		await using TlsStream client = new(recording, clientConfiguration, options: new TlsEngineOptions { TimeProvider = new ManualTimeProvider() });
		await using TlsStream server = new(serverTcp, serverConfiguration);
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		byte[] ramp = new byte[RecordSizer.BoostThreshold];
		await Task.WhenAll(client.WriteAsync(ramp, cancellationToken).AsTask(), server.ReadExactlyAsync(ramp, cancellationToken).AsTask());
		int before = recording.Written.Length;
		byte[] data = RandomNumberGenerator.GetBytes(40_000);
		byte[] received = new byte[data.Length];

		await Task.WhenAll(client.WriteAsync(data, cancellationToken).AsTask(), server.ReadExactlyAsync(received, cancellationToken).AsTask());
		List<TlsRecord> records = TlsRecords(recording.Written.Skip(before));

		// 9846-5.1-14: "Application Data fragments MAY be split across multiple records": a write of 40000 bytes goes in three records of application data, two full ones of 2^14 bytes and one of the rest, each within the limit of a protected record (RFC 9846, Section 5.2), and arrives whole.
		await Assert.That(client.ConnectionInfo?.Protocol).IsEqualTo(protocol);
		await Assert.That(records).Count().IsEqualTo(3);
		await Assert.That(records).All(static record => record.Type is ContentType.ApplicationData && record.Payload.Length <= (1 << 14) + 256);
		await Assert.That(records[0].Payload.Length).IsEqualTo(records[1].Payload.Length);
		await Assert.That(records[0].Payload.Length - records[2].Payload.Length).IsEqualTo(2 * (1 << 14) - (data.Length - (1 << 14)));
		await Assert.That(Convert.ToHexString(received)).IsEqualTo(Convert.ToHexString(data));
	}

	/// <summary>
	/// Counts splits and interleaved record types in cleartext handshake messages until a non-handshake record occurs at a message boundary.
	/// </summary>
	private static (int Split, string Interleaved) SplitMessages(List<TlsRecord> records)
	{
		List<byte> pending = [];
		int split = 0;
		List<string> interleaved = [];
		foreach (TlsRecord record in records)
		{
			if (pending.Count is not 0 && record.Type is not ContentType.Handshake)
			{
				interleaved.Add(record.Type.ToString());
				continue;
			}

			// TLS 1.2 protects the records after a ChangeCipherSpec, and TLS 1.3 those of application_data.
			if (record.Type is not ContentType.Handshake)
			{
				break;
			}

			pending.AddRange(record.Payload);
			while (pending.Count >= 4 && pending.Count >= 4 + (pending[1] << 16 | pending[2] << 8 | pending[3]))
			{
				pending.RemoveRange(0, 4 + (pending[1] << 16 | pending[2] << 8 | pending[3]));
			}

			if (pending.Count is not 0)
			{
				++split;
			}
		}

		return (split, string.Join(",", interleaved));
	}
}
