using CryptoBase.X509;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using Tls.Tests.Conformance;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

public class SessionTests : DtlsTestBase
{
	/// <summary>2^24-1, the most that a 24-bit length tells, such as that of a handshake body (RFC 9846, Section 4).</summary>
	private const int MaxUInt24 = (1 << 24) - 1;

	[Test]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	public async Task RecordsOpenedOutsideTheCallersBuffer_GoBackToThePoolWithWhatTheyOpenedIntoCleared(DtlsProtocols protocol, bool connectionIds)
	{
		CheckingPool pool = new();
		DtlsEngineOptions? clientOptions = connectionIds ? new DtlsEngineOptions { ConnectionId = new byte[] { 1, 2, 3, 4 } } : null;
		DtlsEngineOptions? serverOptions = connectionIds ? new DtlsEngineOptions { ConnectionId = new byte[] { 5, 6, 7, 8 } } : null;
		using DtlsEngine client = ClientEngine(protocol, clientOptions);
		using DtlsEngine server = ServerEngine(options: serverOptions);
		client.Core.RecordPool = pool;
		server.Core.RecordPool = pool;
		new SessionPump(client, server).Handshake();
		int rentedForHandshake = pool.Rented;
		byte[] datagram = SessionPump.Write(client, "secret"u8);
		TlsEngineStatus tooSmall = server.Read(datagram, new byte[1], out _, out _);
		byte[] message = SessionPump.Read(server, datagram);

		// The protected records of the handshake open in buffers of the pool's, as does a DTLS 1.3 record that the caller's buffer cannot take, before its type tells that it carries application data.
		// Each buffer is as long as what opening its record writes, which a datagram bounds, and goes back with that cleared, as it holds plaintext.
		await Assert.That(rentedForHandshake).IsGreaterThan(0);
		await Assert.That(tooSmall).IsEqualTo(TlsEngineStatus.DestinationTooSmall);
		await Assert.That(Encoding.UTF8.GetString(message)).IsEqualTo("secret");
		await Assert.That(pool.Returned).IsEqualTo(pool.Rented);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
		await Assert.That(pool.LargestRent).IsLessThanOrEqualTo(new DtlsEngineOptions().DatagramMtu);
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task ApplicationData_IsWrittenAndReadWithoutAllocating(DtlsProtocols protocol, bool connectionIds)
	{
		const int records = 1024;
		DtlsEngineOptions? clientOptions = connectionIds ? new DtlsEngineOptions { ConnectionId = new byte[] { 1, 2, 3, 4 } } : null;
		DtlsEngineOptions? serverOptions = connectionIds ? new DtlsEngineOptions { ConnectionId = new byte[] { 5, 6, 7, 8 } } : null;
		using DtlsEngine client = ClientEngine(protocol, clientOptions);
		using DtlsEngine server = ServerEngine(options: serverOptions);
		new SessionPump(client, server).Handshake();
		byte[] message = new byte[1000];
		byte[] received = new byte[1000];
		byte[][] datagrams = [.. Enumerable.Range(0, records + 1).Select(static _ => new byte[1200])];
		int[] lengths = new int[datagrams.Length];
		// The first record of each direction fills the buffers the engine keeps for the next ones.
		client.Write(message, datagrams[0], out lengths[0]);
		server.Read(datagrams[0].AsSpan(0, lengths[0]), received, out _, out _);
		long before = GC.GetAllocatedBytesForCurrentThread();
		for (int record = 1; record <= records; ++record)
		{
			client.Write(message, datagrams[record], out lengths[record]);
		}

		long writing = GC.GetAllocatedBytesForCurrentThread() - before;
		before = GC.GetAllocatedBytesForCurrentThread();
		for (int record = 1; record <= records; ++record)
		{
			server.Read(datagrams[record].AsSpan(0, lengths[record]), received, out _, out _);
		}

		long reading = GC.GetAllocatedBytesForCurrentThread() - before;

		// Application data is sealed and opened in the caller's buffers, so a record allocates nothing, either way.
		await Assert.That(writing).IsLessThan(AllocationMeasurement.CollectionSlack);
		await Assert.That(reading).IsLessThan(AllocationMeasurement.CollectionSlack);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task FieldTooLongForItsEncoding_FailsTheSessionWithInternalError(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		// Stands for a value of the peer's that does not fit where the session writes it, as a HelloRetryRequest cookie in the ClientHello would.
		server.Core.OutgoingMessageFilter = static (type, body) =>
		{
			if (type is HandshakeType.ServerHello)
			{
				new BufferWriter().WriteVector8(new byte[byte.MaxValue + 1]);
			}

			return body;
		};

		TlsAlertDescription? serverAlert = ConformanceHandshake.Refusal(new SessionPump(client, server), server);
		TlsAlertDescription? clientAlert = ConformanceHandshake.Refusal(() => SessionPump.Receive(client, SessionPump.Drain(server)));

		// RFC 9846, Section 6.2: the session fails with internal_error and tells the peer, which would otherwise wait for its timeout.
		await Assert.That(serverAlert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(clientAlert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	public async Task UInt24OfMoreThan24Bits_IsNotWrittenUnderItsLow24Bits()
	{
		byte[] destination = new byte[3];

		// A 24-bit field encodes 2^24 as zero, leaving the body to be misread as subsequent messages.
		await Assert.That(() => new BufferWriter().WriteUInt24(MaxUInt24 + 1)).Throws<EncodingLimitException>();
		await Assert.That(() => BufferWriter.WriteUInt24(destination, MaxUInt24 + 1)).Throws<EncodingLimitException>();
		await Assert.That(destination).IsEquivalentTo(new byte[3], EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		BufferWriter.WriteUInt24(destination, MaxUInt24);
		await Assert.That(Convert.ToHexString(destination)).IsEqualTo("FFFFFF");
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HandshakeMessageLongerThanItsHeaderTells_FailsTheSessionWithInternalError(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// Stands for a message of the session's own longer than the 2^24-1 bytes that the length of a handshake header tells, as the Certificate of a chain of 16 MiB would be.
		peers.Server.Core.OutgoingMessageFilter = static (type, body) => type is HandshakeType.Certificate ? new byte[MaxUInt24 + 1] : body;

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(peers, peers.Server);

		// RFC 9846, Section 4: the length of the body has 24 bits, so the message cannot go out, nor go into the transcript, under a length that tells of only its low 24 bits, which the client would read as an empty Certificate followed by bytes of no message; the session fails with internal_error instead (RFC 9846, Section 6.2).
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(peers.Client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	public async Task ChainTooLongForACertificateMessage_IsRefused()
	{
		Certificate leaf = TestCredentials.Decode(Cert);
		// A self-signed leaf is its own issuer, so its copies form a chain in order; their encodings alone exceed the 2^24-1 bytes of a Certificate message.
		Certificate[] chain = [.. Enumerable.Repeat(leaf, MaxUInt24 / leaf.Encoded.Length + 1)];

		// RFC 9846, Section 4: a handshake message holds at most 2^24-1 bytes, so the context refuses a chain that no Certificate carries, rather than leave each handshake that would send it to fail.
		await Assert.That(() => TlsCertificateContext.Create(chain, TestCredentials.PrivateKey(Cert))).Throws<ArgumentException>().WithParameterName("chain");
		await Assert.That(TlsCertificateContext.Create([leaf, leaf], TestCredentials.PrivateKey(Cert)).IntermediateCertificates).Count().IsEqualTo(1);
	}

	[Test]
	[Covers("6347-4.2.1-1")]
	[Covers("6347-4.2.1-14")]
	[Covers("6347-4.2.1-16")]
	[Covers("6347-4.2.1-19")]
	[Covers("6347-5-1")]
	[Covers("9147-11-2")]
	public async Task Dtls12CookieFromAnotherSession_IsAnsweredWithAFreshCookie()
	{
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine first = new(serverContext);
		using DtlsEngine second = new(serverContext);
		byte[] buffer = new byte[4096];

		client.Handshake([], out _);
		client.DrainPendingOutput(buffer, out int length);
		first.Handshake(buffer.AsSpan(0, length), out _);
		first.DrainPendingOutput(buffer, out length);
		client.Handshake(buffer.AsSpan(0, length), out _);
		client.DrainPendingOutput(buffer, out length);

		// RFC 9147, Section 11: the cookie from one session proves nothing to another, which may serve another address.
		second.Handshake(buffer.AsSpan(0, length), out _);
		second.DrainPendingOutput(buffer, out length);

		await Assert.That((HandshakeType)buffer[RecordProtection.Dtls12HeaderSize]).IsEqualTo(HandshakeType.HelloVerifyRequest);
	}

	[Test]
	[Covers("6347-4.2.1-2")]
	[CoversIndirectly("6347-4.2.1-4")]
	[CoversIndirectly("6347-4.2.1-5")]
	[Covers("6347-4.2.1-6")]
	[CoversIndirectly("6347-4.2.6-2")]
	[Covers("9147-5.1-6")]
	[Covers("9846-4.3.2-1")]
	[Covers("9846-4.3.2-2")]
	[Covers("9846-9.2-2")]
	public async Task SessionGivenTheAddress_AcceptsTheCookieFromVerifyClientHello()
	{
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		SocketAddress address = new IPEndPoint(IPAddress.Loopback, 5684).Serialize();
		byte[] buffer = new byte[4096];
		byte[] response = new byte[4096];

		client.Handshake([], out _);
		client.DrainPendingOutput(buffer, out int length);
		DtlsClientHelloStatus first = serverContext.VerifyClientHello(buffer.AsSpan(0, length), address, response, out int written);
		client.Handshake(response.AsSpan(0, written), out _);
		client.DrainPendingOutput(buffer, out length);
		DtlsClientHelloStatus second = serverContext.VerifyClientHello(buffer.AsSpan(0, length), address, response, out _);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { RemoteAddress = address });
		server.Handshake(buffer.AsSpan(0, length), out _);
		new SessionPump(client, server).Exchange();

		await Assert.That(first).IsEqualTo(DtlsClientHelloStatus.CookieRequested);
		await Assert.That(second).IsEqualTo(DtlsClientHelloStatus.Accepted);
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-5.2-C1")]
	public async Task HandshakeMessageSequence_DoesNotWrap()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();
		byte[] buffer = new byte[2048];
		int sent = 0;

		// message_seq has 16 bits, so a long-lived session runs out of message numbers rather than reuse one.
		AlertException? failure = await Assert.That(() =>
		{
			for (; sent <= ushort.MaxValue; ++sent)
			{
				server.Core.SendPostHandshakeMessage(HandshakeType.NewConnectionId, [0, 0, 1]);
				while (server.HasPendingOutput)
				{
					server.DrainPendingOutput(buffer, out _);
				}
			}
		}).Throws<AlertException>();

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(sent).IsLessThan(ushort.MaxValue + 1);
	}

	[Test]
	[Covers("5246-7.4.1.2-4")]
	[Covers("9147-5.3-1")]
	public async Task Server_ExposesTheReceivedClientHello()
	{
		using DtlsEngine client = ClientEngine();
		using DtlsEngine server = ServerEngine();
		byte[] datagram = new byte[1200];

		client.Handshake([], out _);
		client.DrainPendingOutput(datagram, out int length);
		server.Handshake(datagram.AsSpan(0, length), out _);
		byte[] hello = new byte[server.GetClientHelloLength()];
		bool copied = server.TryGetClientHelloBytes(hello, out int written);
		bool copiedShort = server.TryGetClientHelloBytes(new byte[hello.Length - 1], out _);

		await Assert.That(hello.Length).IsGreaterThan(34);
		await Assert.That(copied).IsTrue();
		await Assert.That(written).IsEqualTo(hello.Length);
		// A DTLS 1.3 ClientHello uses DTLS 1.2 in legacy_version (RFC 9147, Section 5.3).
		await Assert.That(hello[0]).IsEqualTo((byte)0xfe);
		await Assert.That(hello[1]).IsEqualTo((byte)0xfd);
		await Assert.That(copiedShort).IsFalse();
	}

	[Test]
	[Covers("5246-6.2.1-3")]
	[Covers("9846-5.1-9")]
	[Covers("9846-5.4-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task EmptyHandshakeMessage_IsSentWhenTheRecordOrDatagramIsNearlyFull(TestProtocol protocol)
	{
		// The identity hint moves the end of ServerKeyExchange through the last bytes of a record of 512 bytes, the max_fragment_length of the TLS client, or of the first datagram of 256 bytes in DTLS, where the empty ServerHelloDone that follows must start a new one.
		// The TLS client sends no record_size_limit, so that the server holds its unprotected records to the length too (RFC 6066, Section 4), rather than ignore it for record_size_limit, which bounds only protected records (RFC 8449, Sections 4 and 5).
		const TlsCipherSuite suite = TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256;
		DtlsEngineOptions? options = protocol.IsStream ? null : new DtlsEngineOptions { DatagramMtu = 256 };
		List<int> stalled = [];
		List<int> emptyRecords = [];
		int alone = 0;
		for (int hintLength = 1; hintLength <= (protocol.IsStream ? 520 : 200); ++hintLength)
		{
			DtlsClientOptions clientOptions = PskClientOptions(protocol, suite);
			clientOptions.MaxFragmentLength = protocol.IsStream ? 512 : null;
			DtlsServerOptions serverOptions = PskServerOptions(suite);
			serverOptions.PskIdentityHint = new byte[hintLength];
			using ProtocolPeers peers = new(protocol, clientOptions, serverOptions, options);
			if (protocol.IsStream)
			{
				peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(static extensions => HandshakeEdits.Without(extensions, ExtensionType.RecordSizeLimit), stream: true);
			}

			try
			{
				peers.Handshake();
			}
			catch (InvalidOperationException)
			{
				stalled.Add(hintLength);
				continue;
			}

			if (protocol.IsStream)
			{
				// The records before the server's ChangeCipherSpec go unprotected, so their content shows on the wire.
				List<TlsRecord> records = [.. ConformanceHandshake.TlsRecords(peers.ServerSent).TakeWhile(static record => record.Type is not ContentType.ChangeCipherSpec)];
				if (records.Exists(static record => record.Payload.Length is 0))
				{
					emptyRecords.Add(hintLength);
				}

				alone += records.Count(static record => record.Payload.AsSpan().SequenceEqual((byte[])[(byte)HandshakeType.ServerHelloDone, 0, 0, 0]));
			}
		}

		await Assert.That(string.Join(",", stalled)).IsEqualTo("");
		await Assert.That(string.Join(",", emptyRecords)).IsEqualTo("");
		// Some hint lengths fill the record up to the ServerHelloDone, which then goes in a record of its own.
		await Assert.That(alone > 0).IsEqualTo(protocol.IsStream);
	}

	[Test]
	[RunsTls]
	[Covers("5246-6.2.1-1")]
	public async Task ServerFlightOf12_SharesRecords_AndSplitsAMessageWhereARecordIsFull()
	{
		// A ServerKeyExchange longer than the 512 bytes of the client's max_fragment_length, which a server that gets no record_size_limit holds its unprotected records to (RFC 6066, Section 4); TLS has no datagrams that would split the flight otherwise, as FlightTests check for DTLS.
		const TlsCipherSuite suite = TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256;
		DtlsClientOptions clientOptions = PskClientOptions(TestProtocol.Tls12, suite);
		clientOptions.MaxFragmentLength = 512;
		// A client that keeps no session, so that no NewSessionTicket follows the flight before the ChangeCipherSpec.
		clientOptions.AllowResumption = false;
		DtlsServerOptions serverOptions = PskServerOptions(suite);
		serverOptions.PskIdentityHint = new byte[600];
		using ProtocolPeers peers = new(TestProtocol.Tls12, clientOptions, serverOptions);
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(static extensions => HandshakeEdits.Without(extensions, ExtensionType.RecordSizeLimit), stream: true);

		peers.Handshake();
		List<TlsRecord> records = [.. ConformanceHandshake.TlsRecords(peers.ServerSent).TakeWhile(static record => record.Type is not ContentType.ChangeCipherSpec)];
		List<WireMessage> messages = ConformanceHandshake.PlaintextMessages(TestProtocol.Tls12, peers.ServerSent);
		int serverHello = 4 + messages[0].Body.Length;

		// RFC 5246, Section 6.2.1: the messages of the flight share records, and the ServerKeyExchange, which the first record has no room for whole, goes on in the second, which the ServerHelloDone ends.
		await Assert.That(string.Join(",", messages.Select(static message => message.Type))).IsEqualTo("ServerHello,ServerKeyExchange,ServerHelloDone");
		await Assert.That(string.Join(",", records.Select(static record => record.Payload.Length))).IsEqualTo($"512,{serverHello + 4 + messages[1].Body.Length + 4 - 512}");
		await Assert.That(records[0].Payload[serverHello]).IsEqualTo((byte)HandshakeType.ServerKeyExchange);
		await Assert.That(Convert.ToHexString(records[1].Payload.AsSpan(records[1].Payload.Length - 4))).IsEqualTo("0E000000");
	}

	[Test]
	[Covers("6347-4.2.4-1")]
	public async Task Dtls12_OnlyTheSenderOfTheLastFlightAnswersARetransmission()
	{
		ManualTimeProvider time = new();
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12, new DtlsEngineOptions { TimeProvider = time });
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		for (int flight = 0; flight < 2; ++flight)
		{
			SessionPump.Receive(server, SessionPump.Drain(client));
			SessionPump.Receive(client, SessionPump.Drain(server));
		}

		// The server's final flight is late, so the client's timer sends its own again.
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> finalFlight = SessionPump.Drain(server);
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer is armed."));
		client.HandleTimeout();
		SessionPump.Receive(server, SessionPump.Drain(client));
		bool serverAnswered = server.HasPendingOutput;
		List<byte[]> repeated = SessionPump.Drain(server);
		SessionPump.Receive(client, finalFlight);
		SessionPump.Receive(client, repeated);

		// RFC 6347, Section 4.2.4: the server sent the last flight, so it alone answers a repeated final flight; a client that answered too would bounce the flights back and forth.
		await Assert.That(serverAnswered).IsTrue();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(client.HasPendingOutput).IsFalse();
	}

	[Test]
	[Covers("5246-6.2.1-1")]
	[Covers("6347-4.1.1-1")]
	[Covers("6347-4.2.3-1")]
	[Covers("6347-4.2.3-2")]
	[Covers("6347-4.2.3-3")]
	[Covers("7925-A.1-1")]
	[Covers("9147-4.3-1")]
	[Covers("9147-4.3-2")]
	[Covers("9147-4.3-3")]
	[Covers("9147-4.3-6")]
	[Covers("9147-5.5-2")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task EveryDatagram_FitsTheMtu(DtlsProtocols protocol)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		DtlsEngineOptions options = new() { DatagramMtu = 256 };
		using DtlsEngine client = new(clientContext, options);
		using DtlsEngine server = new(serverContext, options);
		SessionPump pump = new(client, server);
		pump.Handshake();

		// In DTLS 1.3 the hybrid key shares are larger than the MTU, so the ClientHello and ServerHello that carry them must be fragmented, as must the Certificate in either version.
		await Assert.That(pump.ClientDatagrams.Concat(pump.ServerDatagrams).Max(static datagram => datagram.Length)).IsLessThanOrEqualTo(256);
	}

	[Test]
	[Covers("6347-4.1.1-C2")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task EveryDatagram_HoldsWholeRecordsFromItsFirstByteToItsLast(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		SessionPump pump = new(client, server);
		pump.Handshake();

		List<int?> records = [.. pump.ClientDatagrams.Concat(pump.ServerDatagrams).Select(CountRecords)];

		// RFC 6347, Section 4.1.1: "the first byte of the datagram payload must be the beginning of a record", and the next one starts where it ends.
		await Assert.That(records).All(static count => count > 0);
		await Assert.That(records.Max() ?? 0).IsGreaterThan(1);
	}

	/// <summary>How many records a datagram holds, framed one after another from its first byte to its last; null when some bytes do not frame.</summary>
	private static int? CountRecords(byte[] datagram)
	{
		int count = 0;
		ReadOnlySpan<byte> rest = datagram;
		while (!rest.IsEmpty)
		{
			if (!RecordFramer.TryRead(rest, 0, out RawRecord record))
			{
				return null;
			}

			rest = rest.Slice(record.Length);
			++count;
		}

		return count;
	}

	[Test]
	public async Task DrainPendingOutput_WritesSeveralDatagramsAtOnce()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256 });
		StartServerFlight(client, server);
		byte[] buffer = new byte[8192];
		int[] lengths = new int[64];

		TlsEngineStatus tooSmall = server.DrainPendingOutput(new byte[16], lengths, out int noDatagrams, out _);
		TlsEngineStatus status = server.DrainPendingOutput(buffer, lengths, out int count, out int written);
		List<TlsEngineStatus> statuses = [];
		int offset = 0;
		for (int i = 0; i < count; ++i)
		{
			statuses.Add(client.Handshake(buffer.AsSpan(offset, lengths[i]), out _));
			offset += lengths[i];
		}

		await Assert.That(tooSmall).IsEqualTo(TlsEngineStatus.DestinationTooSmall);
		await Assert.That(noDatagrams).IsEqualTo(0);
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
		// A 256-byte MTU splits the flight with the certificate across datagrams, and each fits the MTU.
		await Assert.That(count).IsGreaterThan(1);
		await Assert.That(lengths.AsSpan(0, count).ToArray()).All(static length => length <= 256);
		await Assert.That(offset).IsEqualTo(written);
		await Assert.That(server.HasPendingOutput).IsFalse();
		// The client reassembled the flight from the slices up to the certificate check.
		await Assert.That(statuses).Contains(TlsEngineStatus.NeedsCertificateValidation);
	}

	[Test]
	public async Task DrainPendingOutput_StopsWhenTheLengthsAreFull()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine(options: new DtlsEngineOptions { DatagramMtu = 256 });
		StartServerFlight(client, server);

		server.DrainPendingOutput(new byte[8192], new int[1], out int count, out _);

		await Assert.That(count).IsEqualTo(1);
		await Assert.That(server.HasPendingOutput).IsTrue();
	}

	/// <summary>Runs the cookie exchange, leaving the server's flight with its certificate queued.</summary>
	private static void StartServerFlight(DtlsEngine client, DtlsEngine server)
	{
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));
		SessionPump.Receive(server, SessionPump.Drain(client));
	}

	[Test]
	[Covers("9147-5.1-2")]
	[Covers("9147-5.1-12")]
	[Covers("9147-5.1-C2")]
	[Covers("9147-11-3")]
	[Covers("9846-9.2-2")]
	public async Task Dtls13CookieForAnotherAddress_IsRefusedWithIllegalParameter()
	{
		// A P-256 key share keeps each ClientHello within one datagram.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(clientOptions);
		SocketAddress first = new IPEndPoint(IPAddress.Loopback, 5684).Serialize();
		SocketAddress second = new IPEndPoint(IPAddress.Loopback, 5685).Serialize();
		byte[] response = new byte[4096];
		client.Handshake([], out _);
		serverContext.VerifyClientHello(SessionPump.Drain(client).Single(), first, response, out int written);
		client.Handshake(response.AsSpan(0, written), out _);

		// The client moved between its two ClientHellos, so the cookie does not hold for its new address.
		DtlsClientHelloStatus status = serverContext.VerifyClientHello(SessionPump.Drain(client).Single(), second, response, out written);
		TlsException? failure = await Assert.That(() => client.Handshake(response.AsSpan(0, written).ToArray(), out _)).Throws<TlsException>();

		// RFC 9147, Section 5.1: the client may start over without the cookie.
		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Rejected);
		await Assert.That(failure?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-5.2-4")]
	[Covers("9846-4-2")]
	public async Task HelloVerifyRequestAfterAHelloRetryRequest_IsRefused()
	{
		using DtlsEngine client = ClientEngine();
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		SessionPump.Receive(client, SessionPump.Drain(server));

		// The client offered DTLS 1.2 too, but after the server's HelloRetryRequest it is in a DTLS 1.3 handshake.
		byte[] verifyRequest = ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.HelloVerifyRequest, 1, HelloVerifyRequest.Encode([1, 2, 3, 4]), 100);
		TlsException? failure = await Assert.That(() => client.Handshake(verifyRequest, out _)).Throws<TlsException>();

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-4-2")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HandshakeMessageInPlaceOfTheServerHello_IsRefusedWithUnexpectedMessage(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Start();
		// An unprotected ServerHelloDone where the client waits for the ServerHello or a HelloRetryRequest, or in DTLS a HelloVerifyRequest too.
		byte[] message = ConformanceHandshake.EncodePlaintextMessage(protocol, HandshakeType.ServerHelloDone, []);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Client, [message]));

		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(peers.Client.Core.IsFaulted).IsTrue();
	}

	[Test]
	[Covers("9846-4.3.2-1")]
	[Covers("9846-9.2-2")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HelloRetryRequest_CarriesACookie_WhichTheSecondClientHelloEchoes(TestProtocol protocol)
	{
		// No key share, so that a server of either protocol asks for one with a HelloRetryRequest.
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.InitialKeyShareGroups = [];
		using ProtocolPeers peers = new(protocol, clientOptions, ServerOptions());
		List<(HandshakeType Type, byte[] Body)> sent = HandshakeEdits.RecordMessages(peers.Client);

		peers.Handshake();
		ServerHello retry = ConformanceHandshake.ReadServerHello(protocol, peers.ServerSent[0]) ?? throw new InvalidOperationException("No HelloRetryRequest.");
		List<ClientHello> hellos = HandshakeEdits.ClientHellos(protocol, sent);
		byte[] cookie = retry.FindExtension(ExtensionType.Cookie) ?? [];

		// RFC 9846, Section 4.3.2: the server keeps its state in the cookie of the HelloRetryRequest, which the client sends back as it is.
		await Assert.That(retry.IsHelloRetryRequest).IsTrue();
		await Assert.That(cookie.Length).IsGreaterThan(2);
		await Assert.That(hellos).Count().IsEqualTo(2);
		await Assert.That(hellos[0].FindExtension(ExtensionType.Cookie)).IsNull();
		await Assert.That(Convert.ToHexString(hellos[1].FindExtension(ExtensionType.Cookie) ?? [])).IsEqualTo(Convert.ToHexString(cookie));
	}

	[Test]
	[Covers("5246-7.2.2-C3")]
	[Covers("5246-7.2.2-C4")]
	[Covers("5246-7.4.1.1-3")]
	[Covers("5246-7.4.1.1-C1")]
	[Covers("5746-3.7-1")]
	[Covers("5746-4.2-1")]
	[Covers("5746-4.2-2")]
	[Covers("5746-4.4-1")]
	[Covers("5746-5-1")]
	[Covers("7925-17-1")]
	[Covers("7925-17-2")]
	[Covers("9846-4.2.2-4")]
	[Covers("9846-4.2.2-5")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	public async Task RenegotiationOf12_IsAnsweredWithAWarning(TestProtocol protocol, bool clientStarts)
	{
		using ProtocolPeers peers = Connect(protocol);
		(TlsEngineBase from, TlsEngineBase to) = clientStarts ? (peers.Client, peers.Server) : (peers.Server, peers.Client);
		byte[] message = RenegotiationMessage(protocol, clientStarts ? HandshakeType.ClientHello : HandshakeType.HelloRequest, 4);

		List<byte[]> answer = peers.DeliverTo(to, [from.Core.ProtectRecord(ContentType.Handshake, message)]);
		peers.DeliverTo(from, answer);

		// RFC 5246, Section 7.2.2: a no_renegotiation warning, not a retransmission of the last flight, after which the connection goes on.
		await Assert.That(answer).HasSingleItem();
		await Assert.That(IsOneAlertRecord(protocol, answer[0])).IsTrue();
		await Assert.That(to.TryDequeueAlert(out TlsAlert sent) ? sent : default).IsEqualTo(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.NoRenegotiation, IsReceived: false));
		await Assert.That(from.TryDequeueAlert(out TlsAlert received) ? received : default).IsEqualTo(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.NoRenegotiation, IsReceived: true));
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.2.2-C3")]
	[Covers("5246-7.2.2-C4")]
	[Covers("5746-4.2-2")]
	[Covers("7925-17-2")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	public async Task RenegotiationsOf12_ThatComeWhileTheRefusalWaitsToGoOut_ShareItOverTls(TestProtocol protocol, bool clientStarts)
	{
		using ProtocolPeers peers = Connect(protocol);
		(TlsEngineBase from, TlsEngineBase to) = clientStarts ? (peers.Client, peers.Server) : (peers.Server, peers.Client);
		byte[] message = RenegotiationMessage(protocol, clientStarts ? HandshakeType.ClientHello : HandshakeType.HelloRequest, 0);

		// Three requests in records of their own reach the receiver before it sends anything, as from a peer that does not read, and one more after its answer went out.
		for (int i = 0; i < 3; ++i)
		{
			peers.Receive(to, from.Core.ProtectRecord(ContentType.Handshake, message));
		}

		List<byte[]> first = peers.Drain(to);
		List<byte[]> second = peers.DeliverTo(to, [from.Core.ProtectRecord(ContentType.Handshake, message)]);
		peers.DeliverTo(from, [.. first, .. second]);
		List<TlsAlert> sent = [.. (to.DequeueAlerts() ?? []).Where(static alert => !alert.IsReceived)];
		List<TlsAlert> received = [.. (from.DequeueAlerts() ?? []).Where(static alert => alert.IsReceived)];

		// RFC 5246, Section 7.2.2: in TLS the requests that come before the no_renegotiation warning goes out share it, which reaches the peer after all of them, and the one that comes after it gets one of its own, so that a peer that reads nothing makes no more queue.
		// In DTLS each gets one, as a datagram may be lost.
		int refusals = protocol.IsStream ? 2 : 4;
		await Assert.That(first).Count().IsEqualTo(protocol.IsStream ? 1 : 3);
		await Assert.That(first.Concat(second)).All(bytes => IsOneAlertRecord(protocol, bytes));
		await Assert.That(sent).IsEquivalentTo(Enumerable.Repeat(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.NoRenegotiation, IsReceived: false), refusals), EqualityComparer<TlsAlert>.Default, CollectionOrdering.Matching);
		await Assert.That(received).IsEquivalentTo(Enumerable.Repeat(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.NoRenegotiation, IsReceived: true), refusals), EqualityComparer<TlsAlert>.Default, CollectionOrdering.Matching);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.2.2-C3")]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	public async Task RenegotiationMessageOf12FromTheWrongSide_IsRefusedWithUnexpectedMessage(TestProtocol protocol, bool clientSends)
	{
		using ProtocolPeers peers = Connect(protocol);
		(TlsEngineBase from, TlsEngineBase to) = clientSends ? (peers.Client, peers.Server) : (peers.Server, peers.Client);
		// A HelloRequest from the client, or a ClientHello from the server, protected, whose message_seq 0 in DTLS would pass for a retransmission of the first message of the handshake.
		byte[] message = RenegotiationMessage(protocol, clientSends ? HandshakeType.HelloRequest : HandshakeType.ClientHello, 4);

		TlsAlertDescription? alert = ConformanceHandshake.Refusal(() => peers.DeliverTo(to, [from.Core.ProtectRecord(ContentType.Handshake, message)]));

		// RFC 5246, Section 7.2.2: no_renegotiation answers a HelloRequest that a client receives, or a ClientHello that a server does; either message from the other side asks for no renegotiation, and is an unexpected message, which ends the connection.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(to.Core.IsFaulted).IsTrue();
		await Assert.That(to.TryDequeueAlert(out TlsAlert sent) ? sent : default).IsEqualTo(new TlsAlert(TlsAlertLevel.Fatal, TlsAlertDescription.UnexpectedMessage, IsReceived: false));
	}

	[Test]
	[Covers("9846-6.1-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task RenegotiationOf12_ThatArrivesAfterTheCloseNotify_IsNotRefused(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.HelloRequest, []);
		List<byte[]> request = peers.Drain(peers.Server);
		peers.Client.Shutdown();
		peers.Client.DequeueAlerts();

		foreach (byte[] bytes in request)
		{
			peers.Receive(peers.Client, bytes);
		}

		// The client closed its write side with close_notify (RFC 9846, Section 6.1), so it reads the request, and sends nothing more, the no_renegotiation warning that would refuse it included (RFC 5246, Section 7.2.2).
		await Assert.That(peers.Drain(peers.Client)).IsEmpty();
		await Assert.That(peers.Client.DequeueAlerts()).IsNull();
		await Assert.That(peers.Client.Core.IsFaulted).IsFalse();
	}

	[Test]
	[Covers("9846-6.1-6")]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FatalErrorAfterTheCloseNotify_FailsTheSessionWithoutAnAlert(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		// A protected ChangeCipherSpec, which no peer sends after the handshake: an unexpected message.
		byte[] invalid = peers.Client.Core.ProtectRecord(ContentType.ChangeCipherSpec, [1]);
		peers.Server.Shutdown();
		peers.Server.DequeueAlerts();

		TlsException? failure = await Assert.That(() => peers.Receive(peers.Server, invalid)).Throws<TlsException>();

		// The server fails as ever (RFC 9846, Section 6.2), but its write side is closed: no alert follows its close_notify (Section 6.1), and the exception tells none either, rather than the unexpected_message that did not go out.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.ProtocolError);
		await Assert.That(failure?.Alert).IsNull();
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(peers.Drain(peers.Server)).IsEmpty();
		await Assert.That(peers.Server.DequeueAlerts()).IsNull();
		await Assert.That(peers.Server.Core.FailureAlert).IsNull();
	}

	[Test]
	[Covers("9846-6-4")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FailureThatTheClockFailsToTime_StillFailsTheSession_AndSendsItsAlertOnce(TestProtocol protocol)
	{
		FailingClock clock = new();
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions(), new DtlsEngineOptions { TimeProvider = clock });
		peers.Handshake();
		// Each side takes records under the application keys, the first of which has a DTLS 1.3 session retire the keys of the handshake, which it then removes, long after, as it reads the next: from then on its records are read without a reading of the clock.
		peers.Exchange("data"u8);
		clock.Advance(TimeSpan.FromMinutes(5));
		peers.Exchange("data"u8);
		peers.Server.DequeueAlerts();
		// A protected ChangeCipherSpec, which no peer sends after the handshake: an unexpected message, which the server reads while its clock throws.
		byte[] invalid = peers.Client.Core.ProtectRecord(ContentType.ChangeCipherSpec, [1]);
		bool heldExporterSecret = peers.Server.Core.HoldsExporterSecret;
		clock.Fails = true;

		TlsException? failure = await Assert.That(() => peers.Receive(peers.Server, invalid)).Throws<TlsException>();
		TlsException? again = await Assert.That(() => peers.Receive(peers.Server, invalid)).Throws<TlsException>();
		clock.Fails = false;

		// The session fails with its own failure, which is what the caller acts on, rather than the clock's, sends its alert and forgets its secrets (RFC 9846, Section 6), as with a clock that throws nothing; only the alert goes out once, as nothing could pace its resending or end it.
		await Assert.That(failure?.Error).IsEqualTo(TlsError.ProtocolError);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(again).IsSameReferenceAs(failure);
		await Assert.That(peers.Server.Core.IsFaulted).IsTrue();
		await Assert.That(peers.Drain(peers.Server)).IsNotEmpty();
		await Assert.That(string.Join(",", (peers.Server.DequeueAlerts() ?? []).Select(static alert => $"{alert.Description}:{alert.IsReceived}"))).IsEqualTo("UnexpectedMessage:False");
		await Assert.That(peers.Server.Core.FailureAlert).IsNull();
		await Assert.That(heldExporterSecret).IsTrue();
		await Assert.That(peers.Server.Core.HoldsExporterSecret).IsFalse();
	}

	/// <summary>The call of an engine that handles input, in which a test has the clock throw.</summary>
	public enum InputCall
	{
		/// <summary>Handshake of the server, with the client's Finished.</summary>
		Handshake,

		/// <summary>Read of the client, with what the server sends once it completed its handshake.</summary>
		Read,

		/// <summary>HandleTimeout of a DTLS client, once the handshake completed.</summary>
		HandleTimeout
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls13, InputCall.Handshake)]
	[Arguments(TestProtocol.Tls13, InputCall.Read)]
	[Arguments(TestProtocol.Dtls13, InputCall.Handshake)]
	[Arguments(TestProtocol.Dtls13, InputCall.Read)]
	[Arguments(TestProtocol.Dtls13, InputCall.HandleTimeout)]
	public async Task InputThatTheEngineHandlesWhileItsClockThrows_FailsTheSessionWithInternalError_AndEachCallAfterThrowsWhatTheClockThrew(TestProtocol protocol, InputCall call)
	{
		FailingClock clock = new();
		// A DTLS server answers the first ClientHello with its flight rather than with a cookie.
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), WithCookie(protocol, ServerOptions(), cookieRequired: false), new DtlsEngineOptions { TimeProvider = clock });
		// What an engine handles while its clock throws: the client's Finished, with which the server completes its handshake, which it timestamps, and issues its tickets, which it dates; what the server sends once it completed its handshake, which the client has yet to take: the tickets, whose time of receipt the client reads, and in DTLS the ACK of the client's Finished, whose round trip it times; or the client's timers, which read the clock first.
		List<byte[]> input = [];
		TlsEngineBase failing = peers.Client;
		if (call is InputCall.Handshake)
		{
			input = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start()));
			failing = peers.Server;
		}
		else if (call is InputCall.Read)
		{
			input = peers.Start();
			TlsEngineBase receiver = peers.Server;
			while (!peers.Client.IsHandshakeComplete || !peers.Server.IsHandshakeComplete)
			{
				input = peers.DeliverTo(receiver, input);
				receiver = receiver == peers.Server ? peers.Client : peers.Server;
			}
		}
		else
		{
			peers.Handshake();
		}

		TlsEngineBase peer = failing == peers.Client ? peers.Server : peers.Client;
		failing.DequeueAlerts();
		clock.Fails = true;

		ClockFailure? failure = await Assert.That(() =>
		{
			if (call is InputCall.HandleTimeout)
			{
				((DtlsEngine)failing).HandleTimeout();
			}
			else
			{
				_ = peers.DeliverTo(failing, input);
			}
		}).Throws<ClockFailure>();
		clock.Fails = false;

		// RFC 9846, Section 6.2: the engine, which the clock may have left halfway through the input, fails with internal_error, which it queues to send, and with what the clock threw, which the call throws as it is, and every call after it.
		await Assert.That(failing.Core.Failure).IsSameReferenceAs(failure);
		await Assert.That(string.Join(",", (failing.DequeueAlerts() ?? []).Select(static alert => $"{alert.Description}:{alert.IsReceived}"))).IsEqualTo("InternalError:False");
		List<byte[]> alert = peers.Drain(failing);
		await Assert.That(alert).IsNotEmpty();
		ClockFailure? reading = await Assert.That(() => failing.Read("data"u8, new byte[TlsEngineBase.MaxPlaintextRecordSize], out _, out _)).Throws<ClockFailure>();
		await Assert.That(reading).IsSameReferenceAs(failure);
		ClockFailure? writing = await Assert.That(() => peers.Write(failing, "data"u8)).Throws<ClockFailure>();
		await Assert.That(writing).IsSameReferenceAs(failure);
		ClockFailure? shuttingDown = await Assert.That(() => failing.Shutdown()).Throws<ClockFailure>();
		await Assert.That(shuttingDown).IsSameReferenceAs(failure);
		TlsException? atPeer = await Assert.That(() => peers.DeliverTo(peer, alert)).Throws<TlsException>();
		await Assert.That(atPeer?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("6066-3-1")]
	[Covers("6066-3-2")]
	[Covers("6066-3-8")]
	[Covers("9325-3.7-1")]
	[Covers("9846-4.5.1.2-8")]
	[Covers("9846-9.2-7")]
	[Covers("9846-9.2-18")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task TargetHostName_IsSentWithALabelsAndWithoutTheTrailingDot(TestProtocol protocol)
	{
		// A server whose certificate names the host, which a server refuses to serve otherwise (RFC 9325, Section 3.7).
		using X509Certificate2 named = TestCertificateFactory.CreateEcdsaSelfSigned("CN=xn--bcher-kva.example", static names => names.AddDnsName("xn--bcher-kva.example"));
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = Trusting(named);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(named)];
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		peers.Client.TargetHostName = "bücher.example.";

		peers.Handshake();
		byte[] serverName = ConformanceHandshake.ClientHelloIn(protocol, peers.ClientSent).FindExtension(ExtensionType.ServerName) ?? [];
		byte[] expected = [0, 24, 0, 0, 21, .. "xn--bcher-kva.example"u8];

		// RFC 6066, Section 3: ASCII, with A-labels for U-labels, and no trailing dot, as the one host_name of server_name_list; the client validates the certificate for that name.
		await Assert.That(peers.Client.TargetHostName).IsEqualTo("xn--bcher-kva.example");
		await Assert.That(peers.Server.TargetHostName).IsEqualTo("xn--bcher-kva.example");
		await Assert.That(Convert.ToHexString(serverName)).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("6066-3-8")]
	[MatrixDataSource]
	public async Task TargetHost_EndingInTheFullStopOfAnotherScript_IsSentWithoutTheTrailingDot([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix("\u3002", "\uFF0E", "\uFF61")] string fullStop)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.TargetHost = "example.com" + fullStop;
		byte[] serverName = ConformanceHandshake.FirstClientHello(protocol, options).FindExtension(ExtensionType.ServerName) ?? [];
		byte[] expected = [0, 14, 0, 0, 11, .. "example.com"u8];

		// IDNA maps the ideographic, full-width and half-width full stops to "." (UTS #46, Section 4), so the name ends in the dot of the root once it is in A-labels, which HostName leaves out as it does an ASCII one (RFC 6066, Section 3).
		await Assert.That(Convert.ToHexString(serverName)).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("6066-3-8")]
	[MatrixDataSource]
	public async Task TargetHost_OfADnsName_IsSentAsServerName([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix("example.com", "my_host.example", "_service.example", "xn--bcher-kva.example", "Example.COM", "xn--BCHER-kva.Example")] string name)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.TargetHost = name;
		byte[] serverName = ConformanceHandshake.FirstClientHello(protocol, options).FindExtension(ExtensionType.ServerName) ?? [];
		byte[] expected = [0, (byte)(name.Length + 3), 0, 0, (byte)name.Length, .. Encoding.ASCII.GetBytes(name.ToLowerInvariant())];

		// Underscores, which hosts of some networks have and which certificate names are matched with alike, go as other characters of a label do; letters go in lowercase, as host names compare without regard to case (RFC 4343), alike on every platform, whose IDNA lowercases the ASCII letters of a name or not.
		await Assert.That(Convert.ToHexString(serverName)).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("6066-3-8")]
	[MatrixDataSource]
	public async Task TargetHost_OfAnIpAddress_IsKeptInLowercase_AndSentAsNoServerName([Matrix(TestProtocol.Tls, TestProtocol.Dtls)] TestProtocol protocol, [Matrix("127.0.0.1", "::1", "[::1]", "2001:db8::1", "2001:DB8::A", "[2001:DB8::A]")] string address)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.TargetHost = address;
		using TlsConfigurationBase configuration = ProtocolPeers.CreateClientConfiguration(protocol, options);
		List<byte[]> flight = ProtocolPeers.FirstFlight(configuration);
		using DtlsEngine engine = ClientEngine();
		engine.TargetHostName = address;

		// RFC 6066, Section 3: "Literal IPv4 and IPv6 addresses are not permitted in "HostName"".
		// The address is the name that the certificate is validated for, which CryptoBase.X509 takes in either notation of IPv6 and compares by its octets, so its hexadecimal digits go in lowercase, as the letters of a DNS name do.
		await Assert.That(ConformanceHandshake.ClientHelloIn(protocol, flight).FindExtension(ExtensionType.ServerName)).IsNull();
		await Assert.That(engine.TargetHostName).IsEqualTo(address.ToLowerInvariant());
	}

	[Test]
	[Arguments("example.com.", "example.com")]
	[Arguments("example.com\u3002", "example.com")]
	[Arguments("a\uFF0Eb", "a.b")]
	[Arguments("bücher.example", "xn--bcher-kva.example")]
	[Arguments("my_host.example", "my_host.example")]
	[Arguments("localhost", "localhost")]
	[Arguments("Example.COM", "example.com")]
	[Arguments("My_Host.EXAMPLE.", "my_host.example")]
	[Arguments("BÜCHER.Example", "xn--bcher-kva.example")]
	[Arguments("xn--BCHER-kva.Example", "xn--bcher-kva.example")]
	public async Task TargetHost_AndTargetHostName_TakeADnsNameAlike_InLowercase(string name, string expected)
	{
		DtlsClientOptions options = ClientOptions();
		options.TargetHost = name;
		using DtlsConfiguration configuration = DtlsConfiguration.CreateClient(options);
		using DtlsEngine configured = new(configuration);
		using DtlsEngine set = ClientEngine();
		set.TargetHostName = name;

		await Assert.That(configured.TargetHostName).IsEqualTo(expected);
		await Assert.That(set.TargetHostName).IsEqualTo(expected);
	}

	[Test]
	[Arguments("empty..label")]
	[Arguments("example.com..")]
	[Arguments(".example.com")]
	[Arguments("example.com/path")]
	[Arguments("a b.example")]
	[Arguments("example.com:443")]
	[Arguments("ex@mple.com")]
	[Arguments("-start.example")]
	[Arguments("end-.example")]
	[Arguments("\u3002")]
	[Arguments("example.com\uFF61\uFF61")]
	[Arguments("1.2.3")]
	[Arguments("256.1.1.1")]
	[Arguments("1.2.3.4.")]
	[Arguments("example.0x1F")]
	[Arguments("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example")]
	public async Task InvalidTargetHostName_IsRefused_AsTargetHostAndAsTargetHostName(string name)
	{
		DtlsClientOptions options = ClientOptions();
		options.TargetHost = name;
		using DtlsEngine client = ClientEngine();

		// A name that is neither an IP address nor a DNS name would go out as no server_name, or one with an empty label, and fail only at the name check of the certificate, or not at all with a validator that pins the certificate.
		// The 64-character label is one over the limit of RFC 1035, Section 2.3.4, and the numeric last labels read as IPv4 addresses in other notations.
		ArgumentException? configured = await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentException>();
		ArgumentException? set = await Assert.That(() => client.TargetHostName = name).Throws<ArgumentException>();
		await Assert.That(configured?.ParamName).IsEqualTo(nameof(DtlsClientOptions.TargetHost));
		await Assert.That(set?.ParamName).IsEqualTo("value");
		await Assert.That(client.TargetHostName).IsEqualTo("localhost");
	}

	[Test]
	public async Task LongestTargetHostName_IsTaken_AndOneLonger_IsRefused()
	{
		// 253 characters, the most that the 255 octets of a name on the wire hold (RFC 1035, Section 2.3.4), and one more.
		string longest = string.Join('.', new string('a', 63), new string('b', 63), new string('c', 63), new string('d', 61));
		using DtlsEngine client = ClientEngine();
		client.TargetHostName = longest;

		await Assert.That(client.TargetHostName).IsEqualTo(longest);
		await Assert.That(() => client.TargetHostName = longest + "d").Throws<ArgumentException>();
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ExporterInputs_OutsideTheirLimits_AreRefused(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();
		byte[] output = new byte[32];

		// RFC 5705, Section 4: an ASCII label, so that "EXPORTER-é" and "EXPORTER-ü" cannot collide; RFC 9846, Section 7.1: at most 249 bytes.
		await Assert.That(() => client.ExportKeyingMaterial([.. "EXPORTER-"u8, 0xc3, 0xa9], output)).Throws<ArgumentException>();
		await Assert.That(() => client.ExportKeyingMaterial(Enumerable.Repeat((byte)'A', EngineCore.MaxExporterLabelLength + 1).ToArray(), output)).Throws<ArgumentException>();
		// RFC 5705, Section 4: the context length is a uint16.
		await Assert.That(() => client.ExportKeyingMaterial("EXPORTER-test"u8, new byte[ushort.MaxValue + 1], output)).Throws<ArgumentOutOfRangeException>();
	}

	[Test]
	[Covers("9846-E-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task CompletedHandshake_UsesTheExtendedMainSecret(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using ProtocolPeers peers = endpoints.CreatePeers();
		peers.Client.Handshake([], out _);
		bool before = peers.Client.UsesExtendedMainSecret || peers.Server.UsesExtendedMainSecret;
		peers.Handshake();
		using ProtocolPeers resumed = endpoints.Connect();

		// RFC 9846, Appendix E: 1.2 always negotiates the extension (RFC 7627), a resumption keeps its secret (Section 5.3), and 1.3 hashes the transcript into its secrets in any case.
		await Assert.That(before).IsFalse();
		await Assert.That(peers.Client.UsesExtendedMainSecret && peers.Server.UsesExtendedMainSecret).IsTrue();
		await Assert.That(resumed.Client.IsResumed).IsTrue();
		await Assert.That(resumed.Client.UsesExtendedMainSecret && resumed.Server.UsesExtendedMainSecret).IsTrue();
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Dtls12EmptyExporterLabel_ExportsTheSameKeysOnBothSides(bool withContext)
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();
		byte[] clientKeys = new byte[32];
		byte[] serverKeys = new byte[32];
		byte[] otherLabel = new byte[32];

		// RFC 5705, Section 4 sets the label no minimum length.
		if (withContext)
		{
			client.ExportKeyingMaterial([], "context"u8, clientKeys);
			server.ExportKeyingMaterial([], "context"u8, serverKeys);
			client.ExportKeyingMaterial("E"u8, "context"u8, otherLabel);
		}
		else
		{
			client.ExportKeyingMaterial([], clientKeys);
			server.ExportKeyingMaterial([], serverKeys);
			client.ExportKeyingMaterial("E"u8, otherLabel);
		}

		await Assert.That(clientKeys).IsEquivalentTo(serverKeys, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(clientKeys).IsNotEquivalentTo(otherLabel, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	public async Task Dtls13EmptyExporterLabel_IsRefused()
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls13);
		using DtlsEngine server = ServerEngine();
		new SessionPump(client, server).Handshake();
		byte[] output = new byte[32];

		// RFC 9846, Section 7.1: label<7..255> holds "dtls13" and the label (RFC 9147, Section 5.9), which needs a byte of its own.
		await Assert.That(() => client.ExportKeyingMaterial([], output)).Throws<ArgumentException>();
		await Assert.That(() => client.ExportKeyingMaterial([], "context"u8, output)).Throws<ArgumentException>();
	}

	[Test]
	[Covers("5705-6-1")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ExporterLabelThatTlsGivesItsOwnPrf_IsRefused(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);
		byte[] output = new byte[32];

		// RFC 5705, Section 6 reserves the TLS 1.2 PRF labels, and RFC 7627, Section 4 puts "extended master secret" in place of "master secret".
		foreach (string label in (string[])["client finished", "server finished", "master secret", "key expansion", "extended master secret"])
		{
			byte[] bytes = Encoding.ASCII.GetBytes(label);
			await Assert.That(() => peers.Client.ExportKeyingMaterial(bytes, output)).Throws<ArgumentException>();
			await Assert.That(() => peers.Server.ExportKeyingMaterial(bytes, "context"u8, output)).Throws<ArgumentException>();
		}

		// Labels are compared byte for byte, so other case or spacing is not refused.
		peers.Client.ExportKeyingMaterial("Master Secret"u8, output);
		peers.Client.ExportKeyingMaterial("master secret "u8, output);
	}

	[Test]
	public async Task SessionOptionsTheSessionsWouldRefuse_AreRefusedByListen()
	{
		using DtlsConfiguration serverContext = ServerContext();
		DtlsListenerOptions options = new() { EngineOptions = new DtlsEngineOptions { DatagramMtu = 100 } };

		// Otherwise the listener's first client fails its session on them, and with it the receive loop.
		await Assert.That(() => DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext, options)).Throws<ArgumentOutOfRangeException>();
	}

	[Test]
	[Covers("5246-7.3-3")]
	[Covers("9846-2-2")]
	[Covers("9846-4.5.3-3")]
	[Covers("9846-5.1-22")]
	[Covers("9846-F.5-5")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task ApplicationData_RequiresACompletedHandshake(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		peers.Client.Handshake([], out _);
		bool completeBefore = peers.Client.IsHandshakeComplete;

		await Assert.That(() => peers.Write(peers.Client, "data"u8)).Throws<InvalidOperationException>();
		await Assert.That(() => ReadFromNothing(peers.Client)).Throws<InvalidOperationException>();

		// RFC 9846, Appendix F.5: the application can tell when the handshake has completed, and then send its data.
		peers.Handshake();
		await Assert.That(completeBefore).IsFalse();
		await Assert.That(peers.Client.IsHandshakeComplete && peers.Server.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-E.1-3")]
	[Covers("9846-2.1-1")]
	[Covers("9846-4.2.1-4")]
	[Covers("9846-E.2-3")]
	[Arguments(DtlsProtocols.Dtls13, TlsAlertDescription.HandshakeFailure)]
	[Arguments(DtlsProtocols.Dtls12, TlsAlertDescription.ProtocolVersion)]
	public async Task ClientHelloThatCannotBeNegotiated_GetsItsAlertFromVerifyClientHello(DtlsProtocols clientProtocol, TlsAlertDescription expected)
	{
		// The server has DTLS 1.3 with TLS_AES_128_GCM_SHA256 alone; the client offers another suite, or DTLS 1.2 alone.
		DtlsClientOptions clientOptions = ClientOptions(clientProtocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		clientOptions.CipherSuites = clientProtocol is DtlsProtocols.Dtls13 ? [TlsCipherSuite.TLS_AES_256_GCM_SHA384] : null;
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls13);
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = ClientEngine(clientOptions);
		SocketAddress address = new IPEndPoint(IPAddress.Loopback, 5684).Serialize();
		byte[] response = new byte[4096];
		client.Handshake([], out _);

		DtlsClientHelloStatus status = serverContext.VerifyClientHello(SessionPump.Drain(client).Single(), address, response, out int written);
		TlsException? failure = await Assert.That(() => client.Handshake(response.AsSpan(0, written).ToArray(), out _)).Throws<TlsException>();

		// RFC 9846, Section 4.2.1 and Appendix E.2: the client learns at once, rather than retransmitting until its handshake times out.
		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Rejected);
		await Assert.That(failure?.Alert).IsEqualTo(expected);
	}

	[Test]
	[Covers("5246-E.1-3")]
	[Covers("9846-2.1-1")]
	[Covers("9846-4.2.1-4")]
	[Arguments(TestProtocol.Tls13, TlsAlertDescription.HandshakeFailure)]
	[Arguments(TestProtocol.Tls12, TlsAlertDescription.ProtocolVersion)]
	[Arguments(TestProtocol.Dtls13, TlsAlertDescription.HandshakeFailure)]
	[Arguments(TestProtocol.Dtls12, TlsAlertDescription.ProtocolVersion)]
	public async Task ClientHelloThatCannotBeNegotiated_IsRefusedWithItsAlert(TestProtocol clientProtocol, TlsAlertDescription expected)
	{
		// The server has 1.3 with TLS_AES_128_GCM_SHA256 alone; the client offers another suite, or 1.2 alone.
		DtlsClientOptions clientOptions = ClientOptions(clientProtocol);
		clientOptions.CipherSuites = clientProtocol.Versions is DtlsProtocols.Dtls13 ? [TlsCipherSuite.TLS_AES_256_GCM_SHA384] : null;
		DtlsServerOptions serverOptions = ServerOptions(DtlsProtocols.Dtls13);
		serverOptions.CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256];
		using ProtocolPeers peers = new(clientProtocol, clientOptions, serverOptions);

		TlsAlertDescription? sent = ConformanceHandshake.Refusal(peers, peers.Server);
		TlsAlertDescription? received = ConformanceHandshake.Refusal(() => peers.DeliverTo(peers.Client, peers.Drain(peers.Server)));

		// RFC 9846, Section 4.2.1, and RFC 5246, Appendix E.1: the server ends the handshake with an alert that says why, which the client receives.
		await Assert.That(sent).IsEqualTo(expected);
		await Assert.That(received).IsEqualTo(expected);
	}

	[Test]
	[Covers("5246-7.4.1.2-13")]
	[Covers("9846-4.2.2-20")]
	[Covers("9846-4.3-2")]
	[Arguments(DtlsProtocols.Dtls13, "post_handshake_auth with data")]
	[Arguments(DtlsProtocols.Dtls13, "odd supported_versions")]
	[Arguments(DtlsProtocols.Dtls13, "truncated extensions")]
	[Arguments(DtlsProtocols.Dtls12, "truncated extensions")]
	public async Task ClientHelloThatDoesNotDecode_GetsDecodeErrorFromVerifyClientHello(DtlsProtocols protocol, string change)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = new(serverContext);
		SocketAddress address = new IPEndPoint(IPAddress.Loopback, 5684).Serialize();
		byte[] response = new byte[4096];
		client.Handshake([], out _);
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");
		List<Extension> extensions = initial.Hello.Extensions;
		// post_handshake_auth is empty (RFC 9846, Section 4.3.6), versions holds two-byte items (Section 4.3.1), and the extensions block lies within the body.
		byte[] body = change switch
		{
			"post_handshake_auth with data" => HandshakeEdits.With(initial.Hello, extensions: [.. extensions, new Extension(ExtensionType.PostHandshakeAuth, [0])]).Encode(),
			"odd supported_versions" => HandshakeEdits.With(initial.Hello, extensions: HandshakeEdits.Replace(extensions, new Extension(ExtensionType.SupportedVersions, [3, 0xfe, 0xfc, 0xfe]))).Encode(),
			_ => initial.Body.AsSpan(0, initial.Body.Length - 1).ToArray()
		};
		byte[] datagram = ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, initial.MessageSequence, body, initial.RecordSequence);

		DtlsClientHelloStatus status = serverContext.VerifyClientHello(datagram, address, response, out int written);
		TlsException? received = await Assert.That(() => client.Handshake(response.AsSpan(0, written).ToArray(), out _)).Throws<TlsException>();
		TlsException? refused = await Assert.That(() => server.Handshake(datagram, out _)).Throws<TlsException>();

		// RFC 9846, Sections 4.2.2 and 4.3, and RFC 5246, Section 7.4.1.2: the alert a session refuses the same datagram with, rather than silence.
		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Rejected);
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.DecodeError);
		await Assert.That(refused?.Alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Arguments("application data")]
	[Arguments("ClientHello fragment")]
	[Arguments("ClientHello longer than its record")]
	public async Task DatagramThatIsNoWholeClientHello_IsInvalidForVerifyClientHello(string kind)
	{
		// The X25519MLKEM768 key share spreads the ClientHello over two datagrams.
		DtlsClientOptions clientOptions = ClientOptions(DtlsProtocols.Dtls13);
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.X25519MLKEM768];
		using DtlsConfiguration serverContext = ServerContext();
		using DtlsEngine client = ClientEngine(clientOptions);
		SocketAddress address = new IPEndPoint(IPAddress.Loopback, 5684).Serialize();
		client.Handshake([], out _);
		byte[] first = SessionPump.Drain(client)[0];
		byte[] datagram = kind switch
		{
			"application data" => [(byte)ContentType.ApplicationData, .. first.AsSpan(1)],
			"ClientHello fragment" => first,
			_ => ClaimLongerMessage(first)
		};

		DtlsClientHelloStatus status = serverContext.VerifyClientHello(datagram, address, new byte[4096], out int written);

		// RFC 9147, Section 4.5.2: an unprotected datagram that is no ClientHello proves nothing and gets no answer.
		await Assert.That(status).IsEqualTo(DtlsClientHelloStatus.Invalid);
		await Assert.That(written).IsEqualTo(0);
	}

	/// <summary>Rewrites the first fragment of a datagram as a whole ClientHello that is one byte longer than its record holds.</summary>
	private static byte[] ClaimLongerMessage(byte[] datagram)
	{
		BufferReader reader = new(datagram.AsSpan(RecordProtection.Dtls12HeaderSize));
		HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
		byte[] edited = [.. datagram];
		HandshakeMessage.WriteHeader(edited.AsSpan(RecordProtection.Dtls12HeaderSize), HandshakeType.ClientHello, header.FragmentLength + 1, header.Sequence, 0, header.FragmentLength + 1);
		return edited;
	}

	[Test]
	[Covers("9147-4.3-5")]
	[Covers("9147-4.4-4")]
	[Covers("9846-5.1-2")]
	[Covers("9846-5.1-18")]
	[Covers("9846-5.2-1")]
	[Covers("9846-5.4-7")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task HandshakeMessageLongerThanARecord_IsSplitIntoRecordsOfAtMost16KiB(TestProtocol protocol)
	{
		// DTLS datagrams as large as they go, which would hold more than a record.
		DtlsEngineOptions? options = protocol.IsStream ? null : new DtlsEngineOptions { DatagramMtu = EngineCore.MaxDatagramMtu };
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions(), options);
		peers.Handshake();

		// A ticket of 20000 bytes, more than one record holds.
		NewSessionTicketMessage ticket = new() { LifetimeSeconds = 60, AgeAdd = 7, Nonce = [1], Ticket = new byte[20000] };
		peers.Server.Core.SendPostHandshakeMessage(HandshakeType.NewSessionTicket, ticket.Encode13());
		List<byte[]> sent = peers.Drain(peers.Server);
		List<int> recordLengths = protocol.IsStream
			? [.. ConformanceHandshake.TlsRecords(sent).Select(static record => record.Payload.Length)]
			: [.. ConformanceHandshake.DtlsRecords(sent).Select(static record => record.Payload.Length)];
		peers.DeliverTo(peers.Client, sent);

		// RFC 9846, Section 5.1: a record carries at most 2^14 bytes of content, plus the content type and tag once protected; the client takes the ticket from its records.
		await Assert.That(recordLengths).Count().IsGreaterThan(1);
		await Assert.That(recordLengths.Max()).IsLessThanOrEqualTo(DtlsEngine.MaxPlaintextRecordSize + 1 + 16);
		await Assert.That(peers.Client.Core.IsFaulted).IsFalse();
	}

	/// <summary>
	/// A handshake message of <paramref name="type" /> with a body of <paramref name="bodyLength" /> zero bytes, in DTLS with message_seq 0 as a renegotiation starts (RFC 6347, Section 4.2.2).
	/// </summary>
	private static byte[] RenegotiationMessage(TestProtocol protocol, HandshakeType type, int bodyLength)
	{
		byte[] message = new byte[(protocol.IsStream ? 4 : HandshakeMessage.HeaderSize) + bodyLength];
		if (protocol.IsStream)
		{
			message[0] = (byte)type;
			message[3] = (byte)bodyLength;
		}
		else
		{
			HandshakeMessage.WriteHeader(message, type, bodyLength, 0, 0, bodyLength);
		}

		return message;
	}

	/// <summary>Whether what a peer of <paramref name="protocol" /> sent is one alert record and nothing else.</summary>
	private static bool IsOneAlertRecord(TestProtocol protocol, byte[] sent)
	{
		if (protocol.IsStream)
		{
			return ConformanceHandshake.TlsRecords([sent]) is [{ Type: ContentType.Alert } record] && TlsRecord.HeaderLength + record.Payload.Length == sent.Length;
		}

		return RecordFramer.TryRead(sent, 0, out RawRecord datagramRecord) && datagramRecord.Type is ContentType.Alert && datagramRecord.Length == sent.Length;
	}

	/// <summary>Reads application data from no input, as an application that does not wait for the handshake would.</summary>
	private static void ReadFromNothing(TlsEngineBase peer)
	{
		peer.Read([], new byte[16], out _, out _);
	}

	[Test]
	[Covers("5246-6.1-C1")]
	[Covers("6347-4.1-8")]
	[Covers("6347-4.2.1-12")]
	[Covers("6347-4.2.1-13")]
	[Covers("6347-4.2.1-15")]
	[Covers("9147-4-1")]
	[Covers("9147-4-C1")]
	public async Task ClientHelloAtTheLastRecordNumber_FailsRatherThanOverflowing()
	{
		using DtlsConfiguration clientContext = ClientContext(DtlsProtocols.Dtls12);
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.CookieRequired = false;
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = new(clientContext);
		// The smallest datagrams spread the server's flight over several records.
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { DatagramMtu = EngineCore.MinDatagramMtu });
		client.Handshake([], out _);
		ClientHelloVerifier.InitialHello hello = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");
		// The server mirrors the ClientHello's record number, 2^48-1, which leaves none for the rest of its flight (RFC 6347, Section 4.2.1).
		byte[] datagram = ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, hello.MessageSequence, hello.Body, (1UL << 48) - 1);

		// RFC 9147, Section 4: plaintext records never go out with sequence numbers beyond 2^48-1, which leaves none for the internal_error that the failure calls for either, so no alert goes out, and the exception tells none.
		TlsException? failure = await Assert.That(() => server.Handshake(datagram, out _)).Throws<TlsException>();
		await Assert.That((failure?.InnerException as AlertException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(failure?.Alert).IsNull();
		await Assert.That(server.Core.FailureAlert).IsNull();
	}

	[Test]
	[Covers("6347-4.2.1-10")]
	[Covers("6347-4.2.1-12")]
	[Covers("9147-4-1")]
	[Arguments(DtlsProtocols.Dtls12, 40UL, true)]
	[Arguments(DtlsProtocols.Dtls13, 40UL, true)]
	[Arguments(DtlsProtocols.Dtls12, (1UL << 48) - 1 - (1UL << 16), true)]
	[Arguments(DtlsProtocols.Dtls13, (1UL << 48) - 1 - (1UL << 16), true)]
	[Arguments(DtlsProtocols.Dtls12, (1UL << 48) - 1, false)]
	[Arguments(DtlsProtocols.Dtls13, (1UL << 48) - 1, false)]
	public async Task AnswerToAForgedClientHello_KeepsTheServerRecordNumbersRising(DtlsProtocols protocol, ulong forgedNumber, bool answered)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		byte[] firstHello = SessionPump.Drain(client).Single();
		ClientHelloVerifier.InitialHello hello = ClientHelloVerifier.TryParse(firstHello) ?? throw new InvalidOperationException("Not a ClientHello.");
		// A forger sends the ClientHello under a record number of its own, ahead of the client's, and gets a stateless answer unless the number is too close to 2^48-1 for one.
		SessionPump.Receive(server, [ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, hello.MessageSequence, hello.Body, forgedNumber)]);
		List<ulong> forgedAnswer = PlaintextRecordNumbers(SessionPump.Drain(server));

		SessionPump.Receive(server, [firstHello]);
		List<byte[]> retry = SessionPump.Drain(server);
		SessionPump.Receive(client, retry);
		List<byte[]> secondHello = SessionPump.Drain(client);
		SessionPump.Receive(server, secondHello);
		List<byte[]> serverFlight = SessionPump.Drain(server);

		// RFC 6347, Section 4.2.1: the HelloVerifyRequest or HelloRetryRequest and the initial ServerHello take the record number of the ClientHello they answer, that of its last record when it comes in several, unless the server used it already: after the answer to the forgery, those of the client's handshake go on above it, so that the client sees no number twice (Section 4.1.2.6).
		// A forgery too close to 2^48-1 for the handshake to come gets no answer (RFC 9147, Section 4).
		await Assert.That(string.Join(",", forgedAnswer)).IsEqualTo(answered ? $"{forgedNumber}" : "");
		await Assert.That(PlaintextRecordNumbers(retry)[0]).IsEqualTo(answered ? forgedNumber + 1 : hello.RecordSequence);
		await Assert.That(PlaintextRecordNumbers(serverFlight)[0]).IsEqualTo(answered ? forgedNumber + 2 : PlaintextRecordNumbers(secondHello)[^1]);
	}

	[Test]
	[Covers("6347-4.2.1-10")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task AlertRefusingASecondClientHello_ComesUnderANumberAfterTheStatelessAnswer(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine();
		// ClientHellos that the server refuses only once the cookie of the second has passed: without extended_master_secret, which the cookie of DTLS 1.2 does not cover, or without a key share for the group that the HelloRetryRequest asks for.
		client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(extensions => protocol is DtlsProtocols.Dtls12
			? HandshakeEdits.Without(extensions, ExtensionType.ExtendedMasterSecret)
			: HandshakeEdits.Replace(extensions, new Extension(ExtensionType.KeyShare, [0, 0])));
		client.Handshake([], out _);
		SessionPump.Receive(server, SessionPump.Drain(client));
		List<byte[]> retry = SessionPump.Drain(server);
		SessionPump.Receive(client, retry);
		List<byte[]> secondHello = SessionPump.Drain(client);

		await Assert.That(() => SessionPump.Receive(server, secondHello)).Throws<Exception>();
		List<byte[]> refusal = SessionPump.Drain(server);

		// RFC 6347, Section 4.2.1: the stateless answer took the record number of the first ClientHello, and the numbers of the server go on after it, so that the alert does not repeat it, which would have the client discard the alert as a copy (Section 4.1.2.6).
		await Assert.That(server.Core.IsFaulted).IsTrue();
		await Assert.That(PlaintextRecordNumbers(refusal).Single()).IsGreaterThan(PlaintextRecordNumbers(retry).Single());
	}

	[Test]
	[Covers("9147-4-1")]
	[Arguments((1UL << 48) - 1 - (1UL << 16), true)]
	[Arguments((1UL << 48) - (1UL << 16), false)]
	[Arguments((1UL << 48) - 1, false)]
	public async Task ClientHelloNearTheLastRecordNumber_GetsAStatelessAnswerOnlyWithRoomToSpare(ulong recordNumber, bool answered)
	{
		using DtlsEngine client = ClientEngine(DtlsProtocols.Dtls12);
		using DtlsEngine server = ServerEngine();
		client.Handshake([], out _);
		ClientHelloVerifier.InitialHello hello = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");

		TlsEngineStatus status = server.Handshake(ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, hello.MessageSequence, hello.Body, recordNumber), out _);
		List<byte[]> answer = SessionPump.Drain(server);

		// RFC 9147, Section 4: the answer, which takes the ClientHello's record number (RFC 6347, Section 4.2.1), must not go beyond 2^48-1, nor end the session over a ClientHello that anyone can forge.
		// One within 2^16 of the end is left unanswered, as no client numbers its records there.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(answer).Count().IsEqualTo(answered ? 1 : 0);
		if (answered)
		{
			await Assert.That(PlaintextRecordNumbers(answer).Single()).IsEqualTo(recordNumber);
		}
	}

	/// <summary>The record numbers of the unprotected records in datagrams, in order.</summary>
	private static List<ulong> PlaintextRecordNumbers(IEnumerable<byte[]> datagrams)
	{
		return [.. ConformanceHandshake.DtlsRecords(datagrams).Where(static record => record is { IsUnified: false, Epoch: 0 }).Select(static record => record.Sequence)];
	}
}
