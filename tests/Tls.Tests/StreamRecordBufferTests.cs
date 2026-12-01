using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Tests;

/// <summary>
/// TLS keeps its output and handshake buffers between flights of the handshake, and once it is complete holds each only while a message waits in it, so an idle connection holds neither.
/// </summary>
public class StreamRecordBufferTests : DtlsTestBase
{
	private readonly X509Certificate2 _clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();

	[After(Test)]
	public void DisposeClientCertificate()
	{
		_clientCertificate.Dispose();
	}

	[Test]
	[MatrixDataSource]
	public async Task Buffers_GoOnceTheHandshakeIsCompleteAndWhatFollowsItIsDone([Matrix(TestProtocol.Tls12, TestProtocol.Tls13)] TestProtocol protocol, [Matrix(0, 2)] int tickets)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.TicketsPerHandshake = tickets;
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), serverOptions);
		int outputAtValidation = 0;
		int handshakeAtValidation = 0;
		using ProtocolPeers peers = new(protocol, endpoints.ClientConfiguration, endpoints.ServerConfiguration)
		{
			Validate = peer =>
			{
				if (!peer.IsServer)
				{
					outputAtValidation = peer.Core.StreamOutputBufferCapacity;
					handshakeAtValidation = peer.Core.StreamHandshakeBufferCapacity;
				}

				peer.AcceptWithDefaultValidation();
				return null;
			}
		};

		peers.Handshake();

		// Certificate validation pauses the handshake between client flights, when both buffers must remain available.
		// Once the handshake completes, each peer releases empty buffers immediately and retains queued final-flight or ticket bytes until drained.
		// The client took the tickets of 1.3, or the ticket or session ID of 1.2.
		await Assert.That(outputAtValidation).IsGreaterThan(0);
		await Assert.That(handshakeAtValidation).IsGreaterThan(0);
		await Assert.That(endpoints.CachedTickets).IsEqualTo(protocol is TestProtocol.Tls13 ? tickets : 1);
		await Assert.That(Buffers(peers.Client)).IsEqualTo("0,0");
		await Assert.That(Buffers(peers.Server)).IsEqualTo("0,0");
		// Application data goes through the caller's buffers and takes neither.
		await AssertRoundTripAsync(peers);
		await Assert.That(Buffers(peers.Client)).IsEqualTo("0,0");
		await Assert.That(Buffers(peers.Server)).IsEqualTo("0,0");
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task BuffersOfAResumedHandshake_GoOnceItIsComplete(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using (endpoints.Connect())
		{
		}

		using ProtocolPeers peers = endpoints.Connect();

		// A resumed handshake of 1.2 ends with the client's Finished, which the server reads with nothing more to send (RFC 5246, Section 7.3); one of 1.3 ends as a full one, with the server's tickets.
		await Assert.That(peers.Client.IsResumed).IsTrue();
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(Buffers(peers.Client)).IsEqualTo("0,0");
		await Assert.That(Buffers(peers.Server)).IsEqualTo("0,0");
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	public async Task MessagesAfterTheHandshake_TakeBuffersAgain_WhichGoOnceTheyAreDone(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptionsWithCertificate(_clientCertificate, protocol), ServerOptionsTrusting(_clientCertificate, required: false));
		peers.Handshake();
		string afterTheHandshake = $"{Buffers(peers.Client)};{Buffers(peers.Server)}";

		// A KeyUpdate of the client that asks for the server's, which the server sends in answer (RFC 9846, Section 4.7.3).
		peers.Client.Core.UpdateKeys(requestPeerUpdate: true);
		int keyUpdateWaiting = peers.Client.Core.StreamOutputBufferCapacity;
		List<byte[]> keyUpdate = peers.Drain(peers.Client);
		string clientOnceDrained = Buffers(peers.Client);
		List<byte[]> answer = peers.DeliverTo(peers.Server, keyUpdate);
		string serverOnceItsAnswerIsDrained = Buffers(peers.Server);
		peers.DeliverTo(peers.Client, answer);
		string afterTheKeyUpdates = $"{Buffers(peers.Client)};{Buffers(peers.Server)}";

		// An authentication of the client after the handshake: the server's CertificateRequest, and the client's Certificate, CertificateVerify and Finished (RFC 9846, Section 4.7.2).
		peers.Server.RequestClientCertificate();
		int requestWaiting = peers.Server.Core.StreamOutputBufferCapacity;
		peers.DeliverPending();
		string afterTheAuthentication = $"{Buffers(peers.Client)};{Buffers(peers.Server)}";

		// A post-handshake message holds each buffer only until the writer drains it or the reader consumes it.
		await Assert.That(afterTheHandshake).IsEqualTo("0,0;0,0");
		await Assert.That(keyUpdateWaiting).IsGreaterThan(0);
		await Assert.That(keyUpdate).IsNotEmpty();
		await Assert.That(clientOnceDrained).IsEqualTo("0,0");
		await Assert.That(answer).IsNotEmpty();
		await Assert.That(serverOnceItsAnswerIsDrained).IsEqualTo("0,0");
		await Assert.That(afterTheKeyUpdates).IsEqualTo("0,0;0,0");
		await Assert.That(string.Join(",", ApplicationWriteKeys(peers.Client).Epoch, StreamReadKeys(peers.Server).Epoch, ApplicationWriteKeys(peers.Server).Epoch, StreamReadKeys(peers.Client).Epoch)).IsEqualTo("4,4,4,4");
		await Assert.That(requestWaiting).IsGreaterThan(0);
		await Assert.That(afterTheAuthentication).IsEqualTo("0,0;0,0");
		await Assert.That(peers.Server.GetRemoteCertificate()?.Thumbprint).IsEqualTo(_clientCertificate.Thumbprint);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task MessageAfterTheHandshake_ThatSpansRecords_KeepsTheHandshakeBufferUntilItIsWhole(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		using ProtocolPeers peers = endpoints.CreatePeers();
		byte[] ticket = [];
		peers.Server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.NewSessionTicket && ticket.Length is 0)
			{
				ticket = body;
			}

			return body;
		};
		peers.Handshake();
		int ticketsBefore = endpoints.CachedTickets;
		// One more message from the server, in two records: under 1.3 its first ticket again, which the client takes as one more, and under 1.2 a HelloRequest, which the client refuses with a no_renegotiation warning (RFC 5246, Section 7.2.2).
		byte[] message = protocol is TestProtocol.Tls13 ? [(byte)HandshakeType.NewSessionTicket, 0, (byte)(ticket.Length >> 8), (byte)ticket.Length, .. ticket] : [(byte)HandshakeType.HelloRequest, 0, 0, 0];

		(TlsEngineStatus first, _) = peers.Receive(peers.Client, peers.Server.Core.ProtectRecord(ContentType.Handshake, message.AsSpan(0, 2)));
		int heldWhilePartial = peers.Client.Core.StreamHandshakeBufferCapacity;
		(TlsEngineStatus second, _) = peers.Receive(peers.Client, peers.Server.Core.ProtectRecord(ContentType.Handshake, message.AsSpan(2)));
		int handshakeOnceWhole = peers.Client.Core.StreamHandshakeBufferCapacity;
		int outputWithTheAnswer = peers.Client.Core.StreamOutputBufferCapacity;
		peers.DeliverTo(peers.Server, peers.Drain(peers.Client));

		// The client keeps the part of the message the first record carries, and the second record completes it and releases the handshake buffer; the 1.2 warning holds the output buffer until drained.
		await Assert.That(first).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(heldWhilePartial).IsGreaterThan(0);
		await Assert.That(second).IsEqualTo(TlsEngineStatus.NeedMoreData);
		await Assert.That(handshakeOnceWhole).IsEqualTo(0);
		await Assert.That(outputWithTheAnswer > 0).IsEqualTo(protocol is TestProtocol.Tls12);
		await Assert.That(Buffers(peers.Client)).IsEqualTo("0,0");
		await Assert.That(Buffers(peers.Server)).IsEqualTo("0,0");
		if (protocol is TestProtocol.Tls13)
		{
			await Assert.That(endpoints.CachedTickets).IsEqualTo(ticketsBefore + 1);
		}
		else
		{
			await Assert.That(peers.Client.TryDequeueAlert(out TlsAlert sent) ? sent : default).IsEqualTo(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.NoRenegotiation, IsReceived: false));
			await Assert.That(peers.Server.TryDequeueAlert(out TlsAlert received) ? received : default).IsEqualTo(new TlsAlert(TlsAlertLevel.Warning, TlsAlertDescription.NoRenegotiation, IsReceived: true));
		}

		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task CloseNotifyAfterTheHandshake_LeavesNoBufferHeld(TestProtocol protocol)
	{
		using ProtocolPeers peers = Connect(protocol);

		(TlsEngineStatus atServer, _) = peers.Receive(peers.Server, peers.Client.Shutdown());
		int answerWaiting = peers.Server.Core.StreamOutputBufferCapacity;
		// The 1.2 server queues a close_notify of its own in its output buffer (RFC 5246, Section 7.2.1), while the 1.3 server may write on, and its Shutdown writes close_notify into the caller's buffer.
		byte[] answer = protocol is TestProtocol.Tls12 ? [.. peers.Drain(peers.Server).SelectMany(static bytes => bytes)] : peers.Server.Shutdown();
		(TlsEngineStatus atClient, _) = peers.Receive(peers.Client, answer);

		await Assert.That(atServer).IsEqualTo(TlsEngineStatus.Closed);
		await Assert.That(answerWaiting > 0).IsEqualTo(protocol is TestProtocol.Tls12);
		await Assert.That(atClient).IsEqualTo(TlsEngineStatus.Closed);
		await Assert.That(Buffers(peers.Client)).IsEqualTo("0,0");
		await Assert.That(Buffers(peers.Server)).IsEqualTo("0,0");
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	public async Task HandshakeAbandonedOnceTheFirstBytesOfARecordWentOut_LetsGoOfTheOutputBuffer_OnceTheRestOfTheRecordIsDrained(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		TlsEngine client = (TlsEngine)peers.Client;
		_ = client.Handshake([], out _);
		// The transport takes the header of the ClientHello's record, and the handshake is then given up with nothing written, as TlsStream and TlsPipe give up one whose user_canceled and close_notify cannot go out.
		byte[] header = new byte[RecordProtection.TlsHeaderSize];
		_ = client.DrainPendingOutput(header, out int handedOut);
		int recordLength = RecordProtection.TlsHeaderSize + BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3));
		client.Core.AbandonHandshake();
		int whileTheRestWaits = client.Core.StreamOutputBufferCapacity;
		byte[] rest = TlsWire.Drain(client);

		// The rest of the record goes out whole, as the peer could parse nothing after a cut record, and nothing follows it; the buffer then goes back to the pool.
		await Assert.That(handedOut).IsEqualTo(RecordProtection.TlsHeaderSize);
		await Assert.That(whileTheRestWaits).IsGreaterThan(0);
		await Assert.That(rest.Length).IsEqualTo(recordLength - RecordProtection.TlsHeaderSize);
		await Assert.That(client.HasPendingOutput).IsFalse();
		await Assert.That(client.Core.StreamOutputBufferCapacity).IsEqualTo(0);
	}

	[Test]
	[Arguments(TestProtocol.Tls12, TlsEngine.MaxPlaintextRecordSize, 0)]
	[Arguments(TestProtocol.Tls13, TlsEngine.MaxPlaintextRecordSize + 1, 0)]
	[Arguments(TestProtocol.Tls13, TlsEngine.MaxPlaintextRecordSize, 1)]
	public async Task FullRecord_OpensInTheCallersBuffer_WhenTheBufferHoldsAllThatOpeningItWrites(TestProtocol protocol, int destinationLength, int rented)
	{
		using ProtocolPeers peers = Connect(protocol);
		CheckingPool pool = new();
		peers.Server.Core.RecordPool = pool;
		byte[] data = RandomNumberGenerator.GetBytes(TlsEngine.MaxPlaintextRecordSize);
		byte[] record = peers.Write(peers.Client, data);
		byte[] destination = new byte[destinationLength];

		TlsEngineStatus status = peers.Server.Read(record, destination, out int consumed, out int written);

		// A destination with room for the content and, in TLS 1.3, the inner content type and padding opens the record in place (RFC 9846, Section 5.2).
		// Only a content-sized TLS 1.3 destination needs a pooled buffer, which goes back cleared once the content is copied out.
		await Assert.That(status).IsEqualTo(TlsEngineStatus.Complete);
		await Assert.That(consumed).IsEqualTo(record.Length);
		await Assert.That(Convert.ToHexString(destination.AsSpan(0, written))).IsEqualTo(Convert.ToHexString(data));
		await Assert.That(pool.Rented).IsEqualTo(rented);
		await Assert.That(pool.Returned).IsEqualTo(rented);
		await Assert.That(pool.ReturnedDirty).IsEqualTo(0);
	}

	[Test]
	[RunsTls]
	[Arguments(false)]
	[Arguments(true)]
	public async Task Flight_IsSealedFromItsMessages_WithoutACopyOfItWhole(bool padded)
	{
		// The flight spans four records, or five with padding, and includes a split handshake header and an empty message.
		byte[][] bodies = [RandomNumberGenerator.GetBytes(16_378), RandomNumberGenerator.GetBytes(40_000), RandomNumberGenerator.GetBytes(4_062), [], RandomNumberGenerator.GetBytes(48)];
		byte[] key = RandomNumberGenerator.GetBytes(16);
		byte[] iv = RandomNumberGenerator.GetBytes(12);
		// The first flight may load types, compile code and fill the private pool, so the flight measured is a second one.
		// The shared pool keeps one array of each size per thread and lends the others from stacks that tests running alongside drain, so a private pool holds the two 16 KiB buffers a padded flight uses at once.
		ArrayPool<byte> pool = ArrayPool<byte>.Create();
		_ = WriteFlight(bodies, padded, key, iv, pool, out _);
		byte[] records = WriteFlight(bodies, padded, key, iv, pool, out long allocated);

		// The records carry the messages back to back, each after its header, sealed a record's piece at a time with no copy of the whole flight.
		await Assert.That(Convert.ToHexString(Open(records, key, iv))).IsEqualTo(Convert.ToHexString([.. bodies.SelectMany(Message)]));
		await Assert.That(allocated).IsLessThan(AllocationMeasurement.CollectionSlack);
	}

	private static readonly HandshakeType[] FlightTypes = [HandshakeType.EncryptedExtensions, HandshakeType.Certificate, HandshakeType.CertificateVerify, HandshakeType.KeyUpdate, HandshakeType.Finished];

	/// <summary>The message of the test flight at <paramref name="index" />, with its header.</summary>
	private static byte[] Message(byte[] body, int index)
	{
		return [(byte)FlightTypes[index], 0, (byte)(body.Length >> 8), (byte)body.Length, .. body];
	}

	/// <summary>
	/// Writes a flight of the messages of <paramref name="bodies" />, in epoch 2 of 1.3 under the key and IV given, and returns its records.
	/// The writer takes its buffers from <paramref name="pool" />, and <paramref name="allocated" /> is what writing the flight allocated on this thread.
	/// </summary>
	private static byte[] WriteFlight(byte[][] bodies, bool padded, byte[] key, byte[] iv, ArrayPool<byte> pool, out long allocated)
	{
		OutgoingFlight flight = new(FlightCategory.Handshake) { Padded = padded, PaddedLength = padded ? 80_000 : 0 };
		for (int index = 0; index < bodies.Length; ++index)
		{
			flight.Messages.Add(new FlightMessage(ContentType.Handshake, FlightTypes[index], (ushort)index, bodies[index], 2));
		}

		using WriteEpochs epochs = new(stream: true);
		epochs.Install(RecordProtection.Create(CipherSuiteInfo.Find(0x1301) ?? throw new InvalidOperationException("No TLS_AES_128_GCM_SHA256."), 2, key, iv, [], stream: true));
		using StreamRecordWriter writer = new(epochs, isServer: true, pool);
		long before = GC.GetAllocatedBytesForCurrentThread();
		writer.WriteFlight(flight, tls12: false);
		allocated = GC.GetAllocatedBytesForCurrentThread() - before;
		byte[] records = new byte[writer.PendingLength];
		writer.Drain(records);
		return records;
	}

	/// <summary>The content of the TLS 1.3 records of <paramref name="records" />, opened under the key and IV given, one after the other.</summary>
	private static byte[] Open(byte[] records, byte[] key, byte[] iv)
	{
		using RecordProtection keys = RecordProtection.Create(CipherSuiteInfo.Find(0x1301) ?? throw new InvalidOperationException("No TLS_AES_128_GCM_SHA256."), 2, key, iv, [], stream: true);
		List<byte> content = [];
		byte[] plaintext = new byte[RecordProtection.TlsHeaderSize + StreamRecords.MaxCiphertextLength12];
		for (int offset = 0; offset < records.Length;)
		{
			int length = BinaryPrimitives.ReadUInt16BigEndian(records.AsSpan(offset + 3));
			if (!keys.TryOpenStream(records.AsSpan(offset, RecordProtection.TlsHeaderSize), records.AsSpan(offset + RecordProtection.TlsHeaderSize, length), plaintext, out ContentType type, out int written) || type is not ContentType.Handshake)
			{
				throw new InvalidOperationException("A record of the flight did not open as one of handshake messages.");
			}

			content.AddRange(plaintext.AsSpan(0, written));
			offset += RecordProtection.TlsHeaderSize + length;
		}

		return [.. content];
	}

	/// <summary>The bytes of the two buffers of a peer's record layer, as "output,handshake": "0,0" when it holds neither.</summary>
	private static string Buffers(TlsEngineBase peer)
	{
		return $"{peer.Core.StreamOutputBufferCapacity},{peer.Core.StreamHandshakeBufferCapacity}";
	}
}
