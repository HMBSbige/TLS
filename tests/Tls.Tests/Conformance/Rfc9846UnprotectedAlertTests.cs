using Microsoft.Extensions.Logging;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;
using static Tls.Tests.Conformance.StreamFlights;

namespace Tls.Tests.Conformance;

/// <summary>
/// A TLS 1.3 client that has yet to process ServerHello can send plaintext alerts while the server's handshake read keys are active (RFC 9846, Appendix A.1).
/// DTLS 1.3 carries those alerts in epoch 0.
/// </summary>
public class Rfc9846UnprotectedAlertTests : ProtocolTestBase
{
	/// <summary>EventId of <c>TlsLog.UnprotectedAlertRead</c>.</summary>
	private const int UnprotectedAlertRead = 14;

	[Test]
	[Covers("9846-5-6")]
	[Covers("9846-6.1-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClosureAlertsInTheClearAfterTheServersFlight_EndTheHandshakeAsAClosure(TestProtocol protocol)
	{
		CapturingLoggerProvider serverLog = new();
		using ILoggerFactory serverFactory = serverLog.CreateFactory();
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.LoggerFactory = serverFactory;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		ToServersFlight(peers, protocol);
		peers.Server.DequeueAlerts();

		// A client that gives the handshake up before it reads the ServerHello has no keys to protect user_canceled and close_notify with.
		TlsAlertDescription? afterUserCanceled = Refusal(() => peers.DeliverTo(peers.Server, [PlaintextAlert(protocol, [1, (byte)TlsAlertDescription.UserCanceled], 50)]));
		TlsException? closed = await Assert.That(() => peers.DeliverTo(peers.Server, [PlaintextAlert(protocol, [1, (byte)TlsAlertDescription.CloseNotify], 51)])).Throws<TlsException>();
		List<TlsAlert> alerts = peers.Server.DequeueAlerts() ?? [];

		// 9846-A.1-1: "clients may send alerts that derive from post-ServerHello messages in the clear", so they are no unexpected record (9846-5-6): the server reads on after user_canceled (9846-6.1-4), and close_notify ends the handshake as a closure, which the server answers with its own.
		await Assert.That(afterUserCanceled).IsNull();
		await Assert.That(closed?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(closed?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
		await Assert.That(Describe(alerts.Where(static alert => alert.IsReceived))).IsEqualTo("Warning UserCanceled (received), Warning CloseNotify (received)");
		await Assert.That(Describe(alerts.Where(static alert => !alert.IsReceived))).IsEqualTo("Warning CloseNotify");
		// TLS logs that the alerts read under the handshake keys are not authenticated; DTLS reads them in epoch 0, which has no keys.
		await Assert.That(serverLog.WithId(UnprotectedAlertRead)).Count().IsEqualTo(protocol.IsStream ? 2 : 0);
		if (protocol.IsStream)
		{
			await Assert.That(serverLog.WithId(UnprotectedAlertRead)).All(static entry => entry.Level is LogLevel.Debug && (int?)entry["Length"] == 2);
		}
	}

	[Test]
	[Covers("9846-5-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FatalAlertInTheClearAfterTheServersFlight_EndsTheHandshakeWithoutAnswer(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		ToServersFlight(peers, protocol);
		peers.Server.DequeueAlerts();

		// A client that refuses the ServerHello, which it cannot take the handshake keys from, refuses it in the clear.
		TlsException? failure = await Assert.That(() => peers.DeliverTo(peers.Server, [PlaintextAlert(protocol, [2, (byte)TlsAlertDescription.IllegalParameter], 50)])).Throws<TlsException>();
		List<TlsAlert> alerts = peers.Server.DequeueAlerts() ?? [];

		// The server reports the client's alert, and answers no fatal alert with one of its own (RFC 9846, Section 6.2).
		await Assert.That(failure?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
		await Assert.That(Describe(alerts)).IsEqualTo("Fatal IllegalParameter (received)");
		await Assert.That(peers.Drain(peers.Server)).IsEmpty();
	}

	[Test]
	[Covers("9846-5-6")]
	[Covers("9147-4.5.2-1")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task AlertInTheClearAfterAProtectedRecord_IsAnUnexpectedRecordInTlsAndDiscardedInDtls(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<byte[]> answer = ToServersFlight(peers, protocol);
		// Reading ServerHello gives the client handshake keys for user_canceled (Appendix A.1).
		// Receiving that protected alert ends the server's plaintext-alert exception.
		peers.DeliverTo(peers.Client, ServerHelloRecords(protocol, answer));
		byte[] userCanceled = FirstRecord(protocol, [peers.Client.Shutdown()]);
		TlsAlertDescription? afterProtected = Refusal(() => peers.DeliverTo(peers.Server, [userCanceled]));
		peers.Server.DequeueAlerts();

		TlsAlertDescription? afterClear = Refusal(() => peers.DeliverTo(peers.Server, [PlaintextAlert(protocol, [1, (byte)TlsAlertDescription.CloseNotify], 50)]));

		// A protected record, of application_data on the wire in TLS (RFC 9846, Section 5.2), or under epoch 2 in DTLS (RFC 9147, Section 6.1).
		await Assert.That(protocol.IsStream ? userCanceled[0] : (byte)(RecordFramer.TryRead(userCanceled, 0, out RawRecord record) ? record.Epoch : 0)).IsEqualTo(protocol.IsStream ? (byte)ContentType.ApplicationData : (byte)2);
		await Assert.That(afterProtected).IsNull();
		if (protocol.IsStream)
		{
			// 9846-5-6: an unprotected alert under keys that the client has shown it uses is an unexpected record.
			await Assert.That(afterClear).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
			await Assert.That(Describe(peers.Server.DequeueAlerts() ?? [])).IsEqualTo("Fatal UnexpectedMessage");
			return;
		}

		// 9147-4.5.2-1: in DTLS it is an invalid record, discarded, and the handshake goes on.
		await Assert.That(afterClear).IsNull();
		await Assert.That(peers.Server.DequeueAlerts() ?? []).IsEmpty();
		await Assert.That(peers.Server.Core.IsFaulted).IsFalse();
	}

	[Test]
	[Covers("9846-4.3.10-6")]
	[Arguments(TestProtocol.Tls13)]
	public async Task AlertsInTheClearWhileTheServerSkipsEarlyData_AreRead(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// A ClientHello with early_data, which the server rejects and whose data it then skips under the client's handshake keys (RFC 9846, Section 4.3.10).
		peers.Client.Core.OutgoingMessageFilter = ConformanceHandshake.EditClientHelloExtensions(static extensions => Insert(extensions, new Extension((ushort)StreamRecords.EarlyDataExtension, [])), stream: true);
		peers.DeliverTo(peers.Server, peers.Start());
		byte[] earlyData = [(byte)ContentType.ApplicationData, 3, 3, 0, 32, .. new byte[32]];

		TlsAlertDescription? skipped = Refusal(() => peers.DeliverTo(peers.Server, [earlyData, PlaintextAlert(protocol, [1, (byte)TlsAlertDescription.UserCanceled], 0)]));
		TlsException? closed = await Assert.That(() => peers.DeliverTo(peers.Server, [PlaintextAlert(protocol, [1, (byte)TlsAlertDescription.CloseNotify], 0)])).Throws<TlsException>();

		// The record of early data that does not open is skipped, and the alerts that a client without the ServerHello sends in the clear are read.
		await Assert.That(skipped).IsNull();
		await Assert.That(closed?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(closed?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
		await Assert.That(Describe((peers.Server.DequeueAlerts() ?? []).Where(static alert => alert.IsReceived))).IsEqualTo("Warning UserCanceled (received), Warning CloseNotify (received)");
	}

	[Test]
	[Covers("9846-5.1-12")]
	[Arguments(new byte[] { 1 })]
	[Arguments(new byte[] { 1, 0, 0 })]
	[Arguments(new byte[] { 1, 90, 1, 0 })]
	[RunsTls]
	public async Task AlertRecordInTheClearOfAnotherLengthAfterTheServersFlight_EndsTheHandshakeWithDecodeError(byte[] payload)
	{
		using ProtocolPeers peers = new(TestProtocol.Tls13, ClientOptions(TestProtocol.Tls13), ServerOptions());
		ToServersFlight(peers, TestProtocol.Tls13);

		TlsAlertDescription? refusal = Refusal(() => peers.DeliverTo(peers.Server, [PlaintextAlert(TestProtocol.Tls13, payload, 0)]));

		// 9846-5.1-12: "a record with an Alert type MUST contain exactly one message", in the clear as before the ServerHello.
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	public async Task AlertInTheClearAfterTheChangeCipherSpecOf12_FailsToDecrypt(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		List<byte[]> clientFlight = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, peers.Start()));
		// The client's flight up to its ChangeCipherSpec, after which its records are protected (RFC 5246, Section 7.1), without the Finished.
		List<TlsRecord> records = ConformanceHandshake.TlsRecords(clientFlight);
		int changeCipherSpec = records.FindIndex(static record => record.Type is ContentType.ChangeCipherSpec);
		peers.DeliverTo(peers.Server, [Encode(records.Take(changeCipherSpec + 1))]);

		TlsAlertDescription? refusal = Refusal(() => peers.DeliverTo(peers.Server, [PlaintextAlert(protocol, [1, (byte)TlsAlertDescription.UserCanceled], 0)]));

		// TLS 1.2 protects alerts with their own record type, so the server takes the record for a protected one, which does not open: the exception of TLS 1.3 does not apply.
		await Assert.That(changeCipherSpec).IsGreaterThan(0);
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.BadRecordMac);
	}

	[Test]
	[Covers("9846-5-6")]
	[Arguments(true)]
	[Arguments(false)]
	[RunsTls]
	public async Task AlertInTheClear_IsAnUnexpectedRecordForAClientAndAfterTheHandshake(bool client)
	{
		TestProtocol protocol = TestProtocol.Tls13;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		TlsEngineBase receiver;
		if (client)
		{
			// The client under the server's handshake keys, after the ServerHello.
			peers.DeliverTo(peers.Client, ServerHelloRecords(protocol, ToServersFlight(peers, protocol)));
			receiver = peers.Client;
		}
		else
		{
			peers.Handshake();
			receiver = peers.Server;
		}

		TlsAlertDescription? refusal = Refusal(() => peers.DeliverTo(receiver, [PlaintextAlert(protocol, [1, (byte)TlsAlertDescription.UserCanceled], 0)]));

		// Appendix A.1 has clients alone send alerts in the clear after the ServerHello, and only before the handshake completes.
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-A.1-1")]
	[Arguments(false)]
	[Arguments(true)]
	[RunsTls]
	public async Task TlsStreamThatGivesUpBeforeItReadsTheServersFlight_EndsTheServersHandshakeAsAClosure(bool dispose, CancellationToken cancellationToken)
	{
		(MemoryDuplexStream clientEnd, MemoryDuplexStream serverEnd) = MemoryDuplexStream.CreatePair();
		HeldStream clientInner = new(clientEnd, holdReads: true);
		HeldStream serverInner = new(serverEnd, holdReads: false);
		using TlsConfiguration clientConfiguration = TlsConfiguration.CreateClient(new TlsClientOptions { TargetHost = "localhost", CertificateValidator = Trusting(Cert), EnabledProtocols = TlsProtocols.Tls13 });
		using TlsConfiguration serverConfiguration = TlsConfiguration.CreateServer(new TlsServerOptions { ServerCertificateContexts = [TestCredentials.Context(Cert)] });
		TlsStream client = new(clientInner, clientConfiguration);
		await using TlsStream server = new(serverInner, serverConfiguration);
		List<TlsAlert> received = [];
		server.OnAlertReceived(alert => received.Add(alert));
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(server.HandshakeAsync(cancellationToken));
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(client.HandshakeAsync(giveUp.Token));
		try
		{
			// The server sent its flight and reads for the client's, which has not read a byte of it.
			await serverInner.ReadAfterWrite.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			int writesBefore = clientInner.Written.Count;
			if (dispose)
			{
				await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			}
			else
			{
				await giveUp.CancelAsync();
			}

			Exception? clientError = await clientHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			Exception? serverError = await serverHandshake.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
			List<TlsRecord> closure = ConformanceHandshake.TlsRecords(clientInner.Written.Skip(writesBefore));

			// The client's user_canceled and close_notify go in the clear (RFC 9846, Appendix A.1), and the server reads them: the handshake ends as a closure, not with the unexpected_message of a record it does not expect.
			await Assert.That(clientError?.GetType()).IsEqualTo(dispose ? typeof(ObjectDisposedException) : typeof(OperationCanceledException));
			await Assert.That(clientInner.BytesRead).IsEqualTo(0);
			await Assert.That(string.Join(",", closure.Select(static record => $"{record.Type}:{Convert.ToHexString(record.Payload)}"))).IsEqualTo("Alert:015A,Alert:0100");
			await Assert.That(serverError?.GetType()).IsEqualTo(typeof(TlsException));
			await Assert.That((serverError as TlsException)?.Error).IsEqualTo(TlsError.AlertReceived);
			await Assert.That((serverError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.CloseNotify);
			await Assert.That(Describe(received)).IsEqualTo("Warning UserCanceled (received), Warning CloseNotify (received)");
		}
		finally
		{
			await client.DisposeAsync();
		}
	}

	/// <summary>Runs the handshake to the server's flight, which leaves the server waiting for the client's, and returns the flight.</summary>
	private static List<byte[]> ToServersFlight(ProtocolPeers peers, TestProtocol protocol)
	{
		List<byte[]> flight = peers.Start();
		if (!protocol.IsStream)
		{
			// DTLS completes the cookie exchange before the server sends its handshake flight.
			flight = peers.DeliverTo(peers.Client, peers.DeliverTo(peers.Server, flight));
		}

		return peers.DeliverTo(peers.Server, flight);
	}

	/// <summary>An alert record in the clear: a TLS record, or a DTLS record of epoch 0 under <paramref name="sequence" />.</summary>
	private static byte[] PlaintextAlert(TestProtocol protocol, byte[] payload, ulong sequence)
	{
		if (protocol.IsStream)
		{
			return Encode([new TlsRecord(ContentType.Alert, 0x0303, payload)]);
		}

		byte[] record = new byte[RecordProtection.Dtls12HeaderSize + payload.Length];
		RecordProtection.WriteDtls12Header(record, ContentType.Alert, ProtocolVersion.Dtls12, sequence, payload.Length);
		payload.CopyTo(record, RecordProtection.Dtls12HeaderSize);
		return record;
	}

	/// <summary>
	/// The records of the server's flight that carry the ServerHello: the first in TLS; in DTLS those of epoch 0, over which a ServerHello with a hybrid key share spans datagrams.
	/// </summary>
	private static List<byte[]> ServerHelloRecords(TestProtocol protocol, List<byte[]> flight)
	{
		if (protocol.IsStream)
		{
			return [FirstRecord(protocol, flight)];
		}

		List<byte[]> records = [];
		foreach (byte[] datagram in flight)
		{
			for (int offset = 0; RecordFramer.TryRead(datagram.AsSpan(offset), 0, out RawRecord record); offset += record.Length)
			{
				if (!record.IsUnified)
				{
					records.Add(datagram[offset..(offset + record.Length)]);
				}
			}
		}

		return records;
	}

	/// <summary>The first record of what a peer sent: of its bytes in TLS, of its first datagram in DTLS.</summary>
	private static byte[] FirstRecord(TestProtocol protocol, List<byte[]> sent)
	{
		if (protocol.IsStream)
		{
			return Encode([ConformanceHandshake.TlsRecords(sent)[0]]);
		}

		return RecordFramer.TryRead(sent[0], 0, out RawRecord record) ? sent[0][..record.Length] : throw new InvalidOperationException("No record.");
	}

	private static string Describe(IEnumerable<TlsAlert> alerts)
	{
		return string.Join(", ", alerts.Select(static alert => $"{alert.Level} {alert.Description}" + (alert.IsReceived ? " (received)" : "")));
	}

	/// <summary>
	/// An inner stream that records what goes through it, and that can hold the reads, as a client's that has not got to the server's flight in the buffers of its connection yet; a held read ends only when its token is canceled.
	/// </summary>
	private sealed class HeldStream(Stream inner, bool holdReads) : Stream
	{
		private bool _written;
		private int _bytesRead;

		/// <summary>Completes at the first read that comes after a write: a server's once it has sent its flight.</summary>
		public TaskCompletionSource ReadAfterWrite { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

		public List<byte[]> Written { get; } = [];

		public int BytesRead => Volatile.Read(ref _bytesRead);

		public override bool CanRead => true;

		public override bool CanSeek => false;

		public override bool CanWrite => true;

		public override long Length => throw new NotSupportedException();

		public override long Position
		{
			get => throw new NotSupportedException();
			set => throw new NotSupportedException();
		}

		public override void Flush()
		{
		}

		public override Task FlushAsync(CancellationToken cancellationToken)
		{
			return Task.CompletedTask;
		}

		public override int Read(byte[] buffer, int offset, int count)
		{
			return ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
		}

		public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
		{
			return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
		}

		public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
			if (Volatile.Read(ref _written))
			{
				ReadAfterWrite.TrySetResult();
			}

			if (holdReads)
			{
				await Task.Delay(Timeout.Infinite, cancellationToken);
			}

			int read = await inner.ReadAsync(buffer, cancellationToken);
			Interlocked.Add(ref _bytesRead, read);
			return read;
		}

		public override void Write(byte[] buffer, int offset, int count)
		{
			Write(buffer.AsSpan(offset, count));
		}

		public override void Write(ReadOnlySpan<byte> buffer)
		{
			inner.Write(buffer);
			lock (Written)
			{
				Written.Add(buffer.ToArray());
			}

			Volatile.Write(ref _written, true);
		}

		public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
		{
			await inner.WriteAsync(buffer, cancellationToken);
			lock (Written)
			{
				Written.Add(buffer.ToArray());
			}

			Volatile.Write(ref _written, true);
		}

		public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
		{
			return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
		}

		public override long Seek(long offset, SeekOrigin origin)
		{
			throw new NotSupportedException();
		}

		public override void SetLength(long value)
		{
			throw new NotSupportedException();
		}

		protected override void Dispose(bool disposing)
		{
			if (disposing)
			{
				inner.Dispose();
			}

			base.Dispose(disposing);
		}
	}
}
