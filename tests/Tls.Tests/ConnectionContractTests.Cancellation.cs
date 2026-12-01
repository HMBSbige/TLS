using System.Collections.Concurrent;
using TUnit.Assertions.Enums;

namespace Tls.Tests;

public partial class ConnectionContractTests
{
	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ReceivesCanceledWhileTheyWait_LeaveTheConnectionAsItWas(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		await transports.AssertRoundTripAsync(timeout.Token);

		List<Exception?> errors = [];
		bool allWaited = true;
		for (int attempt = 0; attempt < 3; ++attempt)
		{
			using CancellationTokenSource caller = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
			Task<int> waiting = transports.Client.ReceiveAsync(new byte[16], caller.Token).AsTask();
			allWaited &= !waiting.IsCompleted;
			await caller.CancelAsync();
			errors.Add(await ProtocolTransports.CaptureAsync(waiting).WaitAsync(timeout.Token));
		}

		await transports.Server.SendAsync("after"u8.ToArray(), timeout.Token);
		byte[] after = await transports.Client.ReceiveAsync(timeout.Token);

		await Assert.That(allWaited).IsTrue();
		await Assert.That(errors.All(static error => error is OperationCanceledException)).IsTrue();
		await Assert.That(after).IsEquivalentTo("after"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await transports.AssertRoundTripAsync(timeout.Token);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ReceiveWithATokenCanceledBeforeIt_ThrowsThatTokensCancellation_AndLeavesTheDataForTheNext(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		CancellationToken canceled = new(canceled: true);
		await transports.Server.SendAsync("waiting"u8.ToArray(), timeout.Token);

		Exception? error = await ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], canceled).AsTask());
		byte[] next = await transports.Client.ReceiveAsync(timeout.Token);

		await Assert.That(CanceledBy(error, canceled)).IsTrue();
		await Assert.That(next).IsEquivalentTo("waiting"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task SendWithATokenCanceledBeforeIt_ThrowsThatTokensCancellation_AndSendsNothing(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		CancellationToken canceled = new(canceled: true);
		await transports.AssertRoundTripAsync(timeout.Token);

		Exception? error = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("canceled"u8.ToArray(), canceled).AsTask());
		await transports.Client.SendAsync("after"u8.ToArray(), timeout.Token);
		byte[] next = await transports.Server.ReceiveAsync(timeout.Token);

		// The send of TlsPipe is a write and a flush of its output; as with a Pipe, what was written waits for the next flush.
		byte[] expected = protocol.IsPipe ? [.. "canceled"u8, .. "after"u8] : "after"u8.ToArray();
		await Assert.That(CanceledBy(error, canceled)).IsTrue();
		await Assert.That(next).IsEquivalentTo(expected, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ShutdownWithATokenCanceledBeforeIt_ThrowsThatTokensCancellation_AndClosesNothing(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		CancellationToken canceled = new(canceled: true);
		await transports.AssertRoundTripAsync(timeout.Token);
		List<TlsAlert> alerts = [];
		transports.Client.AlertSent += (_, alert) => alerts.Add(alert);

		Exception? error = await ProtocolTransports.CaptureAsync(transports.Client.ShutdownAsync(canceled));

		// DTLS 1.3 may still send ACKs on its own timer, so what shows that nothing closed is that no alert went out.
		await Assert.That(CanceledBy(error, canceled)).IsTrue();
		await Assert.That(alerts).IsEmpty();
		await transports.AssertRoundTripAsync(timeout.Token);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task HandshakeWithATokenCanceledBeforeIt_ThrowsThatTokensCancellation_AndStartsNothing(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());
		CancellationToken canceled = new(canceled: true);

		Exception? error = await ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(canceled));
		int sent = transports.Client.Sent.Length;
		await transports.HandshakeAsync(cancellationToken);

		await Assert.That(CanceledBy(error, canceled)).IsTrue();
		await Assert.That(sent).IsEqualTo(0);
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificateNegotiationWithATokenCanceledBeforeIt_ThrowsThatTokensCancellation_AndRequestsNothing(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(Cert, protocol), ServerOptionsTrusting(Cert, required: false), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		CancellationToken canceled = new(canceled: true);
		await transports.AssertRoundTripAsync(timeout.Token);
		TlsConnectionInfoBase? clientInfo = transports.Client.ConnectionInfo;

		Exception? error = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(canceled));
		await transports.AssertRoundTripAsync(timeout.Token);

		// A CertificateRequest that reached the client would have it publish a new connection info.
		await Assert.That(CanceledBy(error, canceled)).IsTrue();
		await Assert.That(transports.Client.ConnectionInfo).IsSameReferenceAs(clientInfo);
		await Assert.That(transports.Server.RemoteCertificate).IsNull();
	}

	/// <summary>How a test gives a handshake up.</summary>
	public enum GivingUp
	{
		Cancel,

		DisposeAsync
	}

	[Test]
	[Covers("9846-6.1-3")]
	[Arguments(TestProtocol.Tls12, GivingUp.Cancel)]
	[Arguments(TestProtocol.Tls13, GivingUp.Cancel)]
	[Arguments(TestProtocol.Dtls12, GivingUp.Cancel)]
	[Arguments(TestProtocol.Dtls13, GivingUp.Cancel)]
	[Arguments(TestProtocol.TlsPipe12, GivingUp.Cancel)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.Cancel)]
	[Arguments(TestProtocol.Tls13, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.Dtls13, GivingUp.DisposeAsync)]
	[Arguments(TestProtocol.TlsPipe13, GivingUp.DisposeAsync)]
	public async Task HandshakeGivenUp_ReachesThePeerAsUserCanceledAndCloseNotify(TestProtocol protocol, GivingUp givingUp, CancellationToken cancellationToken)
	{
		using SemaphoreSlim release = new(0);
		TaskCompletionSource validating = new(TaskCreationOptions.RunContinuationsAsynchronously);
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		// The client waits in its validator, with nothing to read, so that the handshake is given up halfway.
		clientOptions.CertificateValidator = new TestValidators.Wrapping(Trusting(Cert), (_, result) =>
		{
			validating.TrySetResult();
			release.Wait(TimeSpan.FromSeconds(30));
			return result;
		});
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions(), ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(30)));
		ConcurrentQueue<TlsAlert> received = new();
		transports.Server.AlertReceived += (_, alert) => received.Enqueue(alert);
		using CancellationTokenSource giveUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		Task<Exception?> serverHandshake = ProtocolTransports.CaptureAsync(transports.Server.HandshakeAsync(cancellationToken));
		Task<Exception?> clientHandshake = ProtocolTransports.CaptureAsync(transports.Client.HandshakeAsync(giveUp.Token));
		try
		{
			await validating.Task.WaitAsync(Patience, cancellationToken);
			await (givingUp is GivingUp.Cancel ? giveUp.CancelAsync() : transports.Client.DisposeAsync().AsTask()).WaitAsync(Patience, cancellationToken);
			Exception? clientError = await clientHandshake.WaitAsync(Patience, cancellationToken);
			Exception? serverError = await serverHandshake.WaitAsync(Patience, cancellationToken);

			await Assert.That(givingUp is GivingUp.Cancel ? clientError is OperationCanceledException : clientError is ObjectDisposedException).IsTrue();
			await Assert.That(serverError).IsTypeOf<TlsException>();
			await Assert.That(Describe(received)).IsEqualTo("Warning UserCanceled, Warning CloseNotify");
		}
		finally
		{
			release.Release();
		}
	}

	private static bool CanceledBy(Exception? error, CancellationToken token)
	{
		return error is OperationCanceledException canceled && canceled.CancellationToken == token;
	}
}
