using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Tls.Protocol;
using Tls.Tests.Conformance;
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
	public async Task HandshakeEndedByAFatalAlert_NamesItOnBothSides(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a")];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions, ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(10)));
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		(Exception? client, Exception? server) = await transports.TryHandshakeAsync(timeout.Token);

		// RFC 7301, Section 3.2: the server refuses with no_application_protocol, which the client receives.
		await Assert.That((server as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
		await Assert.That((client as TlsException)?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That((client as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
	}

	[Test]
	[Covers("5246-7.2.2-3")]
	[Covers("9846-6.2-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task CorruptRecord_FailsTheConnectionWithBadRecordMac_AfterTheDataBeforeIt(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		await transports.AssertRoundTripAsync(timeout.Token);
		Task<Exception?> clientReceive = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		bool clientWaited = !clientReceive.IsCompleted;

		await transports.Client.SendAsync("before"u8.ToArray(), timeout.Token);
		// An application_data record whose ciphertext the server's keys cannot open.
		await transports.Client.SendRawAsync([(byte)ContentType.ApplicationData, 3, 3, 0, 32, .. RandomNumberGenerator.GetBytes(32)], timeout.Token);
		byte[] before = await transports.Server.ReceiveAsync(timeout.Token);
		Exception? failure = await ProtocolTransports.CaptureAsync(transports.Server.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		List<Exception?> later =
		[
			await ProtocolTransports.CaptureAsync(transports.Server.ReceiveAsync(new byte[16], timeout.Token).AsTask()),
			await ProtocolTransports.CaptureAsync(transports.Server.SendAsync("after"u8.ToArray(), timeout.Token).AsTask()),
			await ProtocolTransports.CaptureAsync(transports.Server.ShutdownAsync(timeout.Token))
		];
		Exception? atClient = await clientReceive.WaitAsync(timeout.Token);

		await Assert.That(before).IsEquivalentTo("before"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That((failure as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.BadRecordMac);
		await Assert.That(later.All(error => ReferenceEquals(error, failure))).IsTrue();
		await Assert.That(clientWaited).IsTrue();
		await Assert.That((atClient as TlsException)?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That((atClient as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.BadRecordMac);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ValidatorThatThrows_FailsTheHandshakeWithItsExceptionAsItIs_AndThePeerWithInternalError(TestProtocol protocol, CancellationToken cancellationToken)
	{
		ValidatorFailure thrown = new();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.CertificateValidator = new TestValidators.Wrapping(Trusting(Cert), (_, _) => throw thrown);
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions(), ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(10)));
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		(Exception? client, Exception? server) = await transports.TryHandshakeAsync(timeout.Token);

		await Assert.That(client).IsSameReferenceAs(thrown);
		await Assert.That(ConformanceHandshake.AlertOf(server)).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task UntrustedServerCertificate_FailsTheClientWithAuthenticationException_AndThePeerWithAnAlert(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = new() { TargetHost = "localhost", EnabledProtocols = protocol.Versions };
		await using ProtocolTransports transports = new(protocol, clientOptions, ServerOptions(), ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(10)));
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		(Exception? client, Exception? server) = await transports.TryHandshakeAsync(timeout.Token);

		await Assert.That(client).IsTypeOf<AuthenticationException>();
		await Assert.That(ConformanceHandshake.AlertOf(server)).IsNotNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task MissingRequiredClientCertificate_FailsTheServerWithAuthenticationException(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequired = true;
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), serverOptions, ProtocolTransports.HandshakeDeadline(protocol, TimeSpan.FromSeconds(10)));
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);

		(Exception? client, Exception? server) = await transports.TryHandshakeAsync(timeout.Token);
		// A client of 1.3 finishes before the server's verdict, which reaches it with its next receive.
		Exception? clientFailure = client ?? await ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask());

		await Assert.That(server).IsTypeOf<AuthenticationException>();
		await Assert.That(ConformanceHandshake.AlertOf(clientFailure)).IsNotNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificateNegotiation_WhileTheClientReads_AuthenticatesIt_AndTheDataGoesOn(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(Cert, protocol), ServerOptionsTrusting(Cert, required: false), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		await transports.AssertRoundTripAsync(timeout.Token);
		// TLS answers the request as the client reads.
		Task<byte[]> clientReceive = transports.Client.ReceiveAsync(timeout.Token);

		await transports.Server.NegotiateClientCertificateAsync(timeout.Token);
		await transports.Server.SendAsync("after"u8.ToArray(), timeout.Token);
		byte[] after = await clientReceive.WaitAsync(timeout.Token);

		await Assert.That(transports.Server.RemoteCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await Assert.That(after).IsEquivalentTo("after"u8.ToArray(), EqualityComparer<byte>.Default, CollectionOrdering.Matching);
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ClientCertificateRejectedAfterTheHandshake_FailsTheNegotiationWithAuthenticationException(TestProtocol protocol, CancellationToken cancellationToken)
	{
		using X509Certificate2 other = TestCertificateFactory.CreateEcdsaSelfSigned();
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptionsWithCertificate(Cert, protocol), ServerOptionsTrusting(other, required: false), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		await transports.AssertRoundTripAsync(timeout.Token);
		Task<Exception?> clientReceive = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask());

		Exception? negotiation = await ProtocolTransports.CaptureAsync(transports.Server.NegotiateClientCertificateAsync(timeout.Token));
		Exception? atClient = await clientReceive.WaitAsync(timeout.Token);

		await Assert.That(negotiation).IsTypeOf<AuthenticationException>();
		await Assert.That(ConformanceHandshake.AlertOf(atClient)).IsNotNull();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task ExportedKeyingMaterial_IsTheSameAtBothEnds_AndDiffersByLabelAndContext(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		byte[] atClient = new byte[32];
		byte[] atServer = new byte[32];
		byte[] otherLabel = new byte[32];
		byte[] withContext = new byte[32];

		transports.Client.ExportKeyingMaterial("EXPERIMENTAL contract"u8, atClient);
		transports.Server.ExportKeyingMaterial("EXPERIMENTAL contract"u8, atServer);
		transports.Server.ExportKeyingMaterial("EXPERIMENTAL other"u8, otherLabel);
		transports.Server.ExportKeyingMaterial("EXPERIMENTAL contract"u8, "context"u8, withContext);

		await Assert.That(atClient).IsEquivalentTo(atServer, EqualityComparer<byte>.Default, CollectionOrdering.Matching);
		await Assert.That(atServer.AsSpan().SequenceEqual(otherLabel)).IsFalse();
		await Assert.That(atServer.AsSpan().SequenceEqual(withContext)).IsFalse();
		await Assert.That(atServer.AsSpan().ContainsAnyExcept((byte)0)).IsTrue();
	}

	[Test]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task KeyingMaterialExport_OnceCompleted_IsRefused(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		bool before = transports.Client.IsKeyingMaterialExportComplete;

		transports.Client.CompleteKeyingMaterialExport();

		await Assert.That(before).IsFalse();
		await Assert.That(transports.Client.IsKeyingMaterialExportComplete).IsTrue();
		await Assert.That(() => transports.Client.ExportKeyingMaterial("EXPERIMENTAL contract"u8, new byte[32])).Throws<InvalidOperationException>();
		await transports.AssertRoundTripAsync(cancellationToken);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	[Arguments(TestProtocol.TlsPipe)]
	public async Task KeyingMaterialExport_BeforeTheHandshake_IsRefused(TestProtocol protocol)
	{
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());

		await Assert.That(() => transports.Client.ExportKeyingMaterial("EXPERIMENTAL contract"u8, new byte[32])).Throws<InvalidOperationException>();
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	public async Task InnerStreamThatFailsItsWrites_FailsThisAndEveryLaterSendWithIOException(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		await transports.AssertRoundTripAsync(timeout.Token);
		transports.Client.FailSends();

		Exception? first = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("lost"u8.ToArray(), timeout.Token).AsTask());
		Exception? later = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("later"u8.ToArray(), timeout.Token).AsTask());

		await Assert.That(first).IsAssignableTo<IOException>();
		await Assert.That(later).IsAssignableTo<IOException>();
	}

	[Test]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task InnerTransportThatFails_EndsAPendingReceiveWithItsFailure_WhichEveryLaterCallThrows(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);
		using CancellationTokenSource timeout = Within(Patience, cancellationToken);
		await transports.AssertRoundTripAsync(timeout.Token);
		SocketException failure = new((int)SocketError.NetworkDown);
		Task<Exception?> pending = ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		bool waited = !pending.IsCompleted;

		transports.Client.FailInnerTransport(failure);
		Exception? receive = await pending.WaitAsync(timeout.Token);
		Exception? receiveAgain = await ProtocolTransports.CaptureAsync(transports.Client.ReceiveAsync(new byte[16], timeout.Token).AsTask());
		Exception? send = await ProtocolTransports.CaptureAsync(transports.Client.SendAsync("after"u8.ToArray(), timeout.Token).AsTask());

		// A failure of the inner transport is one of the connection: an IOException with the transport's exception inside.
		await Assert.That(waited).IsTrue();
		await Assert.That(receive).IsTypeOf<IOException>();
		await Assert.That(receive?.InnerException).IsSameReferenceAs(failure);
		await Assert.That(receiveAgain).IsSameReferenceAs(receive);
		await Assert.That(send).IsSameReferenceAs(receive);
	}

	private sealed class ValidatorFailure() : Exception("The validator failed.");
}
