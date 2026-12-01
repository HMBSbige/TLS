using System.Net.Security;
using System.Text;
using Tls.Protocol;
using Tls.Tests.Conformance;

namespace Tls.Tests;

/// <summary>
/// What <see cref="ProtocolTransports" /> makes of one set of options: a TlsStream over a stream or a TlsPipe over a pipe for TLS, a DtlsTransport over datagrams for DTLS.
/// </summary>
public class ProtocolTransportsTests : ProtocolTestBase
{
	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Handshake_RunsTheTransportOfTheProtocol_AndCarriesData(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = await ProtocolTransports.ConnectAsync(protocol, ClientOptions(protocol), ServerOptions(), cancellationToken);

		(byte[] atServer, byte[] atClient) = await transports.ExchangeAsync("data"u8.ToArray(), cancellationToken);

		await Assert.That(transports.Client.Tls is not null && transports.Server.Tls is not null).IsEqualTo(protocol.IsStream && !protocol.IsPipe);
		await Assert.That(transports.Client.Pipe is not null && transports.Server.Pipe is not null).IsEqualTo(protocol.IsPipe);
		await Assert.That(transports.Client.Dtls is not null && transports.Server.Dtls is not null).IsEqualTo(!protocol.IsStream);
		await Assert.That(transports.Client.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(transports.Server.NegotiatedProtocol).IsEqualTo(protocol);
		await Assert.That(transports.Client.RemoteCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await Assert.That(Encoding.ASCII.GetString(atServer)).IsEqualTo("data");
		await Assert.That(Encoding.ASCII.GetString(atClient)).IsEqualTo("data");
		byte[][] sent = transports.Client.Sent;
		await Assert.That(sent).IsNotEmpty();
		if (protocol.IsStream)
		{
			// TLS records over the stream (RFC 5246, Section 6.2.1), whole and back to back, the first one the ClientHello's.
			List<TlsRecord> records = ConformanceHandshake.TlsRecords(sent);
			await Assert.That(records.Sum(static record => TlsRecord.HeaderLength + record.Payload.Length)).IsEqualTo(sent.Sum(static chunk => chunk.Length));
			await Assert.That(records[0].Type).IsEqualTo(ContentType.Handshake);
			await Assert.That(records[0].Version >> 8).IsEqualTo(3);
			await Assert.That(records[0].Payload[0]).IsEqualTo((byte)HandshakeType.ClientHello);
		}
		else
		{
			// DTLS records in datagrams, whose versions start with 254 (RFC 9147, Section 4).
			await Assert.That(sent[0][0]).IsEqualTo((byte)ContentType.Handshake);
			await Assert.That(sent[0][1]).IsEqualTo((byte)254);
		}
	}

	[Test]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.TlsPipe12)]
	[Arguments(TestProtocol.TlsPipe13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task FailedHandshake_IsCapturedOnBothSides_WithItsAlert(TestProtocol protocol, CancellationToken cancellationToken)
	{
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		clientOptions.ApplicationProtocols = [new SslApplicationProtocol("a")];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ApplicationProtocols = [new SslApplicationProtocol("b")];
		await using ProtocolTransports transports = new(protocol, clientOptions, serverOptions, ProtocolTransports.StillClock(protocol));

		(Exception? clientError, Exception? serverError) = await transports.TryHandshakeAsync(cancellationToken);

		// The server's failure, and the alert that brings it to the client, each where its transport throws it.
		await Assert.That((serverError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
		await Assert.That((clientError as TlsException)?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That((clientError as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.NoApplicationProtocol);
	}

	[Test]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.TlsPipe)]
	[Arguments(TestProtocol.Dtls)]
	public async Task WithCore_ReachesTheEngineOfTheTransport(TestProtocol protocol, CancellationToken cancellationToken)
	{
		await using ProtocolTransports transports = new(protocol, ClientOptions(protocol), ServerOptions());
		List<HandshakeType> sent = [];
		transports.Client.WithCore(core => core.OutgoingMessageFilter = (type, body) =>
		{
			sent.Add(type);
			return body;
		});

		await transports.HandshakeAsync(cancellationToken);

		await Assert.That(sent).Contains(HandshakeType.ClientHello);
		await Assert.That(sent).Contains(HandshakeType.Finished);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	public async Task EngineOptionThatTlsDoesNotHave_FailsOverTls_AndNotOverDtls(CancellationToken cancellationToken)
	{
		DtlsEngineOptions options = new() { HandshakeTimeout = TimeSpan.FromSeconds(5) };

		await using (ProtocolTransports dtls = new(TestProtocol.Dtls, ClientOptions(TestProtocol.Dtls), ServerOptions(), options))
		{
			await dtls.HandshakeAsync(cancellationToken);
		}

		// TLS has no handshake deadline, so a test that relies on one fails rather than run without it; HandshakeDeadline leaves it out for TLS.
		await Assert.That(() => new ProtocolTransports(TestProtocol.Tls, ClientOptions(TestProtocol.Tls), ServerOptions(), options)).Throws<ArgumentException>().WithMessageContaining("HandshakeTimeout");
		await Assert.That(ProtocolTransports.HandshakeDeadline(TestProtocol.Tls, TimeSpan.FromSeconds(5))).IsNull();
	}
}
