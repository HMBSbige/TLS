using System.Security.Cryptography.X509Certificates;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;
using static Tls.Tests.Conformance.ConformanceHandshake;

namespace Tls.Tests;

/// <summary>
/// Errors in the content of unprotected records end the handshake with the alert that the TLS rules name while unprotected records count as the peer's (draft-ietf-tls-rfc9147bis, editor's copy, Section 4.5.2): until the peer protects its records, as long as an unprotected alert ends the handshake.
/// The server discards faulty ClientHello fragments until it accepts a ClientHello, and either peer discards what does not fit of a record that carries only later messages, which may be another handshake's.
/// </summary>
public class UnprotectedContentTests : DtlsTestBase
{
	private const string HeaderCutShort = "header cut short";
	private const string FragmentCutShort = "fragment cut short";
	private const string OtherType = "other type";
	private const string OtherLength = "other length";
	private const string ChangedByte = "changed byte";
	private const string NotTaken = "not taken";
	private const string Undecodable = "undecodable";
	private const string BadSignature = "bad signature";

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[Covers("9147-5.5-7")]
	[MatrixDataSource]
	public async Task FaultyUnprotectedFragmentsOfTheServer_EndTheClientsHandshake([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix] bool serverHello, [Matrix(HeaderCutShort, FragmentCutShort, OtherType, OtherLength, ChangedByte)] string fault)
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(protocol));
		using DtlsEngine server = ServerEngine();
		// The server's first answer, a HelloVerifyRequest or HelloRetryRequest; or, after the second ClientHello, the flight its ServerHello starts.
		Message message = FirstMessage(Flight(client, server, serverHello ? 4 : 2));

		TlsAlertDescription? alert = Refusal(() => SessionPump.Receive(client, Faulty(message, fault)));

		// For cleartext records attributed to the server, an undecodable fragment causes decode_error and a conflicting fragment causes illegal_parameter (draft-ietf-tls-rfc9147bis, editor's copy, Section 4.5.2 and RFC 9147, Section 5.5).
		await Assert.That(message.Type).IsEqualTo(serverHello || protocol is DtlsProtocols.Dtls13 ? HandshakeType.ServerHello : HandshakeType.HelloVerifyRequest);
		await Assert.That(alert).IsEqualTo(ExpectedAlert(fault));
		await Assert.That(client.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[Arguments(HeaderCutShort)]
	[Arguments(FragmentCutShort)]
	[Arguments(OtherType)]
	[Arguments(OtherLength)]
	[Arguments(ChangedByte)]
	public async Task FaultyUnprotectedFragmentsOfTheClient_EndTheHandshakeOfADtls12ServerThatAcceptedTheClientHello(string fault)
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls12));
		using DtlsEngine server = ServerEngine();
		// The client's final flight begins with an unprotected ClientKeyExchange.
		Message message = FirstMessage(Flight(client, server, 5));

		TlsAlertDescription? alert = Refusal(() => SessionPump.Receive(server, Faulty(message, fault)));

		// Once the server accepted a ClientHello, the client's unprotected fragments count as the client's until its records are protected.
		await Assert.That(message.Type).IsEqualTo(HandshakeType.ClientKeyExchange);
		await Assert.That(alert).IsEqualTo(ExpectedAlert(fault));
		await Assert.That(server.HasPendingOutput).IsTrue();
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[Arguments(HeaderCutShort)]
	[Arguments(FragmentCutShort)]
	public async Task MalformedUnprotectedRecord_EndsTheHandshakeOfADtls13ServerThatAcceptedTheClientHello(string fault)
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls13));
		using DtlsEngine server = ServerEngine();
		List<byte[]> secondHello = Flight(client, server, 3);
		SessionPump.Receive(server, secondHello);
		SessionPump.Drain(server);

		TlsAlertDescription? alert = Refusal(() => SessionPump.Receive(server, Faulty(FirstMessage(secondHello), fault)));

		// The client protects everything after its ClientHello (RFC 9147, Section 6.1), so an unprotected fragment is either a repeat of the ClientHello or out of range; until a record of the client is protected, one that does not decode still counts as the client's.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("9147-5.5-7")]
	[MatrixDataSource]
	public async Task FaultyUnprotectedFragments_AreDroppedUntilTheServerAcceptsAClientHello([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(HeaderCutShort, FragmentCutShort, OtherType, OtherLength, ChangedByte)] string fault)
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(protocol));
		using DtlsEngine server = ServerEngine();
		Message hello = FirstMessage(Flight(client, server, 1));

		// Until the server accepts a ClientHello, conflicting fragments may belong to separate attempts and can be discarded.
		TlsAlertDescription? alert = Refusal(() => SessionPump.Receive(server, [.. Faulty(hello, fault), Record(2000, Fragment(hello, 0, hello.Body.Length))]));
		Message answer = FirstMessage(SessionPump.Drain(server));

		await Assert.That(alert).IsNull();
		await Assert.That(answer.Type).IsEqualTo(protocol is DtlsProtocols.Dtls13 ? HandshakeType.ServerHello : HandshakeType.HelloVerifyRequest);
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[Covers("9846-5.4-4")]
	[MatrixDataSource]
	public async Task EmptyUnprotectedHandshakeOrAlertRecord_EndsTheHandshakeWithUnexpectedMessage([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix] bool alert, [Matrix] bool toServer)
	{
		using DtlsEngine client = ClientEngine(protocol);
		using DtlsEngine server = ServerEngine(protocol);
		// The ClientHello went out, as a server's record answers it.
		Flight(client, server, 1);
		byte[] record = PlaintextRecord(alert ? ContentType.Alert : ContentType.Handshake, 40, []);

		// RFC 9846, Section 5.4: a handshake or alert record carries content.
		// Until the peer protects its records an empty one counts as the peer's, a client's before the server accepted its ClientHello too, as an unprotected alert ends the handshake then.
		TlsAlertDescription? refusal = Refusal(() => SessionPump.Receive(toServer ? server : client, [record]));

		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[Arguments(DtlsProtocols.Dtls12, false, new byte[] { 2 })]
	[Arguments(DtlsProtocols.Dtls12, false, new byte[] { 1, 1 })]
	[Arguments(DtlsProtocols.Dtls12, false, new byte[0])]
	[Arguments(DtlsProtocols.Dtls12, true, new byte[] { 2 })]
	[Arguments(DtlsProtocols.Dtls12, true, new byte[] { 1, 1 })]
	[Arguments(AllProtocols, false, new byte[] { 2 })]
	public async Task MalformedUnprotectedChangeCipherSpec_EndsTheHandshakeWithUnexpectedMessage(DtlsProtocols protocols, bool beforeFinished, byte[] payload)
	{
		using DtlsEngine client = ClientEngine(protocols);
		using DtlsEngine server = ServerEngine();
		// Deliver the malformed ChangeCipherSpec after the first ClientHello or just before the server's final flight.
		List<byte[]> flight = Flight(client, server, beforeFinished ? 6 : 1);
		List<byte[]> finished = beforeFinished ? flight : [];

		// RFC 5246, Section 7.1: a ChangeCipherSpec is the single byte 1.
		// DTLS 1.2 takes one in the clear, before the version is known too, and until the server's Finished it counts as the server's, as over TLS 1.2, where another is an unexpected message.
		TlsAlertDescription? refusal = Refusal(() => SessionPump.Receive(client, [PlaintextRecord(ContentType.ChangeCipherSpec, 4000, payload), .. finished]));

		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Covers("6347-4.1-2")]
	[Covers("9147-4.5.2-1")]
	public async Task FaultyUnprotectedRecordsAfterTheDtls13ServerHello_AreDiscarded()
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls13));
		using DtlsEngine server = ServerEngine();
		List<byte[]> flight = Flight(client, server, 4);
		Message serverHello = FirstMessage(flight);
		int serverHelloLength = RecordLength(flight[0]);
		client.Handshake(flight[0].AsSpan(0, serverHelloLength), out _);
		// After its ServerHello the server protects its records (RFC 9147, Section 6.1), so these come from someone else: a fragment that does not decode, one of a new message under another header, an empty handshake record and a malformed alert.
		List<byte[]> faulty =
		[
			.. Faulty(serverHello, HeaderCutShort),
			Record(1100, Fragment(serverHello with { Type = HandshakeType.EncryptedExtensions, Sequence = 2 }, 0, 1)),
			Record(1101, Fragment(serverHello with { Type = HandshakeType.Certificate, Sequence = 2 }, 1, 1)),
			PlaintextRecord(ContentType.Handshake, 1102, []),
			PlaintextRecord(ContentType.Alert, 1103, [2])
		];

		TlsAlertDescription? refusal = Refusal(() => SessionPump.Receive(client, faulty));
		SessionPump.Receive(client, [flight[0].AsSpan(serverHelloLength).ToArray(), .. flight.Skip(1)]);
		new SessionPump(client, server).Exchange();

		// Their content counts no more than an unprotected alert does then, so they are discarded and the handshake goes on.
		await Assert.That(refusal).IsNull();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
	}

	[Test]
	[Covers("9147-4.5.2-1")]
	[Covers("9846-5.1-6")]
	[Covers("9846-5.1-7")]
	public async Task UnprotectedMessageAfterTheDtls13ServerHello_EndsTheHandshakeWithUnexpectedMessage()
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls13));
		using DtlsEngine server = ServerEngine();
		List<byte[]> flight = Flight(client, server, 4);
		Message serverHello = FirstMessage(flight);
		Message encryptedExtensions = new(HandshakeType.EncryptedExtensions, (ushort)(serverHello.Sequence + 1), [0, 0]);
		// The record appends EncryptedExtensions to the cleartext ServerHello even though it requires handshake keys (RFC 9147, Section 6.1).
		List<byte[]> received = [Record(1000, [.. Fragment(serverHello, 0, serverHello.Body.Length), .. Fragment(encryptedExtensions, 0, 2)])];

		TlsAlertDescription? refusal = Refusal(() => SessionPump.Receive(client, received));
		List<byte[]> sent = SessionPump.Drain(client);
		TlsException? failure = await Assert.That(() => SessionPump.Receive(server, sent)).Throws<TlsException>();

		// RFC 9846, Section 5.1: the messages before a key change end with a record, which RFC 9147 keeps for DTLS.
		// Until the server protects its records their content counts as its own, so a message that follows the ServerHello in epoch 0 is unexpected_message.
		// The record is not acknowledged, and the alert goes out alone, under the handshake keys that the ServerHello gave, which the server reads.
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(client.Core.AckTimeout).IsNull();
		await Assert.That(sent).HasSingleItem();
		await Assert.That(RecordEpoch(sent[0])).IsEqualTo(2UL);
		await Assert.That(RecordLength(sent[0])).IsEqualTo(sent[0].Length);
		await Assert.That(failure is { Error: TlsError.AlertReceived, Alert: TlsAlertDescription.UnexpectedMessage }).IsTrue();
	}

	[Test]
	[Covers("9147-4.5.2-1")]
	[Covers("9846-5.1-6")]
	public async Task UnprotectedMessageAfterTheDtls12Finished_EndsTheHandshakeWithUnexpectedMessage()
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls12));
		using DtlsEngine server = ServerEngine();
		List<byte[]> finalFlight = Flight(client, server, 6);
		Message ticket = Ticket(finalFlight);
		Message later = MessageAfterTheFinished(finalFlight);

		// Part of a message after the server's Finished, unprotected, after the NewSessionTicket in its record and ahead of the server's ChangeCipherSpec and Finished, while the content of the server's unprotected records counts as its own.
		TlsAlertDescription? refusal = Refusal(() => SessionPump.Receive(client, [Record(3000, [.. Fragment(ticket, 0, ticket.Body.Length), .. Fragment(later, 0, 4)]), .. finalFlight]));
		TlsException? failure = await Assert.That(() => SessionPump.Receive(server, SessionPump.Drain(client))).Throws<TlsException>();

		// Finished starts epoch 1, so the subsequent message in epoch 0 crosses the key change and triggers unexpected_message (RFC 9846, Section 5.1).
		await Assert.That(refusal).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		await Assert.That(client.IsHandshakeComplete).IsFalse();
		await Assert.That(failure is { Error: TlsError.AlertReceived, Alert: TlsAlertDescription.UnexpectedMessage }).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	[Covers("9846-5.1-6")]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task UnprotectedMessageAheadOfItsTurnInARecordOfItsOwn_IsDroppedAtTheKeyChange(DtlsProtocols protocol)
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(protocol));
		using DtlsEngine server = ServerEngine();
		// A message after the key change: after the DTLS 1.3 ServerHello the EncryptedExtensions, which the server sends under its handshake keys (RFC 9147, Section 6.1), and after the DTLS 1.2 Finished one that the server does not send.
		List<byte[]> flight = Flight(client, server, protocol is DtlsProtocols.Dtls13 ? 4 : 6);
		Message later = protocol is DtlsProtocols.Dtls13 ? new(HandshakeType.EncryptedExtensions, (ushort)(FirstMessage(flight).Sequence + 1), [0, 0]) : MessageAfterTheFinished(flight);

		// Its first byte, unprotected, in a record of its own ahead of the flight that makes the key change.
		// An isolated future message may belong to another handshake and can be discarded (RFC 9147, Section 5.2).
		TlsAlertDescription? refusal = Refusal(() => SessionPump.Receive(client, [Record(3000, Fragment(later, 0, 1)), .. flight]));
		new SessionPump(client, server).Exchange();

		// So it goes at the key change rather than ending the handshake: RFC 9846, Section 5.1 holds the record of the last message before the change.
		await Assert.That(refusal).IsNull();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("9147-4.5.2-1")]
	[Covers("9846-5.1-6")]
	public async Task UnprotectedFragmentAfterTheFirstProtectedRecord_IsDroppedAtTheDtls12KeyChange()
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls12));
		using DtlsEngine server = ServerEngine();
		List<byte[]> finalFlight = Flight(client, server, 6);
		Message later = MessageAfterTheFinished(finalFlight);
		List<byte[]> records = [.. finalFlight.SelectMany(SplitRecords)];
		byte[] finished = records.Single(static record => RecordEpoch(record) is 1);

		// The Finished overtakes the NewSessionTicket, and waits for it; then comes part of a message after the Finished, unprotected, which may be anyone's once a record of the server is protected.
		SessionPump.Receive(client, [finished]);
		TlsAlertDescription? refusal = Refusal(() => SessionPump.Receive(client, [Record(3000, Fragment(later, 0, 4)), .. records.Where(record => record != finished)]));

		// The fragment is dropped at the key change rather than ending the handshake.
		await Assert.That(refusal).IsNull();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-4.5.2-1")]
	[Arguments(NotTaken)]
	[Arguments(Undecodable)]
	public async Task ForgedMessageOfTheNextSequence_IsDroppedOnceTheDtls12ServerProtectsItsRecords(string forgery)
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls12));
		using DtlsEngine server = ServerEngine();
		List<byte[]> finalFlight = Flight(client, server, 6);
		Message ticket = Ticket(finalFlight);
		List<byte[]> records = [.. finalFlight.SelectMany(SplitRecords)];
		byte[] finished = records.Single(static record => RecordEpoch(record) is 1);
		// In the place of the NewSessionTicket, which the client expects next: a ServerHelloDone, which it does not take there, or a ticket that does not decode.
		Message forged = forgery is NotTaken ? new(HandshakeType.ServerHelloDone, ticket.Sequence, []) : ticket with { Body = ticket.Body.AsSpan(0, 5).ToArray() };

		// The Finished overtakes the NewSessionTicket and waits for it; then the forged message comes, unprotected, ahead of the server's own.
		SessionPump.Receive(client, [finished]);
		TlsAlertDescription? refusal = Refusal(() => SessionPump.Receive(client, [Record(3000, Whole(forged)), .. records.Where(record => record != finished)]));

		// The client can discard an inconsistent cleartext message and accept the genuine ticket from the preceding epoch until handshake completion (RFC 6347, Section 4.1).
		await Assert.That(refusal).IsNull();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-4.5.2-1")]
	public async Task ForgedFragmentThatCompletesAMessageOfTheDtls12Server_GoesWithItOnceTheServerProtectsItsRecords()
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls12));
		using DtlsEngine server = ServerEngine();
		List<byte[]> finalFlight = Flight(client, server, 6);
		Message ticket = Ticket(finalFlight);
		List<byte[]> records = [.. finalFlight.SelectMany(SplitRecords)];
		byte[] finished = records.Single(static record => RecordEpoch(record) is 1);
		// The rest of the NewSessionTicket after its lifetime, forged: a length of the ticket that the message does not hold.
		Message forged = ticket with { Body = [.. ticket.Body.AsSpan(0, 4), .. Enumerable.Repeat((byte)0xFF, ticket.Body.Length - 4)] };

		// The lifetime of the ticket, while the server's records count as its own; then its Finished, which overtakes the rest; then the forged rest, unprotected, ahead of the server's own ticket.
		SessionPump.Receive(client, [Record(3000, Fragment(ticket, 0, 4)), finished]);
		TlsAlertDescription? refusal = Refusal(() => SessionPump.Receive(client, [Record(3001, Fragment(forged, 4, forged.Body.Length - 4)), .. records.Where(record => record != finished)]));

		// Bytes that may be anyone's make the message so, whoever started it: it goes, and the server's own ticket takes its place.
		await Assert.That(refusal).IsNull();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	[Arguments(Undecodable)]
	[Arguments(BadSignature)]
	public async Task ForgedMessageAheadOfItsTurn_IsDroppedWhenTheDtls12ClientDoesNotTakeItAsItIs(string forgery)
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls12));
		using DtlsEngine server = ServerEngine();
		// The server's flight, from its ServerHello to its ServerHelloDone, one message to a record.
		List<Conformance.WireMessage> flight = PlaintextMessages(Flight(client, server, 4));
		Conformance.WireMessage keyExchange = flight.Single(static message => message.Type is HandshakeType.ServerKeyExchange);
		// Ahead of its turn, in a record of its own: a ServerKeyExchange whose signature does not verify, or a NewSessionTicket, with which the server's next flight starts, that does not decode.
		Message forged = forgery is BadSignature
			? new(HandshakeType.ServerKeyExchange, keyExchange.MessageSequence, [.. keyExchange.Body.AsSpan(0, keyExchange.Body.Length - 1), (byte)(keyExchange.Body[^1] ^ 1)])
			: new(HandshakeType.NewSessionTicket, (ushort)(flight[^1].MessageSequence + 1), [0, 0, 0, 0, 0]);

		string? refused = null;
		TlsAlertDescription? refusal = Refusal(() =>
		{
			SessionPump.Receive(client, [Record(3000, Whole(forged))]);
			// Up to the message in whose turn the forged one is refused.
			SessionPump.Receive(client, [.. flight.TakeWhile(message => message.MessageSequence < forged.Sequence).Select(static (message, index) => Record(4000 + (ulong)index, Whole(Message.Of(message))))]);
			refused = $"{client.RemoteSignatureScheme is null} {client.GetRemoteCertificate() is null}";
			SessionPump.Receive(client, [.. flight.Select(static (message, index) => Record(5000 + (ulong)index, Whole(Message.Of(message))))]);
			new SessionPump(client, server).Exchange();
		});
		await Assert.That(refused).IsEqualTo(forgery is BadSignature ? "True True" : "False False");
		await Assert.That(client.RemoteSignatureScheme).IsEqualTo(TlsSignatureScheme.EcdsaSecp256r1Sha256);

		// A record that carries only later messages may be anyone's, so the client drops the forged message once it comes next, and the server's own takes its place.
		await Assert.That(refusal).IsNull();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-4.5.2-1")]
	[Arguments(Undecodable)]
	[Arguments(BadSignature)]
	public async Task ForgedCertificateVerify_IsDroppedOnceTheDtls12ClientProtectsItsRecords(string forgery)
	{
		using X509Certificate2 clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();
		DtlsClientOptions clientOptions = P256ClientOptions(DtlsProtocols.Dtls12);
		clientOptions.ClientCertificateContexts = [TestCredentials.Context(clientCertificate)];
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ClientCertificateRequired = true;
		serverOptions.CertificateValidator = Trusting(clientCertificate);
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		// The client's flight: its Certificate, ClientKeyExchange and CertificateVerify, unprotected, then its ChangeCipherSpec and Finished.
		List<byte[]> flight = Flight(client, server, 5);
		List<Conformance.WireMessage> messages = PlaintextMessages(flight);
		Conformance.WireMessage verify = messages.Single(static message => message.Type is HandshakeType.CertificateVerify);
		byte[] finished = flight.SelectMany(SplitRecords).Single(static record => RecordEpoch(record) is 1);
		Message forged = forgery is BadSignature
			? new(HandshakeType.CertificateVerify, verify.MessageSequence, [.. verify.Body.AsSpan(0, verify.Body.Length - 1), (byte)(verify.Body[^1] ^ 1)])
			: new(HandshakeType.CertificateVerify, verify.MessageSequence, [4, 3, 0]);

		// The Certificate and the ClientKeyExchange, from which the server takes the keys of the Finished; the Finished, which overtakes the CertificateVerify and waits for it; and in the place of the CertificateVerify a forged one, ahead of the client's own.
		SessionPump.Receive(server, [.. messages.Where(static message => message.Type is not HandshakeType.CertificateVerify).Select(static (message, index) => Record(5000 + (ulong)index, Whole(Message.Of(message))))]);
		SessionPump.Receive(server, [finished]);
		string? refused = null;
		TlsAlertDescription? refusal = Refusal(() =>
		{
			SessionPump.Receive(server, [Record(3000, Whole(forged))]);
			refused = $"{server.RemoteSignatureScheme is null} {server.GetRemoteCertificate() is null}";
			SessionPump.Receive(server, [Record(5100, Whole(Message.Of(verify)))]);
			new SessionPump(client, server).Exchange();
		});
		await Assert.That(refused).IsEqualTo("True True");
		await Assert.That(server.RemoteSignatureScheme).IsEqualTo(TlsSignatureScheme.EcdsaSecp256r1Sha256);

		// The server can discard an invalid cleartext CertificateVerify and accept the genuine message in the preceding epoch until handshake completion (RFC 6347, Section 4.1).
		await Assert.That(refusal).IsNull();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await Assert.That(client.IsHandshakeComplete).IsTrue();
		await AssertRoundTripAsync(client, server);
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task UnprotectedFinishedAheadOfItsTurnInARecordOfItsOwn_IsDroppedByTheDtls12Server(bool sentAgain)
	{
		using DtlsEngine client = ClientEngine(P256ClientOptions(DtlsProtocols.Dtls12));
		using DtlsEngine server = ServerEngine();
		// The client's flight: its ClientKeyExchange and ChangeCipherSpec, unprotected, then its Finished under the keys of epoch 1.
		List<byte[]> records = [.. Flight(client, server, 5).SelectMany(SplitRecords)];
		byte[] finished = records.Single(static record => RecordEpoch(record) is 1);
		Conformance.WireMessage keyExchange = PlaintextMessages(records).Single(static message => message.Type is HandshakeType.ClientKeyExchange);
		Message unprotected = new(HandshakeType.Finished, (ushort)(keyExchange.MessageSequence + 1), new byte[12]);

		// An out-of-order cleartext Finished cannot satisfy the epoch 1 requirement and can be discarded under RFC 6347, Section 4.2.2.
		TlsAlertDescription? ahead = Refusal(() => SessionPump.Receive(server, [Record(3000, Whole(unprotected)), .. records.Where(record => record != finished).Reverse()]));
		await Assert.That(ahead).IsNull();
		await Assert.That(server.IsHandshakeComplete).IsFalse();

		if (sentAgain)
		{
			// Sent again once it is the next expected message, it counts as the client's, and the server refuses it as a message that its state does not take.
			TlsAlertDescription? next = Refusal(() => SessionPump.Receive(server, [Record(3001, Whole(unprotected))]));
			await Assert.That(next).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
		}
		else
		{
			// Its message_seq stays expected, for the client's own Finished.
			SessionPump.Receive(server, [finished]);
			new SessionPump(client, server).Exchange();
			await Assert.That(server.IsHandshakeComplete).IsTrue();
			await Assert.That(client.IsHandshakeComplete).IsTrue();
			await AssertRoundTripAsync(client, server);
		}
	}

	/// <summary>
	/// Starts the handshake and passes each flight to the other side up to flight <paramref name="number" />, which it returns undelivered: 1 is the first ClientHello, 2 the HelloVerifyRequest or HelloRetryRequest, 3 the second ClientHello, 4 the flight that the ServerHello starts, 5 the client's next, and 6 the last of DTLS 1.2, the server's NewSessionTicket, ChangeCipherSpec and Finished.
	/// </summary>
	private static List<byte[]> Flight(DtlsEngine client, DtlsEngine server, int number)
	{
		client.Handshake([], out _);
		List<byte[]> flight = SessionPump.Drain(client);
		for (int next = 2; next <= number; ++next)
		{
			DtlsEngine receiver = next % 2 is 0 ? server : client;
			SessionPump.Receive(receiver, flight);
			flight = SessionPump.Drain(receiver);
		}

		return flight;
	}

	/// <summary>The unprotected NewSessionTicket of the last DTLS 1.2 flight.</summary>
	private static Message Ticket(List<byte[]> finalFlight)
	{
		return Message.Of(PlaintextMessages(finalFlight).Single(static message => message.Type is HandshakeType.NewSessionTicket));
	}

	/// <summary>A message after the server's Finished, which follows the unprotected NewSessionTicket of the last DTLS 1.2 flight.</summary>
	private static Message MessageAfterTheFinished(List<byte[]> finalFlight)
	{
		return new Message(HandshakeType.Finished, (ushort)(Ticket(finalFlight).Sequence + 2), new byte[12]);
	}

	/// <summary>The records of a datagram, each as a datagram of its own.</summary>
	private static IEnumerable<byte[]> SplitRecords(byte[] datagram)
	{
		List<byte[]> records = [];
		for (int offset = 0; RecordFramer.TryRead(datagram.AsSpan(offset), 0, out RawRecord record); offset += record.Length)
		{
			records.Add(datagram.AsSpan(offset, record.Length).ToArray());
		}

		return records;
	}

	/// <summary>The epoch of the first record of a datagram; of a DTLS 1.3 protected one, its low bits.</summary>
	private static ulong RecordEpoch(byte[] datagram)
	{
		return RecordFramer.TryRead(datagram, 0, out RawRecord record) ? record.Epoch : throw new InvalidOperationException("No record.");
	}

	/// <summary>Client options with a P-256 key share, which keeps each hello whole in one record.</summary>
	private DtlsClientOptions P256ClientOptions(DtlsProtocols protocol)
	{
		DtlsClientOptions options = ClientOptions(protocol);
		options.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		return options;
	}

	private static TlsAlertDescription ExpectedAlert(string fault)
	{
		return fault is HeaderCutShort or FragmentCutShort ? TlsAlertDescription.DecodeError : TlsAlertDescription.IllegalParameter;
	}

	/// <summary>The records of a message that a faulty or forged peer sends, each under a record number of its own.</summary>
	private static List<byte[]> Faulty(Message message, string fault)
	{
		byte[] whole = Fragment(message, 0, message.Body.Length);
		return fault switch
		{
			// The two-byte prefix truncates the handshake header.
			HeaderCutShort => [Record(1000, whole.AsSpan(0, 2).ToArray())],
			// One body byte follows the header, fewer than the declared fragment length.
			FragmentCutShort => [Record(1000, whole.AsSpan(0, HandshakeMessage.HeaderSize + 1).ToArray())],
			// The first byte of the message, then the rest under another type or length.
			OtherType => [Record(1000, Fragment(message, 0, 1)), Record(1001, Fragment(message with { Type = message.Type + 1 }, 1, message.Body.Length - 1))],
			OtherLength => [Record(1000, Fragment(message, 0, 1)), Record(1001, Fragment(message, 1, message.Body.Length - 1, message.Body.Length + 1))],
			// The first two bytes, then the rest from the second byte on, which it changes.
			_ => [Record(1000, Fragment(message, 0, 2)), Record(1001, Fragment(message with { Body = [message.Body[0], (byte)(message.Body[1] ^ 1), .. message.Body.AsSpan(2)] }, 1, message.Body.Length - 1))]
		};
	}

	/// <summary>The first handshake message of what a peer sent, from the first record of its first datagram, which holds it whole.</summary>
	private static Message FirstMessage(List<byte[]> sent)
	{
		if (!RecordFramer.TryRead(sent[0], 0, out RawRecord record) || !record.IsPlaintextHandshake)
		{
			throw new InvalidOperationException("The first record is no unprotected handshake record.");
		}

		BufferReader reader = new(record.Payload);
		HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
		if (header.FragmentOffset is not 0 || header.FragmentLength != header.Length)
		{
			throw new InvalidOperationException("The first message is fragmented.");
		}

		return new Message(header.Type, header.Sequence, reader.ReadBytes(header.Length).ToArray());
	}

	private static int RecordLength(byte[] datagram)
	{
		return RecordFramer.TryRead(datagram, 0, out RawRecord record) ? record.Length : throw new InvalidOperationException("No record.");
	}

	/// <summary>A fragment of a message: <paramref name="count" /> bytes from <paramref name="offset" />, under its header or another length.</summary>
	private static byte[] Fragment(Message message, int offset, int count, int? length = null)
	{
		byte[] fragment = new byte[HandshakeMessage.HeaderSize + count];
		HandshakeMessage.WriteHeader(fragment, message.Type, length ?? message.Body.Length, message.Sequence, offset, count);
		message.Body.AsSpan(offset, count).CopyTo(fragment.AsSpan(HandshakeMessage.HeaderSize));
		return fragment;
	}

	private static byte[] Whole(Message message)
	{
		return Fragment(message, 0, message.Body.Length);
	}

	private static byte[] Record(ulong recordNumber, byte[] payload)
	{
		return PlaintextRecord(ContentType.Handshake, recordNumber, payload);
	}

	/// <summary>An unprotected record under a record number apart from the peer's, so that neither passes for a copy of the other (RFC 9147, Section 4.5.1).</summary>
	private static byte[] PlaintextRecord(ContentType type, ulong recordNumber, byte[] payload)
	{
		byte[] record = new byte[RecordProtection.Dtls12HeaderSize + payload.Length];
		RecordProtection.WriteDtls12Header(record, type, ProtocolVersion.Dtls12, recordNumber, payload.Length);
		payload.CopyTo(record, RecordProtection.Dtls12HeaderSize);
		return record;
	}

	private sealed record Message(HandshakeType Type, ushort Sequence, byte[] Body)
	{
		public static Message Of(Conformance.WireMessage message)
		{
			return new Message(message.Type, message.MessageSequence, message.Body);
		}
	}
}
