using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Tests.Conformance;

/// <summary>The faulty-peer edits and wire reads that the conformance tests share.</summary>
internal static class ConformanceHandshake
{
	/// <summary>
	/// A message filter that rewrites each ClientHello a session sends with <paramref name="edit" />.
	/// <paramref name="stream" /> tells whether the session is a TLS one, whose ClientHello has no cookie field.
	/// </summary>
	public static Func<HandshakeType, byte[], byte[]> EditClientHello(Func<ClientHello, ClientHello> edit, bool stream = false)
	{
		return (type, body) => type is HandshakeType.ClientHello ? edit(ClientHello.Parse(body, stream)).Encode() : body;
	}

	/// <summary>
	/// A message filter that rewrites the extensions of each ClientHello a session sends with <paramref name="edit" />.
	/// <paramref name="stream" /> tells whether the session is a TLS one, whose ClientHello has no cookie field.
	/// </summary>
	public static Func<HandshakeType, byte[], byte[]> EditClientHelloExtensions(Func<List<Extension>, List<Extension>> edit, bool stream = false)
	{
		return EditClientHello(hello => HandshakeEdits.With(hello, extensions: edit(hello.Extensions)), stream);
	}

	public static Func<HandshakeType, byte[], byte[]> EditServerHello(Func<ServerHello, ServerHello> edit)
	{
		return (type, body) => type is HandshakeType.ServerHello ? edit(ServerHello.Parse(body)).Encode() : body;
	}

	public static Func<HandshakeType, byte[], byte[]> EditServerHelloExtensions(Func<List<Extension>, List<Extension>> edit)
	{
		return EditServerHello(hello => HandshakeEdits.With(hello, extensions: edit(hello.Extensions)));
	}

	/// <summary>A message filter that rewrites the extensions of the server's 1.2 ServerHello or 1.3 EncryptedExtensions.</summary>
	public static Func<HandshakeType, byte[], byte[]> EditAnswer(Func<List<Extension>, List<Extension>> edit)
	{
		Func<HandshakeType, byte[], byte[]> serverHello = EditServerHelloExtensions(extensions => extensions.Exists(static extension => extension.Type is (ushort)ExtensionType.SupportedVersions) ? extensions : edit(extensions));
		return (type, body) => type is HandshakeType.EncryptedExtensions ? HandshakeEdits.EncodeExtensions(edit(Extension.ParseList(body.AsSpan(2)))) : serverHello(type, body);
	}

	/// <summary>Records the extensions of the ServerHello and EncryptedExtensions of a server of either protocol, as sent.</summary>
	public static List<Extension> CaptureServerExtensions(TlsEngineBase server)
	{
		List<Extension> answered = [];
		server.Core.OutgoingMessageFilter = (type, body) =>
		{
			if (type is HandshakeType.ServerHello)
			{
				answered.AddRange(ServerHello.Parse(body).Extensions);
			}
			else if (type is HandshakeType.EncryptedExtensions)
			{
				answered.AddRange(Extension.ParseList(body.AsSpan(2)));
			}

			return body;
		};
		return answered;
	}

	/// <summary>Runs a handshake that <paramref name="refusing" /> should end, and returns its alert; null when the handshake completes.</summary>
	/// <remarks>A failure of the other engine propagates, so that a test cannot mistake it for the refusal it expects.</remarks>
	public static TlsAlertDescription? Refusal(SessionPump pump, DtlsEngine refusing)
	{
		return Refusal(pump.Handshake, refusing);
	}

	/// <inheritdoc cref="Refusal(SessionPump, DtlsEngine)" />
	public static TlsAlertDescription? Refusal(ProtocolPeers peers, TlsEngineBase refusing)
	{
		return Refusal(peers.Handshake, refusing);
	}

	/// <summary>The alert of an engine failure: a <see cref="TlsException" />, or one inside an <see cref="AuthenticationException" />; null without a failure.</summary>
	public static TlsAlertDescription? AlertOf(Exception? exception)
	{
		return (exception as TlsException ?? exception?.InnerException as TlsException)?.Alert;
	}

	/// <summary>
	/// Runs a handshake that the server must not complete, and returns the server's alert, or null when it stalls the handshake by dropping the client's records, as a DTLS server drops records that do not decrypt.
	/// </summary>
	/// <exception cref="InvalidOperationException">The handshake completed.</exception>
	public static TlsAlertDescription? ServerRefusalOrDrop(ProtocolPeers peers)
	{
		try
		{
			peers.Handshake();
		}
		catch (Exception) when (peers.Server.Core.Failure is { } failure)
		{
			return AlertOf(failure);
		}
		catch (InvalidOperationException) when (!peers.Client.Core.IsFaulted)
		{
			return null;
		}

		throw new InvalidOperationException("The handshake completed.");
	}

	/// <summary>Runs <paramref name="action" /> and returns the alert it fails with, or null when it does not fail.</summary>
	public static TlsAlertDescription? Refusal(Action action)
	{
		return Refusal(action, null);
	}

	private static TlsAlertDescription? Refusal(Action handshake, TlsEngineBase? refusing)
	{
		try
		{
			handshake();
			return null;
		}
		catch (Exception exception) when ((refusing is null || refusing.Core.IsFaulted) && AlertOf(exception) is { } alert)
		{
			return alert;
		}
	}

	/// <summary>The unprotected handshake messages in datagrams, read straight from the DTLS 1.2 record and handshake headers (RFC 6347, Sections 4.1 and 4.2.2).</summary>
	/// <remarks>Each message must come whole in one fragment, as the small messages of these tests do.</remarks>
	public static List<WireMessage> PlaintextMessages(IEnumerable<byte[]> datagrams)
	{
		List<WireMessage> messages = [];
		foreach (byte[] datagram in datagrams)
		{
			ReadOnlySpan<byte> rest = datagram;
			while (rest.Length >= 13)
			{
				byte contentType = rest[0];
				if ((contentType & 0xE0) is 0x20)
				{
					// A protected record of a unified header (RFC 9147, Section 4), as a DTLS 1.3 server packs after its ServerHello.
					if (!TrySkipUnifiedHeaderRecord(ref rest))
					{
						break;
					}

					continue;
				}

				if (contentType is (byte)ContentType.Tls12Cid)
				{
					// Its connection ID, of a length the record does not give, lengthens the header (RFC 9146, Section 4).
					break;
				}

				ushort version = BinaryPrimitives.ReadUInt16BigEndian(rest.Slice(1));
				ulong recordNumber = BinaryPrimitives.ReadUInt64BigEndian(rest.Slice(3));
				int length = BinaryPrimitives.ReadUInt16BigEndian(rest.Slice(11));
				ReadOnlySpan<byte> payload = rest.Slice(13, length);
				rest = rest.Slice(13 + length);
				if (contentType is not 22 || recordNumber >> 48 is not 0)
				{
					continue;
				}

				while (!payload.IsEmpty)
				{
					int messageLength = ReadUInt24(payload.Slice(1));
					int fragmentOffset = ReadUInt24(payload.Slice(6));
					int fragmentLength = ReadUInt24(payload.Slice(9));
					if (fragmentOffset is not 0 || fragmentLength != messageLength)
					{
						throw new InvalidOperationException("A fragmented handshake message.");
					}

					messages.Add(new WireMessage((HandshakeType)payload[0], BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(4)), version, recordNumber & 0xFFFF_FFFF_FFFF, payload.Slice(12, messageLength).ToArray()));
					payload = payload.Slice(12 + messageLength);
				}
			}
		}

		return messages;
	}

	/// <summary>
	/// Moves <paramref name="rest" /> past the DTLSCiphertext record that starts it; false when its header has no length or has a connection ID, whose length it does not give.
	/// </summary>
	private static bool TrySkipUnifiedHeaderRecord(ref ReadOnlySpan<byte> rest)
	{
		// 001CSLEE: C (0x10) a connection ID, S (0x08) a 16-bit sequence number, L (0x04) a length.
		if ((rest[0] & 0x14) is not 0x04)
		{
			return false;
		}

		int headerLength = (rest[0] & 0x08) is 0 ? 4 : 5;
		int end = headerLength + BinaryPrimitives.ReadUInt16BigEndian(rest.Slice(headerLength - 2));
		if (rest.Length < end)
		{
			return false;
		}

		rest = rest.Slice(end);
		return true;
	}

	/// <summary>The unprotected handshake messages that a peer of <paramref name="protocol" /> sent, read straight from the wire.</summary>
	/// <remarks>
	/// <para>
	/// <paramref name="sent" /> is what the peer sent, as <see cref="ProtocolPeers.ClientSent" /> gives it: datagrams in DTLS, bytes in TLS.
	/// </para>
	/// <para>
	/// In TLS a message may span records and a record may hold several (RFC 9846, Section 5.1); each message takes the version and implicit sequence number of the record it starts in, and message_seq 0.
	/// </para>
	/// <para>
	/// The TLS messages are those before the peer's first ChangeCipherSpec, which in TLS 1.2 its protected records follow (RFC 5246, Section 7.1).
	/// TLS 1.3 encrypted records use application_data, and the compatibility ChangeCipherSpec can precede a second ClientHello (RFC 9846, Appendix E.4), so this reader stops before that ClientHello.
	/// </para>
	/// </remarks>
	public static List<WireMessage> PlaintextMessages(TestProtocol protocol, IEnumerable<byte[]> sent)
	{
		if (!protocol.IsStream)
		{
			return PlaintextMessages(sent);
		}

		List<byte> handshake = [];
		List<(int Start, ushort Version, ulong Sequence)> starts = [];
		ulong sequence = 0;
		foreach (TlsRecord record in TlsRecords(sent))
		{
			if (record.Type is ContentType.ChangeCipherSpec)
			{
				break;
			}

			if (record.Type is ContentType.Handshake)
			{
				starts.Add((handshake.Count, record.Version, sequence));
				handshake.AddRange(record.Payload);
			}

			++sequence;
		}

		List<WireMessage> messages = [];
		ReadOnlySpan<byte> bytes = CollectionsMarshal.AsSpan(handshake);
		int recordIndex = 0;
		for (int offset = 0; offset + 4 <= bytes.Length;)
		{
			int length = ReadUInt24(bytes.Slice(offset + 1));
			if (offset + 4 + length > bytes.Length)
			{
				throw new InvalidOperationException("A handshake message that the records do not hold whole.");
			}

			while (recordIndex + 1 < starts.Count && starts[recordIndex + 1].Start <= offset)
			{
				++recordIndex;
			}

			(_, ushort version, ulong recordSequence) = starts[recordIndex];
			messages.Add(new WireMessage((HandshakeType)bytes[offset], 0, version, recordSequence, bytes.Slice(offset + 4, length).ToArray()));
			offset += 4 + length;
		}

		return messages;
	}

	/// <summary>
	/// An unprotected handshake message as a peer sends it: in DTLS one record that holds it whole (RFC 9147, Sections 4 and 5.2); in TLS records of at most 2^14 bytes, of version 1.2 (RFC 9846, Section 5.1).
	/// </summary>
	public static byte[] EncodePlaintextMessage(TestProtocol protocol, HandshakeType type, byte[] body, ushort messageSequence = 0, ulong recordSequence = 0)
	{
		if (!protocol.IsStream)
		{
			return ClientHelloVerifier.EncodePlaintextRecord(type, messageSequence, body, recordSequence);
		}

		byte[] message = [(byte)type, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];
		List<byte> records = [];
		for (int offset = 0; offset < message.Length; offset += StreamRecords.MaxPlaintextLength)
		{
			int length = Math.Min(StreamRecords.MaxPlaintextLength, message.Length - offset);
			records.AddRange([(byte)ContentType.Handshake, 3, 3, (byte)(length >> 8), (byte)length, .. message.AsSpan(offset, length)]);
		}

		return [.. records];
	}

	/// <summary>The whole records of what a TLS peer sent, in order (RFC 5246, Section 6.2.1; RFC 9846, Section 5.1).</summary>
	public static List<TlsRecord> TlsRecords(IEnumerable<byte[]> sent)
	{
		List<TlsRecord> records = [];
		ReadOnlySpan<byte> rest = sent is IReadOnlyList<byte[]> list && list is [var single] ? single : sent.SelectMany(static chunk => chunk).ToArray();
		while (TryReadTlsPayload(rest, out ReadOnlySpan<byte> payload))
		{
			records.Add(new TlsRecord((ContentType)rest[0], BinaryPrimitives.ReadUInt16BigEndian(rest.Slice(1)), payload.ToArray()));
			rest = rest.Slice(TlsRecord.HeaderLength + payload.Length);
		}

		return records;
	}

	private static bool TryReadTlsPayload(ReadOnlySpan<byte> record, out ReadOnlySpan<byte> payload)
	{
		if (record.Length >= TlsRecord.HeaderLength)
		{
			int length = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(3));
			if (record.Length >= TlsRecord.HeaderLength + length)
			{
				payload = record.Slice(TlsRecord.HeaderLength, length);
				return true;
			}
		}

		payload = [];
		return false;
	}

	/// <summary>The records of DTLS datagrams, in order, each up to the first bytes that do not frame.</summary>
	public static List<DtlsRecord> DtlsRecords(IEnumerable<byte[]> datagrams)
	{
		List<DtlsRecord> records = [];
		foreach (byte[] datagram in datagrams)
		{
			for (ReadOnlySpan<byte> rest = datagram; RecordFramer.TryRead(rest, 0, out RawRecord record); rest = rest.Slice(record.Length))
			{
				records.Add(new DtlsRecord(record.IsUnified, record.Type, record.Epoch, record.Sequence, record.Version, record.Payload.ToArray()));
			}
		}

		return records;
	}

	/// <summary>
	/// In TLS, reads alert records before the first application_data record, assuming the alerts are in cleartext.
	/// In DTLS, reads alert records in epoch 0.
	/// <paramref name="sent" /> holds datagrams in DTLS, bytes in TLS.
	/// </summary>
	private static IEnumerable<(ushort Version, byte[] Payload)> UnprotectedAlerts(TestProtocol protocol, IEnumerable<byte[]> sent)
	{
		return protocol.IsStream
			? TlsRecords(sent).TakeWhile(static record => record.Type is not ContentType.ApplicationData).Where(static record => record.Type is ContentType.Alert).Select(static record => (record.Version, record.Payload))
			: DtlsRecords(sent).Where(static record => record is { IsUnified: false, Type: ContentType.Alert, Epoch: 0 }).Select(static record => (record.Version, record.Payload));
	}

	public static async Task AssertFatalAlert(TestProtocol protocol, IEnumerable<byte[]> sent, TlsAlertDescription description, ushort? recordVersion = null)
	{
		(ushort version, byte[] payload) = await Assert.That(UnprotectedAlerts(protocol, sent)).HasSingleItem();
		await Assert.That(payload).IsSequenceEqualTo([(byte)TlsAlertLevel.Fatal, (byte)description]);
		if (recordVersion is { } expected)
		{
			await Assert.That(version).IsEqualTo(expected);
		}
	}

	/// <summary>
	/// The first ClientHello that a client sent, put together from its fragments in DTLS.
	/// <paramref name="sent" /> holds datagrams in DTLS, bytes in TLS.
	/// </summary>
	public static ClientHello ClientHelloIn(TestProtocol protocol, List<byte[]> sent)
	{
		if (!protocol.IsStream)
		{
			byte[]? body = null;
			ushort sequence = 0;
			foreach (byte[] datagram in sent)
			{
				ReadOnlySpan<byte> rest = datagram;
				while (RecordFramer.TryRead(rest, 0, out RawRecord record) && record.IsPlaintextHandshake)
				{
					BufferReader reader = new(record.Payload);
					HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
					if (header.Type is HandshakeType.ClientHello && (body is null || header.Sequence == sequence))
					{
						body ??= new byte[header.Length];
						sequence = header.Sequence;
						reader.ReadBytes(header.FragmentLength).CopyTo(body.AsSpan(header.FragmentOffset));
					}

					rest = rest.Slice(record.Length);
				}
			}

			return ClientHello.Parse(body ?? throw new InvalidOperationException("No ClientHello."));
		}

		WireMessage message = PlaintextMessages(protocol, sent).Find(static message => message.Type is HandshakeType.ClientHello) ?? throw new InvalidOperationException("No ClientHello.");
		return ClientHello.Parse(message.Body, stream: true);
	}

	public static ClientHello FirstClientHello(TestProtocol protocol, DtlsClientOptions options)
	{
		return ClientHelloIn(protocol, ProtocolPeers.FirstFlight(protocol, options));
	}

	/// <summary>
	/// Re-encodes the ServerHello or HelloRetryRequest that starts what a server sent as edited, the rest unchanged; null for another message or no edit.
	/// </summary>
	/// <remarks>
	/// <paramref name="sent" /> is a datagram in DTLS, bytes in TLS, whose first record holds the message whole at its start.
	/// A null result from <paramref name="edit" /> preserves the original message.
	/// </remarks>
	public static byte[]? EditServerHello(TestProtocol protocol, byte[] sent, Func<ServerHello, ServerHello?> edit)
	{
		return protocol.IsStream
			? EditFirstTlsMessage(sent, HandshakeType.ServerHello, body => edit(ServerHello.Parse(body))?.Encode())
			: HandshakeEdits.EditServerHello(sent, edit);
	}

	/// <summary>
	/// The ServerHello or HelloRetryRequest that starts what a server sent, or null for another message.
	/// <paramref name="sent" /> is a datagram in DTLS, bytes in TLS, whose first record holds the message whole at its start.
	/// </summary>
	public static ServerHello? ReadServerHello(TestProtocol protocol, byte[] sent)
	{
		if (!protocol.IsStream)
		{
			return HandshakeEdits.ReadServerHello(sent);
		}

		ServerHello? hello = null;
		EditFirstTlsMessage(sent, HandshakeType.ServerHello, body =>
		{
			hello = ServerHello.Parse(body);
			return null;
		});
		return hello;
	}

	/// <summary>
	/// Re-encodes the ClientHello that starts what a client sent with <paramref name="edit" /> applied to its body, the rest unchanged.
	/// <paramref name="sent" /> is a datagram in DTLS, bytes in TLS, whose first record (after any ChangeCipherSpec of middlebox compatibility mode) holds the ClientHello whole at its start.
	/// </summary>
	public static byte[] EditClientHelloBody(TestProtocol protocol, byte[] sent, Func<byte[], byte[]> edit)
	{
		return protocol.IsStream
			? EditFirstTlsMessage(sent, HandshakeType.ClientHello, edit) ?? throw new InvalidOperationException("Not a ClientHello.")
			: HandshakeEdits.EditClientHelloBody(sent, edit);
	}

	/// <summary>Re-encodes the ClientHello that starts what a client sent as <paramref name="edit" /> returns it, the rest unchanged.</summary>
	/// <remarks><paramref name="sent" /> is as <see cref="EditClientHelloBody" /> takes it.</remarks>
	public static byte[] EditClientHello(TestProtocol protocol, byte[] sent, Func<ClientHello, ClientHello> edit)
	{
		return EditClientHelloBody(protocol, sent, body => edit(ClientHello.Parse(body, protocol.IsStream)).Encode());
	}

	/// <summary>
	/// Re-encodes TLS bytes whose first record starts with a whole message of <paramref name="type" /> with the body that <paramref name="edit" /> returns; null for another message or when <paramref name="edit" /> returns null.
	/// </summary>
	/// <remarks>Passes over a leading ChangeCipherSpec, which middlebox compatibility mode sends before a second ClientHello (RFC 9846, Appendix E.4).</remarks>
	private static byte[]? EditFirstTlsMessage(byte[] sent, HandshakeType type, Func<byte[], byte[]?> edit)
	{
		ReadOnlySpan<byte> rest = sent;
		while (TryReadTlsPayload(rest, out ReadOnlySpan<byte> payload))
		{
			if (rest[0] is (byte)ContentType.ChangeCipherSpec)
			{
				rest = rest.Slice(TlsRecord.HeaderLength + payload.Length);
				continue;
			}

			if (rest[0] is not (byte)ContentType.Handshake || payload.Length < 4 || payload[0] != (byte)type)
			{
				return null;
			}

			int length = ReadUInt24(payload.Slice(1));
			if (4 + length > payload.Length || edit(payload.Slice(4, length).ToArray()) is not { } body)
			{
				return null;
			}

			int newLength = payload.Length - length + body.Length;
			return [.. sent.AsSpan(0, sent.Length - rest.Length + 3), (byte)(newLength >> 8), (byte)newLength, (byte)type, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body, .. rest.Slice(TlsRecord.HeaderLength + 4 + length)];
		}

		return null;
	}

	/// <summary>
	/// Runs the handshake until <paramref name="edit" /> rewrites a ServerHello or HelloRetryRequest on its way to the client, and returns the alert the client refuses it with; null when it takes it.
	/// </summary>
	/// <remarks>
	/// <paramref name="edit" /> returns the rewritten message, or null to pass the message on unchanged.
	/// The message is rewritten on the wire, as a stateless HelloRetryRequest passes no message filter.
	/// A failure of the server propagates.
	/// </remarks>
	public static TlsAlertDescription? ClientRefusal(ProtocolPeers peers, Func<ServerHello, ServerHello?> edit)
	{
		return ClientRefusal(peers, (_, hello) => edit(hello));
	}

	/// <summary>
	/// Runs the handshake until <paramref name="edit" />, given the client's first ClientHello, rewrites a ServerHello or HelloRetryRequest on its way to the client, and returns the alert the client refuses it with; null when it takes it.
	/// </summary>
	/// <inheritdoc cref="ClientRefusal(ProtocolPeers, Func{ServerHello, ServerHello?})" path="/remarks" />
	public static TlsAlertDescription? ClientRefusal(ProtocolPeers peers, Func<ClientHello, ServerHello, ServerHello?> edit)
	{
		List<byte[]> flight = peers.Start();
		ClientHello offered = ClientHelloIn(peers.Protocol, flight);
		for (int round = 0; round < 4; ++round)
		{
			List<byte[]> answer = peers.DeliverTo(peers.Server, flight);
			if (answer is [var first, ..] && EditServerHello(peers.Protocol, first, hello => edit(offered, hello)) is { } edited)
			{
				return Refusal(() => peers.DeliverTo(peers.Client, [edited]));
			}

			flight = peers.DeliverTo(peers.Client, answer);
		}

		throw new InvalidOperationException("The edit matched no ServerHello.");
	}

	public static byte[] LastMessage(IEnumerable<byte[]> datagrams, HandshakeType type)
	{
		return PlaintextMessages(datagrams).FindLast(message => message.Type == type)?.Body ?? throw new InvalidOperationException($"No {type}.");
	}

	/// <summary>
	/// The body of the last message of <paramref name="type" /> among <see cref="PlaintextMessages(TestProtocol, IEnumerable{byte[]})" />.
	/// <paramref name="sent" /> holds datagrams in DTLS, bytes in TLS.
	/// </summary>
	public static byte[] LastMessage(TestProtocol protocol, IEnumerable<byte[]> sent, HandshakeType type)
	{
		return PlaintextMessages(protocol, sent).FindLast(message => message.Type == type)?.Body ?? throw new InvalidOperationException($"No {type}.");
	}

	public static (List<byte[]> First, List<byte[]> Retransmission) ClientHelloAndRetransmission(DtlsClientOptions options)
	{
		ManualTimeProvider time = new();
		using DtlsConfiguration configuration = DtlsConfiguration.CreateClient(options);
		using DtlsEngine client = new(configuration, new DtlsEngineOptions { TimeProvider = time });
		client.Handshake([], out _);
		List<byte[]> first = SessionPump.Drain(client);
		time.Advance(client.GetNextTimeout() ?? throw new InvalidOperationException("No timer."));
		client.HandleTimeout();
		return (first, SessionPump.Drain(client));
	}

	public static ClientHello FirstClientHello(DtlsEngine client)
	{
		client.Handshake([], out _);
		return ClientHelloIn(SessionPump.Drain(client));
	}

	/// <summary>The ClientHello that datagrams carry, put together from its fragments.</summary>
	public static ClientHello ClientHelloIn(List<byte[]> datagrams)
	{
		if (datagrams is [var single] && ClientHelloVerifier.TryParse(single)?.Hello is { } whole)
		{
			return whole;
		}

		byte[]? body = null;
		foreach (byte[] datagram in datagrams)
		{
			ReadOnlySpan<byte> rest = datagram;
			while (RecordFramer.TryRead(rest, 0, out RawRecord record) && record.IsPlaintextHandshake)
			{
				BufferReader reader = new(record.Payload);
				HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
				if (header.Type is not HandshakeType.ClientHello)
				{
					throw new InvalidOperationException("Not a ClientHello.");
				}

				body ??= new byte[header.Length];
				reader.ReadBytes(header.FragmentLength).CopyTo(body.AsSpan(header.FragmentOffset));
				rest = rest.Slice(record.Length);
			}
		}

		return ClientHello.Parse(body ?? throw new InvalidOperationException("No ClientHello."));
	}

	/// <summary>The handshake state of an engine, whose transcript a test needs to sign as a faulty peer.</summary>
	/// <remarks>A message filter that reads it sees the transcript before the message it filters.</remarks>
	public static HandshakeContext HandshakeContextOf(TlsEngineBase engine)
	{
		return ContextField(engine.Core);
	}

	public static byte[] WithCertificateRequestExtension(byte[] body, Extension extension)
	{
		BufferReader reader = new(body);
		ReadOnlySpan<byte> context = reader.ReadVector8();
		List<Extension> extensions = Extension.ParseList(reader.ReadVector16());
		extensions.Add(extension);
		BufferWriter writer = new(body.Length + 4 + extension.Data.Length);
		writer.WriteVector8(context);
		Extension.WriteList(writer, extensions);
		return writer.ToArray();
	}

	/// <summary>The ECDH shared secret held by a 1.2 handshake until key derivation, or null when none is held.</summary>
	public static byte[]? SharedSecret12Of(HandshakeContext context)
	{
		return SharedSecret12Field(context);
	}

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_context")]
	private static extern ref HandshakeContext ContextField(EngineCore core);

	[UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_sharedSecret12")]
	private static extern ref byte[]? SharedSecret12Field(HandshakeContext context);

	public static string? Hex(byte[]? bytes)
	{
		return bytes is null ? null : Convert.ToHexString(bytes);
	}

	public static int ReadUInt24(ReadOnlySpan<byte> source)
	{
		return source[0] << 16 | source[1] << 8 | source[2];
	}
}

/// <summary>An unprotected handshake message as it went over the wire, with its record's version and sequence number.</summary>
internal sealed record WireMessage(HandshakeType Type, ushort MessageSequence, ushort RecordVersion, ulong RecordSequence, byte[] Body);

/// <summary>A DTLS record as it went over the wire, protected or not; of a unified header, the epoch holds its low two bits alone.</summary>
internal sealed record DtlsRecord(bool IsUnified, ContentType Type, ulong Epoch, ulong Sequence, ushort Version, byte[] Payload);

internal sealed record TlsRecord(ContentType Type, ushort Version, byte[] Payload)
{
	/// <summary>The type, the version and the length (RFC 5246, Section 6.2.1).</summary>
	public const int HeaderLength = 5;
}
