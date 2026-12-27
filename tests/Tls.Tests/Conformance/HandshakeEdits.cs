using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Tests.Conformance;

internal static class HandshakeEdits
{
	/// <summary>The entries of a 1.3 Certificate body, read without checking their extensions.</summary>
	public static List<(byte[] Certificate, List<Extension> Extensions)> ReadEntries13(byte[] body)
	{
		BufferReader reader = new(body);
		reader.ReadVector8();
		BufferReader list = new(reader.ReadVector24());
		reader.EnsureEmpty();
		List<(byte[] Certificate, List<Extension> Extensions)> entries = [];
		while (!list.IsEmpty)
		{
			byte[] certificate = list.ReadVector24().ToArray();
			entries.Add((certificate, Extension.ParseList(list.ReadVector16())));
		}

		return entries;
	}

	/// <summary>A 1.3 Certificate with the extensions of each entry as <paramref name="edit" /> rewrites them, given the entry's index from the leaf.</summary>
	public static byte[] EditEntries13(byte[] body, Func<int, List<Extension>, List<Extension>> edit)
	{
		BufferReader reader = new(body);
		ReadOnlySpan<byte> context = reader.ReadVector8();
		BufferReader list = new(reader.ReadVector24());
		BufferWriter writer = new(body.Length + 1024);
		writer.WriteVector8(context);
		int entries = writer.BeginVector(3);
		for (int index = 0; !list.IsEmpty; ++index)
		{
			writer.WriteVector24(list.ReadVector24());
			Extension.WriteList(writer, edit(index, Extension.ParseList(list.ReadVector16())));
		}

		writer.EndVector(entries, 3);
		return writer.ToArray();
	}

	/// <summary>The ClientHello that starts a datagram, in one record.</summary>
	public static ClientHello ReadClientHello(byte[] datagram)
	{
		return ClientHelloVerifier.TryParse(datagram)?.Hello ?? throw new InvalidOperationException("Not a ClientHello.");
	}

	/// <summary>Re-encodes the single-record ClientHello that starts a datagram as <paramref name="edit" /> returns it.</summary>
	public static byte[] EditClientHello(byte[] datagram, Func<ClientHello, ClientHello> edit)
	{
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(datagram) ?? throw new InvalidOperationException("Not a ClientHello.");
		return ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, initial.MessageSequence, edit(initial.Hello).Encode(), initial.RecordSequence);
	}

	/// <summary>Re-encodes the single-record ClientHello that starts a datagram with <paramref name="edit" /> applied to its encoded body.</summary>
	public static byte[] EditClientHelloBody(byte[] datagram, Func<byte[], byte[]> edit)
	{
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(datagram) ?? throw new InvalidOperationException("Not a ClientHello.");
		return ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ClientHello, initial.MessageSequence, edit(initial.Body), initial.RecordSequence);
	}

	public static ClientHello With(ClientHello hello, List<Extension>? extensions = null, List<ushort>? cipherSuites = null, byte[]? compressionMethods = null, byte[]? sessionId = null, ushort? version = null, byte[]? random = null)
	{
		return new ClientHello
		{
			LegacyVersion = version ?? hello.LegacyVersion,
			Random = random ?? hello.Random,
			SessionId = sessionId ?? hello.SessionId,
			Cookie = hello.Cookie,
			IsStream = hello.IsStream,
			CipherSuites = cipherSuites ?? hello.CipherSuites,
			CompressionMethods = compressionMethods ?? hello.CompressionMethods,
			Extensions = extensions ?? hello.Extensions
		};
	}

	public static List<Extension> Without(List<Extension> extensions, ExtensionType type)
	{
		return [.. extensions.Where(extension => extension.Type != (ushort)type)];
	}

	/// <summary>Puts <paramref name="replacement" /> where the extension of its type is, so that pre_shared_key stays last.</summary>
	public static List<Extension> Replace(List<Extension> extensions, Extension replacement)
	{
		return [.. extensions.Select(extension => extension.Type == replacement.Type ? replacement : extension)];
	}

	/// <summary>Inserts <paramref name="extension" /> before pre_shared_key, which must stay last (RFC 9846, Section 4.3.11).</summary>
	public static List<Extension> Insert(List<Extension> extensions, Extension extension)
	{
		return extensions is [.., { Type: (ushort)ExtensionType.PreSharedKey } last] ? [.. extensions.Take(extensions.Count - 1), extension, last] : [.. extensions, extension];
	}

	/// <summary>The ServerHello or HelloRetryRequest that starts a datagram, or null for another message.</summary>
	public static ServerHello? ReadServerHello(byte[] datagram)
	{
		if (!RecordFramer.TryRead(datagram, 0, out RawRecord record) || !record.IsPlaintextHandshake)
		{
			return null;
		}

		BufferReader reader = new(record.Payload);
		HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
		return header.Type is HandshakeType.ServerHello && header.FragmentLength == header.Length ? ServerHello.Parse(reader.ReadBytes(header.Length)) : null;
	}

	/// <summary>Re-encodes the ServerHello or HelloRetryRequest that starts a datagram as edited; null for another message or no edit.</summary>
	public static byte[]? EditServerHello(byte[] datagram, Func<ServerHello, ServerHello?> edit)
	{
		if (!RecordFramer.TryRead(datagram, 0, out RawRecord record) || !record.IsPlaintextHandshake)
		{
			return null;
		}

		BufferReader reader = new(record.Payload);
		HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
		if (header.Type is not HandshakeType.ServerHello || header.FragmentLength != header.Length)
		{
			return null;
		}

		return edit(ServerHello.Parse(reader.ReadBytes(header.Length))) is { } edited
			? ClientHelloVerifier.EncodePlaintextRecord(HandshakeType.ServerHello, header.Sequence, edited.Encode(), record.Sequence)
			: null;
	}

	public static ServerHello With(ServerHello hello, List<Extension>? extensions = null, ushort? cipherSuite = null, byte? compression = null, byte[]? sessionId = null, ushort? version = null, byte[]? random = null)
	{
		return new ServerHello
		{
			LegacyVersion = version ?? hello.LegacyVersion,
			Random = random ?? hello.Random,
			SessionId = sessionId ?? hello.SessionId,
			CipherSuite = cipherSuite ?? hello.CipherSuite,
			CompressionMethod = compression ?? hello.CompressionMethod,
			Extensions = extensions ?? hello.Extensions
		};
	}

	/// <summary>
	/// Runs a handshake until <paramref name="edit" /> rewrites a ServerHello or HelloRetryRequest, and returns the alert the client refuses it with.
	/// <paramref name="edit" /> returns the rewritten message, or null to pass the message on unchanged.
	/// </summary>
	public static TlsAlertDescription? ClientRefusal(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions, Func<ServerHello, ServerHello?> edit)
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(clientOptions);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(serverOptions);
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		client.Handshake([], out _);
		for (int round = 0; round < 4; ++round)
		{
			Receive(server, SessionPump.Drain(client));
			List<byte[]> answer = SessionPump.Drain(server);
			if (EditServerHello(answer[0], edit) is { } edited)
			{
				return ConformanceHandshake.Refusal(() => client.Handshake(edited, out _));
			}

			SessionPump.Receive(client, answer);
		}

		throw new InvalidOperationException("The edit matched no ServerHello.");
	}

	/// <summary>Hands datagrams to an engine during the handshake, resolving certificate validation with the defaults and PSKs with its resolver.</summary>
	public static void Receive(DtlsEngine session, IEnumerable<byte[]> datagrams)
	{
		foreach (byte[] datagram in datagrams)
		{
			ReadOnlySpan<byte> rest = datagram;
			while (!rest.IsEmpty)
			{
				TlsEngineStatus status = session.Handshake(rest, out int consumed);
				while (status is TlsEngineStatus.NeedsCertificateValidation or TlsEngineStatus.NeedsPreSharedKey)
				{
					if (status is TlsEngineStatus.NeedsCertificateValidation)
					{
						session.AcceptWithDefaultValidation();
					}
					else if (session.Core.PskResolver?.Invoke(session.OfferedPskIdentity, default).AsTask().GetAwaiter().GetResult() is { } key)
					{
						session.SetPreSharedKey(key.Span);
					}
					else
					{
						session.RejectPreSharedKey();
					}

					status = session.Handshake([], out _);
				}

				rest = rest.Slice(consumed);
			}
		}
	}

	/// <summary>Records the handshake messages an engine sends, in order.</summary>
	/// <remarks>A stateless HelloRetryRequest is not among them, as it passes no message filter.</remarks>
	public static List<(HandshakeType Type, byte[] Body)> RecordMessages(TlsEngineBase engine)
	{
		List<(HandshakeType Type, byte[] Body)> messages = [];
		engine.Core.OutgoingMessageFilter = (type, body) =>
		{
			messages.Add((type, body));
			return body;
		};
		return messages;
	}

	public static List<ClientHello> ClientHellos(TestProtocol protocol, List<(HandshakeType Type, byte[] Body)> sent)
	{
		return [.. sent.Where(static message => message.Type is HandshakeType.ClientHello).Select(message => ClientHello.Parse(message.Body, protocol.IsStream))];
	}

	/// <summary>Records the scheme of each ServerKeyExchange or CertificateVerify signature an engine sends, after any filter set before.</summary>
	public static List<ushort> RecordSchemes(TlsEngineBase engine)
	{
		List<ushort> schemes = [];
		Func<HandshakeType, byte[], byte[]>? previous = engine.Core.OutgoingMessageFilter;
		engine.Core.OutgoingMessageFilter = (type, body) =>
		{
			body = previous?.Invoke(type, body) ?? body;
			if (type is HandshakeType.CertificateVerify)
			{
				schemes.Add(SignedData.Parse(body).Scheme);
			}
			else if (type is HandshakeType.ServerKeyExchange && KeyExchangeMessages.ParseServerKeyExchange(body, psk: false).Signature is { } signature)
			{
				schemes.Add(signature.Scheme);
			}

			return body;
		};
		return schemes;
	}

	public static byte[] Single(List<(HandshakeType Type, byte[] Body)> messages, HandshakeType type)
	{
		return messages.Single(message => message.Type == type).Body;
	}

	public static List<Extension> ParseEncryptedExtensions(byte[] body)
	{
		BufferReader reader = new(body);
		return Extension.ParseList(reader.ReadVector16());
	}

	public static byte[] EncodeExtensions(List<Extension> extensions)
	{
		BufferWriter writer = new(256);
		Extension.WriteList(writer, extensions);
		return writer.ToArray();
	}

	/// <summary>
	/// Every extension a 1.3 handshake message carries, those of each certificate entry included.
	/// <paramref name="stream" /> tells whether a TLS peer sent the message, whose ClientHello has no cookie field.
	/// </summary>
	public static List<Extension> ExtensionsOf(HandshakeType type, byte[] body, bool stream = false)
	{
		BufferReader reader = new(body);
		switch (type)
		{
			case HandshakeType.ClientHello:
				return ClientHello.Parse(body, stream).Extensions;
			case HandshakeType.ServerHello:
				return ServerHello.Parse(body).Extensions;
			case HandshakeType.EncryptedExtensions:
				return Extension.ParseList(reader.ReadVector16());
			case HandshakeType.CertificateRequest:
				reader.ReadVector8();
				return Extension.ParseList(reader.ReadVector16());
			case HandshakeType.NewSessionTicket:
				// ticket_lifetime, ticket_age_add, ticket_nonce and ticket come first (RFC 9846, Section 4.7.1).
				reader.ReadBytes(8);
				reader.ReadVector8();
				reader.ReadVector16();
				return Extension.ParseList(reader.ReadVector16());
			case HandshakeType.Certificate:
				reader.ReadVector8();
				BufferReader entries = new(reader.ReadVector24());
				List<Extension> extensions = [];
				while (!entries.IsEmpty)
				{
					entries.ReadVector24();
					extensions.AddRange(Extension.ParseList(entries.ReadVector16()));
				}

				return extensions;
			default:
				return [];
		}
	}

	/// <summary>
	/// Rewrites the pre_shared_key of a first 1.3 ClientHello to <paramref name="identities" />, binding the first with <paramref name="key" /> as an external PSK and giving the others zero binders (RFC 9846, Section 4.3.11.2).
	/// </summary>
	public static byte[] RebindExternalPsk(byte[] body, IReadOnlyList<PskIdentity> identities, ReadOnlySpan<byte> key, bool stream = false)
	{
		return RebindPsk(body, identities, 0, key, PskKind.External, HashKind.Sha256, stream);
	}

	/// <summary>
	/// Rewrites the pre_shared_key of a first 1.3 ClientHello to <paramref name="identities" />, binding the one at <paramref name="bound" /> with <paramref name="key" /> and giving the others zero binders of the same length (RFC 9846, Section 4.3.11.2).
	/// </summary>
	public static byte[] RebindPsk(byte[] body, IReadOnlyList<PskIdentity> identities, int bound, ReadOnlySpan<byte> key, PskKind kind, HashKind hash, bool stream = false)
	{
		ClientHello hello = ClientHello.Parse(body, stream);
		int binderLength = HashFunctions.GetLength(hash);
		int[] binderLengths = [.. identities.Select(_ => binderLength)];
		Extension preSharedKey = ExtensionCodec.CreateClientPreSharedKey(identities, binderLengths) ?? throw new ArgumentException("The identities and binders do not fit.", nameof(identities));
		byte[] edited = With(hello, extensions: Replace(hello.Extensions, preSharedKey)).Encode();
		int bindersSize = ExtensionCodec.GetBindersSize(binderLengths);
		// The binder covers the ClientHello up to the binders list, with a TLS handshake header (RFC 9147, Section 5.2).
		byte[] partial = [(byte)HandshakeType.ClientHello, (byte)(edited.Length >> 16), (byte)(edited.Length >> 8), (byte)edited.Length, .. edited.AsSpan(0, edited.Length - bindersSize)];
		KeySchedule schedule = new(hash, stream);
		byte[] binder = schedule.FinishedMac(schedule.BinderKey(schedule.EarlySecret(key), kind), HashFunctions.Hash(hash, partial));
		// The list length, the binders before it, each after its length byte, then its own length byte.
		binder.CopyTo(edited, edited.Length - bindersSize + 2 + (bound * (1 + binderLength)) + 1);
		return edited;
	}

	/// <summary>
	/// Binds each identity of a rewritten first 1.3 ClientHello again with the resumption PSK of the ticket it names, as the client would have bound it (RFC 9846, Section 4.3.11.2).
	/// </summary>
	public static byte[] RebindResumptionPsks(byte[] body, IReadOnlyList<ClientTicket> tickets, bool stream = false)
	{
		ClientHello hello = ClientHello.Parse(body, stream);
		(List<PskIdentity> identities, List<byte[]> binders, int bindersSize) = ExtensionCodec.ParseClientPreSharedKey(hello.FindExtension(ExtensionType.PreSharedKey) ?? throw new ArgumentException("The ClientHello offers no PSK.", nameof(body)));
		// The binders cover the ClientHello up to the binders list, with a TLS handshake header (RFC 9147, Section 5.2).
		byte[] partial = [(byte)HandshakeType.ClientHello, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body.AsSpan(0, body.Length - bindersSize)];
		byte[] edited = [.. body];
		// Past the list length, each binder after its length byte.
		int offset = body.Length - bindersSize + 2;
		for (int index = 0; index < identities.Count; ++index)
		{
			byte[] identity = identities[index].Identity;
			ClientTicket ticket = tickets.FirstOrDefault(candidate => candidate.Ticket.AsSpan().SequenceEqual(identity)) ?? throw new ArgumentException("The ClientHello offers a ticket that none of the tickets is.", nameof(tickets));
			KeySchedule schedule = new(ticket.Suite.Hash, stream);
			byte[] binder = schedule.FinishedMac(schedule.BinderKey(schedule.EarlySecret(ticket.Secret), PskKind.Resumption), HashFunctions.Hash(schedule.Hash, partial));
			binder.CopyTo(edited, offset + 1);
			offset += 1 + binders[index].Length;
		}

		return edited;
	}
}
