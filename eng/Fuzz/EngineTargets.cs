using System.Buffers.Binary;
using System.Security.Authentication;
using Tls;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Fuzz;

/// <summary>
/// An engine fails only with a <see cref="TlsException" />, or an <see cref="AuthenticationException" /> wrapping one, as TlsEngineBase documents for calls past their argument checks, with the alert checked by <see cref="EngineChecks.Failure" />.
/// An engine that only forged input reached never completes its handshake.
/// </summary>
internal abstract class EngineTarget : FuzzTarget
{
	/// <summary>Fixed allocation budget for handshake key shares, signatures and certificates.</summary>
	public override long AllocationAllowance => 4 * 1024 * 1024;

	protected static bool IsDocumented(Exception exception)
	{
		return exception is TlsException or AuthenticationException;
	}

	protected static string Feed(Endpoint endpoint, FuzzInput reader)
	{
		try
		{
			while (!reader.IsEmpty)
			{
				endpoint.Receive(reader.ReadChunk(out bool timeout));
				_ = endpoint.Drain();
				if (timeout)
				{
					endpoint.Timeout();
					_ = endpoint.Drain();
				}

				if (endpoint.Engine.IsHandshakeComplete)
				{
					throw new InvariantException("The engine completed a handshake with a peer that only forged its messages.");
				}
			}
		}
		catch (Exception exception) when (IsDocumented(exception))
		{
			return EngineChecks.Failure(endpoint, exception);
		}

		return "alive";
	}
}

internal sealed class ServerFlightTarget : EngineTarget
{
	public static readonly (Protocol Protocol, ServerKind Kind)[] Scenarios = [.. Protocols.All.SelectMany(static protocol => ((ServerKind[])[ServerKind.Rich, ServerKind.Selector, ServerKind.Cookie, ServerKind.ClientAuth]).Select(kind => (protocol, kind)))];

	public override string Name => "engine/server";

	public override string Description => "A server engine (TLS or DTLS, 1.2, 1.3 or both, by selector; rich, selecting by name, with cookies or requiring client certificates) fed the chunks as datagrams or stream bytes, with timeouts where flagged; TlsException or AuthenticationException alone, with a consistent alert; never a completed handshake";

	public override InputLayout Layout => InputLayout.SelectorAndChunks;

	public override bool IsStream(ReadOnlySpan<byte> prefix)
	{
		return Scenarios[(prefix.IsEmpty ? 0 : prefix[0]) % Scenarios.Length].Protocol.IsStream;
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		FuzzInput reader = new(input);
		(Protocol protocol, ServerKind kind) = Scenarios[reader.ReadByte() % Scenarios.Length];
		TlsConfigurationBase? selected = kind is ServerKind.Selector ? Configurations.Server(protocol, ServerKind.Rich) : null;
		using Endpoint server = new(Configurations.Server(protocol, kind), isClient: false, selectedConfiguration: selected);
		meter.Restart();
		string outcome = Feed(server, reader);
		// The corpus keeps one input of each outcome, so these tell the certificate that the server chose, and whether ECH hides from mutations the trust anchors that it chose by.
		int certificate = Array.FindIndex(Material.StaplingContexts, context => ReferenceEquals(context.TargetCertificate, server.Engine.LocalCertificate));
		return $"{outcome}:{(server.Engine.IsEncryptedClientHelloAccepted ? "ech" : "clear")}:{certificate}";
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach (RecordedHandshake handshake in recording.Handshakes)
		{
			int selector = Array.IndexOf(Scenarios, (handshake.Scenario.Protocol, ServerKind.Rich));
			yield return Chunks.Encode((byte)selector, handshake.Wire.Where(static chunk => chunk.FromClient).Select(static chunk => chunk.Chunk));
		}

		foreach ((Protocol protocol, byte[] body) in recording.FilledMessages(HandshakeType.ClientHello))
		{
			int selector = Array.IndexOf(Scenarios, (protocol, ServerKind.Rich));
			using Endpoint client = new(Configurations.Client(protocol, ClientKind.Default), isClient: true);
			client.Engine.Core.OutgoingMessageFilter = (_, _) => body;
			client.Start();
			yield return Chunks.Encode((byte)selector, client.Drain().SelectMany(static output => output.Chunk(Chunks.MaxLength)));
		}
	}
}

internal sealed class ClientFlightTarget : EngineTarget
{
	public static readonly (Protocol Protocol, ClientKind Kind)[] Scenarios = [.. Protocols.All.SelectMany(static protocol => ((ClientKind[])[ClientKind.Rich, ClientKind.Psk, ClientKind.Default]).Select(kind => (protocol, kind)))];

	public override string Name => "engine/client";

	public override string Description => "A client engine (TLS or DTLS, 1.2, 1.3 or both, by selector; rich, PSK or default) that sent its ClientHello, fed the chunks as the server's datagrams or stream bytes; TlsException or AuthenticationException alone, with a consistent alert; never a completed handshake";

	public override InputLayout Layout => InputLayout.SelectorAndChunks;

	public override bool IsStream(ReadOnlySpan<byte> prefix)
	{
		return Scenarios[(prefix.IsEmpty ? 0 : prefix[0]) % Scenarios.Length].Protocol.IsStream;
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		FuzzInput reader = new(input);
		(Protocol protocol, ClientKind kind) = Scenarios[reader.ReadByte() % Scenarios.Length];
		using Endpoint client = new(Configurations.Client(protocol, kind), isClient: true, Configurations.ClientCertificate(kind));
		client.Start();
		_ = client.Drain();
		meter.Restart();
		return Feed(client, reader);
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach (RecordedHandshake handshake in recording.Handshakes)
		{
			ClientKind kind = handshake.Scenario.Client is ClientKind.Psk ? ClientKind.Psk : handshake.Scenario.Client is ClientKind.Default ? ClientKind.Default : ClientKind.Rich;
			int selector = Array.IndexOf(Scenarios, (handshake.Scenario.Protocol, kind));
			byte[][] flight = [.. handshake.Wire.Where(static chunk => !chunk.FromClient).Select(static chunk => chunk.Chunk)];
			yield return Chunks.Encode((byte)selector, flight);
			byte[][] reordered = handshake.Scenario.Protocol.IsStream ? flight : [.. flight.Select(LatestFirst)];
			if (!reordered.SequenceEqual(flight))
			{
				yield return Chunks.Encode((byte)selector, reordered);
			}
		}
	}

	/// <summary>
	/// Splits the plaintext DTLS 1.2 handshake records of a datagram into one record per message, latest first, or returns the datagram itself when no record holds more than one.
	/// This makes the client run its <c>Takes</c> check on messages that arrive ahead of sequence, which the honest server's flight, one record of messages in order, never does.
	/// </summary>
	private static byte[] LatestFirst(byte[] datagram)
	{
		List<byte[]> messages = [];
		List<byte[]> others = [];
		bool split = false;
		ReadOnlySpan<byte> rest = datagram;
		while (RecordFramer.TryRead(rest, Endpoint.ClientConnectionId.Length, out RawRecord record))
		{
			if (!record.IsPlaintextHandshake || record.Header.Length is not RecordProtection.Dtls12HeaderSize)
			{
				others.Add(rest.Slice(0, record.Length).ToArray());
				rest = rest.Slice(record.Length);
				continue;
			}

			ReadOnlySpan<byte> payload = record.Payload;
			for (ulong number = record.Sequence; payload.Length >= HandshakeMessage.HeaderSize; ++number)
			{
				int length = Math.Min(payload.Length, HandshakeMessage.HeaderSize + (payload[9] << 16 | payload[10] << 8 | payload[11]));
				byte[] single = [.. record.Header, .. payload.Slice(0, length)];
				BinaryPrimitives.WriteUInt64BigEndian(single.AsSpan(3), number);
				BinaryPrimitives.WriteUInt16BigEndian(single.AsSpan(11), (ushort)length);
				messages.Add(single);
				split |= number != record.Sequence;
				payload = payload.Slice(length);
			}

			rest = rest.Slice(record.Length);
		}

		if (!split || !rest.IsEmpty)
		{
			return datagram;
		}

		messages.Reverse();
		return [.. messages.SelectMany(static message => message), .. others.SelectMany(static other => other)];
	}
}

/// <summary>
/// An honest handshake in which the message at the input's index, counted over both sides in send order, is replaced or edited before it leaves; the sender's own state stays honest, so the receiver goes as far as the changed message lets it.
/// </summary>
internal sealed class TranscriptTarget : EngineTarget
{
	public static readonly Scenario[] Scenarios = [.. Scenario.Extra, .. Protocols.All.Select(static protocol => new Scenario($"hrr-{protocol}", protocol, ClientKind.Default, ServerKind.Retry))];

	/// <summary>High bit of the third byte selects an edit script for the live message body.</summary>
	private const byte EditFlag = 0x80;

	// Beyond the last message: vary a valid DTLS client instead of corrupting the transcript.
	private const byte PaddedRetry = byte.MaxValue;

	public override string Name => "engine/transcript";

	public override string Description => "Replace or edit a live handshake message before encryption. Unchanged handshakes must complete; DTLS cookie retries (index 255 varies padding, GREASE, ECH and groups) must send two ClientHellos that each fit one record. Check agreement on completion and alerts on failure";

	public override InputLayout Layout => InputLayout.Transcript;

	public override long AllocationAllowance => 16 * 1024 * 1024;

	public override bool IsStream(ReadOnlySpan<byte> prefix)
	{
		return Scenarios[(prefix.IsEmpty ? 0 : prefix[0]) % Scenarios.Length].Protocol.IsStream;
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		FuzzInput reader = new(input);
		Scenario scenario = Scenarios[reader.ReadByte() % Scenarios.Length];
		int index = reader.ReadByte();
		bool edits = (reader.ReadByte() & EditFlag) is not 0;
		int minimum = 0;
		using DtlsConfiguration? padded = index is PaddedRetry && IsCookieExchange(scenario) ? RetryClient(scenario.Protocol, reader, out minimum) : null;
		byte[] replacement = padded is null ? reader.Rest.ToArray() : [];
		TlsConfigurationBase clientConfiguration = padded ?? Configurations.Client(scenario.Protocol, scenario.Client);
		try
		{
			if (scenario.Resumes)
			{
				using Pair first = new(scenario, clientConfiguration);
				first.Client.Start();
				if (!Exchange.Run(first.Client, first.Server))
				{
					throw new InvariantException($"The unmodified setup handshake stalled in {scenario.Name}.");
				}
			}

			using Pair pair = new(scenario, clientConfiguration);
			int count = -1;
			int hellos = 0;
			bool changed = false;
			string replaced = "none";
			pair.Client.Engine.Core.OutgoingMessageFilter = Filter;
			pair.Server.Engine.Core.OutgoingMessageFilter = Filter;
			meter.Restart();
			try
			{
				pair.Client.Start();
				bool completed = Exchange.Run(pair.Client, pair.Server);
				if (!changed && (!completed || (IsCookieExchange(scenario) && hellos != 2)))
				{
					throw new InvariantException($"Unmodified {scenario.Name}: completed={completed}, ClientHellos={hellos}.");
				}

				if (completed)
				{
					RequireAgreement(pair);
				}

				// The corpus keeps one input of each outcome, so the scenario's name in it gives every scenario inputs of its own to mutate.
				return $"{scenario.Name}:{replaced}:{(!completed ? "stalled" : pair.Server.Engine.GetRemoteCertificate() is null ? "completed" : "completed with a client certificate")}";
			}
			catch (EndpointException failure) when (changed && IsDocumented(failure.Thrown))
			{
				string outcome = EngineChecks.Failure(failure.Endpoint, failure.Thrown);
				Endpoint peer = ReferenceEquals(failure.Endpoint, pair.Client) ? pair.Server : pair.Client;
				return $"{scenario.Name}:{replaced}:{(ReferenceEquals(peer, pair.Client) ? "server" : "client")}:{outcome}:{Hear(failure.Endpoint, peer)}";
			}

			byte[] Filter(HandshakeType type, byte[] body)
			{
				if (type is HandshakeType.ClientHello && IsCookieExchange(scenario))
				{
					++hellos;
					int length = body.Length + HandshakeMessage.HeaderSize;
					if (!changed && (length < minimum || length > DtlsEngine.MaxPlaintextRecordSize))
					{
						throw new InvariantException($"ClientHello {hellos} of {scenario.Name}: {length} bytes, expected {minimum} to {DtlsEngine.MaxPlaintextRecordSize}.");
					}

					if (padded is not null && hellos == 2)
					{
						replaced = length > DtlsEngine.MaxPlaintextRecordSize - 8 ? "retry-near-limit" : "padded-retry";
					}
				}

				if (++count != index)
				{
					return body;
				}

				replaced = type.ToString();
				byte[] result = edits ? Edit(body, replacement) : replacement;
				changed = !body.AsSpan().SequenceEqual(result);
				return result;
			}
		}
		finally
		{
			if (scenario.Client is ClientKind.Resuming or ClientKind.RichResuming)
			{
				clientConfiguration.Dispose();
			}
		}
	}

	private static bool IsCookieExchange(Scenario scenario)
	{
		return !scenario.Protocol.IsStream && scenario.Server is ServerKind.Cookie;
	}

	private static DtlsConfiguration RetryClient(Protocol protocol, FuzzInput reader, out int length)
	{
		int maximum = ClientHelloLayout.MaxPaddedLength(false, (Versions)protocol.DtlsVersions);
		int flags = reader.ReadByte();
		length = maximum - reader.ReadUInt16() % ((flags & 1) == 0 ? 8 : maximum);
		return DtlsConfiguration.CreateClient(new DtlsClientOptions
		{
			EnabledProtocols = protocol.DtlsVersions,
			TargetHost = Material.ServerName,
			CertificateValidator = Material.AcceptAny,
			ClientHelloLayout = new TlsClientHelloLayout { PaddedLength = length },
			UseGrease = (flags & 2) != 0,
			EncryptedClientHelloConfigList = protocol.Has13 && (flags & 4) != 0 ? Material.EchConfigList : null,
			KeyExchangeGroups = protocol.Has13 && (flags & 8) != 0 ? [TlsKeyExchangeGroup.X25519, TlsKeyExchangeGroup.SecP384r1MLKEM1024] : null
		});
	}

	/// <summary>
	/// Checks that both sides of a handshake that completed with a changed message agree on the protocol, the cipher suite and the exported keys, as their Finished messages covered the same transcript; a disagreement would mean that a Finished passed for a transcript it did not cover.
	/// Unless they resumed a session, where neither signs, each also reports the scheme that the other signed with, as the scenarios' keys verify a signature only under the scheme that made it.
	/// Other state that the changed message carries, such as the ALPN of EncryptedExtensions, may differ from the sender's own, which the change left as it was.
	/// </summary>
	private static void RequireAgreement(Pair pair)
	{
		TlsEngineBase client = pair.Client.Engine;
		TlsEngineBase server = pair.Server.Engine;
		byte[] clientKeys = new byte[32];
		byte[] serverKeys = new byte[32];
		client.ExportKeyingMaterial("EXPORTER-fuzz"u8, clientKeys);
		server.ExportKeyingMaterial("EXPORTER-fuzz"u8, serverKeys);
		static string Describe(TlsEngineBase engine)
		{
			string protocol = engine switch
			{
				TlsEngine tls => tls.NegotiatedProtocol.ToString(),
				DtlsEngine dtls => dtls.NegotiatedProtocol.ToString()
			};
			return $"{protocol} {engine.NegotiatedCipherSuite}";
		}

		if (client.IsResumed != server.IsResumed || client.NegotiatedKeyExchangeGroup != server.NegotiatedKeyExchangeGroup)
		{
			throw new InvariantException($"Handshake disagreement: client resumed={client.IsResumed}, group={client.NegotiatedKeyExchangeGroup}; server resumed={server.IsResumed}, group={server.NegotiatedKeyExchangeGroup}.");
		}

		if (Describe(client) != Describe(server) || !clientKeys.AsSpan().SequenceEqual(serverKeys))
		{
			throw new InvariantException($"Both sides completed a handshake with a changed message but disagree: client {Describe(client)}, server {Describe(server)}, exporters {(clientKeys.AsSpan().SequenceEqual(serverKeys) ? "equal" : "differ")}.");
		}

		if (!client.IsResumed && (client.RemoteSignatureScheme != server.LocalSignatureScheme || server.RemoteSignatureScheme != client.LocalSignatureScheme))
		{
			throw new InvariantException($"Both sides completed a handshake with a changed message but disagree on its signatures: the server signed with {server.LocalSignatureScheme} and the client verified {client.RemoteSignatureScheme}, the client signed with {client.LocalSignatureScheme} and the server verified {server.RemoteSignatureScheme}.");
		}
	}

	/// <summary>
	/// Applies the edits of <paramref name="script" /> to the live <paramref name="body" />.
	/// Each edit carries an operation, a 16-bit offset and a value.
	/// Set, XOR, insert and delete use the offset modulo the current body length, or zero for an empty body.
	/// </summary>
	private static byte[] Edit(byte[] body, byte[] script)
	{
		List<byte> edited = [.. body];
		FuzzInput reader = new(script);
		while (!reader.IsEmpty)
		{
			int operation = reader.ReadByte() % 4;
			int offset = reader.ReadUInt16();
			byte value = reader.ReadByte();
			int at = edited.Count is 0 ? 0 : offset % edited.Count;
			switch (operation)
			{
				case 0 when edited.Count is not 0:
					edited[at] = value;
					break;
				case 1 when edited.Count is not 0:
					edited[at] ^= value;
					break;
				case 2:
					edited.InsertRange(at, Enumerable.Repeat(value, value % 16 + 1));
					break;
				case 3:
					edited.RemoveRange(at, Math.Min(value % 16 + 1, edited.Count - at));
					break;
			}
		}

		return [.. edited];
	}

	/// <summary>Delivers the failed side's alert to its peer, which fails with that alert, fails without one of its own, or goes on.</summary>
	private static string Hear(Endpoint failed, Endpoint peer)
	{
		try
		{
			foreach (byte[] chunk in failed.Drain())
			{
				peer.Receive(chunk);
			}

			return "peer-alive";
		}
		catch (Exception exception) when (IsDocumented(exception))
		{
			return $"peer:{EngineChecks.Failure(peer, exception)}";
		}
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		for (int scenario = 0; scenario < Scenarios.Length; ++scenario)
		{
			if (IsCookieExchange(Scenarios[scenario]))
			{
				yield return [(byte)scenario, PaddedRetry, 0, 0, 0, 0];
				yield return [(byte)scenario, PaddedRetry, 0, 15, 0x38, 0];
			}

			RecordedHandshake? handshake = recording.Handshakes.FirstOrDefault(handshake => handshake.Scenario.Name == Scenarios[scenario].Name);
			if (handshake is null)
			{
				continue;
			}

			for (int index = 0; index < handshake.Messages.Count && index < 256; ++index)
			{
				RecordedMessage message = handshake.Messages[index];
				yield return [(byte)scenario, (byte)index, message.Type, .. message.Body];
				yield return [(byte)scenario, (byte)index, EditFlag];
				yield return [(byte)scenario, (byte)index, EditFlag, (byte)(index % 4), 0, (byte)index, (byte)message.Body.Length];
				if (message.FillTrustAnchors(Scenarios[scenario].Protocol.IsStream) is { } filled)
				{
					yield return [(byte)scenario, (byte)index, message.Type, .. filled];
				}
			}
		}
	}
}

/// <summary>
/// After an honest handshake, one engine receives what its peer, misbehaving through the test seams, sends: records of any content type sealed under the current keys, post-handshake messages, application data and timeouts.
/// </summary>
/// <remarks>
/// The allocation bound excludes the peer's work and counts what the peer sends as input, as a few bytes of an operation become a whole record.
/// </remarks>
internal sealed class PostHandshakeTarget : EngineTarget
{
	public static readonly (Protocol Protocol, ClientKind Kind, bool ToClient)[] Scenarios = [.. Protocols.All.SelectMany(static protocol => ((ClientKind[])[ClientKind.Rich, ClientKind.Psk]).SelectMany(kind => ((bool[])[true, false]).Select(toClient => (protocol, kind, toClient))))];

	public override string Name => "engine/post-handshake";

	public override string Description => "After an honest handshake (every protocol; rich or PSK), the client or the server (by selector) reads what the operations make its peer send: sealed records of any content type (ACK, alerts, return_routability_check, handshake fragments), post-handshake messages (KeyUpdate, NewSessionTicket, CertificateRequest, NewConnectionId, RequestConnectionId), data, timeouts, between key updates of its own; TlsException or AuthenticationException alone, with a consistent alert";

	public override InputLayout Layout => InputLayout.Operations;

	public override long AllocationAllowance => 8 * 1024 * 1024;

	public override bool IsStream(ReadOnlySpan<byte> prefix)
	{
		return Scenarios[(prefix.IsEmpty ? 0 : prefix[0]) % Scenarios.Length].Protocol.IsStream;
	}

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		FuzzInput reader = new(input);
		(Protocol protocol, ClientKind kind, bool toClient) = Scenarios[reader.ReadByte() % Scenarios.Length];
		Scenario scenario = new("post", protocol, kind, ServerKind.Rich);
		using Pair pair = new(scenario, Configurations.Client(protocol, kind));
		pair.Client.Start();
		if (!Exchange.Run(pair.Client, pair.Server))
		{
			throw new InvariantException($"The honest handshake of {protocol} with a {kind} client did not complete.");
		}

		Endpoint target = toClient ? pair.Client : pair.Server;
		Endpoint peer = toClient ? pair.Server : pair.Client;
		bool peerFailed = false;
		List<string> outcomes = [];
		meter.Restart();
		try
		{
			foreach (Operation operation in Operation.Decode(reader.Rest))
			{
				if (operation.Kind % Operation.Kinds is Operation.Raw)
				{
					Forge(target, operation.Content);
					outcomes.Add("forged");
				}
				else if (operation.Kind % Operation.Kinds is Operation.UpdateKeys)
				{
					outcomes.Add($"update:{UpdateKeys(target, (operation.Type & 1) is not 0)}");
				}
				else
				{
					List<byte[]> sent;
					using (meter.Exclude())
					{
						sent = Send(peer, operation);
						outcomes.Add($"{operation.Kind % Operation.Kinds}:{(sent.Count is 0 ? "nothing" : "sent")}");
					}

					foreach (byte[] chunk in sent)
					{
						meter.Receive(chunk.Length);
						target.Receive(chunk);
					}
				}

				if (operation.Kind % Operation.Kinds is Operation.Timeout)
				{
					target.Timeout();
				}

				foreach (byte[] chunk in target.Drain())
				{
					if (!peerFailed)
					{
						using (meter.Exclude())
						{
							try
							{
								peer.Receive(chunk);
							}
							catch (Exception exception) when (IsDocumented(exception))
							{
								peerFailed = true;
								_ = EngineChecks.Failure(peer, exception);
							}
						}
					}
				}
			}
		}
		catch (Exception exception) when (IsDocumented(exception))
		{
			return $"{string.Join(',', outcomes.Distinct())}|{EngineChecks.Failure(target, exception)}";
		}

		return $"{string.Join(',', outcomes.Distinct())}|{(target.IsClosed ? "closed" : "alive")}";
	}

	/// <summary>A key update of the target's own; one that it may not make leaves the session as it was.</summary>
	private static string UpdateKeys(Endpoint target, bool requestPeerUpdate)
	{
		try
		{
			return target.Engine.UpdateKeys(requestPeerUpdate) ? "sent" : "waits";
		}
		catch (InvalidOperationException) when (target.Engine.Core.Failure is null)
		{
			return "refused";
		}
	}

	/// <summary>
	/// Delivers bytes that anyone could send.
	/// Once its peer protects its records, a DTLS engine discards what does not open or is unprotected, so that no forged datagram can end the connection (EngineCore.CountsUnprotectedContent); TLS may fail on anything in its stream.
	/// </summary>
	private static void Forge(Endpoint target, byte[] content)
	{
		if (target.IsStream)
		{
			target.Receive(content);
			return;
		}

		try
		{
			target.Receive(content);
		}
		catch (Exception exception) when (IsDocumented(exception))
		{
			throw new InvariantException($"A datagram that anyone could send ended an established DTLS connection: {exception.GetType().Name}: {exception.Message}");
		}
	}

	/// <summary>Returns the peer's output, or an empty list when its test seams refuse the operation, as they check their input only as far as tests need.</summary>
	private static List<byte[]> Send(Endpoint peer, Operation operation)
	{
		try
		{
			switch (operation.Kind % Operation.Kinds)
			{
				case Operation.Record:
					return [peer.Engine.Core.ProtectRecord((ContentType)operation.Type, operation.Content)];
				case Operation.Handshake:
					peer.Engine.Core.SendPostHandshakeMessage((HandshakeType)operation.Type, operation.Content);
					return peer.Drain();
				case Operation.Timeout:
					peer.Timeout();
					return peer.Drain();
				default:
					byte[] record = new byte[operation.Content.Length + 512];
					int written = peer.Engine.Write(operation.Content, record, out int bytes) is TlsEngineStatus.Complete ? bytes : 0;
					return [.. peer.Drain(), record.AsSpan(0, written).ToArray(), .. peer.Drain()];
			}
		}
		catch (Exception)
		{
			return [];
		}
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		byte[] ticket = new NewSessionTicketMessage { LifetimeSeconds = 60, AgeAdd = 7, Nonce = [1], Ticket = [1, 2, 3, 4] }.Encode13();
		byte[] request = new CertificateRequestMessage { Context = [1, 2, 3, 4, 5, 6, 7, 8], SignatureSchemes = [TlsSignatureScheme.EcdsaSecp256r1Sha256, TlsSignatureScheme.RsaPssRsaeSha256], TrustAnchors = ExtensionCodec.WriteTrustAnchorIds(Material.RequestedTrustAnchorIds) }.Encode13();
		byte[] ack = [0, 32, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1];
		Operation[][] sequences =
		[
			[new(Operation.Handshake, (byte)HandshakeType.KeyUpdate, [1]), new(Operation.Data, 0, "after"u8.ToArray())],
			[new(Operation.Handshake, (byte)HandshakeType.KeyUpdate, [0]), new(Operation.Timeout, 0, [])],
			[new(Operation.Handshake, (byte)HandshakeType.NewSessionTicket, ticket)],
			[new(Operation.Handshake, (byte)HandshakeType.CertificateRequest, request), new(Operation.Timeout, 0, [])],
			[new(Operation.Handshake, (byte)HandshakeType.NewConnectionId, [0, 10, 4, 0xA1, 0xA2, 0xA3, 0xA4, 4, 0xB1, 0xB2, 0xB3, 0xB4, 0])],
			[new(Operation.Handshake, (byte)HandshakeType.RequestConnectionId, [2])],
			[new(Operation.Handshake, (byte)HandshakeType.HelloRequest, [])],
			[new(Operation.Record, (byte)ContentType.Ack, ack)],
			[new(Operation.Record, (byte)ContentType.Alert, [1, 0])],
			[new(Operation.Record, (byte)ContentType.Alert, [2, 40])],
			[new(Operation.Record, (byte)ContentType.Alert, [1, 100]), new(Operation.Data, 0, "x"u8.ToArray())],
			[new(Operation.Record, (byte)ContentType.ApplicationData, "hello"u8.ToArray())],
			[new(Operation.Record, (byte)ContentType.ReturnRoutabilityCheck, [0, 1, 2, 3, 4, 5, 6, 7, 8])],
			[new(Operation.Record, (byte)ContentType.ChangeCipherSpec, [1])],
			[new(Operation.Record, (byte)ContentType.Handshake, [24, 0, 0, 1, 0, 9, 0, 0, 0, 0, 0, 1, 1])],
			[new(Operation.Record, 24, [1, 0, 16, .. new byte[32]])],
			[new(Operation.Data, 0, new byte[1024]), new(Operation.Timeout, 0, []), new(Operation.Handshake, (byte)HandshakeType.KeyUpdate, [1])],
			[new(Operation.UpdateKeys, 1, []), new(Operation.UpdateKeys, 1, []), new(Operation.Timeout, 0, []), new(Operation.Data, 0, "after"u8.ToArray()), new(Operation.UpdateKeys, 0, []), new(Operation.Timeout, 0, []), new(Operation.Data, 0, "again"u8.ToArray())],
			[new(Operation.UpdateKeys, 1, []), new(Operation.Handshake, (byte)HandshakeType.KeyUpdate, [1])]
		];
		for (int scenario = 0; scenario < Scenarios.Length; ++scenario)
		{
			foreach (Operation[] sequence in sequences)
			{
				yield return Operation.Encode((byte)scenario, sequence);
			}
		}

		foreach ((Protocol protocol, byte[] body) in recording.FilledMessages(HandshakeType.CertificateRequest))
		{
			int scenario = Array.IndexOf(Scenarios, (protocol, ClientKind.Rich, true));
			// Each timeout lets the client acknowledge datagrams, after which the server sends the next of a DTLS message.
			yield return Operation.Encode((byte)scenario, [new(Operation.Handshake, (byte)HandshakeType.CertificateRequest, body), .. Enumerable.Repeat(new Operation(Operation.Timeout, 0, []), 8)]);
		}

		byte[]? clientHello = recording.Handshakes.FirstOrDefault(static handshake => handshake.Scenario.Protocol is Protocol.Dtls)?.Wire.FirstOrDefault(static chunk => chunk.FromClient).Chunk;
		for (int scenario = 0; scenario < Scenarios.Length; ++scenario)
		{
			if (Scenarios[scenario].Protocol.IsStream)
			{
				continue;
			}

			byte[] cid = Scenarios[scenario].ToClient ? Endpoint.ClientConnectionId : Endpoint.ServerConnectionId;
			byte[][] forged =
			[
				[21, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 40],
				[23, 0xFE, 0xFD, 0, 1, 0, 0, 0, 0, 0, 9, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8],
				[25, 0xFE, 0xFD, 0, 1, 0, 0, 0, 0, 0, 9, .. cid, 0, 24, .. new byte[24]],
				[0x3C, .. cid, 0, 9, 0, 20, .. new byte[20]],
				[0x2F, 0, 9, .. new byte[20]],
				[26, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 9, 0, 18, 0, 16, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1],
				[27, 0xFE, 0xFD, 0, 1, 0, 0, 0, 0, 0, 9, .. cid, 0, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8],
				.. clientHello is null ? (byte[][])[] : [clientHello]
			];
			foreach (byte[] datagram in forged)
			{
				yield return Operation.Encode((byte)scenario, [new(Operation.Raw, 0, datagram), new(Operation.Data, 0, "after"u8.ToArray())]);
			}
		}

		foreach ((Protocol protocol, byte[] body) in recording.Messages(HandshakeType.ClientHello, fromClient: true).Take(12))
		{
			int scenario = Array.IndexOf(Scenarios, (protocol, ClientKind.Rich, false));
			yield return Operation.Encode((byte)Math.Max(0, scenario), [new(Operation.Handshake, (byte)HandshakeType.ClientHello, body)]);
		}
	}
}
