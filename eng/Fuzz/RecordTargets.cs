using System.Buffers.Binary;
using System.Net;
using System.Security.Authentication;
using Tls;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Fuzz;

internal sealed class DtlsRecordTarget : FuzzTarget
{
	public override string Name => "record/dtls";

	public override string Description => "RecordFramer.TryRead over a datagram with the connection ID length of the first byte, DtlsEngine.TryGetConnectionId, and the record numbers of ACK records; nothing may throw; each record lies within what is left of the datagram and consumes some of it";

	public override InputLayout Layout => InputLayout.Raw;

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		FuzzInput reader = new(input);
		int connectionIdLength = reader.ReadByte() % 33;
		ReadOnlySpan<byte> datagram = reader.Rest;
		if (connectionIdLength is not 0 && DtlsEngine.TryGetConnectionId(datagram, connectionIdLength, out ReadOnlySpan<byte> connectionId) && connectionId.Length != connectionIdLength)
		{
			throw new InvariantException($"TryGetConnectionId returned {connectionId.Length} bytes for a length of {connectionIdLength}.");
		}

		List<string> records = [];
		ReadOnlySpan<byte> rest = datagram;
		while (RecordFramer.TryRead(rest, connectionIdLength, out RawRecord record))
		{
			if (record.Length is 0 || record.Length > rest.Length || record.ConnectionId.Length != (record.IsUnified ? ((rest[0] & 0x10) is 0 ? 0 : connectionIdLength) : record.Type is ContentType.Tls12Cid ? connectionIdLength : 0))
			{
				throw new InvariantException($"RecordFramer framed a record of {record.Length} bytes with a {record.ConnectionId.Length}-byte connection ID from {rest.Length} bytes.");
			}

			records.Add(record.IsUnified ? $"unified{record.SequenceLength}" : record.Type.ToString());
			if (!record.IsUnified && record.Type is ContentType.Ack)
			{
				records.Add(Acknowledgements(record.Payload));
			}

			rest = rest.Slice(record.Length);
		}

		return $"{string.Join(',', records)}|{(rest.IsEmpty ? "whole" : "rest")}";
	}

	/// <summary>Parses the record_numbers of an ACK as the engine reads them: a 2-byte length, then 16 bytes per record number.</summary>
	private static string Acknowledgements(ReadOnlySpan<byte> payload)
	{
		ReadOnlySpan<byte> list;
		try
		{
			list = BufferReader.ParseVector(payload);
		}
		catch (AlertException exception)
		{
			return Outcome(exception);
		}

		if (list.Length % AckRecordNumbers.Size is not 0)
		{
			return "ack:odd";
		}

		int count = 0;
		foreach ((ulong _, ulong _) in new AckRecordNumbers(list))
		{
			++count;
		}

		return count == list.Length / AckRecordNumbers.Size ? "ack" : throw new InvariantException($"AckRecordNumbers gave {count} numbers for {list.Length} bytes.");
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach (RecordedHandshake handshake in recording.Handshakes.Where(static handshake => !handshake.Scenario.Protocol.IsStream))
		{
			foreach ((_, byte[] datagram) in handshake.Wire)
			{
				yield return [0, .. datagram];
				yield return [4, .. datagram];
			}
		}

		yield return [0, 26, 0xFE, 0xFD, 0, 3, 0, 0, 0, 0, 0, 1, 0, 18, 0, 16, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1];
	}
}

internal sealed class StreamRecordTarget : FuzzTarget
{
	public override string Name => "record/stream";

	public override string Description => "StreamRecords: GetRecordLength, Open without keys (skipping early data when the first byte is odd), and handshake messages taken across records; AlertException alone";

	public override InputLayout Layout => InputLayout.Raw;

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		FuzzInput reader = new(input);
		bool skipEarlyData = (reader.ReadByte() & 1) is not 0;
		ReadOnlySpan<byte> rest = reader.Rest;
		using StreamRecords records = new();
		byte[] plaintext = new byte[StreamRecords.MaxCiphertextLength12];
		List<string> taken = [];
		try
		{
			while (records.GetRecordLength(rest) is > 0 and int length)
			{
				ContentType type = records.Open(rest.Slice(0, length), plaintext, default, out int written);
				if (written > StreamRecords.MaxPlaintextLength)
				{
					throw new InvariantException($"Open wrote {written} bytes for a {length}-byte record.");
				}

				rest = rest.Slice(length);
				if (type is ContentType.Handshake)
				{
					records.AddHandshake(plaintext.AsSpan(0, written));
					while (records.TryTakeMessage(Mutator.MaxInputLength, out HandshakeMessage? message))
					{
						taken.Add(message.Type.ToString());
						if (skipEarlyData && taken.Count is 1)
						{
							records.SkipEarlyData();
						}
					}
				}
				else
				{
					taken.Add(type.ToString());
				}
			}
		}
		catch (AlertException exception)
		{
			return $"{string.Join(',', taken)}|{Outcome(exception)}";
		}

		return string.Join(',', taken);
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach (RecordedHandshake handshake in recording.Handshakes.Where(static handshake => handshake.Scenario.Protocol.IsStream))
		{
			yield return [1, .. handshake.Wire.Where(static chunk => chunk.FromClient).SelectMany(static chunk => chunk.Chunk)];
			yield return [0, .. handshake.Wire.Where(static chunk => !chunk.FromClient).SelectMany(static chunk => chunk.Chunk)];
		}
	}
}

internal sealed class ReassemblerTarget : FuzzTarget
{
	private const int MaxMessageSize = 16 * 1024;

	public override string Name => "dtls/reassembler";

	public override string Description => "Reassembler (16 KiB messages): operations add a record of fragments under an epoch and origin, dequeue, peek, raise the minimum epoch, end an epoch, reset; AlertException alone; its memory stays within two messages' budget and every message it returns has the length its header declared";

	public override InputLayout Layout => InputLayout.Operations;

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		Reassembler reassembler = new(MaxMessageSize);
		int budget = 2 * Reassembler.MemoryFor(MaxMessageSize) + 4096;
		List<string> outcomes = [];
		FuzzInput reader = new(input);
		_ = reader.ReadByte();
		try
		{
			foreach (Operation operation in Operation.Decode(reader.Rest))
			{
				ulong epoch = operation.Type;
				switch (operation.Kind % 8)
				{
					case 0 or 1 or 2:
						Reassembler.Origin origin = (Reassembler.Origin)(operation.Kind % 3);
						Reassembler.ReassemblyOutcome added = reassembler.AddRecord(operation.Content, epoch, origin, static type => type is HandshakeType.ClientHello or HandshakeType.Finished);
						outcomes.Add($"add{(added.Retransmitted ? "r" : "")}{(added.OutOfOrder ? "o" : "")}{(added.Matched ? "m" : "")}");
						break;
					case 3:
						while (reassembler.TryDequeue(out HandshakeMessage? message))
						{
							CheckMessage(message);
							outcomes.Add($"take:{message.Type}");
						}

						break;
					case 4:
						reassembler.RaiseMinimumEpoch(epoch);
						break;
					case 5:
						reassembler.EndEpoch(epoch);
						break;
					case 6:
						if (reassembler.TryPeek(out HandshakeMessage? next))
						{
							CheckMessage(next);
							reassembler.Advance();
						}

						break;
					default:
						reassembler.Reset((ushort)operation.Content.Length);
						break;
				}

				if (reassembler.BufferedBytes > budget || reassembler.BufferedBytes < 0)
				{
					throw new InvariantException($"The reassembler holds {reassembler.BufferedBytes} bytes, beyond its budget of {budget}.");
				}
			}
		}
		catch (AlertException exception)
		{
			outcomes.Add(Outcome(exception));
		}

		return string.Join(',', outcomes.Distinct());
	}

	private static void CheckMessage(HandshakeMessage message)
	{
		if (message.Body.Length > MaxMessageSize)
		{
			throw new InvariantException($"The reassembler returned a message of {message.Body.Length} bytes, beyond its limit of {MaxMessageSize}.");
		}
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach (RecordedHandshake handshake in recording.Handshakes.Where(static handshake => !handshake.Scenario.Protocol.IsStream))
		{
			foreach (bool fromClient in (bool[])[true, false])
			{
				List<Operation> operations = [];
				foreach ((_, byte[] datagram) in handshake.Wire.Where(chunk => chunk.FromClient == fromClient))
				{
					ReadOnlySpan<byte> rest = datagram;
					while (RecordFramer.TryRead(rest, 4, out RawRecord record))
					{
						if (record.IsPlaintextHandshake)
						{
							operations.Add(new Operation(0, 0, record.Payload.ToArray()));
							operations.Add(new Operation(3, 0, []));
						}

						rest = rest.Slice(record.Length);
					}
				}

				if (operations.Count is not 0)
				{
					yield return Operation.Encode(0, operations);
				}
			}
		}
	}
}

/// <summary>Exercises the listener's stateless verification and reassembly sequence before passing accepted ClientHellos to an engine.</summary>
internal sealed class StatelessTarget : FuzzTarget
{
	private static readonly Protocol[] Versions = [Protocol.Dtls12, Protocol.Dtls13, Protocol.Dtls];

	private static readonly SocketAddress Address = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 4433).Serialize();

	public override string Name => "dtls/stateless";

	public override string Description => "Datagrams from one address through VerifyClientHello of a cookie-requiring server (DTLS 1.2, 1.3 or both by selector), into a DtlsClientHelloAssembler when Invalid and again with what it assembles, and into a new engine when Accepted; the verifier and assembler throw nothing (their documented exceptions are for misuse only), an answer fits LongestStatelessAnswer and frames as one record, and the engine fails only as documented";

	public override InputLayout Layout => InputLayout.SelectorAndChunks;

	public override long AllocationAllowance => 1024 * 1024;

	public override string Run(ReadOnlySpan<byte> input, AllocationMeter meter)
	{
		FuzzInput reader = new(input);
		Protocol protocol = Versions[reader.ReadByte() % Versions.Length];
		DtlsConfiguration configuration = (DtlsConfiguration)Configurations.Server(protocol, ServerKind.Cookie);
		int longest = configuration.LongestStatelessAnswer;
		byte[] answer = new byte[longest + 64];
		FixedClock clock = new();
		DtlsClientHelloAssembler assembler = new(clock);
		List<string> outcomes = [];
		while (!reader.IsEmpty)
		{
			ReadOnlySpan<byte> datagram = reader.ReadChunk(out bool later);
			if (later)
			{
				clock.Advance(TimeSpan.FromSeconds(4));
			}

			DtlsClientHelloStatus status = Verify(configuration, datagram, answer, longest);
			outcomes.Add(status.ToString());
			if (status is DtlsClientHelloStatus.Invalid && assembler.TryAssemble(datagram, Address, out byte[]? clientHello))
			{
				if (clientHello.Length > DtlsClientHelloAssembler.MaxMessageSize + HandshakeMessage.HeaderSize + RecordProtection.Dtls12HeaderSize)
				{
					throw new InvariantException($"The assembler returned a ClientHello record of {clientHello.Length} bytes.");
				}

				status = Verify(configuration, clientHello, answer, longest);
				outcomes.Add($"assembled:{status}");
				datagram = clientHello;
			}

			if (status is DtlsClientHelloStatus.Accepted)
			{
				outcomes.Add(Accept(configuration, datagram.ToArray()));
			}
		}

		return string.Join(',', outcomes.Distinct());
	}

	private static DtlsClientHelloStatus Verify(DtlsConfiguration configuration, ReadOnlySpan<byte> datagram, byte[] answer, int longest)
	{
		DtlsClientHelloStatus status = configuration.VerifyClientHello(datagram, Address, answer, out int written);
		bool answers = status is DtlsClientHelloStatus.CookieRequested or DtlsClientHelloStatus.Rejected;
		if (written > longest || answers != written > 0)
		{
			throw new InvariantException($"VerifyClientHello returned {status} with an answer of {written} bytes; the longest is {longest}.");
		}

		if (answers && (!RecordFramer.TryRead(answer.AsSpan(0, written), 0, out RawRecord record) || record.Length != written))
		{
			throw new InvariantException($"The {status} answer of {written} bytes is not one record.");
		}

		return status;
	}

	private static string Accept(DtlsConfiguration configuration, byte[] datagram)
	{
		using DtlsEngine engine = new(configuration, new DtlsEngineOptions { TimeProvider = new FixedClock(), RemoteAddress = Address });
		try
		{
			ReadOnlySpan<byte> rest = datagram;
			for (int calls = 0; !rest.IsEmpty && calls < 64; ++calls)
			{
				TlsEngineStatus status = engine.Handshake(rest, out int consumed);
				rest = rest.Slice(consumed);
				if (status is not TlsEngineStatus.NeedMoreData)
				{
					return $"engine:{status}";
				}
			}

			return "engine:NeedMoreData";
		}
		catch (Exception exception) when (exception is TlsException or AuthenticationException)
		{
			return $"engine:{Outcome(exception)}";
		}
	}

	public override IEnumerable<byte[]> Seeds(Recording recording)
	{
		foreach (RecordedHandshake handshake in recording.Handshakes.Where(static handshake => !handshake.Scenario.Protocol.IsStream))
		{
			int selector = Array.IndexOf(Versions, handshake.Scenario.Protocol);
			yield return Chunks.Encode((byte)Math.Max(0, selector), handshake.Wire.Where(static chunk => chunk.FromClient).Select(static chunk => chunk.Chunk).Take(4));
		}

		foreach (RecordedHandshake handshake in recording.Handshakes.Where(static handshake => handshake.Scenario.Protocol is Protocol.Dtls && handshake.Scenario.Server is ServerKind.Rich))
		{
			if (handshake.Wire.FirstOrDefault(static chunk => chunk.FromClient).Chunk is not { } first)
			{
				continue;
			}

			yield return Chunks.Encode(2, [first, .. Fragment(first)]);
		}
	}

	/// <summary>Splits the ClientHello of a datagram into two fragments in two datagrams, as the library's client sends one that does not fit a datagram.</summary>
	private static List<byte[]> Fragment(byte[] datagram)
	{
		List<byte[]> fragments = [];
		if (!RecordFramer.TryRead(datagram, 0, out RawRecord record) || record.Payload.Length < HandshakeMessage.HeaderSize + 2)
		{
			return fragments;
		}

		ReadOnlySpan<byte> payload = record.Payload;
		int length = payload.Length - HandshakeMessage.HeaderSize;
		int half = length / 2;
		ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(record.Header.Slice(3)) & 0xFFFF_FFFF_FFFF;
		ushort messageSequence = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(4));
		ReadOnlySpan<byte> body = payload.Slice(HandshakeMessage.HeaderSize);
		foreach ((int offset, int count, ulong number) in (ReadOnlySpan<(int, int, ulong)>)[(0, half, sequence), (half, length - half, sequence + 1)])
		{
			byte[] fragment = new byte[RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize + count];
			record.Header.Slice(0, 3).CopyTo(fragment);
			BinaryPrimitives.WriteUInt64BigEndian(fragment.AsSpan(3), number);
			BinaryPrimitives.WriteUInt16BigEndian(fragment.AsSpan(11), (ushort)(HandshakeMessage.HeaderSize + count));
			HandshakeMessage.WriteHeader(fragment.AsSpan(RecordProtection.Dtls12HeaderSize), HandshakeType.ClientHello, length, messageSequence, offset, count);
			body.Slice(offset, count).CopyTo(fragment.AsSpan(RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize));
			fragments.Add(fragment);
		}

		return fragments;
	}
}
