using System.Buffers.Binary;

namespace Fuzz;

/// <summary>
/// Applies seeded byte or structure-aware mutations using the target's <see cref="InputLayout" /> and <see cref="Grammar" />, recalculating enclosing lengths for structural edits.
/// </summary>
internal sealed class Mutator(Random random)
{
	/// <summary>The longest input of the mutator and the coverage runs; the libfuzzer-dotnet driver takes up to 1 MiB, but longer inputs only slow each execution.</summary>
	public const int MaxInputLength = 64 * 1024;

	private const int MaxPoolItems = 256;

	private static readonly ushort[] InterestingUInt16 = [0, 1, 2, 0x7F, 0x80, 0xFF, 0x100, 0x3FFF, 0x4000, 0x4001, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF];

	private static readonly byte[] InterestingBytes = [0, 1, 2, 0x7F, 0x80, 0xFE, 0xFF];

	private static readonly ushort[] ExtensionTypes = [0, 5, 10, 11, 13, 14, 16, 18, 19, 20, 21, 23, 27, 28, 35, 41, 42, 43, 44, 45, 47, 49, 50, 51, 54, 61, 0xca34, 0xfd00, 0xfe0d, 0xff01, 0x0A0A, 0xFFFF];

	/// <summary>List items of the inputs mutated so far, by signature, to insert into other lists.</summary>
	private readonly Dictionary<string, List<Node>> _pool = [];

	public byte[] Mutate(FuzzTarget target, byte[] input, IReadOnlyList<byte[]> corpus)
	{
		byte[] current = input;
		int rounds = 1 + random.Next(random.Next(4) is 0 ? 8 : 2);
		for (int round = 0; round < rounds; ++round)
		{
			current = random.Next(16) is 0 ? MutateBytes(current, corpus) : target.Layout switch
			{
				InputLayout.Raw => MutateBytes(current, corpus),
				InputLayout.SelectorAndBody => MutateSelectorAndBody(target, current, corpus),
				InputLayout.SelectorAndChunks => MutateChunks(target, current, corpus),
				InputLayout.Transcript => MutateTranscript(target, current, corpus),
				InputLayout.Operations => MutateOperations(target, current, corpus)
			};
		}

		return current.Length > MaxInputLength ? current.AsSpan(0, MaxInputLength).ToArray() : current;
	}

	private byte[] MutateSelectorAndBody(FuzzTarget target, byte[] input, IReadOnlyList<byte[]> corpus)
	{
		int selectorLength = Math.Min(target.SelectorLength, input.Length);
		if (random.Next(10) is 0 && selectorLength is not 0)
		{
			byte[] copy = input.ToArray();
			copy[random.Next(selectorLength)] = (byte)random.Next(256);
			return copy;
		}

		ReadOnlySpan<byte> selector = input.AsSpan(0, selectorLength);
		return [.. selector, .. MutateStructured(target.BodyGrammars(selector), input.AsSpan(selectorLength), corpus)];
	}

	private byte[] MutateTranscript(FuzzTarget target, byte[] input, IReadOnlyList<byte[]> corpus)
	{
		if (input.Length < 3)
		{
			return MutateBytes(input, corpus);
		}

		byte[] prefix = input.AsSpan(0, 3).ToArray();
		byte[] body = input.AsSpan(3).ToArray();
		if (random.Next(20) is 0)
		{
			prefix[1] = (byte)(prefix[1] + random.Next(-2, 3));
			return [.. prefix, .. body];
		}

		return [.. prefix, .. MutateStructured(Grammar.ForMessage(prefix[2], target.IsStream(prefix)), body, corpus)];
	}

	private byte[] MutateChunks(FuzzTarget target, byte[] input, IReadOnlyList<byte[]> corpus)
	{
		(byte[] prefix, List<(byte[] Data, bool Timeout)> chunks) = Chunks.Decode(input, 1);
		bool stream = target.IsStream(prefix);
		int choice = random.Next(20);
		if (chunks.Count is 0 || choice is 0)
		{
			byte[] donor = corpus.Count is 0 ? [] : corpus[random.Next(corpus.Count)];
			(_, List<(byte[] Data, bool Timeout)> donated) = Chunks.Decode(donor, 1);
			chunks.Insert(random.Next(chunks.Count + 1), donated.Count is 0 ? (RandomBytes(random.Next(1, 64)), false) : donated[random.Next(donated.Count)]);
			return Chunks.Encode(prefix, chunks);
		}

		int index = random.Next(chunks.Count);
		switch (choice)
		{
			case 1 when prefix.Length is 1:
				prefix[0] = (byte)random.Next(256);
				break;
			case 2:
				chunks.RemoveAt(index);
				break;
			case 3:
				chunks.Insert(index, chunks[index]);
				break;
			case 4:
				int other = random.Next(chunks.Count);
				(chunks[index], chunks[other]) = (chunks[other], chunks[index]);
				break;
			case 5:
				chunks[index] = (chunks[index].Data, !chunks[index].Timeout);
				break;
			case <= 9:
				chunks[index] = (MutateBytes(chunks[index].Data, corpus), chunks[index].Timeout);
				break;
			default:
				chunks[index] = (stream ? MutateStream(chunks[index].Data, corpus) : MutateDatagram(chunks[index].Data, corpus), chunks[index].Timeout);
				break;
		}

		return Chunks.Encode(prefix, chunks);
	}

	private byte[] MutateOperations(FuzzTarget target, byte[] input, IReadOnlyList<byte[]> corpus)
	{
		if (input.Length is 0)
		{
			return MutateBytes(input, corpus);
		}

		byte prefix = input[0];
		List<Operation> operations = Operation.Decode(input.AsSpan(1));
		if (operations.Count is 0 || random.Next(10) is 0)
		{
			byte[] donor = corpus.Count is 0 ? [] : corpus[random.Next(corpus.Count)];
			List<Operation> donated = donor.Length is 0 ? [] : Operation.Decode(donor.AsSpan(1));
			operations.Insert(random.Next(operations.Count + 1), donated.Count is 0 ? new Operation(0, 23, RandomBytes(8)) : donated[random.Next(donated.Count)]);
			return Operation.Encode(prefix, operations);
		}

		int index = random.Next(operations.Count);
		Operation operation = operations[index];
		switch (random.Next(10))
		{
			case 0:
				operations.RemoveAt(index);
				break;
			case 1:
				operations.Insert(index, operation);
				break;
			case 2:
				operations[index] = operation with { Type = (byte)random.Next(256) };
				break;
			case 3:
				return Operation.Encode((byte)random.Next(256), operations);
			default:
				bool stream = target.IsStream([prefix]);
				byte[] content = (operation.Kind % Operation.Kinds) switch
				{
					Operation.Handshake => MutateStructured(Grammar.ForMessage(operation.Type, stream), operation.Content, corpus),
					Operation.Raw => stream ? MutateStream(operation.Content, corpus) : MutateDatagram(operation.Content, corpus),
					_ => MutateBytes(operation.Content, corpus)
				};
				operations[index] = operation with { Content = content };
				break;
		}

		return Operation.Encode(prefix, operations);
	}

	/// <summary>Mutates a whole plaintext DTLS handshake message when possible, otherwise a record payload, and updates enclosing lengths.</summary>
	private byte[] MutateDatagram(byte[] datagram, IReadOnlyList<byte[]> corpus)
	{
		List<(int Offset, int Length)> records = [];
		int position = 0;
		while (datagram.Length - position >= 13 && datagram[position] is >= 20 and <= 27 and not 24 and not 25)
		{
			int length = BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(position + 11));
			if (datagram.Length - position - 13 < length)
			{
				break;
			}

			records.Add((position, length));
			position += 13 + length;
		}

		if (records.Count is 0)
		{
			return MutateBytes(datagram, corpus);
		}

		(int offset, int recordLength) = records[random.Next(records.Count)];
		byte[] payload = datagram.AsSpan(offset + 13, recordLength).ToArray();
		bool plaintextHandshake = datagram[offset] is 22 && datagram[offset + 3] is 0 && datagram[offset + 4] is 0;
		byte[] mutated = plaintextHandshake && random.Next(5) is not 0 ? MutateFragments(payload, corpus) : MutateBytes(payload, corpus);
		byte[] header = datagram.AsSpan(offset, 13).ToArray();
		BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(11), (ushort)mutated.Length);
		return [.. datagram.AsSpan(0, offset), .. header, .. mutated, .. datagram.AsSpan(offset + 13 + recordLength)];
	}

	/// <summary>Mutates the body of one unfragmented message among the DTLS handshake fragments of a record, and updates its length and fragment length.</summary>
	private byte[] MutateFragments(byte[] payload, IReadOnlyList<byte[]> corpus)
	{
		List<(int Offset, int Length)> whole = [];
		int position = 0;
		while (payload.Length - position >= 12)
		{
			int length = ReadUInt24(payload, position + 1);
			int fragmentOffset = ReadUInt24(payload, position + 6);
			int fragmentLength = ReadUInt24(payload, position + 9);
			if (payload.Length - position - 12 < fragmentLength)
			{
				break;
			}

			if (fragmentOffset is 0 && fragmentLength == length)
			{
				whole.Add((position, length));
			}

			position += 12 + fragmentLength;
		}

		if (whole.Count is 0)
		{
			return MutateBytes(payload, corpus);
		}

		(int offset, int bodyLength) = whole[random.Next(whole.Count)];
		byte[] body = MutateStructured(Grammar.ForMessage(payload[offset], stream: false), payload.AsSpan(offset + 12, bodyLength), corpus);
		byte[] header = payload.AsSpan(offset, 12).ToArray();
		WriteUInt24(header, 1, body.Length);
		WriteUInt24(header, 9, body.Length);
		return [.. payload.AsSpan(0, offset), .. header, .. body, .. payload.AsSpan(offset + 12 + bodyLength)];
	}

	/// <summary>Mutates a whole plaintext TLS handshake message when possible, otherwise a record payload, and updates enclosing lengths.</summary>
	private byte[] MutateStream(byte[] bytes, IReadOnlyList<byte[]> corpus)
	{
		List<(int Offset, int Length)> records = [];
		int position = 0;
		while (bytes.Length - position >= 5 && bytes[position] is >= 20 and <= 23)
		{
			int length = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(position + 3));
			if (bytes.Length - position - 5 < length)
			{
				break;
			}

			records.Add((position, length));
			position += 5 + length;
		}

		if (records.Count is 0)
		{
			return MutateBytes(bytes, corpus);
		}

		(int offset, int recordLength) = records[random.Next(records.Count)];
		byte[] payload = bytes.AsSpan(offset + 5, recordLength).ToArray();
		byte[] mutated = bytes[offset] is 22 && random.Next(5) is not 0 ? MutateStreamMessages(payload, corpus) : MutateBytes(payload, corpus);
		byte[] header = bytes.AsSpan(offset, 5).ToArray();
		BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(3), (ushort)mutated.Length);
		return [.. bytes.AsSpan(0, offset), .. header, .. mutated, .. bytes.AsSpan(offset + 5 + recordLength)];
	}

	private byte[] MutateStreamMessages(byte[] payload, IReadOnlyList<byte[]> corpus)
	{
		List<(int Offset, int Length)> messages = [];
		int position = 0;
		while (payload.Length - position >= 4)
		{
			int length = ReadUInt24(payload, position + 1);
			if (payload.Length - position - 4 < length)
			{
				break;
			}

			messages.Add((position, length));
			position += 4 + length;
		}

		if (messages.Count is 0)
		{
			return MutateBytes(payload, corpus);
		}

		(int offset, int bodyLength) = messages[random.Next(messages.Count)];
		byte[] body = MutateStructured(Grammar.ForMessage(payload[offset], stream: true), payload.AsSpan(offset + 4, bodyLength), corpus);
		byte[] header = payload.AsSpan(offset, 4).ToArray();
		WriteUInt24(header, 1, body.Length);
		return [.. payload.AsSpan(0, offset), .. header, .. body, .. payload.AsSpan(offset + 4 + bodyLength)];
	}

	/// <summary>Mutates <paramref name="data" /> along the first grammar that parses it, or as bytes when none does.</summary>
	public byte[] MutateStructured(Grammar[] grammars, ReadOnlySpan<byte> data, IReadOnlyList<byte[]> corpus)
	{
		if (random.Next(4) is not 0 && Grammar.ParseAny(grammars, data) is { } tree)
		{
			Harvest(tree);
			MutateTree(tree, corpus);
			return tree.Encode();
		}

		return MutateBytes(data, corpus);
	}

	private void MutateTree(Node root, IReadOnlyList<byte[]> corpus)
	{
		List<(Node Node, Node? Parent)> nodes = [];
		Collect(root, null, nodes);
		(Node node, Node? parent) = nodes[random.Next(nodes.Count)];
		switch (node.Kind)
		{
			case NodeKind.Fixed when parent is { Signature: "E", Children: [{ } first, ..] } && ReferenceEquals(first, node) && random.Next(3) is 0:
				BinaryPrimitives.WriteUInt16BigEndian(node.Bytes, ExtensionTypes[random.Next(ExtensionTypes.Length)]);
				break;
			case NodeKind.Fixed:
				node.Bytes = Resize(MutateBytes(node.Bytes, corpus), node.Width);
				break;
			case NodeKind.Vector when node.IsExtensionData && parent is { Children: [{ Kind: NodeKind.Fixed, Bytes.Length: 2 } type, ..] } && random.Next(3) is not 0:
				node.Bytes = MutateStructured(Grammar.ForExtension(BinaryPrimitives.ReadUInt16BigEndian(type.Bytes)), node.Bytes, corpus);
				break;
			case NodeKind.Vector:
				node.Bytes = random.Next(10) is 0 ? [] : MutateBytes(node.Bytes, corpus);
				break;
			case NodeKind.List:
				MutateList(node);
				break;
			case NodeKind.Sequence or NodeKind.Absent:
				break;
		}
	}

	private void MutateList(Node list)
	{
		List<Node> items = list.Children;
		int choice = random.Next(7);
		if (items.Count is 0 && choice < 4)
		{
			choice = 4;
		}

		switch (choice)
		{
			case 0:
				items.RemoveAt(random.Next(items.Count));
				break;
			case 1:
				int repeated = random.Next(items.Count);
				items.Insert(repeated, items[repeated].Clone());
				break;
			case 2:
				int first = random.Next(items.Count);
				int second = random.Next(items.Count);
				(items[first], items[second]) = (items[second], items[first]);
				break;
			case 3:
				items.Clear();
				break;
			default:
				if (_pool.TryGetValue(list.ItemSignature, out List<Node>? pool) && pool.Count is not 0)
				{
					items.Insert(random.Next(items.Count + 1), pool[random.Next(pool.Count)].Clone());
				}
				else if (items.Count is not 0)
				{
					items.Add(items[random.Next(items.Count)].Clone());
				}

				break;
		}
	}

	private void Harvest(Node node)
	{
		if (node.Kind is NodeKind.List && node.ItemSignature.Length is not 0)
		{
			if (!_pool.TryGetValue(node.ItemSignature, out List<Node>? pool))
			{
				pool = [];
				_pool[node.ItemSignature] = pool;
			}

			foreach (Node item in node.Children)
			{
				if (pool.Count < MaxPoolItems)
				{
					pool.Add(item.Clone());
				}
				else
				{
					pool[random.Next(pool.Count)] = item.Clone();
				}
			}
		}

		foreach (Node child in node.Children)
		{
			Harvest(child);
		}
	}

	private static void Collect(Node node, Node? parent, List<(Node, Node?)> nodes)
	{
		if (node.Kind is not (NodeKind.Sequence or NodeKind.Absent))
		{
			nodes.Add((node, parent));
		}

		foreach (Node child in node.Children)
		{
			Collect(child, node, nodes);
		}

		if (nodes.Count is 0 && parent is null)
		{
			nodes.Add((node, null));
		}
	}

	public byte[] MutateBytes(ReadOnlySpan<byte> data, IReadOnlyList<byte[]> corpus)
	{
		if (data.Length is 0)
		{
			return RandomBytes(random.Next(1, 9));
		}

		byte[] copy = [.. data];
		int position = random.Next(copy.Length);
		switch (random.Next(13))
		{
			case 0:
				copy[position] ^= (byte)(1 << random.Next(8));
				return copy;
			case 1:
				copy[position] = (byte)random.Next(256);
				return copy;
			case 2:
				copy[position] = InterestingBytes[random.Next(InterestingBytes.Length)];
				return copy;
			case 3:
				copy[position] = (byte)(copy[position] + random.Next(-8, 9));
				return copy;
			case 4 when copy.Length >= 2:
				position = random.Next(copy.Length - 1);
				ushort value = random.Next(3) is 0 ? (ushort)(copy.Length - position - 2 + random.Next(-1, 2)) : InterestingUInt16[random.Next(InterestingUInt16.Length)];
				BinaryPrimitives.WriteUInt16BigEndian(copy.AsSpan(position), value);
				return copy;
			case 5 when copy.Length >= 3:
				position = random.Next(copy.Length - 2);
				WriteUInt24(copy, position, random.Next(2) is 0 ? copy.Length - position - 3 + random.Next(-1, 2) : random.Next(2) is 0 ? 0xFFFFFF : random.Next(0x10000));
				return copy;
			case 6:
				return [.. copy.AsSpan(0, position), .. RandomBytes(random.Next(1, 17)), .. copy.AsSpan(position)];
			case 7:
				int deleted = random.Next(1, Math.Min(copy.Length - position, 64) + 1);
				return [.. copy.AsSpan(0, position), .. copy.AsSpan(position + deleted)];
			case 8:
				int length = random.Next(1, Math.Min(copy.Length - position, 64) + 1);
				int at = random.Next(copy.Length + 1);
				return [.. copy.AsSpan(0, at), .. copy.AsSpan(position, length), .. copy.AsSpan(at)];
			case 9 when corpus.Count is not 0:
				byte[] donor = corpus[random.Next(corpus.Count)];
				if (donor.Length is 0)
				{
					return copy;
				}

				int from = random.Next(donor.Length);
				int taken = Math.Min(random.Next(1, 65), Math.Min(donor.Length - from, copy.Length - position));
				donor.AsSpan(from, taken).CopyTo(copy.AsSpan(position));
				return copy;
			case 10 when corpus.Count is not 0:
				byte[] source = corpus[random.Next(corpus.Count)];
				if (source.Length is 0)
				{
					return copy;
				}

				int start = random.Next(source.Length);
				int count = random.Next(1, Math.Min(source.Length - start, 256) + 1);
				return [.. copy.AsSpan(0, position), .. source.AsSpan(start, count), .. copy.AsSpan(position)];
			case 11:
				return copy.AsSpan(0, position).ToArray();
			default:
				copy[position] = (byte)~copy[position];
				return copy;
		}
	}

	private byte[] RandomBytes(int count)
	{
		byte[] bytes = new byte[count];
		random.NextBytes(bytes);
		return bytes;
	}

	private byte[] Resize(byte[] bytes, int length)
	{
		if (bytes.Length == length)
		{
			return bytes;
		}

		byte[] sized = new byte[length];
		bytes.AsSpan(0, Math.Min(length, bytes.Length)).CopyTo(sized);
		if (bytes.Length < length)
		{
			random.NextBytes(sized.AsSpan(bytes.Length));
		}

		return sized;
	}

	private static int ReadUInt24(byte[] bytes, int offset)
	{
		return bytes[offset] << 16 | bytes[offset + 1] << 8 | bytes[offset + 2];
	}

	private static void WriteUInt24(byte[] bytes, int offset, int value)
	{
		bytes[offset] = (byte)(value >> 16);
		bytes[offset + 1] = (byte)(value >> 8);
		bytes[offset + 2] = (byte)value;
	}
}

/// <summary>An operation of the engine/post-handshake and dtls/reassembler targets: [kind][type][u16 length][content].</summary>
internal readonly record struct Operation(byte Kind, byte Type, byte[] Content)
{
	public const int Kinds = 6;

	/// <summary>A record of content type <see cref="Type" /> that the peer seals under its current keys.</summary>
	public const int Record = 0;

	/// <summary>A handshake message of type <see cref="Type" /> that the peer frames and sends as a post-handshake flight.</summary>
	public const int Handshake = 1;

	/// <summary>Advances each endpoint to its next DTLS deadline.</summary>
	public const int Timeout = 2;

	/// <summary>The target's peer sends application data, which the target reads.</summary>
	public const int Data = 3;

	/// <summary>A datagram, or stream bytes, that anyone could send, delivered to the target unsealed.</summary>
	public const int Raw = 4;

	/// <summary>The target updates its own keys; an odd <see cref="Type" /> asks its peer to update too.</summary>
	public const int UpdateKeys = 5;

	public static List<Operation> Decode(ReadOnlySpan<byte> data)
	{
		FuzzInput reader = new(data);
		List<Operation> operations = [];
		while (!reader.IsEmpty)
		{
			byte kind = reader.ReadByte();
			byte type = reader.ReadByte();
			ushort length = reader.ReadUInt16();
			operations.Add(new Operation(kind, type, reader.Read(length).ToArray()));
		}

		return operations;
	}

	public static byte[] Encode(byte prefix, IEnumerable<Operation> operations)
	{
		List<byte> bytes = [prefix];
		foreach (Operation operation in operations)
		{
			int length = Math.Min(operation.Content.Length, ushort.MaxValue);
			bytes.Add(operation.Kind);
			bytes.Add(operation.Type);
			bytes.Add((byte)(length >> 8));
			bytes.Add((byte)length);
			bytes.AddRange(operation.Content.AsSpan(0, length));
		}

		return [.. bytes];
	}
}
