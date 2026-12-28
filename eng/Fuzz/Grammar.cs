namespace Fuzz;

/// <summary>
/// Describes TLS fields and lists so that mutations can recompute enclosing lengths after editing a field or removing, repeating or moving a list item: the input still frames, and the parser gets as far as the mutated field.
/// </summary>
/// <remarks>
/// <c>F n</c> denotes n fixed bytes and <c>V w</c> an opaque vector with a w-byte length.
/// <c>L w(...)</c> repeats items within a length-prefixed vector, and <c>O(...)</c> marks optional trailing fields.
/// <c>X</c> denotes an extension block, <c>L2(F2 V2)</c>, with a payload grammar from <see cref="ForExtension" />.
/// </remarks>
internal sealed class Grammar
{
	private readonly Field[] _fields;

	private Grammar(string notation)
	{
		Notation = notation;
		int position = 0;
		_fields = ParseFields(notation, ref position);
	}

	public string Notation { get; }

	private static readonly Dictionary<string, Grammar> Cache = [];
	private static readonly Lock CacheGate = new();

	public static Grammar Of(string notation)
	{
		lock (CacheGate)
		{
			if (!Cache.TryGetValue(notation, out Grammar? grammar))
			{
				grammar = new Grammar(notation);
				Cache[notation] = grammar;
			}

			return grammar;
		}
	}

	/// <summary>
	/// The grammars that a handshake body of <paramref name="type" /> may have, most specific first.
	/// <paramref name="stream" /> puts the TLS ClientHello layout, which has no cookie, before the DTLS one.
	/// </summary>
	public static Grammar[] ForMessage(byte type, bool stream)
	{
		string[] notations = type switch
		{
			1 => [stream ? "F2 F32 V1 V2 V1 O(X)" : "F2 F32 V1 V1 V2 V1 O(X)", stream ? "F2 F32 V1 V1 V2 V1 O(X)" : "F2 F32 V1 V2 V1 O(X)"],
			2 => ["F2 F32 V1 F2 F1 O(X)"],
			3 => ["F2 V1"],
			4 => ["F4 F4 V1 V2 X", "F4 V2"],
			8 => ["X"],
			9 => ["F1"],
			10 => ["L2(V1) F1"],
			11 => ["V1 L3(V3 X)", "L3(V3)"],
			12 => ["F1 F2 V1 F2 V2", "V2 F1 F2 V1", "V2"],
			13 => ["V1 X", "V1 V2 L2(V2)"],
			15 => ["F2 V2"],
			16 => ["V1", "V2 V1", "V2"],
			22 => ["F1 V3"],
			24 => ["F1"],
			25 => ["F2 F3 V3"],
			_ => []
		};
		return Array.ConvertAll(notations, Of);
	}

	/// <summary>Candidate grammars for client and server extension payloads.</summary>
	public static Grammar[] ForExtension(ushort type)
	{
		string[] notations = type switch
		{
			0 => ["L2(F1 V2)"],
			5 => ["F1 L2(V2) V2", "F1 V3"],
			10 or 13 or 50 => ["L2(F2)"],
			11 or 19 or 20 => ["L1(F1)", "F1"],
			14 => ["L2(F2) V1"],
			16 => ["L2(V1)"],
			27 => ["L1(F2)"],
			28 => ["F2"],
			41 => ["L2(V2 F4) L2(V1)", "F2"],
			43 => ["L1(F2)", "F2"],
			44 or 0xff01 => ["V2", "V1"],
			45 => ["L1(F1)"],
			18 or 47 => ["L2(V2)"],
			51 => ["L2(F2 V2)", "F2 V2", "F2"],
			54 => ["V1"],
			0xca34 => ["L2(V1)"],
			0xfd00 => ["L1(F2)"],
			0xfe0d => ["F1 F2 F2 F1 V2 V2", "F1", "V2"],
			_ => []
		};
		return Array.ConvertAll(notations, Of);
	}

	/// <summary>Returns a parse tree only if the grammar consumes the entire input.</summary>
	public Node? Parse(ReadOnlySpan<byte> data)
	{
		int position = 0;
		List<Node>? nodes = ParseSequence(_fields, data, ref position);
		return nodes is not null && position == data.Length ? new Node(NodeKind.Sequence, 0, null, nodes, Notation) : null;
	}

	/// <summary>Returns the parse tree from the first matching grammar, or null.</summary>
	public static Node? ParseAny(Grammar[] grammars, ReadOnlySpan<byte> data)
	{
		foreach (Grammar grammar in grammars)
		{
			if (grammar.Parse(data) is { } node)
			{
				return node;
			}
		}

		return null;
	}

	private static List<Node>? ParseSequence(Field[] fields, ReadOnlySpan<byte> data, ref int position)
	{
		List<Node> nodes = [];
		foreach (Field field in fields)
		{
			if (field.Kind is FieldKind.Optional)
			{
				if (position == data.Length)
				{
					nodes.Add(new Node(NodeKind.Absent, 0, null, null, field.Signature));
					continue;
				}

				List<Node>? inner = ParseSequence(field.Items, data, ref position);
				if (inner is null)
				{
					return null;
				}

				nodes.Add(new Node(NodeKind.Sequence, 0, null, inner, field.Signature));
				continue;
			}

			Node? node = ParseField(field, data, ref position);
			if (node is null)
			{
				return null;
			}

			nodes.Add(node);
		}

		return nodes;
	}

	private static Node? ParseField(Field field, ReadOnlySpan<byte> data, ref int position)
	{
		switch (field.Kind)
		{
			case FieldKind.Fixed:
				if (data.Length - position < field.Width)
				{
					return null;
				}

				byte[] fixedBytes = data.Slice(position, field.Width).ToArray();
				position += field.Width;
				return new Node(NodeKind.Fixed, field.Width, fixedBytes, null, field.Signature);
			case FieldKind.Vector or FieldKind.List:
				if (data.Length - position < field.Width)
				{
					return null;
				}

				int length = 0;
				for (int index = 0; index < field.Width; ++index)
				{
					length = length << 8 | data[position + index];
				}

				position += field.Width;
				if (data.Length - position < length)
				{
					return null;
				}

				ReadOnlySpan<byte> content = data.Slice(position, length);
				position += length;
				if (field.Kind is FieldKind.Vector)
				{
					return new Node(NodeKind.Vector, field.Width, content.ToArray(), null, field.Signature) { IsExtensionData = field.IsExtensionData };
				}

				List<Node> items = [];
				int inner = 0;
				while (inner < content.Length)
				{
					List<Node>? item = ParseSequence(field.Items, content, ref inner);
					if (item is null)
					{
						return null;
					}

					items.Add(new Node(NodeKind.Sequence, 0, null, item, field.ItemSignature));
				}

				return new Node(NodeKind.List, field.Width, null, items, field.Signature) { ItemSignature = field.ItemSignature };
			default:
				return null;
		}
	}

	private static Field[] ParseFields(string notation, ref int position)
	{
		List<Field> fields = [];
		while (position < notation.Length)
		{
			char c = notation[position];
			if (c is ' ')
			{
				++position;
				continue;
			}

			if (c is ')')
			{
				++position;
				break;
			}

			int start = position;
			++position;
			int width = 0;
			while (position < notation.Length && char.IsAsciiDigit(notation[position]))
			{
				width = width * 10 + notation[position++] - '0';
			}

			switch (c)
			{
				case 'F':
					fields.Add(new Field(FieldKind.Fixed, width, [], notation[start..position]));
					break;
				case 'V':
					fields.Add(new Field(FieldKind.Vector, width, [], notation[start..position]));
					break;
				case 'X':
					Field type = new(FieldKind.Fixed, 2, [], "F2");
					Field data = new(FieldKind.Vector, 2, [], "V2") { IsExtensionData = true };
					fields.Add(new Field(FieldKind.List, 2, [type, data], "X") { ItemSignature = "E" });
					break;
				case 'L' or 'O':
					int itemsStart = position + 1;
					position = itemsStart;
					Field[] items = ParseFields(notation, ref position);
					string itemSignature = notation[itemsStart..(position - 1)];
					fields.Add(new Field(c is 'L' ? FieldKind.List : FieldKind.Optional, width, items, notation[start..position]) { ItemSignature = itemSignature });
					break;
				default:
					throw new ArgumentException($"Unknown grammar token {c} in {notation}.", nameof(notation));
			}
		}

		return [.. fields];
	}

	private enum FieldKind
	{
		Fixed,
		Vector,
		List,
		Optional
	}

	private sealed record Field(FieldKind Kind, int Width, Field[] Items, string Signature)
	{
		public bool IsExtensionData { get; init; }

		public string ItemSignature { get; init; } = "";
	}
}

internal enum NodeKind
{
	Fixed,
	Vector,
	List,
	Sequence,
	Absent
}

/// <summary>A parsed field: fixed fields and opaque vectors hold bytes, and compound nodes hold children.</summary>
internal sealed class Node(NodeKind kind, int width, byte[]? bytes, List<Node>? children, string signature)
{
	public NodeKind Kind { get; } = kind;

	public int Width { get; } = width;

	public byte[] Bytes { get; set; } = bytes ?? [];

	public List<Node> Children { get; } = children ?? [];

	public string Signature { get; } = signature;

	/// <summary>Of a list: the signature of its items, which items of other lists with the same signature can replace.</summary>
	public string ItemSignature { get; init; } = "";

	/// <summary>Whether this is the data of an extension, whose type is the fixed field before it.</summary>
	public bool IsExtensionData { get; init; }

	/// <summary>The extensions in this node, each as its type and the node of its data.</summary>
	public IEnumerable<(ushort Type, Node Data)> Extensions()
	{
		return Children is [{ Bytes: [byte high, byte low] }, { IsExtensionData: true } data] ? [((ushort)(high << 8 | low), data)] : Children.SelectMany(static child => child.Extensions());
	}

	public byte[] Encode()
	{
		byte[] bytes = new byte[EncodedLength()];
		Write(bytes);
		return bytes;
	}

	public Node Clone()
	{
		return new Node(Kind, Width, [.. Bytes], Children.ConvertAll(static child => child.Clone()), Signature) { ItemSignature = ItemSignature, IsExtensionData = IsExtensionData };
	}

	private int PrefixLength => Kind is NodeKind.Vector or NodeKind.List ? Width : 0;

	private int EncodedLength()
	{
		int length = PrefixLength + Bytes.Length;
		foreach (Node child in Children)
		{
			length += child.EncodedLength();
		}

		return length;
	}

	private int Write(Span<byte> destination)
	{
		int prefix = PrefixLength;
		Bytes.CopyTo(destination[prefix..]);
		int offset = prefix + Bytes.Length;
		foreach (Node child in Children)
		{
			offset += child.Write(destination[offset..]);
		}

		// Oversized lengths deliberately wrap to the field width, as in a forged message.
		int length = offset - prefix;
		for (int i = prefix - 1; i >= 0; --i)
		{
			destination[i] = (byte)length;
			length >>= 8;
		}

		return offset;
	}
}
