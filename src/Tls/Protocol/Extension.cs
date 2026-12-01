using System.Runtime.CompilerServices;

namespace Tls.Protocol;

internal readonly record struct Extension(ushort Type, byte[] Data)
{
	/// <summary>The type and length bytes ahead of each extension's data.</summary>
	public const int HeaderSize = 4;

	public Extension(ExtensionType type, byte[] data) : this((ushort)type, data)
	{
	}

	/// <summary>Parses an extensions block; duplicate types are illegal (RFC 9846, Section 4.3).</summary>
	/// <remarks>A ClientHello not yet checked by a cookie can hold 16,000 empty extensions (<see cref="UInt16Set" />).</remarks>
	//= 5246-7.4.1.4-3 5246-7.4.1.4-4 8701-3.2-3 9846-4.3-10 9846-4.5.1.1-4 9846-6-10
	[SkipLocalsInit]
	public static List<Extension> ParseList(ReadOnlySpan<byte> block)
	{
		List<Extension> extensions = [];
		UInt16Set seen = new(stackalloc ulong[UInt16Set.Words]);
		BufferReader reader = new(block);
		while (!reader.IsEmpty)
		{
			Extension extension = Read(ref reader);
			if (!seen.Add(extension.Type))
			{
				throw Repeated(extension.Type);
			}

			extensions.Add(extension);
		}

		return extensions;
	}

	/// <summary>
	/// Locates the payload of <paramref name="type" /> in the final extensions block at <paramref name="reader" />.
	/// Returns its offset in the message and its length, or (-1, 0) when absent.
	/// </summary>
	/// <remarks>For an already parsed message; reads the extension in place rather than copying it as <see cref="ParseList" /> does.</remarks>
	public static (int Offset, int Length) Locate(ref BufferReader reader, ExtensionType type)
	{
		int start = reader.Position + 2;
		BufferReader extensions = new(reader.ReadVector16());
		reader.EnsureEmpty();
		while (!extensions.IsEmpty)
		{
			ushort found = extensions.ReadUInt16();
			int length = extensions.ReadUInt16();
			int offset = start + extensions.Position;
			extensions.ReadBytes(length);
			if (found == (ushort)type)
			{
				return (offset, length);
			}
		}

		return (-1, 0);
	}

	private static Extension Read(ref BufferReader reader)
	{
		ushort type = reader.ReadUInt16();
		return new Extension(type, reader.ReadVector16().ToArray());
	}

	private static AlertException Repeated(ushort type)
	{
		return AlertException.IllegalParameter($"Duplicate extension {type}.");
	}

	/// <summary>The size of the block <see cref="WriteList" /> writes, without its length prefix.</summary>
	public static int GetListSize(IReadOnlyList<Extension> extensions)
	{
		int size = 0;
		for (int i = 0; i < extensions.Count; ++i)
		{
			size += HeaderSize + extensions[i].Data.Length;
		}

		return size;
	}

	public static void WriteList(BufferWriter writer, IReadOnlyList<Extension> extensions)
	{
		int start = writer.BeginVector(2);
		foreach (Extension extension in extensions)
		{
			writer.WriteUInt16(extension.Type);
			writer.WriteVector16(extension.Data);
		}

		writer.EndVector(start, 2);
	}

	//= 9846-4.3-8
	public static byte[]? Find(IReadOnlyList<Extension> extensions, ExtensionType type)
	{
		// Indexing avoids boxing an interface enumerator on every lookup.
		for (int i = 0; i < extensions.Count; ++i)
		{
			if (extensions[i].Type == (ushort)type)
			{
				return extensions[i].Data;
			}
		}

		return null;
	}
}
