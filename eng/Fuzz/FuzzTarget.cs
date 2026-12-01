using System.Text.RegularExpressions;

namespace Fuzz;

/// <summary>Runs one input and signals a broken invariant with <see cref="InvariantException" />.</summary>
/// <remarks>
/// Targets convert documented failures to outcomes; any other exception escapes and is a finding.
/// In the built-in mode, an input with an outcome not seen before joins the corpus.
/// </remarks>
internal abstract partial class FuzzTarget
{
	/// <summary>The id on the command line and in the report, such as codec/client-hello.</summary>
	public abstract string Name { get; }

	/// <summary>Target scope and exception contract shown by the list command.</summary>
	public abstract string Description { get; }

	public abstract InputLayout Layout { get; }

	/// <summary>
	/// Fixed allocation budget in addition to 64 bytes per byte of input and per extra byte delivered to the target (<see cref="AllocationMeter.Received" />).
	/// </summary>
	public virtual long AllocationAllowance => 256 * 1024;

	/// <summary>
	/// Runs one input and returns its outcome.
	/// Targets restart <paramref name="meter" /> after input-independent setup such as a handshake.
	/// </summary>
	public abstract string Run(ReadOnlySpan<byte> input, AllocationMeter meter);

	/// <summary>Initial corpus inputs, including seeds derived from <paramref name="recording" />.</summary>
	public abstract IEnumerable<byte[]> Seeds(Recording recording);

	/// <summary>The outcome of a documented failure: its type and message with digit sequences normalized, so that one check makes one outcome.</summary>
	public static string Outcome(Exception exception)
	{
		return $"{exception.GetType().Name}:{Normalize(exception.Message)}";
	}

	public static string Normalize(string message)
	{
		return Digits().Replace(message, "#");
	}

	public virtual int SelectorLength => 1;

	public virtual Grammar[] BodyGrammars(ReadOnlySpan<byte> selector)
	{
		return [];
	}

	/// <summary>Whether the input with this prefix holds TLS, rather than DTLS, records and messages.</summary>
	public virtual bool IsStream(ReadOnlySpan<byte> prefix)
	{
		return false;
	}

	[GeneratedRegex("[0-9]+")]
	private static partial Regex Digits();
}

/// <summary>Framing information used for structure-aware mutations.</summary>
internal enum InputLayout
{
	Raw,

	/// <summary>A selector of <see cref="FuzzTarget.SelectorLength" /> bytes, then a body whose grammar the selector names (<see cref="FuzzTarget.BodyGrammars" />).</summary>
	SelectorAndBody,

	/// <summary>A selector byte followed by chunks with a 16-bit length whose high bit requests a timeout after the chunk (<see cref="Chunks" />).</summary>
	SelectorAndChunks,

	/// <summary>A scenario byte, message index and type byte precede the replacement body or, when the type byte's high bit is set, an edit script.</summary>
	Transcript,

	/// <summary>A scenario byte followed by operations encoded as kind, type, 16-bit length and content.</summary>
	Operations
}

internal sealed class InvariantException(string message) : Exception(message);

/// <summary>Measures current-thread allocations outside <see cref="Exclude" /> scopes.</summary>
internal sealed class AllocationMeter
{
	private long _start = GC.GetAllocatedBytesForCurrentThread();
	private long _excluded;

	public long Allocated => GC.GetAllocatedBytesForCurrentThread() - _start - _excluded;

	/// <summary>
	/// The bytes that a harness peer sealed and framed for the input's operations, which the allocation bound counts as input, as they cost an attacker on the wire their full length.
	/// </summary>
	public long Received { get; private set; }

	public void Restart()
	{
		_start = GC.GetAllocatedBytesForCurrentThread();
		_excluded = 0;
		Received = 0;
	}

	public void Receive(int bytes)
	{
		Received += bytes;
	}

	/// <summary>Excludes allocations within the scope, such as harness peer work.</summary>
	public Exclusion Exclude()
	{
		return new Exclusion(this);
	}

	public readonly ref struct Exclusion(AllocationMeter meter)
	{
		private readonly long _started = GC.GetAllocatedBytesForCurrentThread();

		public void Dispose()
		{
			meter._excluded += GC.GetAllocatedBytesForCurrentThread() - _started;
		}
	}
}

/// <summary>Reads an input in parts that never fail: a field past the end reads as zero, and a chunk as what is left.</summary>
internal ref struct FuzzInput(ReadOnlySpan<byte> data)
{
	public ReadOnlySpan<byte> Rest { readonly get; private set; } = data;

	public readonly bool IsEmpty => Rest.IsEmpty;

	public byte ReadByte()
	{
		if (Rest.IsEmpty)
		{
			return 0;
		}

		byte value = Rest[0];
		Rest = Rest.Slice(1);
		return value;
	}

	public ushort ReadUInt16()
	{
		return (ushort)(ReadByte() << 8 | ReadByte());
	}

	public ReadOnlySpan<byte> Read(int length)
	{
		ReadOnlySpan<byte> part = Rest.Slice(0, Math.Min(length, Rest.Length));
		Rest = Rest.Slice(part.Length);
		return part;
	}

	public ReadOnlySpan<byte> ReadChunk(out bool timeout)
	{
		ushort header = ReadUInt16();
		timeout = (header & Chunks.TimeoutFlag) is not 0;
		return Read(header & ~Chunks.TimeoutFlag);
	}
}

/// <summary>Each chunk carries a DTLS datagram or one turn of TLS stream data after a two-byte header.</summary>
internal static class Chunks
{
	public const int TimeoutFlag = 0x8000;

	public const int MaxLength = TimeoutFlag - 1;

	public static byte[] Encode(byte prefix, IEnumerable<byte[]> chunks)
	{
		List<byte> bytes = [prefix];
		foreach (byte[] chunk in chunks)
		{
			Append(bytes, chunk, timeout: false);
		}

		return [.. bytes];
	}

	public static void Append(List<byte> bytes, ReadOnlySpan<byte> chunk, bool timeout)
	{
		int length = Math.Min(chunk.Length, MaxLength);
		int header = length | (timeout ? TimeoutFlag : 0);
		bytes.Add((byte)(header >> 8));
		bytes.Add((byte)header);
		bytes.AddRange(chunk.Slice(0, length));
	}

	public static (byte[] Prefix, List<(byte[] Data, bool Timeout)> Chunks) Decode(ReadOnlySpan<byte> input, int prefixLength)
	{
		FuzzInput reader = new(input);
		byte[] prefix = reader.Read(prefixLength).ToArray();
		List<(byte[], bool)> chunks = [];
		while (!reader.IsEmpty)
		{
			ReadOnlySpan<byte> chunk = reader.ReadChunk(out bool timeout);
			chunks.Add((chunk.ToArray(), timeout));
		}

		return (prefix, chunks);
	}

	public static byte[] Encode(byte[] prefix, List<(byte[] Data, bool Timeout)> chunks)
	{
		List<byte> bytes = [.. prefix];
		foreach ((byte[] data, bool timeout) in chunks)
		{
			Append(bytes, data, timeout);
		}

		return [.. bytes];
	}
}

internal static class Hex
{
	public static string Of(ReadOnlySpan<byte> bytes, int max = 64)
	{
		return bytes.Length > max ? $"{Convert.ToHexString(bytes.Slice(0, max))}... ({bytes.Length} bytes)" : Convert.ToHexString(bytes);
	}
}
