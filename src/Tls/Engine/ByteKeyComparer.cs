namespace Tls.Engine;

/// <summary>Compares byte arrays by content and allows span lookups without copying.</summary>
/// <remarks>Peers choose the keys, so the hash covers every byte with a process-randomized seed.</remarks>
internal sealed class ByteKeyComparer : IEqualityComparer<byte[]>, IAlternateEqualityComparer<ReadOnlySpan<byte>, byte[]>
{
	public static readonly ByteKeyComparer Instance = new();

	private ByteKeyComparer()
	{
	}

	public bool Equals(byte[]? x, byte[]? y)
	{
		return x is null || y is null ? x == y : x.AsSpan().SequenceEqual(y);
	}

	public int GetHashCode(byte[] obj)
	{
		return GetHashCode((ReadOnlySpan<byte>)obj);
	}

	public bool Equals(ReadOnlySpan<byte> alternate, byte[] other)
	{
		return alternate.SequenceEqual(other);
	}

	public int GetHashCode(ReadOnlySpan<byte> alternate)
	{
		HashCode hash = new();
		hash.AddBytes(alternate);
		return hash.ToHashCode();
	}

	public byte[] Create(ReadOnlySpan<byte> alternate)
	{
		return alternate.ToArray();
	}
}
