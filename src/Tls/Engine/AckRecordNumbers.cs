using System.Buffers.Binary;

namespace Tls.Engine;

/// <summary>The record numbers of an ACK (RFC 9147, Section 7), read in place without copying.</summary>
/// <param name="encoded">The record_numbers vector without its length prefix, validated by the caller as a multiple of <see cref="Size" /> bytes.</param>
internal readonly ref struct AckRecordNumbers(ReadOnlySpan<byte> encoded)
{
	/// <summary>An epoch and a sequence number, 8 bytes each.</summary>
	public const int Size = 16;

	private readonly ReadOnlySpan<byte> _encoded = encoded;

	public Enumerator GetEnumerator()
	{
		return new Enumerator(_encoded);
	}

	public ref struct Enumerator(ReadOnlySpan<byte> encoded)
	{
		private ReadOnlySpan<byte> _rest = encoded;

		public (ulong Epoch, ulong Sequence) Current { get; private set; }

		public bool MoveNext()
		{
			if (_rest.Length < Size)
			{
				return false;
			}

			Current = (BinaryPrimitives.ReadUInt64BigEndian(_rest), BinaryPrimitives.ReadUInt64BigEndian(_rest.Slice(8)));
			_rest = _rest.Slice(Size);
			return true;
		}
	}
}
