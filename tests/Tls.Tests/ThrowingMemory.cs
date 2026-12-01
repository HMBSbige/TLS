using System.Buffers;

namespace Tls.Tests;

/// <summary>
/// Models application-owned memory that throws <paramref name="failure" /> when its span is accessed.
/// <paramref name="atRead" /> runs as the span is read, before it throws, such as to cancel the caller's token.
/// </summary>
internal sealed class ThrowingMemory(Exception failure, Action? atRead = null) : MemoryManager<byte>
{
	private int _reads;

	public int Reads => Volatile.Read(ref _reads);

	/// <summary>Memory of <paramref name="length" /> bytes over this manager, made without reading its span.</summary>
	public ReadOnlyMemory<byte> Of(int length)
	{
		return CreateMemory(length);
	}

	/// <inheritdoc cref="Of" />
	public Memory<byte> Writable(int length)
	{
		return CreateMemory(length);
	}

	public override Span<byte> GetSpan()
	{
		Interlocked.Increment(ref _reads);
		atRead?.Invoke();
		throw failure;
	}

	public override MemoryHandle Pin(int elementIndex = 0)
	{
		throw failure;
	}

	public override void Unpin()
	{
	}

	protected override void Dispose(bool disposing)
	{
	}
}
