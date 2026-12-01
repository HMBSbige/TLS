using System.Buffers;
using System.Security.Cryptography;

namespace Tls.Connections;

/// <summary>A received application message in a buffer of the pool, whose first <paramref name="Dirty" /> bytes are cleared when it goes back.</summary>
internal readonly record struct Message(byte[] Buffer, int Length, int Dirty);

/// <summary>
/// Buffers received messages in arrival order for <see cref="DatagramConnection" />.
/// Past <see cref="Capacity" /> a message is dropped, as the network may drop a datagram.
/// Access is serialized by connection steps.
/// </summary>
internal sealed class MessageQueue
{
	public const int Capacity = 256;

	private readonly Queue<Message> _messages = new();

	/// <summary>Settable so tests can count the buffers that come back.</summary>
	public ArrayPool<byte> Pool { get; set; } = ArrayPool<byte>.Shared;

	public int Count => _messages.Count;

	public byte[] Rent(int length)
	{
		return Pool.Rent(length);
	}

	/// <summary>Takes ownership of the message buffer and returns it to the pool if the queue is full.</summary>
	public bool TryAdd(Message message)
	{
		if (_messages.Count >= Capacity)
		{
			Return(message.Buffer, message.Dirty);
			return false;
		}

		_messages.Enqueue(message);
		return true;
	}

	public bool TryPeek(out Message message)
	{
		return _messages.TryPeek(out message);
	}

	public void Dequeue()
	{
		_ = _messages.Dequeue();
	}

	/// <summary>
	/// Clears the first <paramref name="dirty" /> bytes, all that the engine was lent to decrypt into, before the buffer goes back to a pool that lends it to any code in the process.
	/// </summary>
	public void Return(byte[] buffer, int dirty)
	{
		CryptographicOperations.ZeroMemory(buffer.AsSpan(0, dirty));
		Pool.Return(buffer);
	}

	public void Clear()
	{
		while (_messages.TryDequeue(out Message message))
		{
			Return(message.Buffer, message.Dirty);
		}
	}
}
