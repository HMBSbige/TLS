using System.Threading.Tasks.Sources;

namespace Tls.Tests;

/// <summary>
/// One end of an in-memory datagram link that allocates nothing per datagram, so a test can count what a transport over it allocates.
/// Received datagrams wait in preallocated buffers, and a pending receive completes through one reused value-task source.
/// The link drops incoming datagrams, as a network may, when all <see cref="Capacity" /> buffers are occupied.
/// </summary>
/// <remarks>Supports one pending receive and concurrent sends.</remarks>
internal sealed class MemoryDatagramEnd : IDatagramTransport, IValueTaskSource<int>
{
	public const int Capacity = 64;

	/// <summary>The largest datagram the link carries, above a transport's default MTU.</summary>
	public const int MaxDatagramSize = 4096;

	private readonly Lock _sync = new();
	private readonly byte[][] _buffers = CreateBuffers();
	private readonly int[] _lengths = new int[Capacity];
	private int _first;
	private int _count;
	private MemoryDatagramEnd? _peer;

	private ManualResetValueTaskSourceCore<int> _receive = new() { RunContinuationsAsynchronously = true };

	private bool _waiting;
	private Memory<byte> _waitingBuffer;
	private CancellationToken _waitingToken;
	private CancellationTokenRegistration _registration;

	public static (MemoryDatagramEnd First, MemoryDatagramEnd Second) CreatePair()
	{
		MemoryDatagramEnd first = new();
		MemoryDatagramEnd second = new();
		first._peer = second;
		second._peer = first;
		return (first, second);
	}

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		if (cancellationToken.IsCancellationRequested)
		{
			return ValueTask.FromCanceled(cancellationToken);
		}

		(_peer ?? throw new InvalidOperationException("The end has no peer.")).Deliver(datagram.Span);
		return ValueTask.CompletedTask;
	}

	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		if (cancellationToken.IsCancellationRequested)
		{
			return ValueTask.FromCanceled<int>(cancellationToken);
		}

		lock (_sync)
		{
			if (_count is not 0)
			{
				int length = _lengths[_first];
				_buffers[_first].AsSpan(0, length).CopyTo(buffer.Span);
				_first = (_first + 1) % Capacity;
				--_count;
				return new ValueTask<int>(length);
			}

			if (_waiting)
			{
				throw new InvalidOperationException("A receive is in progress.");
			}

			_receive.Reset();
			_waiting = true;
			_waitingBuffer = buffer;
			_waitingToken = cancellationToken;
			// Under the lock, which is reentrant, so that a token canceled meanwhile, whose callback runs here, finds the receive waiting.
			_registration = cancellationToken.UnsafeRegister(static (state, token) => ((MemoryDatagramEnd)state!).Cancel(token), this);
			return new ValueTask<int>(this, _receive.Version);
		}
	}

	int IValueTaskSource<int>.GetResult(short token)
	{
		CancellationTokenRegistration registration;
		lock (_sync)
		{
			registration = _registration;
			_registration = default;
		}

		// Without waiting for a running callback, which finds the receive over.
		_ = registration.Unregister();
		return _receive.GetResult(token);
	}

	ValueTaskSourceStatus IValueTaskSource<int>.GetStatus(short token)
	{
		return _receive.GetStatus(token);
	}

	void IValueTaskSource<int>.OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
	{
		_receive.OnCompleted(continuation, state, token, flags);
	}

	private static byte[][] CreateBuffers()
	{
		byte[][] buffers = new byte[Capacity][];
		for (int i = 0; i < Capacity; i++)
		{
			buffers[i] = new byte[MaxDatagramSize];
		}

		return buffers;
	}

	private void Deliver(ReadOnlySpan<byte> datagram)
	{
		if (datagram.Length > MaxDatagramSize)
		{
			throw new ArgumentException($"The datagram of {datagram.Length} bytes is longer than the link takes.", nameof(datagram));
		}

		lock (_sync)
		{
			if (!_waiting)
			{
				if (_count < Capacity)
				{
					int slot = (_first + _count) % Capacity;
					datagram.CopyTo(_buffers[slot]);
					_lengths[slot] = datagram.Length;
					++_count;
				}

				return;
			}

			_waiting = false;
			datagram.CopyTo(_waitingBuffer.Span);
			_waitingBuffer = default;
		}

		_receive.SetResult(datagram.Length);
	}

	private void Cancel(CancellationToken token)
	{
		lock (_sync)
		{
			if (!_waiting || _waitingToken != token)
			{
				return;
			}

			_waiting = false;
			_waitingBuffer = default;
		}

		_receive.SetException(new OperationCanceledException(token));
	}
}
