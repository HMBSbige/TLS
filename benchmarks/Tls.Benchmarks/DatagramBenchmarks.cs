using BenchmarkDotNet.Attributes;
using System.Threading.Tasks.Sources;

namespace Tls.Benchmarks;

/// <summary>
/// Measures elapsed time and allocations of DTLS round trips and one-way bursts between two in-memory transports.
/// Each burst fits in the 256-message receive queue before the receiver starts reading.
/// </summary>
/// <remarks>
/// Each iteration uses fresh, warmed connections, over which each sender sends about 2^18 records.
/// A DTLS 1.2 AES-GCM key protects at most 2^24.5 records and is never updated (RFC 9325, Section 4.4), so one connection over all iterations would reach its usage limit.
/// </remarks>
[MemoryDiagnoser]
[InvocationCount(256)]
public class DatagramBenchmarks
{
	private const int RoundTripCount = 1000;
	private const int BurstLength = 64;
	private const int Bursts = 16;

	private DtlsConfiguration? _clientConfiguration;
	private DtlsConfiguration? _serverConfiguration;
	private DtlsTransport? _client;
	private DtlsTransport? _server;
	private byte[] _message = [];
	private readonly byte[] _buffer = new byte[2048];

	[Params(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)]
	public DtlsProtocols Protocol { get; set; }

	[Params(64, 1024)]
	public int MessageLength { get; set; }

	[GlobalSetup]
	public void SetUp()
	{
		using Credentials credentials = new();
		(_clientConfiguration, _serverConfiguration) = credentials.CreateDtls(Protocol);
		_message = new byte[MessageLength];
		Random.Shared.NextBytes(_message);
	}

	/// <summary>Warms each connection pair with a round trip and a burst before measurement.</summary>
	[IterationSetup]
	public void Connect()
	{
		ConnectAsync().GetAwaiter().GetResult();
	}

	[Benchmark]
	public async Task RoundTrips()
	{
		DtlsTransport client = _client ?? throw new InvalidOperationException("Not set up.");
		DtlsTransport server = _server ?? throw new InvalidOperationException("Not set up.");
		for (int index = 0; index < RoundTripCount; index++)
		{
			await client.SendAsync(_message);
			_ = await server.ReceiveAsync(_buffer);
			await server.SendAsync(_message);
			_ = await client.ReceiveAsync(_buffer);
		}
	}

	[Benchmark]
	public async Task OneWayBursts()
	{
		DtlsTransport client = _client ?? throw new InvalidOperationException("Not set up.");
		DtlsTransport server = _server ?? throw new InvalidOperationException("Not set up.");
		for (int burst = 0; burst < Bursts; burst++)
		{
			for (int index = 0; index < BurstLength; index++)
			{
				await client.SendAsync(_message);
			}

			for (int index = 0; index < BurstLength; index++)
			{
				_ = await server.ReceiveAsync(_buffer);
			}
		}
	}

	[IterationCleanup]
	public void Disconnect()
	{
		DisconnectAsync().GetAwaiter().GetResult();
	}

	[GlobalCleanup]
	public void CleanUp()
	{
		_clientConfiguration?.Dispose();
		_serverConfiguration?.Dispose();
	}

	private async Task ConnectAsync()
	{
		(DatagramLink clientEnd, DatagramLink serverEnd) = DatagramLink.CreatePair();
		DtlsTransport client = _client = new DtlsTransport(clientEnd, _clientConfiguration ?? throw new InvalidOperationException("Not set up."));
		DtlsTransport server = _server = new DtlsTransport(serverEnd, _serverConfiguration ?? throw new InvalidOperationException("Not set up."));
		await Task.WhenAll(client.HandshakeAsync().AsTask(), server.HandshakeAsync().AsTask());
		await client.SendAsync(_message);
		_ = await server.ReceiveAsync(_buffer);
		await server.SendAsync(_message);
		_ = await client.ReceiveAsync(_buffer);
		for (int index = 0; index < BurstLength; index++)
		{
			await client.SendAsync(_message);
		}

		for (int index = 0; index < BurstLength; index++)
		{
			_ = await server.ReceiveAsync(_buffer);
		}
	}

	private async Task DisconnectAsync()
	{
		if (_client is { } client)
		{
			_client = null;
			await client.DisposeAsync();
		}

		if (_server is { } server)
		{
			_server = null;
			await server.DisposeAsync();
		}
	}

	/// <summary>
	/// Queues up to <see cref="Capacity" /> datagrams in preallocated buffers and schedules pending receive continuations asynchronously.
	/// </summary>
	private sealed class DatagramLink : IDatagramTransport, IValueTaskSource<int>
	{
		private const int Capacity = 256;
		private const int MaxDatagramSize = 2048;

		private readonly Lock _sync = new();
		private readonly byte[][] _buffers = [.. Enumerable.Range(0, Capacity).Select(static _ => new byte[MaxDatagramSize])];
		private readonly int[] _lengths = new int[Capacity];
		private int _first;
		private int _count;
		private DatagramLink? _peer;
		private ManualResetValueTaskSourceCore<int> _receive = new() { RunContinuationsAsynchronously = true };
		private bool _waiting;
		private Memory<byte> _waitingBuffer;
		private CancellationTokenRegistration _registration;

		public static (DatagramLink First, DatagramLink Second) CreatePair()
		{
			DatagramLink first = new();
			DatagramLink second = new();
			first._peer = second;
			second._peer = first;
			return (first, second);
		}

		public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
		{
			(_peer ?? throw new InvalidOperationException("The end has no peer.")).Deliver(datagram.Span);
			return ValueTask.CompletedTask;
		}

		public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
		{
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

				_receive.Reset();
				_waiting = true;
				_waitingBuffer = buffer;
				_registration = cancellationToken.UnsafeRegister(static state => ((DatagramLink)state!).Cancel(), this);
				return new ValueTask<int>(this, _receive.Version);
			}
		}

		int IValueTaskSource<int>.GetResult(short token)
		{
			_ = _registration.Unregister();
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

		private void Deliver(ReadOnlySpan<byte> datagram)
		{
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

		private void Cancel()
		{
			lock (_sync)
			{
				if (!_waiting)
				{
					return;
				}

				_waiting = false;
				_waitingBuffer = default;
			}

			_receive.SetException(new OperationCanceledException());
		}
	}
}
