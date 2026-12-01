using BenchmarkDotNet.Attributes;
using System.Net;

namespace Tls.Benchmarks;

/// <summary>
/// Measures elapsed time and allocations of a DtlsListener on the loopback: concurrent round trips over its connections, and short-lived connections that each complete a handshake and exchange one message in each direction.
/// </summary>
[MemoryDiagnoser]
public class ListenerBenchmarks
{
	private const int ConnectionCount = 8;
	private const int RoundTripCount = 250;

	private DtlsConfiguration? _clientConfiguration;
	private DtlsConfiguration? _serverConfiguration;
	private DtlsListener? _listener;
	private readonly DtlsTransport[] _clients = new DtlsTransport[ConnectionCount];
	private readonly DtlsTransport[] _servers = new DtlsTransport[ConnectionCount];
	private readonly byte[] _message = new byte[64];

	/// <summary>Preallocates receive buffers to exclude them from measured allocations.</summary>
	private readonly byte[][] _buffers = [.. Enumerable.Range(0, 2 * ConnectionCount).Select(static _ => new byte[2048])];

	[Params(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)]
	public DtlsProtocols Protocol { get; set; }

	[GlobalSetup]
	public async Task SetUpAsync()
	{
		using Credentials credentials = new();
		(_clientConfiguration, _serverConfiguration) = credentials.CreateDtls(Protocol);
		_listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), _serverConfiguration, new DtlsListenerOptions { AcceptBacklog = ConnectionCount });
		for (int index = 0; index < ConnectionCount; index++)
		{
			(_clients[index], _servers[index]) = await ConnectAsync(_listener, _clientConfiguration);
		}
	}

	/// <summary>Measures concurrent 64-byte round trips on established connections.</summary>
	[Benchmark]
	public Task SteadyMessages()
	{
		Task[] exchanges = new Task[ConnectionCount];
		for (int index = 0; index < ConnectionCount; index++)
		{
			exchanges[index] = ExchangeAsync(_clients[index], _servers[index], _buffers[index]);
		}

		return Task.WhenAll(exchanges);
	}

	/// <summary>Measures concurrent handshakes, one round trip per connection, and disposal of both endpoints.</summary>
	[Benchmark]
	public Task ShortConnections()
	{
		DtlsListener listener = _listener ?? throw new InvalidOperationException("Not set up.");
		DtlsConfiguration configuration = _clientConfiguration ?? throw new InvalidOperationException("Not set up.");
		Task[] ends = new Task[2 * ConnectionCount];
		for (int index = 0; index < ConnectionCount; index++)
		{
			ends[2 * index] = ShortClientAsync(listener, configuration, _buffers[2 * index]);
			ends[(2 * index) + 1] = ShortServerAsync(listener, _buffers[(2 * index) + 1]);
		}

		return Task.WhenAll(ends);
	}

	[GlobalCleanup]
	public async Task CleanUpAsync()
	{
		foreach (DtlsTransport? transport in _clients.Concat(_servers))
		{
			if (transport is not null)
			{
				await transport.DisposeAsync();
			}
		}

		if (_listener is not null)
		{
			await _listener.DisposeAsync();
		}

		_clientConfiguration?.Dispose();
		_serverConfiguration?.Dispose();
	}

	private async Task ShortClientAsync(DtlsListener listener, DtlsConfiguration configuration, byte[] buffer)
	{
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, configuration);
		await client.SendAsync(_message);
		_ = await client.ReceiveAsync(buffer);
	}

	/// <summary>Answers whichever client the next accepted connection belongs to.</summary>
	private async Task ShortServerAsync(DtlsListener listener, byte[] buffer)
	{
		await using DtlsTransport server = await listener.AcceptAsync();
		_ = await server.ReceiveAsync(buffer);
		await server.SendAsync(_message);
	}

	/// <summary>Connects a client and accepts the next connection, which is the client's as setup connects one client at a time.</summary>
	private static async Task<(DtlsTransport Client, DtlsTransport Server)> ConnectAsync(DtlsListener listener, DtlsConfiguration configuration)
	{
		Task<DtlsTransport> client = DtlsTransport.ConnectAsync(listener.LocalEndPoint, configuration).AsTask();
		DtlsTransport server = await listener.AcceptAsync();
		return (await client, server);
	}

	private async Task ExchangeAsync(DtlsTransport client, DtlsTransport server, byte[] buffer)
	{
		for (int index = 0; index < RoundTripCount; index++)
		{
			await client.SendAsync(_message);
			_ = await server.ReceiveAsync(buffer);
			await server.SendAsync(_message);
			_ = await client.ReceiveAsync(buffer);
		}
	}
}
