using BenchmarkDotNet.Attributes;
using System.Buffers;

namespace Tls.Benchmarks;

/// <summary>
/// Measures elapsed time and allocations for separate 16 KiB writes followed by one flush, as a server that writes a whole response before it flushes, with both endpoints and the in-memory transport pump in one process.
/// A TlsPipe flush seals the blocks waiting for it, so its cost should grow linearly with their number.
/// </summary>
[MemoryDiagnoser]
public class OneFlushBenchmarks
{
	private const int BlockLength = 16 * 1024;

	private Credentials? _credentials;
	private Connection? _client;
	private Connection? _server;
	private Network? _network;
	private byte[] _block = [];

	[ParamsAllValues]
	public Variant Variant { get; set; }

	[Params(1024, 4096, 16384)]
	public int Blocks { get; set; }

	[GlobalSetup]
	public async Task SetUpAsync()
	{
		_credentials = new Credentials();
		(_client, _server, _network) = await Variants.ConnectPairAsync(Variant, _credentials);
		_block = new byte[BlockLength];
		Random.Shared.NextBytes(_block);
	}

	[Benchmark]
	public async Task ManyBlocksOneFlush()
	{
		Connection client = _client ?? throw new InvalidOperationException("Not set up.");
		Connection server = _server ?? throw new InvalidOperationException("Not set up.");
		Task receive = Variants.ReceiveAsync(server.Input, (long)Blocks * BlockLength);
		for (int block = 0; block < Blocks; block++)
		{
			client.Output.Write(_block);
		}

		await client.Output.FlushAsync();
		await receive;
	}

	[GlobalCleanup]
	public async Task CleanUpAsync()
	{
		if (_client is not null && _server is not null && _network is not null)
		{
			await Variants.DisposeAsync(_client, _server, _network);
		}

		_credentials?.Dispose();
	}
}
