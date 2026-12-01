using BenchmarkDotNet.Attributes;

namespace Tls.Benchmarks;

/// <summary>
/// Measures elapsed time and allocations for a 1 MiB transfer with one flush per message.
/// Both endpoints and the in-memory transport pumps share a process, and the pumps copy data in blocks of up to 4 KiB.
/// </summary>
[MemoryDiagnoser]
public class ThroughputBenchmarks
{
	private const int Total = 1024 * 1024;

	private Credentials? _credentials;
	private Connection? _client;
	private Connection? _server;
	private Network? _network;
	private byte[] _message = [];

	[ParamsAllValues]
	public Variant Variant { get; set; }

	[Params(64, 1024, 16 * 1024, 64 * 1024)]
	public int MessageLength { get; set; }

	[GlobalSetup]
	public async Task SetUpAsync()
	{
		_credentials = new Credentials();
		(_client, _server, _network) = await Variants.ConnectPairAsync(Variant, _credentials);
		_message = new byte[MessageLength];
		Random.Shared.NextBytes(_message);
	}

	[Benchmark]
	public async Task OneMegabyte()
	{
		Connection client = _client ?? throw new InvalidOperationException("Not set up.");
		Connection server = _server ?? throw new InvalidOperationException("Not set up.");
		int messages = Total / MessageLength;
		Task receive = Variants.ReceiveAsync(server.Input, (long)messages * MessageLength);
		for (int index = 0; index < messages; index++)
		{
			await Variants.SendAsync(client.Output, _message);
		}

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
