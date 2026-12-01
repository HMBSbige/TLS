using System.Buffers;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipelines;

namespace Tls.Benchmarks;

/// <summary>
/// Measures idle and active connection memory, process CPU time per byte, and round-trip latency percentiles.
/// Client and server run in one process over a <see cref="Network" /> in memory whose pump delivers in 4 KiB blocks.
/// Repeated comparisons rotate variant order and report the median and range.
/// </summary>
public static class Harness
{
	private static readonly Variant[] AllVariants = Enum.GetValues<Variant>();

	/// <summary>How long a round of the fastest variant sends for.</summary>
	private const double ThroughputSeconds = 1;

	private static readonly TimeSpan ActiveSampling = TimeSpan.FromMilliseconds(100);

	/// <summary>How long the transfers of busy connections may take to end after their run before the run fails as hung.</summary>
	private static readonly TimeSpan Grace = TimeSpan.FromSeconds(10);

	private static readonly string[] MemoryTargets = ["transport", "engines", .. AllVariants.Select(static variant => variant.ToString())];

	private static readonly double[] LatencyFractions = [0.5, 0.9, 0.99, 0.999];

	/// <summary>
	/// Measures managed and private bytes per idle pair in rotating rounds, with each target in a separate process.
	/// Each end has a read pending, as a server keeps one for the next request.
	/// </summary>
	public static async Task MemoryAsync(int count, int rounds)
	{
		Dictionary<string, List<Dictionary<string, string>>> results = await Stats.RoundsAsync(MemoryTargets, rounds, target => Child.RunAsync("memory-one", count.ToString(CultureInfo.InvariantCulture), target));
		double transportManaged = Stats.Median(results["transport"].Select(static result => Child.Number(result, "managed")));
		double transportPrivate = Stats.Median(results["transport"].Select(static result => Child.Number(result, "private")));
		double transportNative = Stats.Median(results["transport"].Select(static result => Child.Number(result, "native")));
		Console.WriteLine($"## Idle memory of a connection pair after the handshake, a read pending on each end ({count} pairs, a process per target; median [min..max] of {rounds} rounds)");
		Console.WriteLine("| Target | managed bytes per pair | managed less the transport, per connection | private bytes per pair | private less the transport, per connection | native (private less GC committed) less the transport, per connection | blocks held, all pairs | cipher suite |");
		Console.WriteLine("|---|---|---|---|---|---|---|---|");
		foreach (string target in MemoryTargets)
		{
			List<Dictionary<string, string>> list = results[target];
			double[] managed = [.. list.Select(static result => Child.Number(result, "managed"))];
			double[] privateBytes = [.. list.Select(static result => Child.Number(result, "private"))];
			double[] managedLess = [.. managed.Select(value => (value - (target is "engines" ? 0 : transportManaged)) / 2)];
			double[] privateLess = [.. privateBytes.Select(value => (value - (target is "engines" ? 0 : transportPrivate)) / 2)];
			double[] nativeLess = [.. list.Select(result => (Child.Number(result, "native") - (target is "engines" ? 0 : transportNative)) / 2)];
			string blocks = string.Join(", ", list.Select(static result => result["blocks"]));
			Console.WriteLine($"| {target} | {Stats.Format(managed, "F0")} | {Stats.Format(managedLess, "F0")} | {Stats.Format(privateBytes, "F0")} | {Stats.Format(privateLess, "F0")} | {Stats.Format(nativeLess, "F0")} | {blocks} | {list[0]["suite"]} |");
		}

		Console.WriteLine("(engines: per connection is half a pair of engines, with no transport to take away)");
	}

	/// <summary>Measures one target of <see cref="MemoryAsync" /> in this process and prints a RESULT line of per-pair memory deltas, the plaintext blocks held by all connections, and the negotiated suite.</summary>
	public static async Task MemoryOneAsync(int count, string target, Credentials credentials)
	{
		List<Connection> connections = [];
		string suite = "-";
		Func<Task<object>> create = target switch
		{
			"transport" => static async () =>
			{
				Network network = new();
				Task<ReadResult> server = network.Server.Input.ReadAsync().AsTask();
				Task<ReadResult> client = network.Client.Input.ReadAsync().AsTask();
				await Task.Yield();
				return (network, server, client);
			}
			,
			"engines" => () =>
			{
				(TlsEngine client, TlsEngine server) = EnginePair.Connect(credentials);
				suite = client.NegotiatedCipherSuite.ToString();
				return Task.FromResult<object>((client, server));
			}
			,
			_ => async () =>
			{
				(Connection client, Connection server, Network network) = await Variants.ConnectPairAsync(Enum.Parse<Variant>(target), credentials);
				Task<ReadResult> serverRead = server.Input.ReadAsync().AsTask();
				Task<ReadResult> clientRead = client.Input.ReadAsync().AsTask();
				await Task.Delay(1);
				connections.Add(client);
				connections.Add(server);
				suite = client.CipherSuite;
				return (client, server, network, serverRead, clientRead);
			}
		};

		List<object> keep = new(count + 20);
		for (int index = 0; index < 20; index++)
		{
			keep.Add(await create());
		}

		connections.Clear();
		Collect();
		long before = GC.GetTotalMemory(forceFullCollection: true);
		long privateBefore = PrivateBytes();
		long nativeBefore = NativeBytes();
		for (int index = 0; index < count; index++)
		{
			keep.Add(await create());
		}

		await Task.Delay(500);
		Collect();
		long after = GC.GetTotalMemory(forceFullCollection: true);
		long privateAfter = PrivateBytes();
		long nativeAfter = NativeBytes();
		int blocks = connections.Sum(static connection => Math.Max(0, connection.BlocksHeld));
		string blocksText = connections.Any(static connection => connection.BlocksHeld >= 0) ? blocks.ToString(CultureInfo.InvariantCulture) : "n/a";
		GC.KeepAlive(keep);
		Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"RESULT managed={(after - before) / (double)count:F1} private={(privateAfter - privateBefore) / (double)count:F1} native={(nativeAfter - nativeBefore) / (double)count:F1} blocks={blocksText} suite={suite}"));
	}

	/// <summary>
	/// Measures the memory of busy connections, each client flushing one message at a time while its server reads continuously or pauses one millisecond per read.
	/// Reports peak sampled live memory above the idle baseline and, for TlsPipe, the peak plaintext buffer rentals of one end.
	/// </summary>
	/// <remarks>
	/// Full blocking collections sample live memory every <see cref="ActiveSampling" />, so garbage not yet collected does not count.
	/// Collection pauses lower the reported MB/s, which only shows how busy the connections were; the throughput mode measures speed.
	/// </remarks>
	public static async Task ActiveAsync(int pairs, TimeSpan duration, int messageLength, Credentials credentials)
	{
		// Warm up each variant before sampling memory.
		foreach (Variant variant in AllVariants)
		{
			await MeasureActiveAsync(variant, 4, TimeSpan.FromMilliseconds(500), messageLength, slowReader: true, credentials);
		}

		Console.WriteLine($"## Memory of busy connections: {pairs} pairs, each sending {messageLength} B messages one way for {duration.TotalSeconds:F0} s (median [min..max] of 3 rounds)");
		Console.WriteLine($"| Variant | reader | MB/s, all pairs, paused by the collections (for reference) | most managed bytes live, over idle, per pair (a full collection every {ActiveSampling.TotalMilliseconds:F0} ms) | TlsPipe: the most one server rented at once (bytes / bytes asked for / arrays / largest array) | TlsPipe: the most one client rented at once |");
		Console.WriteLine("|---|---|---|---|---|---|");
		foreach (bool slowReader in new[] { false, true })
		{
			Dictionary<Variant, List<ActiveResult>> results = await Stats.RoundsAsync(AllVariants, 3, variant => MeasureActiveAsync(variant, pairs, duration, messageLength, slowReader, credentials));
			foreach (Variant variant in AllVariants)
			{
				List<ActiveResult> list = results[variant];
				string server = variant is Variant.TlsPipe ? Rented.Format(list.Select(static result => result.Server)) : "-";
				string client = variant is Variant.TlsPipe ? Rented.Format(list.Select(static result => result.Client)) : "-";
				Console.WriteLine($"| {variant} | {(slowReader ? "Task.Delay(1) after each read" : "as fast as it can")} | {Stats.Format(list, static result => result.MegabytesPerSecond, "F0")} | {Stats.Format(list, static result => result.LivePeakPerPair, "F0")} | {server} | {client} |");
			}
		}
	}

	/// <summary>Reports one-way MB/s, process CPU nanoseconds per byte including both endpoints and pumps, and transport sends per flush.</summary>
	public static async Task ThroughputAsync(int[] sizes, int rounds, Credentials credentials)
	{
		(int Size, int PerFlush)[] cases = [.. sizes.Select(static size => (size, 1)), (128, 32)];
		// Every variant runs every case first, so that none pays the JIT of shared code such as the AEAD.
		// The fastest sizes a round to ThroughputSeconds, as Windows counts process CPU time in 15.6 ms ticks.
		Dictionary<(int Size, int PerFlush), double> fastest = [];
		foreach (Variant variant in AllVariants)
		{
			foreach ((int size, int perFlush) in cases)
			{
				Result warm = await MeasureThroughputAsync(variant, size, perFlush, 8L * 1024 * 1024, credentials);
				fastest[(size, perFlush)] = Math.Max(fastest.GetValueOrDefault((size, perFlush)), warm.MegabytesPerSecond);
			}
		}

		Console.WriteLine($"## One-way throughput, a flush per message, over 4 KiB blocks (median [min..max] of {rounds} rounds)");
		Console.WriteLine($"Cipher suites: {await SuitesAsync(credentials)}");
		Dictionary<Variant, List<string>> speeds = AllVariants.ToDictionary(static variant => variant, static _ => new List<string>());
		Dictionary<Variant, List<string>> cpus = AllVariants.ToDictionary(static variant => variant, static _ => new List<string>());
		Dictionary<Variant, List<string>> sends = AllVariants.ToDictionary(static variant => variant, static _ => new List<string>());
		foreach ((int size, int perFlush) in cases)
		{
			long flush = (long)size * perFlush;
			long total = Math.Max(16L * 1024 * 1024, (long)(fastest[(size, perFlush)] * 1e6 * ThroughputSeconds)) / flush * flush;
			Dictionary<Variant, List<Result>> results = await Stats.RoundsAsync(AllVariants, rounds, variant => MeasureThroughputAsync(variant, size, perFlush, total, credentials));
			foreach (Variant variant in AllVariants)
			{
				List<Result> list = results[variant];
				speeds[variant].Add(Stats.Format(list, static result => result.MegabytesPerSecond, "F0"));
				cpus[variant].Add(Stats.Format(list, static result => result.CpuNanosecondsPerByte, "F2"));
				sends[variant].Add(Stats.Median(list.Select(static result => result.SendsPerMessage)).ToString("F2", CultureInfo.InvariantCulture));
			}
		}

		string header = $"| Variant | {string.Join(" | ", cases.Select(static item => item.PerFlush is 1 ? Name(item.Size) : $"{item.PerFlush} x {Name(item.Size)} per flush"))} |";
		string rule = $"|---|{string.Concat(cases.Select(static _ => "---|"))}";
		foreach ((string title, Dictionary<Variant, List<string>> cells) in new[] { ("MB/s", speeds), ("CPU ns per byte of the process", cpus), ("transport sends per flush", sends) })
		{
			Console.WriteLine($"### {title}");
			Console.WriteLine(header);
			Console.WriteLine(rule);
			foreach (Variant variant in AllVariants)
			{
				Console.WriteLine($"| {variant} | {string.Join(" | ", cells[variant])} |");
			}
		}
	}

	/// <summary>Measures 64-byte echo latency in microseconds.</summary>
	public static async Task LatencyAsync(int iterations, int rounds, Credentials credentials)
	{
		foreach (Variant variant in AllVariants)
		{
			await MeasureLatencyAsync(variant, iterations / 4, credentials);
		}

		Console.WriteLine($"## Round trip of a 64-byte request and response over 4 KiB blocks, {iterations} times (microseconds; median [min..max] of {rounds} rounds, each percentile on its own)");
		Console.WriteLine($"Cipher suites: {await SuitesAsync(credentials)}");
		Console.WriteLine("| Variant | p50 | p90 | p99 | p99.9 | mean |");
		Console.WriteLine("|---|---|---|---|---|---|");
		Dictionary<Variant, List<double[]>> results = await Stats.RoundsAsync(AllVariants, rounds, variant => MeasureLatencyAsync(variant, iterations, credentials));
		foreach (Variant variant in AllVariants)
		{
			List<double[]> list = results[variant];
			Console.WriteLine($"| {variant} | {string.Join(" | ", LatencyFractions.Select(fraction => Stats.Format(list, samples => Stats.Percentile(samples, fraction), "F1")))} | {Stats.Format(list, static samples => samples.Average(), "F1")} |");
		}
	}

	private static async Task<string> SuitesAsync(Credentials credentials)
	{
		List<string> suites = [];
		foreach (Variant variant in AllVariants)
		{
			(Connection client, Connection server, Network network) = await Variants.ConnectPairAsync(variant, credentials);
			suites.Add($"{variant} {client.CipherSuite}");
			await Variants.DisposeAsync(client, server, network);
		}

		return string.Join(", ", suites);
	}

	private static async Task<ActiveResult> MeasureActiveAsync(Variant variant, int pairs, TimeSpan duration, int messageLength, bool slowReader, Credentials credentials)
	{
		List<CountingArrayPool> pools = [];
		Variants.BlockPool = () =>
		{
			CountingArrayPool pool = new();
			pools.Add(pool);
			return pool;
		};
		List<(Connection Client, Connection Server, Network Network)> connected = [];
		try
		{
			for (int index = 0; index < pairs; index++)
			{
				// Creating pairs sequentially keeps server and client pools at even and odd indices, respectively.
				connected.Add(await Variants.ConnectPairAsync(variant, credentials));
			}

			await Task.Delay(200);
			Collect();
			long idle = GC.GetTotalMemory(forceFullCollection: true);
			using CancellationTokenSource stop = new(duration);
			Stopwatch watch = Stopwatch.StartNew();
			Task<long>[] transfers = [.. connected.Select(pair => Task.Run(() => TransferUntilAsync(pair.Client, pair.Server, messageLength, slowReader, stop.Token)))];
			long peak = idle;
			while (!stop.IsCancellationRequested)
			{
				await Task.Delay(ActiveSampling);
				peak = Math.Max(peak, GC.GetTotalMemory(forceFullCollection: true));
			}

			long bytes;
			try
			{
				bytes = (await Task.WhenAll(transfers).WaitAsync(Grace)).Sum();
			}
			catch (TimeoutException exception)
			{
				throw new TimeoutException($"The transfers had not ended {Grace.TotalSeconds:F0} s after the {duration.TotalSeconds:F0} s of the run: the round fails.", exception);
			}

			double seconds = watch.Elapsed.TotalSeconds;
			return new ActiveResult(bytes / seconds / 1e6, (peak - idle) / (double)pairs, Rented.Most([.. pools.Where(static (_, index) => index % 2 is 0)]), Rented.Most([.. pools.Where(static (_, index) => index % 2 is 1)]));
		}
		finally
		{
			Variants.BlockPool = null;
			foreach ((Connection client, Connection server, Network network) in connected)
			{
				await Variants.DisposeAsync(client, server, network);
			}
		}
	}

	/// <summary>Sends messages one way until <paramref name="cancellationToken" /> is canceled and returns the bytes once the server has read them all.</summary>
	private static async Task<long> TransferUntilAsync(Connection client, Connection server, int messageLength, bool slowReader, CancellationToken cancellationToken)
	{
		byte[] message = new byte[messageLength];
		Random.Shared.NextBytes(message);
		TaskCompletionSource<long> sent = new(TaskCreationOptions.RunContinuationsAsynchronously);
		Task<long> receive = Task.Run(async () =>
		{
			long received = 0;
			while (!sent.Task.IsCompleted || received < await sent.Task)
			{
				ReadResult result = await server.Input.ReadAsync();
				received += result.Buffer.Length;
				server.Input.AdvanceTo(result.Buffer.End);
				if (result.IsCompleted)
				{
					break;
				}

				if (slowReader)
				{
					await Task.Delay(1);
				}
			}

			return received;
		});
		long bytes = 0;
		while (!cancellationToken.IsCancellationRequested)
		{
			await Variants.SendAsync(client.Output, message);
			bytes += messageLength;
		}

		sent.SetResult(bytes);
		// The server may have read the last message already and be waiting for more.
		server.Input.CancelPendingRead();
		return await receive;
	}

	private static async Task<Result> MeasureThroughputAsync(Variant variant, int size, int perFlush, long total, Credentials credentials)
	{
		(Connection client, Connection server, Network network) = await Variants.ConnectPairAsync(variant, credentials);
		try
		{
			await TransferAsync(client, server, size, perFlush, Math.Max(size * perFlush, 1L * 1024 * 1024));
			long sends = client.TransportSends;
			TimeSpan cpu = Environment.CpuUsage.TotalTime;
			Stopwatch watch = Stopwatch.StartNew();
			long messages = await TransferAsync(client, server, size, perFlush, total);
			double seconds = watch.Elapsed.TotalSeconds;
			double nanoseconds = (Environment.CpuUsage.TotalTime - cpu).TotalNanoseconds;
			return new Result(total / seconds / 1e6, nanoseconds / total, (client.TransportSends - sends) / (double)messages);
		}
		finally
		{
			await Variants.DisposeAsync(client, server, network);
		}
	}

	private static async Task<long> TransferAsync(Connection client, Connection server, int size, int perFlush, long total)
	{
		byte[] message = new byte[size];
		Random.Shared.NextBytes(message);
		long flushes = total / ((long)size * perFlush);
		Task receive = Variants.ReceiveAsync(server.Input, flushes * size * perFlush);
		for (long flush = 0; flush < flushes; flush++)
		{
			for (int index = 0; index < perFlush; index++)
			{
				client.Output.Write(message);
			}

			await client.Output.FlushAsync();
		}

		await receive;
		return flushes;
	}

	private static async Task<double[]> MeasureLatencyAsync(Variant variant, int iterations, Credentials credentials)
	{
		(Connection client, Connection server, Network network) = await Variants.ConnectPairAsync(variant, credentials);
		try
		{
			byte[] message = new byte[64];
			Task echo = Task.Run(async () =>
			{
				for (int index = 0; index < iterations; index++)
				{
					await Variants.ReceiveAsync(server.Input, message.Length);
					await Variants.SendAsync(server.Output, message);
				}
			});
			double[] samples = new double[iterations];
			for (int index = 0; index < iterations; index++)
			{
				long start = Stopwatch.GetTimestamp();
				await Variants.SendAsync(client.Output, message);
				await Variants.ReceiveAsync(client.Input, message.Length);
				samples[index] = Stopwatch.GetElapsedTime(start).TotalMicroseconds;
			}

			await echo;
			Array.Sort(samples);
			return samples;
		}
		finally
		{
			await Variants.DisposeAsync(client, server, network);
		}
	}

	private static string Name(int size)
	{
		return size >= 1024 * 1024 ? $"{size / (1024 * 1024)} MiB" : size >= 1024 ? $"{size / 1024} KiB" : $"{size} B";
	}

	internal static long PrivateBytes()
	{
		using Process process = Process.GetCurrentProcess();
		return process.PrivateMemorySize64;
	}

	/// <summary>Estimates non-GC memory by subtracting GC-committed bytes from process private bytes.</summary>
	internal static long NativeBytes()
	{
		return PrivateBytes() - GC.GetGCMemoryInfo(GCKind.Any).TotalCommittedBytes;
	}

	internal static void Collect()
	{
		for (int index = 0; index < 3; index++)
		{
			GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
			GC.WaitForPendingFinalizers();
		}
	}

	private readonly record struct Result(double MegabytesPerSecond, double CpuNanosecondsPerByte, double SendsPerMessage);

	/// <summary>What a round of active pairs gave; <paramref name="LivePeakPerPair" /> is the peak sampled live memory above the idle baseline, in bytes per pair.</summary>
	private readonly record struct ActiveResult(double MegabytesPerSecond, double LivePeakPerPair, Rented Server, Rented Client);

	/// <summary>Peak pool rentals for one endpoint.</summary>
	private readonly record struct Rented(long Bytes, long RequestedBytes, int Arrays, int LargestArray)
	{
		/// <summary>Returns the maximum of each count across <paramref name="pools" />, or zeros when it is empty.</summary>
		public static Rented Most(CountingArrayPool[] pools)
		{
			return new Rented(pools.Select(static pool => pool.PeakBytes).DefaultIfEmpty().Max(), pools.Select(static pool => pool.PeakRequestedBytes).DefaultIfEmpty().Max(), pools.Select(static pool => pool.PeakArrays).DefaultIfEmpty().Max(), pools.Select(static pool => pool.LargestArray).DefaultIfEmpty().Max());
		}

		public static string Format(IEnumerable<Rented> rounds)
		{
			Rented[] all = [.. rounds];
			return $"{Stats.Format(all, static rented => rented.Bytes, "F0")} / {Stats.Format(all, static rented => rented.RequestedBytes, "F0")} / {all.Max(static rented => rented.Arrays)} / {all.Max(static rented => rented.LargestArray)}";
		}
	}
}

/// <summary>Isolates engine memory by driving both peers without a transport.</summary>
internal static class EnginePair
{
	public static (TlsEngine Client, TlsEngine Server) Connect(Credentials credentials)
	{
		TlsEngine client = new(credentials.Client);
		TlsEngine server = new(credentials.Server);
		List<byte> toServer = [];
		List<byte> toClient = [];
		byte[] buffer = new byte[64 * 1024];
		bool clientDone = false;
		bool serverDone = false;
		for (int round = 0; round < 50 && !(clientDone && serverDone); round++)
		{
			clientDone = Step(client, toClient, toServer, buffer);
			serverDone = Step(server, toServer, toClient, buffer);
		}

		// The client reads the post-handshake tickets, as the clients of the other measurements do.
		byte[] tickets = [.. toClient];
		int offset = 0;
		while (offset < tickets.Length && client.Read(tickets.AsSpan(offset), buffer, out int consumed, out _) is not TlsEngineStatus.NeedMoreData && consumed is not 0)
		{
			offset += consumed;
		}

		return (client, server);
	}

	private static bool Step(TlsEngine engine, List<byte> input, List<byte> output, byte[] buffer)
	{
		byte[] source = [.. input];
		input.Clear();
		int offset = 0;
		while (true)
		{
			TlsEngineStatus status = engine.Handshake(source.AsSpan(offset), out int consumed);
			offset += consumed;
			while (engine.HasPendingOutput)
			{
				engine.DrainPendingOutput(buffer, out int written);
				output.AddRange(buffer.AsSpan(0, written));
			}

			if (status is TlsEngineStatus.NeedsCertificateValidation)
			{
				engine.AcceptWithDefaultValidation();
				continue;
			}

			input.AddRange(source.AsSpan(offset));
			return status is TlsEngineStatus.Complete;
		}
	}
}
