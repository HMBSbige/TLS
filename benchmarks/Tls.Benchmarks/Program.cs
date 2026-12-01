using BenchmarkDotNet.Running;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using Tls.Benchmarks;

// dotnet run -c Release --project benchmarks/Tls.Benchmarks -- <mode>
//   bdn [BenchmarkDotNet arguments]   time and allocations for TLS throughput, batched flushes, DTLS messages and listener connections
//   memory [pairs] [rounds]           managed and private bytes per idle pair, with each target in a separate process
//   active [pairs] [seconds] [length] peak sampled live memory during one-way transfers
//   throughput [sizes] [rounds]       MB/s and CPU per byte, a flush per message, sizes as 64,1024,...
//   latency [round trips] [rounds]    percentiles of 64-byte round trips
//   kestrel [connections] [seconds] [message length] [round trips per second, 0 for no limit] [rounds] [variants, as TlsPipe,TlsStreamAdapters]
//                                     loopback echo latency and throughput with a dedicated Kestrel server process
//   selfcheck                         checks histogram percentiles against sorted samples, as the kestrel mode does first
//   all                               memory, active, throughput, latency and kestrel with their defaults
//   profile <file.nettrace> [top]     hot stacks of a trace that TLS_BENCHMARK_TRACE had the kestrel mode take (Profiler)
//   drs <host> <port> <pfx> <label> <csv> [repetitions] [lengths] [idle seconds] [servers] [batch]
//                                     dynamic record sizing on and off over the emulated Linux path, against drs-server, through drs-netns.sh
//   drs-server <address> <port> <pfx> TlsPipe on the given port and TlsStream on the next, for drs
//   drs-report <csv> [label]          the drs report again, from saved samples
if (args is ["bdn", ..])
{
	// Run pumps the whole run on this thread under BenchmarkDotNet's single-thread synchronization context; awaiting RunAsync here would move it to thread pool threads.
#pragma warning disable CA1849
	BenchmarkSwitcher.FromAssembly(typeof(ThroughputBenchmarks).Assembly).Run(args[1..]);
#pragma warning restore CA1849
	return 0;
}

// TLS_BENCHMARK_AFFINITY, a hexadecimal mask, pins this process and the children it starts, which inherit it, to those logical processors.
// On a processor of several dies, a loopback send across dies costs the kernel more than one within a die, so where threads land can blur the differences between the variants in a Kestrel round.
if ((OperatingSystem.IsWindows() || OperatingSystem.IsLinux()) && Environment.GetEnvironmentVariable("TLS_BENCHMARK_AFFINITY") is { Length: > 0 } affinity)
{
	using Process process = Process.GetCurrentProcess();
	process.ProcessorAffinity = (nint)long.Parse(affinity, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
}

string mode = args.Length > 0 ? args[0] : "all";
if (mode is "profile")
{
	Profiler.Report(args[1], args.Length > 2 ? int.Parse(args[2], CultureInfo.InvariantCulture) : 40);
	return 0;
}

if (mode is "selfcheck")
{
	LatencyHistogram.SelfCheck();
	Console.WriteLine("LatencyHistogram: the percentiles are within their bound, histograms add up, and the end of a run counts as its start does.");
	return 0;
}

if (mode is "kestrel-server")
{
	using Credentials saved = new(args[2]);
	await KestrelLoopback.ServeAsync(Enum.Parse<Variant>(args[1]), saved);
	return 0;
}

if (mode is "drs-server")
{
	await DynamicRecordSizing.ServeAsync(IPAddress.Parse(args[1]), int.Parse(args[2], CultureInfo.InvariantCulture), args[3]);
	return 0;
}

if (mode is "drs")
{
	int[] lengths = args.Length > 7 ? Integers(args[7]) : [16 * 1024, 64 * 1024, 256 * 1024];
	double[] idle = args.Length > 8 ? [.. args[8].Split(',').Select(static value => double.Parse(value, CultureInfo.InvariantCulture))] : [2];
	string[] servers = args.Length > 9 ? args[9].Split(',') : ["TlsPipe", "TlsStream"];
	await DynamicRecordSizing.RunAsync(args[1], int.Parse(args[2], CultureInfo.InvariantCulture), args[3], Argument(6, 30), lengths, idle, servers, Argument(10, 4), args[4], args[5]);
	return 0;
}

if (mode is "drs-report")
{
	DynamicRecordSizing.Report(args[1], args.Length > 2 ? args[2] : null);
	return 0;
}

using Credentials credentials = new();
if (mode is "memory-one")
{
	await Harness.MemoryOneAsync(Argument(1, 1000), args[2], credentials);
	return 0;
}

if (mode is "memory" or "all")
{
	await Harness.MemoryAsync(Argument(1, 1000), Argument(2, 3));
}

if (mode is "active" or "all")
{
	await Harness.ActiveAsync(Argument(1, 64), TimeSpan.FromSeconds(Argument(2, 3)), Argument(3, 64 * 1024), credentials);
}

if (mode is "throughput" or "all")
{
	int[] sizes = mode is "throughput" && args.Length > 1 ? Integers(args[1]) : [64, 1024, 4096, 16 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024];
	await Harness.ThroughputAsync(sizes, Argument(2, 3), credentials);
}

if (mode is "latency" or "all")
{
	await Harness.LatencyAsync(Argument(1, 20_000), Argument(2, 3), credentials);
}

if (mode is "kestrel" or "all")
{
	await KestrelLoopback.RunAsync(Argument(1, 1000), TimeSpan.FromSeconds(Argument(2, 10)), Argument(3, 1024), Argument(4, 0), Argument(5, 3), mode is "kestrel" && args.Length > 6 ? [.. args[6].Split(',').Select(Enum.Parse<Variant>)] : [], credentials);
}

return 0;

int Argument(int index, int fallback)
{
	return mode is not "all" && args.Length > index ? int.Parse(args[index], CultureInfo.InvariantCulture) : fallback;
}

static int[] Integers(string list)
{
	return [.. list.Split(',').Select(static value => int.Parse(value, CultureInfo.InvariantCulture))];
}
