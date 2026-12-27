using Microsoft.Diagnostics.NETCore.Client;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Etlx;
using Microsoft.Diagnostics.Tracing.Parsers;
using System.Diagnostics.Tracing;
using System.Globalization;

namespace Tls.Benchmarks;

/// <summary>
/// Samples server stacks through EventPipe and ranks methods by exclusive and inclusive sample counts.
/// Set TLS_BENCHMARK_TRACE to a directory to record each Kestrel measurement and use <c>profile &lt;file.nettrace&gt;</c> to report it.
/// </summary>
/// <remarks>
/// EventPipe samples only managed threads, every millisecond, whether they run or wait.
/// Time in native code or the kernel, as in a socket send, shows as the managed frame that called it, in a sample of external code.
/// </remarks>
internal static class Profiler
{
	/// <summary>Frames of the thread pool, its I/O completion poller, timers and console reads that wait for work; the report leaves out samples with any of them.</summary>
	private static readonly string[] IdleFrames = ["LowLevelLifoSemaphore", "WaitForSocketEvents", "PortableThreadPool+IOCompletionPoller.Poll", "WaitHandle.WaitOne", "Monitor.Wait", "TimerQueue.TimerThread", "Console", "GateThread"];

	/// <summary>Records only the measurement, draining the trace before the next server command.</summary>
	public static async Task<T> RecordAsync<T>(int processId, string subject, Func<Task<T>> measure)
	{
		if (Environment.GetEnvironmentVariable("TLS_BENCHMARK_TRACE") is not { Length: > 0 } directory)
		{
			return await measure();
		}

		string path = Path.Combine(directory, string.Create(CultureInfo.InvariantCulture, $"{subject}-{DateTime.Now:HHmmss}.nettrace"));
		await using FileStream file = File.Create(path);
		DiagnosticsClient client = new(processId);
		EventPipeProvider[] providers =
		[
			new("Microsoft-DotNETCore-SampleProfiler", EventLevel.Informational),
			new("Microsoft-Windows-DotNETRuntime", EventLevel.Informational, (long)(ClrTraceEventParser.Keywords.Jit | ClrTraceEventParser.Keywords.Loader | ClrTraceEventParser.Keywords.JittedMethodILToNativeMap))
		];
		using EventPipeSession session = await client.StartEventPipeSessionAsync(providers, requestRundown: true, circularBufferMB: 512, CancellationToken.None);
		Task copy = session.EventStream.CopyToAsync(file);
		try
		{
			return await measure();
		}
		finally
		{
			try
			{
				await session.StopAsync(CancellationToken.None);
			}
			catch
			{
				// Without a stop acknowledgment the event stream may never reach EOF.
				session.Dispose();
				await copy.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
				throw;
			}

			await copy;
		}
	}

	public static void Report(string path, int top)
	{
		string etlx = TraceLog.CreateFromEventPipeDataFile(path);
		using TraceLog log = new(etlx);
		Dictionary<string, int> exclusive = [];
		Dictionary<string, int> inclusive = [];
		int samples = 0;
		int managed = 0;
		foreach (TraceEvent sample in log.Events.Filter(static item => item.ProviderName is "Microsoft-DotNETCore-SampleProfiler" && item.EventName.StartsWith("Thread/Sample", StringComparison.Ordinal)))
		{
			if (sample.CallStack() is not { } stack || IsIdle(stack))
			{
				continue;
			}

			// Sample type 1 denotes external code and type 2 denotes managed code.
			bool running = sample.PayloadByName("Type") is { } type && Convert.ToInt32(type, CultureInfo.InvariantCulture) is 2;
			samples++;
			if (running)
			{
				managed++;
			}

			Add(exclusive, (running ? "" : "[external] ") + Name(stack));
			HashSet<string> seen = [];
			for (TraceCallStack? frame = stack; frame is not null; frame = frame.Caller)
			{
				string name = Name(frame);
				if (seen.Add(name))
				{
					Add(inclusive, name);
				}
			}
		}

		Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"## {Path.GetFileName(path)}: {samples} samples of threads not waiting for work, {managed} of them in managed code"));
		Print("on top of the stack", exclusive, samples, top);
		Print("anywhere on the stack", inclusive, samples, top);
	}

	private static void Print(string title, Dictionary<string, int> counts, int samples, int top)
	{
		Console.WriteLine($"### {title}");
		foreach ((string name, int count) in counts.OrderByDescending(static pair => pair.Value).Take(top))
		{
			Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{100.0 * count / Math.Max(1, samples),6:F2}% {name}"));
		}
	}

	private static void Add(Dictionary<string, int> counts, string name)
	{
		counts[name] = counts.GetValueOrDefault(name) + 1;
	}

	private static string Name(TraceCallStack frame)
	{
		TraceCodeAddress address = frame.CodeAddress;
		string method = address.FullMethodName;
		return method is { Length: > 0 } ? method : $"{address.ModuleName}!?";
	}

	private static bool IsIdle(TraceCallStack stack)
	{
		for (TraceCallStack? frame = stack; frame is not null; frame = frame.Caller)
		{
			string name = frame.CodeAddress.FullMethodName ?? "";
			foreach (string idle in IdleFrames)
			{
				if (name.Contains(idle, StringComparison.Ordinal))
				{
					return true;
				}
			}
		}

		return false;
	}
}
