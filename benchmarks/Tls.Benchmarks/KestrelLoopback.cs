using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using System.Buffers;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;

namespace Tls.Benchmarks;

/// <summary>
/// Measures loopback echo traffic through Kestrel using TlsPipe, an adapted TlsStream, or the HTTPS middleware with SslStream.
/// A separate server process isolates its CPU and memory usage.
/// All variants use TlsStream clients with at most one outstanding request each.
/// A round fails if an outstanding echo exceeds <see cref="Grace" /> after the run ends or a server reply exceeds <see cref="CommandTimeout" />.
/// </summary>
public static class KestrelLoopback
{
	private const int ConnectConcurrency = 64;

	/// <summary>
	/// Time allowed for outstanding round trips to finish after the measurement interval.
	/// </summary>
	private static readonly TimeSpan Grace = TimeSpan.FromSeconds(10);

	/// <summary>Deadline for server startup and command replies, including collections during memory sampling.</summary>
	private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(60);

	/// <summary>
	/// Measures the selected variants, or all variants when the selection is empty.
	/// The clients share a target of <paramref name="rate" /> round trips per second, with zero selecting unlimited throughput.
	/// </summary>
	public static async Task RunAsync(int connections, TimeSpan duration, int messageLength, int rate, int rounds, Variant[] variants, Credentials credentials)
	{
		string pace = rate is 0 ? "as fast as they can" : $"at {rate} round trips per second in all";
		// A fault in the histogram would make the reported percentiles meaningless.
		LatencyHistogram.SelfCheck();
		Console.WriteLine($"## Kestrel on the loopback: {connections} connections, each echoing {messageLength} B messages {pace} for {duration.TotalSeconds:F0} s (the server in a process of its own, the clients TlsStreams in this one; median [min..max] of {rounds} rounds)");
		variants = variants.Length is 0 ? Enum.GetValues<Variant>() : variants;
		Dictionary<Variant, List<Measurement>> results;
		string pfx = credentials.Save();
		try
		{
			results = await Stats.RoundsAsync(variants, rounds, variant => MeasureAsync(variant, connections, duration, messageLength, rate, pfx, credentials));
		}
		finally
		{
			File.Delete(pfx);
		}

		Console.WriteLine("| Variant | MB/s echoed | round trips/s | server CPU ns/B | client CPU ns/B | server CPU cores | p50 / p99 (us) | server managed B per idle connection | server private B per idle connection | server native B (private less GC committed) per idle connection | server private B per connection after the echo | server bytes allocated per round trip | server gen0/1/2 | server lock contentions per round trip | server thread pool work items per round trip | cipher suite |");
		Console.WriteLine("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
		foreach (Variant variant in variants)
		{
			List<Measurement> list = results[variant];
			Console.WriteLine($"| {variant} | {Stats.Format(list, static item => item.MegabytesPerSecond, "F1")} | {Stats.Format(list, static item => item.RoundTripsPerSecond, "F0")} | {Stats.Format(list, static item => item.ServerCpuPerByte, "F1")} | {Stats.Format(list, static item => item.ClientCpuPerByte, "F1")} | {Stats.Format(list, static item => item.ServerCores, "F2")} | {Stats.Format(list, static item => item.P50, "F0")} / {Stats.Format(list, static item => item.P99, "F0")} | {Stats.Format(list, static item => item.ManagedPerIdleConnection, "F0")} | {Stats.Format(list, static item => item.PrivatePerIdleConnection, "F0")} | {Stats.Format(list, static item => item.NativePerIdleConnection, "F0")} | {Stats.Format(list, static item => item.PrivatePerBusyConnection, "F0")} | {Stats.Format(list, static item => item.AllocatedPerRoundTrip, "F0")} | {list[^1].Collections} | {Stats.Format(list, static item => item.ContentionsPerRoundTrip, "F3")} | {Stats.Format(list, static item => item.WorkItemsPerRoundTrip, "F2")} | {list[0].Suite} |");
		}

		// Latency percentiles include every completed round trip on every connection.
		Console.WriteLine();
		Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"| Variant | round trips echoed | round trips timed for p50 / p99, within {LatencyHistogram.MaxRelativeError:P1} |"));
		Console.WriteLine("|---|---|---|");
		foreach (Variant variant in variants)
		{
			List<Measurement> list = results[variant];
			Console.WriteLine($"| {variant} | {Stats.Format(list, static item => item.RoundTrips, "F0")} | {Stats.Format(list, static item => item.RoundTripsTimed, "F0")} |");
		}

		Console.WriteLine();
		Console.WriteLine("| Variant | MB/s of each round, in the order run | server kernel CPU ns/B of each round | other processes of the machine, cores, of each round |");
		Console.WriteLine("|---|---|---|---|");
		foreach (Variant variant in variants)
		{
			List<Measurement> list = results[variant];
			int kernel = TransportCounters.Names.Length + 2;
			Console.WriteLine($"| {variant} | {string.Join(", ", list.Select(static item => item.MegabytesPerSecond.ToString("F1", CultureInfo.InvariantCulture)))} | {string.Join(", ", list.Select(item => item.CountsPerRoundTrip[kernel].ToString("F0", CultureInfo.InvariantCulture)))} | {string.Join(", ", list.Select(static item => item.CountsPerRoundTrip[^1].ToString("F1", CultureInfo.InvariantCulture)))} |");
		}

		string[] names = [.. TransportCounters.Names, "clientSocketReads", "clientSocketWrites", "server kernel CPU ns/B", "client kernel CPU ns/B", "server thread pool threads", "server I/O reads", "server I/O writes", "server I/O other", "server context switches", "client context switches", "other processes, cores"];
		Console.WriteLine();
		Console.WriteLine($"| Variant, per round trip | {string.Join(" | ", names)} |");
		Console.WriteLine($"|---|{string.Concat(names.Select(static _ => "---|"))}");
		foreach (Variant variant in variants)
		{
			List<Measurement> list = results[variant];
			Console.WriteLine($"| {variant} | {string.Join(" | ", names.Select((_, index) => Stats.Format(list, item => item.CountsPerRoundTrip[index], "F3")))} |");
		}
	}

	/// <summary>Prints the listening port, then answers client commands on standard input.</summary>
	public static async Task ServeAsync(Variant variant, Credentials credentials)
	{
		await using WebApplication server = await StartAsync(variant, credentials);
		int port = new Uri((server.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>() ?? throw new InvalidOperationException("Kestrel has no addresses.")).Addresses.First()).Port;
		Console.WriteLine($"PORT {port}");
		long managed = 0;
		long privateBytes = 0;
		long native = 0;
		while (Console.ReadLine() is { } command)
		{
			switch (command)
			{
				case "BASE":
					Harness.Collect();
					managed = GC.GetTotalMemory(forceFullCollection: true);
					privateBytes = Harness.PrivateBytes();
					native = Harness.NativeBytes();
					Console.WriteLine("OK");
					break;
				case "MEMORY":
					await Task.Delay(500);
					Harness.Collect();
					Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"MEMORY managed={GC.GetTotalMemory(forceFullCollection: true) - managed} private={Harness.PrivateBytes() - privateBytes} native={Harness.NativeBytes() - native}"));
					break;
				case "COUNTERS":
					Console.WriteLine($"COUNTERS {TransportCounters.Snapshot()}");
					break;
				case "CPU":
					Environment.ProcessCpuUsage cpu = Environment.CpuUsage;
					(double ioReads, double ioWrites, double ioOther) = KernelCounters.IoOperations();
					Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"CPU ns={cpu.TotalTime.Ticks * 100} kernel={cpu.PrivilegedTime.Ticks * 100} threads={ThreadPool.ThreadCount} ioReads={ioReads} ioWrites={ioWrites} ioOther={ioOther} switches={KernelCounters.ContextSwitches()} allocated={GC.GetTotalAllocatedBytes(precise: false)} gen0={GC.CollectionCount(0)} gen1={GC.CollectionCount(1)} gen2={GC.CollectionCount(2)} contentions={Monitor.LockContentionCount} workitems={ThreadPool.CompletedWorkItemCount}"));
					break;
				default:
					await server.StopAsync();
					return;
			}
		}
	}

	private static async Task<Measurement> MeasureAsync(Variant variant, int connections, TimeSpan duration, int messageLength, int rate, string pfx, Credentials credentials)
	{
		using Process child = Child.Start("kestrel-server", variant.ToString(), pfx);
		List<(TcpClient Tcp, TlsStream Stream)> clients = [];
		bool measured = false;
		try
		{
			string port = (await AnswerAsync(child, "the start")).Split(' ')[1];
			int portNumber = int.Parse(port, CultureInfo.InvariantCulture);

			// Warm up both processes before collecting the server baseline.
			clients = await ConnectAsync(portNumber, Math.Min(connections, 16), credentials);
			await EchoAllAsync(clients, TimeSpan.FromSeconds(1), (stream, _, stop, deadline) => EchoLoopAsync(stream, messageLength, 0, null, stop, deadline));
			await CloseAsync(clients);
			await Task.Delay(500);
			await CommandAsync(child, "BASE");

			clients = await ConnectAsync(portNumber, connections, credentials);
			string suite = clients[0].Stream.ConnectionInfo?.CipherSuite.ToString() ?? "";
			// Sample idle memory while connections await their next request.
			Dictionary<string, string> idle = Child.Fields(await CommandAsync(child, "MEMORY"));

			Dictionary<string, string> countersBefore = Child.Fields(await CommandAsync(child, "COUNTERS"));
			long clientReadsBefore = CountingStream.Reads;
			long clientWritesBefore = CountingStream.Writes;
			IAsyncDisposable? trace = Profiler.Directory is { } directory ? await Profiler.StartAsync(child.Id, Path.Combine(directory, string.Create(CultureInfo.InvariantCulture, $"{variant}-{connections}-{DateTime.Now:HHmmss}.nettrace"))) : null;
			// Preallocate a histogram per connection to avoid allocations and contention during the run.
			LatencyHistogram[] histograms = [.. clients.Select(static _ => new LatencyHistogram())];
			Dictionary<string, string> cpuBefore = Child.Fields(await CommandAsync(child, "CPU"));
			Environment.ProcessCpuUsage clientCpu = Environment.CpuUsage;
			double clientSwitches = KernelCounters.ContextSwitches();
			double machineBusy = KernelCounters.MachineBusyNanoseconds();
			Stopwatch watch = Stopwatch.StartNew();
			// Stagger client start times to distribute requests across the target interval.
			double interval = rate is 0 ? 0 : connections / (double)rate;
			long[] results = await EchoAllAsync(clients, duration, (stream, index, stop, deadline) => EchoLoopAsync(stream, messageLength, interval, histograms[index], stop, deadline, interval * index / connections));
			double seconds = watch.Elapsed.TotalSeconds;
			Environment.ProcessCpuUsage clientCpuAfter = Environment.CpuUsage;
			double clientNanoseconds = (clientCpuAfter.TotalTime - clientCpu.TotalTime).TotalNanoseconds;
			double clientKernelNanoseconds = (clientCpuAfter.PrivilegedTime - clientCpu.PrivilegedTime).TotalNanoseconds;
			clientSwitches = KernelCounters.ContextSwitches() - clientSwitches;
			// Express CPU time used outside the client and server processes as an average number of busy cores.
			double otherCores = (KernelCounters.MachineBusyNanoseconds() - machineBusy - clientNanoseconds) / 1e9 / seconds;
			Dictionary<string, string> cpuAfter = Child.Fields(await CommandAsync(child, "CPU"));
			if (trace is not null)
			{
				await trace.DisposeAsync();
			}

			long clientReads = CountingStream.Reads - clientReadsBefore;
			long clientWrites = CountingStream.Writes - clientWritesBefore;
			Dictionary<string, string> countersAfter = Child.Fields(await CommandAsync(child, "COUNTERS"));
			Dictionary<string, string> busy = Child.Fields(await CommandAsync(child, "MEMORY"));

			long bytes = Math.Max(1, results.Sum());
			LatencyHistogram latency = new();
			foreach (LatencyHistogram histogram in histograms)
			{
				latency.Add(histogram);
			}

			double serverNanoseconds = Child.Number(cpuAfter, "ns") - Child.Number(cpuBefore, "ns");
			otherCores -= serverNanoseconds / 1e9 / seconds;
			double roundTrips = bytes / (double)messageLength;
			string collections = $"{Child.Number(cpuAfter, "gen0") - Child.Number(cpuBefore, "gen0")} / {Child.Number(cpuAfter, "gen1") - Child.Number(cpuBefore, "gen1")} / {Child.Number(cpuAfter, "gen2") - Child.Number(cpuBefore, "gen2")}";
			measured = true;
			// Throughput counts the payload once per completed echo.
			return new Measurement(bytes / seconds / 1e6, roundTrips / seconds, serverNanoseconds / bytes, clientNanoseconds / bytes, serverNanoseconds / 1e9 / seconds, latency.Percentile(0.5), latency.Percentile(0.99), roundTrips, latency.Count, Child.Number(idle, "managed") / connections, Child.Number(idle, "private") / connections, Child.Number(idle, "native") / connections, Child.Number(busy, "private") / connections, (Child.Number(cpuAfter, "allocated") - Child.Number(cpuBefore, "allocated")) / roundTrips, collections, (Child.Number(cpuAfter, "contentions") - Child.Number(cpuBefore, "contentions")) / roundTrips, (Child.Number(cpuAfter, "workitems") - Child.Number(cpuBefore, "workitems")) / roundTrips, suite, [.. TransportCounters.Names.Select(name => (Child.Number(countersAfter, name) - Child.Number(countersBefore, name)) / roundTrips), clientReads / roundTrips, clientWrites / roundTrips, (Child.Number(cpuAfter, "kernel") - Child.Number(cpuBefore, "kernel")) / bytes, clientKernelNanoseconds / bytes, Child.Number(cpuAfter, "threads"), D("ioReads") / roundTrips, D("ioWrites") / roundTrips, D("ioOther") / roundTrips, D("switches") / roundTrips, clientSwitches / roundTrips, otherCores]);

			double D(string name)
			{
				return Child.Number(cpuAfter, name) - Child.Number(cpuBefore, name);
			}
		}
		finally
		{
			if (!measured && !child.HasExited)
			{
				// Stop the failed server before closing clients that may be waiting for it.
				child.Kill(entireProcessTree: true);
			}

			try
			{
				await CloseAsync(clients);
			}
			catch (Exception) when (!measured)
			{
				// The round reports what failed it; the connections went with the server.
			}

			try
			{
				await child.StandardInput.WriteLineAsync("EXIT");
				await child.StandardInput.FlushAsync();
				using CancellationTokenSource wait = new(TimeSpan.FromSeconds(30));
				await child.WaitForExitAsync(wait.Token);
			}
			catch (Exception exception) when (exception is IOException or OperationCanceledException)
			{
			}

			if (!child.HasExited)
			{
				child.Kill(entireProcessTree: true);
			}
		}
	}

	private static async Task<string> CommandAsync(Process child, string command)
	{
		await child.StandardInput.WriteLineAsync(command);
		await child.StandardInput.FlushAsync();
		return await AnswerAsync(child, command);
	}

	/// <exception cref="TimeoutException">The server did not answer within <see cref="CommandTimeout" />.</exception>
	private static async Task<string> AnswerAsync(Process child, string what)
	{
		using CancellationTokenSource timeout = new(CommandTimeout);
		try
		{
			return await child.StandardOutput.ReadLineAsync(timeout.Token) ?? throw new InvalidOperationException($"The server exited at {what}.");
		}
		catch (OperationCanceledException) when (timeout.IsCancellationRequested)
		{
			throw new TimeoutException($"The server did not answer {what} within {CommandTimeout.TotalSeconds:F0} s: the round fails.");
		}
	}

	/// <summary>Connects <paramref name="count" /> clients, at most <see cref="ConnectConcurrency" /> at a time to fit the listener backlog.</summary>
	private static async Task<List<(TcpClient Tcp, TlsStream Stream)>> ConnectAsync(int port, int count, Credentials credentials)
	{
		(TcpClient Tcp, TlsStream Stream)[] clients = new (TcpClient, TlsStream)[count];
		await Parallel.ForAsync(0, count, new ParallelOptions { MaxDegreeOfParallelism = ConnectConcurrency }, async (index, cancellationToken) =>
		{
			// Reset sockets on close to avoid accumulating ports in TIME_WAIT between rounds.
			TcpClient tcp = new() { NoDelay = true, LingerState = new LingerOption(true, 0) };
			await tcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken);
			TlsStream stream = new(new CountingStream(tcp.GetStream()), credentials.Client);
			await stream.HandshakeAsync(cancellationToken);
			clients[index] = (tcp, stream);
		});
		return [.. clients];
	}

	private static async Task CloseAsync(List<(TcpClient Tcp, TlsStream Stream)> clients)
	{
		foreach ((TcpClient tcp, TlsStream stream) in clients)
		{
			await stream.DisposeAsync();
			tcp.Dispose();
		}

		clients.Clear();
	}

	/// <summary>
	/// Runs <paramref name="loop" /> on each client until <paramref name="duration" /> ends and returns what each gave.
	/// The loop gets the token that stops it and the one that cancels its I/O <see cref="Grace" /> later.
	/// </summary>
	/// <exception cref="TimeoutException">A round trip under way when the run ended had not ended <see cref="Grace" /> later.</exception>
	private static async Task<long[]> EchoAllAsync(List<(TcpClient Tcp, TlsStream Stream)> clients, TimeSpan duration, Func<TlsStream, int, CancellationToken, CancellationToken, Task<long>> loop)
	{
		using CancellationTokenSource stop = new(duration);
		using CancellationTokenSource deadline = new(duration + Grace);
		try
		{
			return await Task.WhenAll(clients.Select((client, index) => loop(client.Stream, index, stop.Token, deadline.Token)));
		}
		catch (Exception exception) when (deadline.IsCancellationRequested)
		{
			throw new TimeoutException($"A round trip under way when the {duration.TotalSeconds:F0} s of the run ended had not ended {Grace.TotalSeconds:F0} s later, as when the server stops echoing: the round fails.", exception);
		}
	}

	/// <summary>
	/// Sends a message and reads its echo until <paramref name="stop" /> is canceled, timing each round trip in <paramref name="latency" /> when given; returns the bytes echoed.
	/// A positive interval schedules sends from the initial offset in seconds, independently of previous completion times.
	/// </summary>
	/// <remarks>
	/// <paramref name="stop" /> ends the loop between round trips, as the run counts whole round trips; only <paramref name="deadline" /> cancels a write or read, as of a server that stopped echoing.
	/// </remarks>
	private static async Task<long> EchoLoopAsync(TlsStream stream, int messageLength, double interval, LatencyHistogram? latency, CancellationToken stop, CancellationToken deadline, double offset = 0)
	{
		byte[] message = new byte[messageLength];
		byte[] echo = new byte[messageLength];
		long bytes = 0;
		long origin = Stopwatch.GetTimestamp();
		for (long count = 0; !stop.IsCancellationRequested; count++)
		{
			if (interval is not 0)
			{
				TimeSpan wait = TimeSpan.FromSeconds(offset + (count * interval)) - Stopwatch.GetElapsedTime(origin);
				if (wait > TimeSpan.Zero)
				{
					try
					{
						await Task.Delay(wait, stop);
					}
					catch (OperationCanceledException)
					{
						break;
					}
				}
			}

			long start = Stopwatch.GetTimestamp();
			await stream.WriteAsync(message, deadline);
			await stream.ReadExactlyAsync(echo, deadline);
			latency?.Add(Stopwatch.GetElapsedTime(start).TotalMicroseconds);
			bytes += messageLength;
		}

		return bytes;
	}

	internal static async Task<WebApplication> StartAsync(Action<KestrelServerOptions> configure)
	{
		WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
		builder.Logging.ClearProviders();
		builder.WebHost.ConfigureKestrel(configure);
		WebApplication server = builder.Build();
		await server.StartAsync();
		return server;
	}

	private static Task<WebApplication> StartAsync(Variant variant, Credentials credentials)
	{
		return StartAsync(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen =>
		{
			listen.Use(TransportCounters.Middleware);
			switch (variant)
			{
				case Variant.TlsPipe:
					listen.Use(next => context => TlsPipeAsync(context, next, credentials));
					break;
				case Variant.TlsStreamAdapters:
					listen.Use(next => context => TlsStreamAsync(context, next, credentials));
					break;
				case Variant.SslStreamAdapters:
					listen.UseHttps(new HttpsConnectionAdapterOptions { ServerCertificate = credentials.Platform, SslProtocols = SslProtocols.Tls13 });
					break;
				default:
					throw new ArgumentOutOfRangeException(nameof(variant), variant, null);
			}

			listen.Run(EchoAsync);
		}));
	}

	/// <summary>Exposes plaintext through TlsPipe after the handshake.</summary>
	private static async Task TlsPipeAsync(ConnectionContext context, ConnectionDelegate next, Credentials credentials)
	{
		await using TlsPipe tls = new(context.Transport, credentials.Server, leaveTransportOpen: true);
		await tls.HandshakeAsync(context.ConnectionClosed);
		IDuplexPipe transport = context.Transport;
		context.Transport = tls;
		try
		{
			await next(context);
		}
		finally
		{
			context.Transport = transport;
		}
	}

	/// <summary>Exposes TlsStream plaintext through pipe adapters.</summary>
	private static async Task TlsStreamAsync(ConnectionContext context, ConnectionDelegate next, Credentials credentials)
	{
		DuplexPipeStream inner = new(context.Transport);
		await using TlsStream tls = new(inner, credentials.Server, leaveInnerStreamOpen: true);
		await tls.HandshakeAsync(context.ConnectionClosed);
		StreamAdapters adapters = new(tls);
		IDuplexPipe transport = context.Transport;
		context.Transport = adapters;
		try
		{
			await next(context);
		}
		finally
		{
			context.Transport = transport;
			await adapters.CompleteAsync();
		}
	}

	/// <summary>Echoes each read with one flush.</summary>
	private static async Task EchoAsync(ConnectionContext context)
	{
		PipeReader input = context.Transport.Input;
		PipeWriter output = context.Transport.Output;
		try
		{
			while (true)
			{
				ReadResult result = await input.ReadAsync();
				foreach (ReadOnlyMemory<byte> segment in result.Buffer)
				{
					output.Write(segment.Span);
				}

				input.AdvanceTo(result.Buffer.End);
				FlushResult flushed = await output.FlushAsync();
				if (result.IsCompleted || flushed.IsCompleted)
				{
					break;
				}
			}
		}
		catch (Exception exception) when (exception is IOException or ObjectDisposedException or ConnectionResetException or OperationCanceledException)
		{
			// The client can disconnect while the echo is pending.
		}
	}

	/// <summary>
	/// What a round measured: <paramref name="RoundTrips" /> derives from the echoed bytes, and <paramref name="RoundTripsTimed" /> counts the samples of <paramref name="P50" /> and <paramref name="P99" />.
	/// </summary>
	private sealed record Measurement(double MegabytesPerSecond, double RoundTripsPerSecond, double ServerCpuPerByte, double ClientCpuPerByte, double ServerCores, double P50, double P99, double RoundTrips, double RoundTripsTimed, double ManagedPerIdleConnection, double PrivatePerIdleConnection, double NativePerIdleConnection, double PrivatePerBusyConnection, double AllocatedPerRoundTrip, string Collections, double ContentionsPerRoundTrip, double WorkItemsPerRoundTrip, string Suite, double[] CountsPerRoundTrip);
}
