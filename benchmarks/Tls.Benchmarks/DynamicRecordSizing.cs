using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Connections.Features;
using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Tls.Benchmarks;

/// <summary>
/// Measures time to the first and last decrypted byte on fresh and idle connections with dynamic record sizing enabled and disabled.
/// A separate TlsStream client requests a response that the Kestrel server writes and flushes once.
/// The drs-netns.sh script emulates the path with Linux network namespaces, a veth pair and netem.
/// </summary>
public static class DynamicRecordSizing
{
	/// <summary>The bytes of a request, which encode the response length and whether its records are sized.</summary>
	private const int RequestLength = 8;

	private const int Resamples = 2000;

	/// <summary>Linux TCP_CONGESTION socket option at the TCP protocol level.</summary>
	private const int TcpCongestion = 13;

	/// <summary>Optional TCP congestion control override for client and server sockets.</summary>
	private static readonly string? Congestion = Environment.GetEnvironmentVariable("DRS_CONGESTION") is { Length: > 0 } name ? name : null;

	private static string? _congestionSeen;

	/// <summary>
	/// Serves TlsPipe on <paramref name="port" /> and TlsStream on the next port.
	/// Writes its certificate to <paramref name="pfx" /> for the client, prints READY, and serves until SIGTERM or SIGINT.
	/// </summary>
	public static async Task ServeAsync(IPAddress address, int port, string pfx)
	{
		using Credentials credentials = new();
		File.Move(credentials.Save(), pfx, overwrite: true);
		byte[] response = new byte[16 * 1024 * 1024];
		new Random(1).NextBytes(response);
		await using WebApplication server = await KestrelLoopback.StartAsync(kestrel =>
		{
			kestrel.Listen(address, port, listen => listen.Run(context => ServePipeAsync(context, credentials, response)));
			kestrel.Listen(address, port + 1, listen => listen.Run(context => ServeStreamAsync(context, credentials, response)));
		});
		TaskCompletionSource stop = new(TaskCreationOptions.RunContinuationsAsynchronously);
		using PosixSignalRegistration terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
		using PosixSignalRegistration interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
		Console.WriteLine("READY");
		await stop.Task;
		await server.StopAsync();

		void Stop(PosixSignalContext context)
		{
			context.Cancel = true;
			stop.TrySetResult();
		}
	}

	/// <summary>
	/// Alternates sizing modes for each server and response length using a fresh connection per trial.
	/// Appends labeled samples taken after the handshake and each idle period to the CSV, then reports them.
	/// </summary>
	/// <remarks>
	/// Requests run sequentially within each batch, with all initial requests preceding the idle requests.
	/// Each idle interval starts at the last response on that connection and can exceed its target while another request runs.
	/// </remarks>
	public static async Task RunAsync(string host, int port, string pfx, int repetitions, int[] lengths, double[] idle, string[] servers, int batch, string label, string csv)
	{
		label = label.Replace(',', ';');
		using Credentials credentials = new(pfx);
		List<Job> jobs = [];
		for (int repetition = 0; repetition < repetitions; repetition++)
		{
			for (int index = 0; index < lengths.Length; index++)
			{
				foreach (string server in servers)
				{
					bool first = (repetition + index) % 2 is 0;
					jobs.Add(new Job(repetition, lengths[index], server, first));
					jobs.Add(new Job(repetition, lengths[index], server, !first));
				}
			}
		}

		Console.WriteLine($"## Dynamic record sizing, {label}: {repetitions} repetitions of {string.Join(", ", lengths)} B from {string.Join(" and ", servers)}, just connected and after {string.Join(" s, ", idle.Select(static value => value.ToString(CultureInfo.InvariantCulture)))} s idle, {batch} connections at a time");

		// Warm up both processes for each server and sizing mode before recording samples.
		foreach (string server in servers)
		{
			foreach (bool sized in (bool[])[true, false])
			{
				await using Client warm = await Client.ConnectAsync(host, PortOf(port, server), credentials);
				for (int index = 0; index < 4; index++)
				{
					await warm.RequestAsync(lengths.Max(), sized);
				}
			}
		}

		bool header = !File.Exists(csv);
		await using (StreamWriter writer = new(csv, append: true))
		{
			if (header)
			{
				await writer.WriteLineAsync("label,server,length,sized,idle,repetition,gap_ms,ttfb_ms,ttlb_ms,reads");
			}

			await MeasureAsync(writer, host, port, credentials, jobs, idle, batch, label);
		}

		Report(csv, label);
	}

	private static async Task MeasureAsync(StreamWriter writer, string host, int port, Credentials credentials, List<Job> jobs, double[] idle, int batch, string label)
	{
		Stopwatch elapsed = Stopwatch.StartNew();
		for (int start = 0; start < jobs.Count; start += batch)
		{
			Job[] group = [.. jobs.Skip(start).Take(batch)];
			Client[] clients = new Client[group.Length];
			try
			{
				for (int index = 0; index < group.Length; index++)
				{
					clients[index] = await Client.ConnectAsync(host, PortOf(port, group[index].Server), credentials);
					await WriteAsync(writer, label, group[index], 0, await clients[index].RequestAsync(group[index].Length, group[index].Sized));
				}

				foreach (double seconds in idle)
				{
					for (int index = 0; index < group.Length; index++)
					{
						TimeSpan wait = TimeSpan.FromSeconds(seconds) - Stopwatch.GetElapsedTime(clients[index].LastByte);
						if (wait > TimeSpan.Zero)
						{
							await Task.Delay(wait);
						}

						await WriteAsync(writer, label, group[index], seconds, await clients[index].RequestAsync(group[index].Length, group[index].Sized));
					}
				}
			}
			finally
			{
				foreach (Client? client in clients)
				{
					if (client is not null)
					{
						await client.DisposeAsync();
					}
				}
			}

			await writer.FlushAsync();
			if ((start / batch) % 25 is 24)
			{
				await Console.Error.WriteLineAsync($"{label}: {start + group.Length}/{jobs.Count} connections, {elapsed.Elapsed.TotalMinutes:F1} min");
			}
		}
	}

	/// <summary>
	/// Reports, by label, server, length and idle interval, the median and p90 time to the first and last byte with records sized and not, and the difference of the medians with its 95% bootstrap interval.
	/// Also reports whether sizing meets its criteria: a first byte no later and a last byte at most 2% later.
	/// </summary>
	public static void Report(string csv, string? label = null)
	{
		Sample[] samples = [.. File.ReadLines(csv).Skip(1).Select(Sample.Parse).Where(sample => label is null || sample.Label == label)];
		foreach (IGrouping<string, Sample> labeled in samples.GroupBy(static sample => sample.Label))
		{
			Console.WriteLine();
			Console.WriteLine($"### {labeled.Key}: milliseconds, median / p90 (n), sized less not with its 95% bootstrap interval");
			Console.WriteLine("| Server | Length | Moment | idle (ms) | TTFB sized | TTFB not | TTFB Δ median | TTFB Δ p90 | TTLB sized | TTLB not | TTLB Δ median | TTLB Δ median / not | reads sized / not | TTFB no worse | TTLB ≤ +2% |");
			Console.WriteLine("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
			foreach (IGrouping<(string Server, int Length, double Idle), Sample> cell in labeled.GroupBy(static sample => (sample.Server, sample.Length, sample.Idle)).OrderBy(static cell => cell.Key.Server, StringComparer.Ordinal).ThenBy(static cell => cell.Key.Length).ThenBy(static cell => cell.Key.Idle))
			{
				double[] firstSized = [.. cell.Where(static sample => sample.Sized).Select(static sample => sample.Ttfb)];
				double[] firstNot = [.. cell.Where(static sample => !sample.Sized).Select(static sample => sample.Ttfb)];
				double[] lastSized = [.. cell.Where(static sample => sample.Sized).Select(static sample => sample.Ttlb)];
				double[] lastNot = [.. cell.Where(static sample => !sample.Sized).Select(static sample => sample.Ttlb)];
				double[] gaps = [.. cell.Select(static sample => sample.Gap)];
				Random random = new(cell.Key.Length);
				(double Low, double High) firstMedian = Bootstrap(firstSized, firstNot, 0.5, ratio: false, random);
				(double Low, double High) firstP90 = Bootstrap(firstSized, firstNot, 0.9, ratio: false, random);
				(double Low, double High) lastMedian = Bootstrap(lastSized, lastNot, 0.5, ratio: false, random);
				(double Low, double High) lastRatio = Bootstrap(lastSized, lastNot, 0.5, ratio: true, random);
				double firstDelta = Quantile(firstSized, 0.5) - Quantile(firstNot, 0.5);
				double lastDelta = Quantile(lastSized, 0.5) - Quantile(lastNot, 0.5);
				double ratio = (Quantile(lastSized, 0.5) / Quantile(lastNot, 0.5)) - 1;
				string moment = cell.Key.Idle is 0 ? "connected" : $"idle {cell.Key.Idle.ToString(CultureInfo.InvariantCulture)} s";
				string idleRange = cell.Key.Idle is 0 ? "-" : $"{gaps.Min():F0}..{gaps.Max():F0}";
				string reads = $"{Quantile([.. cell.Where(static sample => sample.Sized).Select(static sample => (double)sample.Reads)], 0.5):F0} / {Quantile([.. cell.Where(static sample => !sample.Sized).Select(static sample => (double)sample.Reads)], 0.5):F0}";
				Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"| {cell.Key.Server} | {Length(cell.Key.Length)} | {moment} | {idleRange} | {Cell(firstSized)} | {Cell(firstNot)} | {firstDelta:+0.0;-0.0;0.0} [{firstMedian.Low:+0.0;-0.0;0.0}, {firstMedian.High:+0.0;-0.0;0.0}] | {Quantile(firstSized, 0.9) - Quantile(firstNot, 0.9):+0.0;-0.0;0.0} [{firstP90.Low:+0.0;-0.0;0.0}, {firstP90.High:+0.0;-0.0;0.0}] | {Cell(lastSized)} | {Cell(lastNot)} | {lastDelta:+0.0;-0.0;0.0} [{lastMedian.Low:+0.0;-0.0;0.0}, {lastMedian.High:+0.0;-0.0;0.0}] | {ratio:+0.0%;-0.0%;0.0%} [{lastRatio.Low:+0.0%;-0.0%;0.0%}, {lastRatio.High:+0.0%;-0.0%;0.0%}] | {reads} | {Verdict(firstMedian.High <= 0, firstDelta <= 0)} | {Verdict(lastRatio.High <= 0.02, ratio <= 0.02)} |"));
			}
		}

		Console.WriteLine();
		Console.WriteLine("(no worse, ≤ +2%: yes when the whole interval meets the criterion, likely when only the median does, no otherwise; reads: the reads of the client, a record or more each)");
	}

	private static string Verdict(bool interval, bool median)
	{
		return interval ? "yes" : median ? "likely" : "no";
	}

	private static string Cell(double[] values)
	{
		return string.Create(CultureInfo.InvariantCulture, $"{Quantile(values, 0.5):F1} / {Quantile(values, 0.9):F1} ({values.Length})");
	}

	private static string Length(int length)
	{
		return length % 1024 is 0 ? $"{length / 1024} KiB" : $"{length} B";
	}

	/// <summary>Returns a 95% bootstrap percentile interval for the quantile difference or the relative change from unsized records.</summary>
	private static (double Low, double High) Bootstrap(double[] sized, double[] not, double fraction, bool ratio, Random random)
	{
		if (sized.Length is 0 || not.Length is 0)
		{
			return (double.NaN, double.NaN);
		}

		double[] statistics = new double[Resamples];
		double[] left = new double[sized.Length];
		double[] right = new double[not.Length];
		for (int resample = 0; resample < Resamples; resample++)
		{
			for (int index = 0; index < left.Length; index++)
			{
				left[index] = sized[random.Next(sized.Length)];
			}

			for (int index = 0; index < right.Length; index++)
			{
				right[index] = not[random.Next(not.Length)];
			}

			double a = Quantile(left, fraction);
			double b = Quantile(right, fraction);
			statistics[resample] = ratio ? (a / b) - 1 : a - b;
		}

		Array.Sort(statistics);
		return (statistics[(int)(0.025 * Resamples)], statistics[(int)(0.975 * Resamples) - 1]);
	}

	/// <summary>The <paramref name="fraction" /> quantile, interpolated linearly between adjacent sorted values.</summary>
	private static double Quantile(double[] values, double fraction)
	{
		if (values.Length is 0)
		{
			return double.NaN;
		}

		double[] sorted = [.. values.Order()];
		double position = fraction * (sorted.Length - 1);
		int below = (int)Math.Floor(position);
		int above = Math.Min(sorted.Length - 1, below + 1);
		return sorted[below] + ((position - below) * (sorted[above] - sorted[below]));
	}

	private static int PortOf(int port, string server)
	{
		return server switch
		{
			nameof(TlsPipe) => port,
			nameof(TlsStream) => port + 1,
			_ => throw new ArgumentException($"The server is TlsPipe or TlsStream, not {server}.", nameof(server))
		};
	}

	private static async Task WriteAsync(StreamWriter writer, string label, Job job, double idle, Measurement measurement)
	{
		await writer.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"{label},{job.Server},{job.Length},{(job.Sized ? 1 : 0)},{idle},{job.Repetition},{measurement.Gap:F3},{measurement.Ttfb:F3},{measurement.Ttlb:F3},{measurement.Reads}"));
	}

	[UnsafeAccessor(UnsafeAccessorKind.Method, Name = "set_SizesRecords")]
	private static extern void SizeRecords(TlsPipe pipe, bool sized);

	[UnsafeAccessor(UnsafeAccessorKind.Method, Name = "set_SizesRecords")]
	private static extern void SizeRecords(TlsStream stream, bool sized);

	/// <summary>Applies the optional override and returns the active TCP congestion control algorithm.</summary>
	private static string UseCongestionControl(Socket socket)
	{
		if (Congestion is not null)
		{
			socket.SetRawSocketOption((int)ProtocolType.Tcp, TcpCongestion, Encoding.ASCII.GetBytes(Congestion));
		}

		Span<byte> name = stackalloc byte[16];
		int length = socket.GetRawSocketOption((int)ProtocolType.Tcp, TcpCongestion, name);
		return Encoding.ASCII.GetString(name.Slice(0, length)).TrimEnd('\0');
	}

	/// <summary>Logs the active TCP congestion control algorithm on first use and when it changes.</summary>
	private static void UseCongestionControl(ConnectionContext context)
	{
		if (context.Features.Get<IConnectionSocketFeature>()?.Socket is not { } socket)
		{
			throw new InvalidOperationException("Kestrel did not hand out the socket.");
		}

		string name = UseCongestionControl(socket);
		if (Interlocked.Exchange(ref _congestionSeen, name) != name)
		{
			Console.WriteLine($"congestion control: {name}");
		}
	}

	private static async Task ServePipeAsync(ConnectionContext context, Credentials credentials, byte[] response)
	{
		UseCongestionControl(context);
		try
		{
			await using TlsPipe tls = new(context.Transport, credentials.Server, leaveTransportOpen: true);
			await tls.HandshakeAsync(context.ConnectionClosed);
			while (true)
			{
				ReadResult result = await tls.Input.ReadAtLeastAsync(RequestLength);
				if (result.Buffer.Length < RequestLength)
				{
					break;
				}

				(int length, bool sized) = ParseRequest(result.Buffer.Slice(0, RequestLength));
				tls.Input.AdvanceTo(result.Buffer.GetPosition(RequestLength));
				SizeRecords(tls, sized);
				tls.Output.Write(response.AsSpan(0, length));
				if ((await tls.Output.FlushAsync()).IsCompleted)
				{
					break;
				}
			}
		}
		catch (Exception exception) when (exception is IOException or ObjectDisposedException or OperationCanceledException)
		{
			// The client went away.
		}
	}

	private static async Task ServeStreamAsync(ConnectionContext context, Credentials credentials, byte[] response)
	{
		UseCongestionControl(context);
		try
		{
			await using TlsStream tls = new(new DuplexPipeStream(context.Transport), credentials.Server, leaveInnerStreamOpen: true);
			await tls.HandshakeAsync(context.ConnectionClosed);
			byte[] request = new byte[RequestLength];
			while (await tls.ReadAtLeastAsync(request, RequestLength, throwOnEndOfStream: false) is RequestLength)
			{
				(int length, bool sized) = ParseRequest(new ReadOnlySequence<byte>(request));
				SizeRecords(tls, sized);
				await tls.WriteAsync(response.AsMemory(0, length));
				await tls.FlushAsync();
			}
		}
		catch (Exception exception) when (exception is IOException or ObjectDisposedException or OperationCanceledException)
		{
			// The client went away.
		}
	}

	private static (int Length, bool Sized) ParseRequest(ReadOnlySequence<byte> request)
	{
		Span<byte> bytes = stackalloc byte[RequestLength];
		request.CopyTo(bytes);
		return (BinaryPrimitives.ReadInt32BigEndian(bytes), bytes[4] is not 0);
	}

	private sealed record Job(int Repetition, int Length, string Server, bool Sized);

	/// <summary>Records idle duration and time to first and last decrypted byte in milliseconds, plus the number of reads.</summary>
	private readonly record struct Measurement(double Gap, double Ttfb, double Ttlb, int Reads);

	private sealed record Sample(string Label, string Server, int Length, bool Sized, double Idle, double Gap, double Ttfb, double Ttlb, int Reads)
	{
		public static Sample Parse(string line)
		{
			string[] fields = line.Split(',');
			return new Sample(fields[0], fields[1], int.Parse(fields[2], CultureInfo.InvariantCulture), fields[3] is "1", double.Parse(fields[4], CultureInfo.InvariantCulture), double.Parse(fields[6], CultureInfo.InvariantCulture), double.Parse(fields[7], CultureInfo.InvariantCulture), double.Parse(fields[8], CultureInfo.InvariantCulture), int.Parse(fields[9], CultureInfo.InvariantCulture));
		}
	}

	private sealed class Client(TcpClient tcp, TlsStream tls) : IAsyncDisposable
	{
		private readonly byte[] _buffer = new byte[64 * 1024];

		private readonly byte[] _request = new byte[RequestLength];

		/// <summary>Stopwatch timestamp of the last completed response.</summary>
		public long LastByte { get; private set; } = Stopwatch.GetTimestamp();

		public static async Task<Client> ConnectAsync(string host, int port, Credentials credentials)
		{
			TcpClient tcp = new(AddressFamily.InterNetwork) { NoDelay = true };
			try
			{
				UseCongestionControl(tcp.Client);
				await tcp.ConnectAsync(host, port);
				TlsStream tls = new(tcp.GetStream(), credentials.Client);
				await tls.HandshakeAsync();
				return new Client(tcp, tls);
			}
			catch
			{
				tcp.Dispose();
				throw;
			}
		}

		public async Task<Measurement> RequestAsync(int length, bool sized)
		{
			BinaryPrimitives.WriteInt32BigEndian(_request, length);
			_request[4] = sized ? (byte)1 : (byte)0;
			long start = Stopwatch.GetTimestamp();
			double gap = Stopwatch.GetElapsedTime(LastByte, start).TotalMilliseconds;
			await tls.WriteAsync(_request);
			await tls.FlushAsync();
			double first = 0;
			int reads = 0;
			for (int received = 0; received < length;)
			{
				int read = await tls.ReadAsync(_buffer.AsMemory(0, Math.Min(_buffer.Length, length - received)));
				if (read is 0)
				{
					throw new EndOfStreamException();
				}

				if (reads++ is 0)
				{
					first = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
				}

				received += read;
			}

			LastByte = Stopwatch.GetTimestamp();
			return new Measurement(gap, first, Stopwatch.GetElapsedTime(start, LastByte).TotalMilliseconds, reads);
		}

		public async ValueTask DisposeAsync()
		{
			await tls.DisposeAsync();
			tcp.Dispose();
		}
	}
}
