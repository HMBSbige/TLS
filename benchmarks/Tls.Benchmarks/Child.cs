using System.Diagnostics;
using System.Globalization;

namespace Tls.Benchmarks;

/// <summary>Runs this program in a separate process to isolate CPU and memory measurements.</summary>
internal static class Child
{
	public static Process Start(params string[] arguments)
	{
		string path = Environment.ProcessPath ?? throw new InvalidOperationException("The path of the process is unknown.");
		ProcessStartInfo info = new(path) { RedirectStandardInput = true, RedirectStandardOutput = true, UseShellExecute = false };
		if (Path.GetFileNameWithoutExtension(path) is "dotnet")
		{
			info.ArgumentList.Add(typeof(Child).Assembly.Location);
		}

		foreach (string argument in arguments)
		{
			info.ArgumentList.Add(argument);
		}

		return Process.Start(info) ?? throw new InvalidOperationException("The process did not start.");
	}

	/// <summary>Returns the fields from the last RESULT line after a successful exit.</summary>
	public static async Task<Dictionary<string, string>> RunAsync(params string[] arguments)
	{
		using Process process = Start(arguments);
		try
		{
			Dictionary<string, string>? result = null;
			while (await process.StandardOutput.ReadLineAsync() is { } line)
			{
				if (line.StartsWith("RESULT ", StringComparison.Ordinal))
				{
					result = Fields(line);
				}
			}

			await process.WaitForExitAsync();
			return process.ExitCode is 0 && result is not null ? result : throw new InvalidOperationException($"{string.Join(' ', arguments)} exited with {process.ExitCode} and no result.");
		}
		finally
		{
			if (!process.HasExited)
			{
				process.Kill(entireProcessTree: true);
			}
		}
	}

	/// <summary>Parses fields in the form <c>WORD key=value key=value</c>.</summary>
	public static Dictionary<string, string> Fields(string line)
	{
		return line.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1).Select(static field => field.Split('=', 2)).ToDictionary(static pair => pair[0], static pair => pair.Length > 1 ? pair[1] : "");
	}

	public static double Number(Dictionary<string, string> fields, string name)
	{
		return double.Parse(fields[name], CultureInfo.InvariantCulture);
	}
}

internal static class Stats
{
	/// <summary>Measures each subject once per round, rotating the order between rounds, and returns each subject's results in round order.</summary>
	public static async Task<Dictionary<TSubject, List<TResult>>> RoundsAsync<TSubject, TResult>(TSubject[] subjects, int rounds, Func<TSubject, Task<TResult>> measure) where TSubject : notnull
	{
		Dictionary<TSubject, List<TResult>> results = subjects.ToDictionary(static subject => subject, static _ => new List<TResult>());
		for (int round = 0; round < rounds; round++)
		{
			for (int index = 0; index < subjects.Length; index++)
			{
				TSubject subject = subjects[(index + round) % subjects.Length];
				results[subject].Add(await measure(subject));
			}
		}

		return results;
	}

	public static double Median(IEnumerable<double> values)
	{
		double[] sorted = [.. values.Order()];
		return sorted.Length is 0 ? double.NaN : sorted.Length % 2 is 1 ? sorted[sorted.Length / 2] : (sorted[(sorted.Length / 2) - 1] + sorted[sorted.Length / 2]) / 2;
	}

	/// <summary>Formats the median and range as <c>median [min..max]</c>, an empty sample as a dash, and any NaN as n/a.</summary>
	public static string Format(IReadOnlyCollection<double> values, string format)
	{
		return values.Count is 0 ? "-" : values.Any(double.IsNaN) ? "n/a" : $"{Median(values).ToString(format, CultureInfo.InvariantCulture)} [{values.Min().ToString(format, CultureInfo.InvariantCulture)}..{values.Max().ToString(format, CultureInfo.InvariantCulture)}]";
	}

	public static string Format<T>(IEnumerable<T> results, Func<T, double> select, string format)
	{
		return Format([.. results.Select(select)], format);
	}

	/// <summary>Returns the sample at zero-based rank floor(fraction * count), capped at the last index, or zero for an empty sample.</summary>
	public static double Percentile(double[] sorted, double fraction)
	{
		return sorted.Length is 0 ? 0 : sorted[Math.Min(sorted.Length - 1, (int)(fraction * sorted.Length))];
	}
}
