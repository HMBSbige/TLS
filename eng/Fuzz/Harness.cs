using Interop;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace Fuzz;

/// <summary>The targets, in the order the report lists them.</summary>
internal static class Targets
{
	public static readonly FuzzTarget[] All =
	[
		new ClientHelloTarget(),
		new ServerHelloTarget(),
		new ExtensionTarget(),
		new CertificateTarget(),
		new MessageTarget(),
		new EchConfigTarget(),
		new EchInnerTarget(),
		new DtlsRecordTarget(),
		new StreamRecordTarget(),
		new ReassemblerTarget(),
		new StatelessTarget(),
		new ServerFlightTarget(),
		new ClientFlightTarget(),
		new TranscriptTarget(),
		new PostHandshakeTarget()
	];

	/// <summary>The targets that the semicolon-separated globs match, all for null.</summary>
	public static List<FuzzTarget> Select(string? patterns)
	{
		return [.. All.Where(target => patterns is null || Glob.MatchesAny(patterns, target.Name))];
	}

	public static FuzzTarget Find(string name)
	{
		return All.FirstOrDefault(target => target.Name == name || FileName(target) == name) ?? throw new FuzzException($"No target {name}; list shows them.");
	}

	public static string FileName(FuzzTarget target)
	{
		return target.Name.Replace('/', '-');
	}
}

internal sealed record Failure(string Target, string Kind, string Signature, string Message, string Details, string Reproducer, int Length);

internal readonly record struct Execution(string? Outcome, Failure? Failure, long Allocated = 0);

/// <summary>Runs one input of a target with the checks that apply to every target: what escapes, how much it allocates and, given a limit, how long it takes.</summary>
internal static class Executor
{
	/// <summary>Additional allocation budget per byte of input or extra wire data.</summary>
	public const int AllocationPerByte = 64;

	public static Execution Execute(FuzzTarget target, byte[] input, TimeSpan? slow)
	{
		AllocationMeter meter = new();
		long started = Stopwatch.GetTimestamp();
		string outcome;
		try
		{
			outcome = target.Run(input, meter);
		}
		catch (Exception exception)
		{
			return new Execution(null, Describe(target, input, exception));
		}

		TimeSpan elapsed = Stopwatch.GetElapsedTime(started);
		long allocated = meter.Allocated;
		long allowed = Allowed(target, input.Length, meter);
		if (allocated > allowed)
		{
			return new Execution(outcome, Fail(target, input, "allocation", $"allocation:{outcome}", $"{Measured(input.Length, meter)} allocated {allocated:N0} bytes, more than {allowed:N0} ({AllocationPerByte} per byte and {target.AllocationAllowance:N0}); outcome {outcome}.", ""));
		}

		if (slow is { } limit && elapsed > limit)
		{
			return new Execution(outcome, Fail(target, input, "slow", $"slow:{outcome}", $"The input of {input.Length} bytes took {elapsed.TotalSeconds:F1} s, more than {limit.TotalSeconds:F1} s; outcome {outcome}.", ""));
		}

		return new Execution(outcome, null, allocated);
	}

	/// <summary>Runs one input for libFuzzer and throws on excess allocation, which libFuzzer records as a crash.</summary>
	public static void ExecuteOrThrow(FuzzTarget target, ReadOnlySpan<byte> input)
	{
		AllocationMeter meter = new();
		string outcome = target.Run(input, meter);
		long allowed = Allowed(target, input.Length, meter);
		if (meter.Allocated > allowed)
		{
			throw new InvariantException($"{Measured(input.Length, meter)} allocated {meter.Allocated:N0} bytes, more than {allowed:N0}; outcome {outcome}.");
		}
	}

	private static long Allowed(FuzzTarget target, int length, AllocationMeter meter)
	{
		return (AllocationPerByte * (length + meter.Received)) + target.AllocationAllowance;
	}

	private static string Measured(int length, AllocationMeter meter)
	{
		return meter.Received is 0 ? $"The input of {length} bytes" : $"The input of {length} bytes, with {meter.Received:N0} bytes received beyond it,";
	}

	public static Failure Describe(FuzzTarget target, byte[] input, Exception exception)
	{
		bool invariant = exception is InvariantException;
		string kind = invariant ? "invariant" : "exception";
		string where = FirstLibraryFrame(exception) ?? "";
		string signature = invariant ? $"invariant:{FuzzTarget.Normalize(exception.Message)}" : $"{exception.GetType().Name}@{where}";
		return Fail(target, input, kind, signature, $"{exception.GetType().Name}: {exception.Message}", exception.ToString());
	}

	private static Failure Fail(FuzzTarget target, byte[] input, string kind, string signature, string message, string details)
	{
		return new Failure(target.Name, kind, signature, message, details, "", input.Length);
	}

	/// <summary>The first frame in the library's code, which tells one defect from another better than the message does.</summary>
	private static string? FirstLibraryFrame(Exception exception)
	{
		for (Exception? current = exception; current is not null; current = current.InnerException)
		{
			StackTrace trace = new(current, fNeedFileInfo: false);
			foreach (StackFrame frame in trace.GetFrames())
			{
				if (DiagnosticMethodInfo.Create(frame) is { DeclaringTypeName: { } type } method && type.StartsWith("Tls.", StringComparison.Ordinal))
				{
					return $"{type.Substring(type.LastIndexOf('.') + 1)}.{method.Name}";
				}
			}
		}

		return null;
	}

	/// <summary>Saves the input and failure details under a signature-derived filename and records the relative reproducer path.</summary>
	public static Failure Save(Failure failure, byte[] input, string directory, string root)
	{
		Directory.CreateDirectory(directory);
		string id = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(failure.Signature))).Substring(0, 12);
		string path = Path.Combine(directory, $"{id}.bin");
		File.WriteAllBytes(path, input);
		string relative = Path.GetRelativePath(root, path).Replace('\\', '/');
		File.WriteAllText(Path.ChangeExtension(path, ".txt"), $"""
			Target: {failure.Target}
			Kind: {failure.Kind}
			Signature: {failure.Signature}
			Input: {input.Length} bytes: {Hex.Of(input, 256)}
			Reproduce: dotnet run --project eng/Fuzz -c Release -- repro {relative}

			{failure.Message}

			{failure.Details}
			""");
		return failure with { Reproducer = relative };
	}
}

/// <summary>Runs seeded corpus mutations until the time or execution limit is reached.</summary>
internal sealed class MutationalRun(FuzzTarget target, int seed, TimeSpan duration, long? runs, TimeSpan slow, string failures, string root)
{
	private const int MaxCorpus = 2048;

	private readonly List<byte[]> _corpus = [];
	private readonly HashSet<string> _outcomes = [];
	private readonly Dictionary<string, Failure> _failures = [];

	/// <summary>When the input running now started, for the watchdog; 0 between inputs.</summary>
	public long InputStarted;

	/// <summary>The input running now, which the watchdog saves on a hang.</summary>
	public byte[] Current = [];

	public FuzzTarget Target => target;

	public TargetResult Run(IEnumerable<byte[]> seeds)
	{
		Random random = new(seed ^ StableHash(target.Name));
		Mutator mutator = new(random);
		long started = Stopwatch.GetTimestamp();
		long executions = 0;
		foreach (byte[] input in seeds)
		{
			Execution execution = Execute(input, warm: false);
			++executions;
			Keep(input, execution);
		}

		int seedCount = _corpus.Count;
		if (_corpus.Count is 0)
		{
			_corpus.Add([]);
		}

		while (runs is { } limit ? executions < limit : Stopwatch.GetElapsedTime(started) < duration)
		{
			byte[] parent = _corpus[random.Next(_corpus.Count)];
			byte[] child = mutator.Mutate(target, parent, _corpus);
			Execution execution = Execute(child, warm: true);
			++executions;
			Keep(child, execution);
		}

		return new TargetResult(target.Name, "built-in", Stopwatch.GetElapsedTime(started).TotalSeconds, executions, seedCount, _corpus.Count, _outcomes.Count, null, [.. _failures.Values]);
	}

	private Execution Execute(byte[] input, bool warm)
	{
		Current = input;
		Volatile.Write(ref InputStarted, Stopwatch.GetTimestamp());
		Execution execution = Executor.Execute(target, input, warm ? slow : null);
		Volatile.Write(ref InputStarted, 0);
		if (execution.Failure is { } failure && !_failures.ContainsKey(failure.Signature))
		{
			Failure saved = Executor.Save(failure, input, failures, root);
			_failures[failure.Signature] = saved;
			Console.WriteLine($"FAIL {target.Name}: {failure.Message} ({saved.Reproducer})");
		}

		return execution;
	}

	private void Keep(byte[] input, Execution execution)
	{
		if (execution.Outcome is not { } outcome || !_outcomes.Add(outcome))
		{
			return;
		}

		if (_corpus.Count < MaxCorpus)
		{
			_corpus.Add(input);
		}
		else
		{
			_corpus[StableHash(outcome) & (MaxCorpus - 1)] = input;
		}
	}

	public IReadOnlyList<byte[]> Corpus => _corpus;

	/// <summary>FNV-1a over UTF-16 code units, nonnegative and, unlike string.GetHashCode, the same in every process.</summary>
	public static int StableHash(string text)
	{
		uint hash = 2166136261;
		foreach (char c in text)
		{
			hash = (hash ^ c) * 16777619;
		}

		return (int)(hash & 0x7FFFFFFF);
	}
}

/// <remarks>
/// <paramref name="Features" /> records libFuzzer's maximum reported feature count (ft), including instrumented edges and hit-count buckets, or null in built-in mode.
/// libFuzzer's cov counts only the edges of the driver, as SharpFuzz reports .NET edges as extra counters.
/// </remarks>
internal sealed record TargetResult(string Target, string Mode, double Seconds, long Executions, int Seeds, int Corpus, int Outcomes, long? Features, List<Failure> Failures);

internal sealed class FuzzException(string message) : Exception(message);
