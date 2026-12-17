namespace Bogo;

internal sealed class BogoPaths(string root, BogoProtocol protocol, string? stepSummary = null)
{
	public string Root { get; } = root;

	public BogoProtocol Protocol { get; } = protocol;

	public string ShimDirectory => Path.Combine(Root, "tests", "Tls.BogoShim");

	public string ShimProject => Path.Combine(ShimDirectory, "Tls.BogoShim.csproj");

	/// <summary>The runner's -shim-config, which also holds the expected failures that check compares the results with.</summary>
	public string Config => Path.Combine(ShimDirectory, Protocol.ConfigFile);

	public string Lock => Path.Combine(ShimDirectory, "boringssl.lock.json");

	/// <summary>The shallow checkout of the pinned BoringSSL commit.</summary>
	public string Checkout => Path.Combine(Root, "artifacts", "boringssl");

	public string Output => Path.Combine(Root, "artifacts", Protocol.OutputDirectory);

	/// <summary>What a run builds, which CI does not upload; the runs of both protocols share the runner.</summary>
	public string Bin => Path.Combine(Root, "artifacts", "bogo", "bin");

	public string Runner => Path.Combine(Bin, "runner.test" + ExecutableSuffix);

	/// <summary>Per-pass temporary directory for certificates the runner can leave behind on failure.</summary>
	public string Temp => Path.Combine(Output, "tmp");

	public string RunInfo => Path.Combine(Output, "run.json");

	/// <summary>Capability catalog emitted by -bogo-capabilities.</summary>
	public string Catalog => Path.Combine(Output, "capabilities.json");

	/// <summary>Results of -bogo-explain for every selected test, including disabled tests.</summary>
	public string Explanations => Path.Combine(Output, "explain.json");

	public string ExplanationLog => Path.Combine(Output, "explain.log");

	/// <summary>Chromium test results with the runner's error for each failure.</summary>
	public string Results => Path.Combine(Output, "results.json");

	public string RunnerLog => Path.Combine(Output, "runner.log");

	public string Report => Path.Combine(Output, "report.md");

	public string? StepSummary { get; } = stepSummary;

	public static string ExecutableSuffix => OperatingSystem.IsWindows() ? ".exe" : "";

	public string ShimOutput => Path.Combine(Bin, "shim");

	public string Shim => Path.Combine(ShimOutput, "Tls.BogoShim" + ExecutableSuffix);

	/// <summary>Repository-relative path with forward slashes.</summary>
	public string Relative(string path)
	{
		return Path.GetRelativePath(Root, path).Replace('\\', '/');
	}
}
