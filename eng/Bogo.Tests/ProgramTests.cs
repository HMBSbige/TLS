using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Bogo.Tests;

public class ProgramTests
{
	private const string Pinned = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

	/// <param name="commit">Revision recorded in run metadata, independent of the lock-file pin.</param>
	/// <param name="failed">The tests that both passes list as failed.</param>
	/// <param name="lost">Failed test omitted from an incomplete run.</param>
	/// <param name="expected">Comma-separated entries written to ExpectedFailures.</param>
	[Test]
	// The results are of commit a, before the pinned commit added New, which the expected failures already list.
	[Arguments("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Old", null, "Old,New")]
	// The run is incomplete: Lost still fails.
	[Arguments(Pinned, "Old,Lost", "Lost", "Old,Lost")]
	// An empty shard can produce two empty result sets.
	[Arguments(Pinned, "", null, "Elsewhere")]
	public async Task CheckFix_OfResultsThatDoNotTellAStaleEntry_RefusesAndLeavesTheConfigAlone(string commit, string failed, string? lost, string expected)
	{
		using Repository repository = new();
		repository.WriteRun(commit, failed.Split(',', StringSplitOptions.RemoveEmptyEntries));
		if (lost is not null)
		{
			repository.RemoveResult(lost);
		}

		string config = repository.WriteConfig(expected.Split(','));

		int exit = Program.Check(repository.Paths, ["--fix"]);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(await File.ReadAllTextAsync(repository.Paths.Config)).IsEqualTo(config);
	}

	[Test]
	public async Task Check_CountsEachOutcome_SoThatTheCountsAddUpToTheTestsSelected()
	{
		using Repository repository = new();
		repository.WriteRun(Pinned, "Old", "Lost");
		repository.RemoveResult("Lost");
		repository.WriteConfig("Old", "Lost");

		_ = Program.Check(repository.Paths, []);

		string summary = (TestContext.Current?.GetStandardOutput() ?? "").ReplaceLineEndings("\n").Split('\n').Single(static line => line.StartsWith("Selected ", StringComparison.Ordinal));
		// The counts follow the colon or a comma, which leaves out the exit code in "skipped (89)".
		int total = Regex.Matches(summary, @"(?<=[:,] )\d+").Sum(static match => int.Parse(match.ValueSpan, CultureInfo.InvariantCulture));
		await Assert.That(summary).StartsWith("Selected 2: 0 passed, 1 failed, 0 skipped (89), 0 disabled, 1 without a result. ");
		await Assert.That(total).IsEqualTo(2);
	}

	[Test]
	public async Task CheckFix_OfAFullRunOfThePinnedCommit_RemovesTheStaleEntries()
	{
		using Repository repository = new();
		repository.WriteRun(Pinned, "Old");
		repository.WriteConfig("Old", "Gone");

		int exit = Program.Check(repository.Paths, ["--fix"]);

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(BogoConfig.Load(repository.Paths.Config).ExpectedFailures.Single().Tests.Single()).IsEqualTo("Old");
	}

	[Test]
	public async Task CheckFix_AppendsTheReportToTheSpecifiedStepSummary()
	{
		using Repository repository = new();
		repository.WriteRun(Pinned, "Old");
		repository.WriteConfig("Old");
		string summary = Path.Combine(repository.Paths.Root, "summary.md");
		await File.WriteAllTextAsync(summary, "Earlier results\n");
		BogoPaths paths = new(repository.Paths.Root, repository.Paths.Protocol, summary);

		int exit = Program.Check(paths, ["--fix"]);

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(await File.ReadAllTextAsync(summary)).IsEqualTo("Earlier results\n" + await File.ReadAllTextAsync(paths.Report));
	}

	[Test]
	public async Task CheckFix_KeepsTheIntermittentEntriesThatPass()
	{
		using Repository repository = new();
		repository.WriteRun(Pinned, "Old");
		repository.AddPassed("Lucky");
		await File.WriteAllTextAsync(repository.Paths.Config, BogoConfig.Parse("""
			{
			  "ExpectedFailures": {
			    "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": ["Old", "Gone"] },
			    "race": { "Kind": "bogo-specific", "Intermittent": true, "Reason": "It races.", "Tests": ["Lucky", "Gone"] }
			  }
			}
			""").Format());

		int exit = Program.Check(repository.Paths, ["--fix"]);

		await Assert.That(exit).IsEqualTo(0);
		BogoConfig config = BogoConfig.Load(repository.Paths.Config);
		await Assert.That(config.ExpectedFailures.Select(static category => (category.Id, category.Tests.Single()))).IsSequenceEqualTo([("timing", "Old"), ("race", "Lucky")]);
		await Assert.That(config.ExpectedFailures[1].Intermittent).IsTrue();
	}

	[Test]
	public async Task Format_KeepsIntermittent()
	{
		using Repository repository = new();
		await File.WriteAllTextAsync(repository.Paths.Config, """{"ExpectedFailures": {"race": {"Kind": "bogo-specific", "Intermittent": true, "Reason": "It races.", "Tests": ["Lucky"]}}}""");

		int exit = Program.Format(repository.Paths);

		BogoConfig config = BogoConfig.Load(repository.Paths.Config);
		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(config.IsFormatted).IsTrue();
		await Assert.That(config.Errors).IsEmpty();
		await Assert.That(config.ExpectedFailures.Single().Intermittent).IsTrue();
		await Assert.That(await File.ReadAllTextAsync(repository.Paths.Config)).Contains("\n      \"Kind\": \"bogo-specific\",\n      \"Intermittent\": true,\n");
	}

	[Test]
	[Arguments("[]")]
	[Arguments("""{ "repository": "https://boringssl.googlesource.com/boringssl", "branch": "main" }""")]
	[Arguments("""{ "repository": "https://boringssl.googlesource.com/boringssl", "branch": "main", "commit": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" }""")]
	public async Task LoadLock_OfAMalformedFile_ThrowsInvalidData(string json)
	{
		using Repository repository = new();
		await File.WriteAllTextAsync(repository.Paths.Lock, json);

		await Assert.That(() => BoringSslLock.Load(repository.Paths.Lock)).ThrowsExactly<InvalidDataException>();
	}

	private sealed class Repository : IDisposable
	{
		public Repository()
		{
			Paths = new BogoPaths(Path.Combine(Path.GetTempPath(), "bogo-tests", Guid.NewGuid().ToString("N")), BogoProtocol.Dtls);
			Directory.CreateDirectory(Paths.ShimDirectory);
			Directory.CreateDirectory(Paths.Output);
			File.WriteAllText(Paths.Lock, $$"""{ "repository": "https://boringssl.googlesource.com/boringssl", "branch": "main", "commit": "{{Pinned}}" }""");
		}

		public BogoPaths Paths { get; }

		/// <summary>Writes a full run of a commit in which each given test fails in both passes.</summary>
		public void WriteRun(string commit, params string[] failed)
		{
			new RunInfo(commit, "A commit", "go1.27.3", "10.0.403", "Test OS", DateTimeOffset.UnixEpoch, 1, BogoProtocol.Dtls.DefaultSelection, "", []).Write(Paths.RunInfo);
			File.WriteAllText(Paths.Catalog, "[]");
			File.WriteAllText(Paths.Explanations, Results(failed, $"unexpected error\nextra stderr:\n{RunnerOutput.ExplanationMarker}{{\"missing\":[]}}\n"));
			File.WriteAllText(Paths.Results, Results(failed, "unexpected failure"));
		}

		public string WriteConfig(params string[] tests)
		{
			string list = string.Join(", ", tests.Select(static test => $"\"{test}\""));
			string config = BogoConfig.Parse($$"""{ "ExpectedFailures": { "timing": { "Kind": "bogo-specific", "Reason": "It waits.", "Tests": [{{list}}] } } }""").Format();
			File.WriteAllText(Paths.Config, config);
			return config;
		}

		public void AddPassed(string name)
		{
			AddTest(Paths.Explanations, name, new JsonObject { ["actual"] = "FAIL", ["error"] = $"unexpected error\nextra stderr:\n{RunnerOutput.ExplanationMarker}{{\"missing\":[]}}\n" });
			AddTest(Paths.Results, name, new JsonObject { ["actual"] = "PASS" });
		}

		/// <summary>Takes a test out of the run's results, as a runner that stopped before it does.</summary>
		public void RemoveResult(string name)
		{
			JsonNode results = JsonNode.Parse(File.ReadAllText(Paths.Results)) ?? throw new InvalidDataException("No results.");
			JsonObject tests = results["tests"]?.AsObject() ?? throw new InvalidDataException("No tests.");
			if (!tests.Remove(name))
			{
				throw new InvalidDataException($"No result for {name}.");
			}

			File.WriteAllText(Paths.Results, results.ToJsonString());
		}

		public void Dispose()
		{
			Directory.Delete(Paths.Root, recursive: true);
		}

		private static void AddTest(string path, string name, JsonObject result)
		{
			JsonNode results = JsonNode.Parse(File.ReadAllText(path)) ?? throw new InvalidDataException("No results.");
			(results["tests"]?.AsObject() ?? throw new InvalidDataException("No tests."))[name] = result;
			File.WriteAllText(path, results.ToJsonString());
		}

		private static string Results(string[] failed, string error)
		{
			JsonObject tests = [];
			foreach (string name in failed)
			{
				tests[name] = new JsonObject { ["actual"] = "FAIL", ["error"] = error };
			}

			return new JsonObject { ["tests"] = tests }.ToJsonString();
		}
	}
}
