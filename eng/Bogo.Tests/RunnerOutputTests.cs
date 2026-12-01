namespace Bogo.Tests;

public class RunnerOutputTests
{
	/// <summary>The error that runner.go records for a -bogo-explain run of a test that expects the shim to fail.</summary>
	private const string ExplainedFailure = """
		unexpected error
		got:
			stderr:

			local: "use of closed network connection"
			child: "exit status 1"
			stdout:

		want:
			local: ""
			remote: ":TLSV1_ALERT_RECORD_OVERFLOW:" mapped to one of:
				remote alert record_overflow

		extra stderr:
		BOGO-EXPLAIN {"missing":[{"capability":"ocsp-stapling","detail":"-enable-ocsp-stapling"},{"capability":"unknown-flag","detail":"-foo"}]}

		""";

	[Test]
	[Arguments(ExplainedFailure, "ocsp-stapling=-enable-ocsp-stapling,unknown-flag=-foo", ":TLSV1_ALERT_RECORD_OVERFLOW:", "")]
	[Arguments("unexpected failure\ngot:\n\tstderr:\n\t\t\n\tlocal: \"EOF\"\n\tchild: \"exit status 1\"\n\tstdout: \n\nextra stderr:\nBOGO-EXPLAIN {\"missing\":[]}\n", "", null, "")]
	[Arguments("unexpected failure\nextra stderr:\nBOGO-EXPLAIN {\"missing\":[],\"unchecked\":[{\"check\":\"new-session\",\"detail\":\"No name.\"}]}\n", "", null, "new-session=No name.")]
	[Arguments("unexpected error\r\nwant:\r\n\tlocal: \"\"\r\n\tremote: \":WRONG_CURVE:\" (no specified mapping)\r\n\r\nextra stderr:\r\nBOGO-EXPLAIN {\"missing\":[]}\r\n", "", ":WRONG_CURVE:", "")]
	public async Task ReadExplanation_TakesWhatIsMissing_TheExpectedError_AndTheChecksLeftOut(string error, string missing, string? expectedError, string leftOut)
	{
		Explanation explanation = RunnerOutput.ReadExplanation(error) ?? throw new InvalidOperationException("No explanation.");

		await Assert.That(string.Join(",", explanation.Missing.Select(static item => $"{item.Capability}={item.Detail}"))).IsEqualTo(missing);
		await Assert.That(explanation.ExpectedError).IsEqualTo(expectedError);
		await Assert.That(string.Join(",", explanation.Unchecked.Select(static check => $"{check.Check}={check.Detail}"))).IsEqualTo(leftOut);
	}

	[Test]
	[Arguments(null)]
	[Arguments("unexpected failure\ngot:\n\tstderr:\n\t\tUnhandled exception\n")]
	[Arguments("extra stderr:\nBOGO-EXPLAIN {\"missing\":[{\"capability\":1}]}\n")]
	public async Task ReadExplanation_WithoutOne_IsNull(string? error)
	{
		await Assert.That(RunnerOutput.ReadExplanation(error)).IsNull();
	}

	[Test]
	public async Task ReadResults_ReadsTheStatusAndError()
	{
		string path = WriteTemporary("""
			{
			  "version": 3,
			  "tests": {
			    "A-DTLS": { "actual": "PASS", "expected": "PASS", "is_unexpected": false },
			    "B-DTLS": { "actual": "FAIL", "expected": "PASS", "is_unexpected": true, "error": "unexpected failure" },
			    "C-DTLS": { "actual": "SKIP", "expected": "SKIP", "is_unexpected": false }
			  }
			}
			""");
		try
		{
			Dictionary<string, RunnerResult> results = RunnerOutput.ReadResults(path);

			await Assert.That(results["A-DTLS"]).IsEqualTo(new RunnerResult(RunnerStatus.Pass, null));
			await Assert.That(results["B-DTLS"]).IsEqualTo(new RunnerResult(RunnerStatus.Fail, "unexpected failure"));
			await Assert.That(results["C-DTLS"].Status).IsEqualTo(RunnerStatus.Skip);
		}
		finally
		{
			File.Delete(path);
		}
	}

	[Test]
	[Arguments("[]")]
	[Arguments("""{ "tests": { "A": "PASS" } }""")]
	[Arguments("""{ "tests": { "A": { "actual": 1 } } }""")]
	[Arguments("""{ "tests": { "A": { "actual": "FAIL", "error": 1 } } }""")]
	[Arguments("""{ "tests": { "A": { "actual": "PASS" }, "A": { "actual": "FAIL" } } }""")]
	public async Task ReadResults_OfAMalformedFile_ThrowsInvalidData(string json)
	{
		string path = WriteTemporary(json);
		try
		{
			await Assert.That(() => RunnerOutput.ReadResults(path)).ThrowsExactly<InvalidDataException>();
		}
		finally
		{
			File.Delete(path);
		}
	}

	[Test]
	public async Task ReadCatalog_ReadsTheShimsCapabilities()
	{
		Dictionary<string, CapabilityInfo> catalog = RunnerOutput.ReadCatalog("""
			[
			  { "id": "mtu", "description": "An MTU.", "atRuntime": true, "isProblem": false },
			  { "id": "unknown-flag", "description": "A flag.", "atRuntime": false, "isProblem": true }
			]
			""");

		await Assert.That(catalog["mtu"]).IsEqualTo(new CapabilityInfo("mtu", "An MTU.", true, false));
		await Assert.That(catalog["unknown-flag"].IsProblem).IsTrue();
		await Assert.That(() => RunnerOutput.ReadCatalog("{}")).Throws<InvalidDataException>();
	}

	private static string WriteTemporary(string text)
	{
		string path = Path.GetTempFileName();
		File.WriteAllText(path, text);
		return path;
	}
}
