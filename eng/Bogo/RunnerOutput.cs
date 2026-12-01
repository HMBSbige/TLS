using System.Text.Json;
using System.Text.RegularExpressions;

namespace Bogo;

/// <summary>What the runner reports for a test: PASS, FAIL or SKIP (the shim exited with 89).</summary>
internal enum RunnerStatus
{
	Pass,
	Fail,
	Skip
}

internal sealed record RunnerResult(RunnerStatus Status, string? Error);

/// <summary>A capability that a test lacks, as -bogo-explain reports it.</summary>
/// <param name="Capability">Capability ID from the shim catalog.</param>
/// <param name="Detail">The flag, or the message of the check that failed.</param>
internal sealed record Missing(string Capability, string Detail);

/// <summary>A bssl_shim check omitted from an executed test.</summary>
/// <param name="Check">The name of the check, by which the report counts the tests.</param>
/// <param name="Detail">Reason the shim omits this check.</param>
internal sealed record Unchecked(string Check, string Detail);

/// <summary>
/// Missing capabilities, expected error code and omitted checks for one selected test.
/// </summary>
internal sealed record Explanation(IReadOnlyList<Missing> Missing, string? ExpectedError, IReadOnlyList<Unchecked> Unchecked);

/// <summary>A capability of the shim's catalog (-bogo-capabilities).</summary>
internal sealed record CapabilityInfo(string Id, string Description, bool AtRuntime, bool IsProblem);

internal static partial class RunnerOutput
{
	/// <summary>Prefix shared with the shim's ShimExplanation.Marker.</summary>
	public const string ExplanationMarker = "BOGO-EXPLAIN ";

	/// <summary>Reads the tests of the runner's -json-output.</summary>
	/// <exception cref="InvalidDataException">The JSON lacks a valid tests object or contains an invalid or duplicate result.</exception>
	public static Dictionary<string, RunnerResult> ReadResults(string path)
	{
		using JsonDocument document = JsonDocument.Parse(File.ReadAllText(path));
		if (document.RootElement.ValueKind is not JsonValueKind.Object || !document.RootElement.TryGetProperty("tests", out JsonElement tests) || tests.ValueKind is not JsonValueKind.Object)
		{
			throw new InvalidDataException($"{path} has no tests.");
		}

		Dictionary<string, RunnerResult> results = new(StringComparer.Ordinal);
		try
		{
			foreach (JsonProperty test in tests.EnumerateObject())
			{
				RunnerStatus status = (test.Value.TryGetProperty("actual", out JsonElement actual) ? actual.GetString() : null) switch
				{
					"PASS" => RunnerStatus.Pass,
					"FAIL" => RunnerStatus.Fail,
					"SKIP" => RunnerStatus.Skip,
					string other => throw new InvalidDataException($"{path}: {test.Name} has the result {other}."),
					null => throw new InvalidDataException($"{path}: {test.Name} has no result.")
				};
				string? error = test.Value.TryGetProperty("error", out JsonElement text) ? text.GetString() : null;
				results.Add(test.Name, new RunnerResult(status, error));
			}
		}
		catch (Exception exception) when (exception is InvalidOperationException or ArgumentException)
		{
			throw new InvalidDataException($"{path} does not read: {exception.Message}", exception);
		}

		return results;
	}

	/// <summary>
	/// Reads the shim's marked JSON line from stderr after "--- DONE ---" and the expected error code from the runner's "want" section.
	/// </summary>
	/// <returns>Null when the error has no valid explanation, as when the shim crashed before it could write one.</returns>
	public static Explanation? ReadExplanation(string? error)
	{
		if (error is null || ExplanationLine.Match(error) is not { Success: true } line)
		{
			return null;
		}

		List<Missing> missing = [];
		List<Unchecked> leftOut = [];
		try
		{
			using JsonDocument document = JsonDocument.Parse(line.Groups["json"].Value);
			foreach (JsonElement item in document.RootElement.GetProperty("missing").EnumerateArray())
			{
				missing.Add(new Missing(item.GetProperty("capability").GetString() ?? "", item.GetProperty("detail").GetString() ?? ""));
			}

			if (document.RootElement.TryGetProperty("unchecked", out JsonElement checks))
			{
				foreach (JsonElement item in checks.EnumerateArray())
				{
					leftOut.Add(new Unchecked(item.GetProperty("check").GetString() ?? "", item.GetProperty("detail").GetString() ?? ""));
				}
			}
		}
		catch (Exception exception) when (exception is JsonException or KeyNotFoundException or InvalidOperationException)
		{
			return null;
		}

		string? expected = ExpectedError.Match(error) is { Success: true } want ? Regex.Unescape(want.Groups["code"].Value) : null;
		return new Explanation(missing, expected is "" ? null : expected, leftOut);
	}

	/// <summary>Reads the catalog that the shim writes with -bogo-capabilities.</summary>
	/// <exception cref="InvalidDataException">The text is not the catalog.</exception>
	public static Dictionary<string, CapabilityInfo> ReadCatalog(string json)
	{
		Dictionary<string, CapabilityInfo> catalog = new(StringComparer.Ordinal);
		try
		{
			using JsonDocument document = JsonDocument.Parse(json);
			foreach (JsonElement item in document.RootElement.EnumerateArray())
			{
				CapabilityInfo capability = new(item.GetProperty("id").GetString() ?? "", item.GetProperty("description").GetString() ?? "", item.GetProperty("atRuntime").GetBoolean(), item.GetProperty("isProblem").GetBoolean());
				catalog.Add(capability.Id, capability);
			}
		}
		catch (Exception exception) when (exception is JsonException or KeyNotFoundException or InvalidOperationException or ArgumentException)
		{
			throw new InvalidDataException($"The shim's catalog of capabilities does not read: {exception.Message}", exception);
		}

		return catalog;
	}

	[GeneratedRegex("^" + ExplanationMarker + @"(?<json>\{.*\})\r?$", RegexOptions.Multiline)]
	private static partial Regex ExplanationLine { get; }

	/// <summary>Expected shim error in the runner's Go-quoted <c>\tremote: ":CODE:"</c> field.</summary>
	[GeneratedRegex("""^\tremote: "(?<code>(?:[^"\\]|\\.)*)"(?: mapped to one of:| \(no specified mapping\))?\r?$""", RegexOptions.Multiline)]
	private static partial Regex ExpectedError { get; }
}
