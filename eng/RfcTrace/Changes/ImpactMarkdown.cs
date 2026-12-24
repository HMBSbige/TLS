using RfcTrace.Model;
using RfcTrace.Reporting;
using System.Text;

namespace RfcTrace.Changes;

/// <summary>Writes what impact finds as Markdown: each affected requirement with its text, status, tests and the code that changed.</summary>
internal static class ImpactMarkdown
{
	/// <summary>The most lines of a snippet of code.</summary>
	public const int MaxSnippetLines = 40;

	public static string Write(IReadOnlyList<AffectedRequirement> affected, string before, string after)
	{
		StringBuilder markdown = new();
		markdown.Append("## Conformance impact\n\n");
		markdown.Append($"Compares the code of {before} with {after}. Changes to comments and whitespace do not count; added and removed anchors do.\n\n");
		if (affected.Count is 0)
		{
			markdown.Append("No change of code affects a requirement.\n");
			return markdown.ToString();
		}

		List<AffectedRequirement> review = [.. affected.Where(static requirement => requirement.NeedsReview)];
		List<AffectedRequirement> information = [.. affected.Where(static requirement => !requirement.NeedsReview)];

		markdown.Append($"{Plural.Of(affected.Count, "requirement is", "requirements are")} affected: {review.Count} to review, {information.Count} for information.\n");
		Dictionary<string, string> shown = new(StringComparer.Ordinal);
		if (review.Count > 0)
		{
			markdown.Append("\n### To review\n\n");
			markdown.Append("These lack a direct test over some protocol that they concern, or have a status other than conforming: check that what they say still holds.\n");
			foreach (AffectedRequirement requirement in review)
			{
				WriteRequirement(markdown, requirement, shown);
			}
		}

		if (information.Count > 0)
		{
			markdown.Append("\n### For information\n\n");
			markdown.Append("These are conforming and have direct tests over each protocol that they concern, which fail if the behavior regresses.\n");
			foreach (AffectedRequirement requirement in information)
			{
				WriteRequirement(markdown, requirement, shown);
			}
		}

		return markdown.ToString();
	}

	private static void WriteRequirement(StringBuilder markdown, AffectedRequirement affected, Dictionary<string, string> shown)
	{
		markdown.Append($"\n#### {affected.Id}\n\n");
		if (affected.Requirement is not LocatedRequirement located)
		{
			markdown.Append("No requirement file has this ID.\n");
		}
		else
		{
			Requirement requirement = located.Requirement;
			string?[] details = [requirement.Level, requirement.Kind is RequirementKind kind ? Names.Of(kind) : null, requirement.Applies is Applicability applies ? "applies to " + Names.Of(applies) : null];
			List<string> where = [$"{located.File.Content.Rfc.Display}", string.Join(", ", requirement.Sections.Select(section => MarkdownReport.FormatSection(section, located.File.Content.Rfc))), .. details.OfType<string>()];
			markdown.Append($"- {string.Join(", ", where)}\n");
			markdown.Append($"- Status: {Status(affected)}\n");
			markdown.Append($"- Tests: {Tests(affected.Tests, located.Protocols)}");
			if (affected.IndirectTests.Count > 0)
			{
				markdown.Append($"; indirectly: {Tests(affected.IndirectTests, located.Protocols)}");
			}

			markdown.Append('\n');
		}

		if (affected.NeedsReview)
		{
			// The reason of a requirement declared untestable is quoted last, and may end a sentence of its own.
			string reasons = string.Join(", and ", affected.ReviewReasons);
			markdown.Append($"- Review because {reasons}{(reasons.EndsWith('.') ? "" : ".")}\n");
		}

		if (affected.Requirement?.Requirement is Requirement written)
		{
			WriteText(markdown, written);
		}

		markdown.Append("\nChanges:\n");
		foreach (CodeChange change in affected.Changes)
		{
			WriteChange(markdown, affected.Id, change, shown);
		}
	}

	private static void WriteText(StringBuilder markdown, Requirement requirement)
	{
		if (requirement.Quote is string quote)
		{
			markdown.Append($"\n> {quote.ReplaceLineEndings("\n> ")}\n");
		}

		List<(string, List<string>?)> fields = [("Summary", requirement.Summary), .. Fields(requirement, ""), ("Children", requirement.Children)];
		foreach ((Protocol protocol, Assessment own) in requirement.OwnAssessments())
		{
			fields.AddRange(Fields(own, $" ({Names.Display(protocol)})"));
		}

		foreach ((string label, List<string>? text) in fields)
		{
			if (text is { Count: > 0 })
			{
				markdown.Append($"\n{label}: {string.Join("\n\n", text)}\n");
			}
		}
	}

	/// <summary>The fields of an assessment with their labels, each followed by a suffix: the protocol of an assessment of its own.</summary>
	private static List<(string, List<string>?)> Fields(IAssessment assessment, string suffix)
	{
		return
		[
			($"Reason{suffix}", assessment.Reason), ($"Basis{suffix}", assessment.Basis), ($"Severity{suffix}", assessment.Severity is Severity severity ? [Names.Of(severity)] : null),
			($"Fix{suffix}", assessment.Fix), ($"Superseded by{suffix}", assessment.SupersededBy), ($"Untestable{suffix}", assessment.Untestable), ($"Note{suffix}", assessment.Note)
		];
	}

	private static void WriteChange(StringBuilder markdown, string id, CodeChange change, Dictionary<string, string> shown)
	{
		string where = (change.Before, change.After) switch
		{
			(CodeLocation before, CodeLocation after) when before == after => $"{after}",
			(CodeLocation before, CodeLocation after) => $"{after}, was {before}",
			(null, CodeLocation after) => $"{after}",
			(CodeLocation before, null) => $"was {before}",
			_ => ""
		};
		string what = change.Kind switch
		{
			CodeChangeKind.TargetChanged => "The code an anchor marks changed",
			CodeChangeKind.AnchorAdded => "An anchor was added",
			CodeChangeKind.AnchorRemoved => "An anchor was removed",
			_ => change.BeforeText is null ? "A member the text mentions was added" : change.AfterText is null ? "A member the text mentions was removed" : "A member the text mentions changed"
		};
		markdown.Append($"\n- {what}: `{change.Member}` ({where})");
		string key = string.Join('\0', change.Kind, change.Member, change.Before, change.After, change.BeforeText, change.AfterText);
		if (shown.TryGetValue(key, out string? first))
		{
			markdown.Append($"; the same change as under {first}.\n");
			return;
		}

		shown.Add(key, id);
		markdown.Append('\n');
		(string language, List<string> lines) = (change.BeforeText, change.AfterText) switch
		{
			(string before, string after) => ("diff", TextDiff.Unified(before, after, MaxSnippetLines)),
			(string before, null) => ("csharp", TextDiff.Lines(before, MaxSnippetLines)),
			(null, string after) => ("csharp", TextDiff.Lines(after, MaxSnippetLines)),
			_ => ("", [])
		};
		if (lines.Count is 0)
		{
			return;
		}

		string fence = Fence(lines);
		markdown.Append($"\n{fence}{language}\n");
		foreach (string line in lines)
		{
			markdown.Append(line).Append('\n');
		}

		markdown.Append(fence).Append('\n');
	}

	/// <summary>A code fence longer than any run of backticks in the lines.</summary>
	public static string Fence(IEnumerable<string> lines)
	{
		int longest = 2;
		foreach (string line in lines)
		{
			int run = 0;
			foreach (char character in line)
			{
				run = character is '`' ? run + 1 : 0;
				longest = Math.Max(longest, run);
			}
		}

		return new string('`', longest + 1);
	}

	private static string Status(AffectedRequirement affected)
	{
		if (affected.Removed)
		{
			return "not in the requirement files any more";
		}

		List<(List<Protocol> Protocols, string Value)> groups = Protocols.Group((affected.Statuses ?? []).Select(status => (status.Protocol, Status(status.Status))));
		return groups switch
		{
			[] => Names.Undetermined,
			[(_, string single)] => single,
			_ => string.Join("; ", groups.Select(group => $"{Protocols.Display(group.Protocols)} {group.Value}"))
		};
	}

	private static string Status(DerivedStatus status)
	{
		return status switch
		{
			{ Status: RequirementStatus value, Source: var source } => $"{Names.Of(value)} ({Source(source)})",
			{ Problem: string problem } => problem,
			_ => Names.Undetermined
		};
	}

	private static string Source(StatusSource source)
	{
		return source switch
		{
			StatusSource.Written => "written",
			StatusSource.Anchor => "from an anchor",
			StatusSource.Basis => "from its basis",
			StatusSource.Rollup => "rolled up from its children",
			_ => "undetermined"
		};
	}

	/// <summary>
	/// The names of the tests, or none.
	/// A test is marked with the protocols it runs when they are not all of <paramref name="concerned"/>, the protocols of the requirement.
	/// </summary>
	private static string Tests(IReadOnlyList<CoveringTest> tests, IReadOnlyList<Protocol> concerned)
	{
		return tests.Count is 0 ? "none" : string.Join(", ", tests.Select(test => $"`{test.Name}`{test.Marks(concerned)}"));
	}
}
