using RfcTrace.Model;
using RfcTrace.Reporting;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace RfcTrace.Changes;

/// <summary>How a requirement that both reports have differs between them; <paramref name="Fields"/> are the fields of the requirement as written that differ, by their JSON names.</summary>
internal sealed record RequirementChange(ReportedRequirement Before, ReportedRequirement After, IReadOnlyList<string> Fields)
{
	public string Id => After.Id;

	/// <summary>Whether the status or its source changed for some protocol, or the requirement concerns other protocols.</summary>
	public bool StatusChanged => ReportComparison.Statuses(Before) != ReportComparison.Statuses(After);

	public IReadOnlyList<string> AddedImplementation => [.. After.Implementation.Except(Before.Implementation, StringComparer.Ordinal)];

	public IReadOnlyList<string> RemovedImplementation => [.. Before.Implementation.Except(After.Implementation, StringComparer.Ordinal)];

	public IReadOnlyList<string> AddedTests => [.. Names(After.Tests).Except(Names(Before.Tests), StringComparer.Ordinal)];

	public IReadOnlyList<string> RemovedTests => [.. Names(Before.Tests).Except(Names(After.Tests), StringComparer.Ordinal)];

	public IReadOnlyList<string> AddedIndirectTests => [.. Names(After.IndirectTests).Except(Names(Before.IndirectTests), StringComparer.Ordinal)];

	public IReadOnlyList<string> RemovedIndirectTests => [.. Names(Before.IndirectTests).Except(Names(After.IndirectTests), StringComparer.Ordinal)];

	/// <summary>The protocols it concerns now that had a direct test running them and have none now, as the tests were removed or now run other protocols.</summary>
	public IReadOnlyList<Protocol> LostLastTestFor => [.. ReportComparison.Concerned(After).Where(protocol => ReportComparison.HasTestOver(Before, protocol) && !ReportComparison.HasTestOver(After, protocol))];

	/// <summary>The protocols it concerns now that had no direct test running them and have one now.</summary>
	public IReadOnlyList<Protocol> GainedFirstTestFor => [.. ReportComparison.Concerned(After).Where(protocol => !ReportComparison.HasTestOver(Before, protocol) && ReportComparison.HasTestOver(After, protocol))];

	public bool LostLastTest => LostLastTestFor.Count > 0;

	public bool GainedFirstTest => GainedFirstTestFor.Count > 0;

	public bool ReportChanged => Before.Report != After.Report;

	/// <summary>Whether an assessment, the main one or that of a protocol, gained an untestable reason: an exemption from tests, which review should confirm.</summary>
	public bool BecameUntestable => ReportComparison.Untestables(Before.Requirement).Zip(ReportComparison.Untestables(After.Requirement)).Any(pair => pair.First.Text is null && pair.Second.Text is not null);

	public bool IsEmpty => !StatusChanged && !ReportChanged && Fields.Count is 0 && AddedImplementation.Count is 0 && RemovedImplementation.Count is 0
		&& AddedTests.Count is 0 && RemovedTests.Count is 0 && AddedIndirectTests.Count is 0 && RemovedIndirectTests.Count is 0 && !LostLastTest && !GainedFirstTest;

	private static IEnumerable<string> Names(List<ReportedTest> tests)
	{
		return tests.Select(static test => test.Name);
	}
}

/// <param name="Added">The requirements that only the current report has, in its order.</param>
/// <param name="Removed">The requirements that only the base report has, in its order.</param>
/// <param name="Changed">The requirements that differ, in the order of the current report.</param>
internal sealed record ReportComparison(IReadOnlyList<ReportedRequirement> Added, IReadOnlyList<ReportedRequirement> Removed, IReadOnlyList<RequirementChange> Changed)
{
	public static ReportComparison Compare(ReportDocument before, ReportDocument after)
	{
		Dictionary<string, ReportedRequirement> old = Index(before);
		Dictionary<string, ReportedRequirement> now = Index(after);
		List<ReportedRequirement> added = [.. now.Values.Where(requirement => !old.ContainsKey(requirement.Id))];
		List<ReportedRequirement> removed = [.. old.Values.Where(requirement => !now.ContainsKey(requirement.Id))];
		List<RequirementChange> changed = [];
		foreach (ReportedRequirement requirement in now.Values)
		{
			if (old.TryGetValue(requirement.Id, out ReportedRequirement? previous))
			{
				RequirementChange change = new(previous, requirement, DifferentFields(previous, requirement));
				if (!change.IsEmpty)
				{
					changed.Add(change);
				}
			}
		}

		return new ReportComparison(added, removed, changed);
	}

	/// <summary>The status and its source for each protocol, as one string to compare: "tls conforming anchor; dtls not-applicable written".</summary>
	public static string Statuses(ReportedRequirement requirement)
	{
		return string.Join("; ", requirement.Protocols.Select(pair => $"{pair.Key} {pair.Value.Status} {pair.Value.StatusSource}"));
	}

	/// <summary>The protocols that a requirement concerns, in the order of <see cref="Model.Protocols.All"/>.</summary>
	public static IEnumerable<Protocol> Concerned(ReportedRequirement requirement)
	{
		return Model.Protocols.All.Where(protocol => requirement.Protocols.ContainsKey(Model.Names.Of(protocol)));
	}

	/// <summary>Whether a test that runs a protocol covers a requirement directly.</summary>
	public static bool HasTestOver(ReportedRequirement requirement, Protocol protocol)
	{
		return requirement.Tests.Any(test => test.Protocols.Contains(Model.Names.Of(protocol)));
	}

	/// <summary>Yields the main untestable reason with an empty label, followed by the reasons labelled TLS and DTLS.</summary>
	public static IEnumerable<(string Label, string? Text)> Untestables(Requirement requirement)
	{
		yield return ("", MarkdownReport.JoinSentences(requirement.Untestable));
		foreach (Protocol protocol in Model.Protocols.All)
		{
			yield return (Model.Names.Display(protocol), MarkdownReport.JoinSentences(requirement.OwnAssessment(protocol)?.Untestable));
		}
	}

	/// <summary>The requirements by ID in the order of the report; of an ID listed twice, the first.</summary>
	private static Dictionary<string, ReportedRequirement> Index(ReportDocument document)
	{
		Dictionary<string, ReportedRequirement> index = new(StringComparer.Ordinal);
		foreach (ReportedRequirement requirement in document.Requirements)
		{
			index.TryAdd(requirement.Id, requirement);
		}

		return index;
	}

	/// <summary>The fields that differ, by their JSON names; those of the assessment of a protocol as tls.status and so on.</summary>
	private static List<string> DifferentFields(ReportedRequirement before, ReportedRequirement after)
	{
		Dictionary<string, JsonElement> old = Flatten(ReportJson.ToElement(before.Requirement));
		Dictionary<string, JsonElement> now = Flatten(ReportJson.ToElement(after.Requirement));
		List<string> names = [.. now.Keys];
		names.AddRange(old.Keys.Where(name => !names.Contains(name)));
		return [.. names.Where(name => !(old.TryGetValue(name, out JsonElement a) && now.TryGetValue(name, out JsonElement b) && JsonElement.DeepEquals(a, b)))];
	}

	/// <summary>The properties of a requirement, with those of the assessment of each protocol in place of the object that holds them.</summary>
	private static Dictionary<string, JsonElement> Flatten(JsonElement requirement)
	{
		Dictionary<string, JsonElement> properties = new(StringComparer.Ordinal);
		foreach (JsonProperty property in requirement.EnumerateObject())
		{
			if (Model.Protocols.All.Any(protocol => Model.Names.Of(protocol) == property.Name) && property.Value.ValueKind is JsonValueKind.Object)
			{
				foreach (JsonProperty field in property.Value.EnumerateObject())
				{
					properties.Add($"{property.Name}.{field.Name}", field.Value);
				}

				// An assessment without fields is not the same as none: its protocol derives its status rather than taking the main fields.
				if (!property.Value.EnumerateObject().Any())
				{
					properties.Add(property.Name, property.Value);
				}
			}
			else
			{
				properties.Add(property.Name, property.Value);
			}
		}

		return properties;
	}
}

internal static class ReportComparisonMarkdown
{
	public const string Heading = "## Conformance report diff";

	public static string Write(ReportComparison comparison, ReportDocument before, ReportDocument after, string beforeDescription, string afterDescription)
	{
		StringBuilder markdown = new();
		markdown.Append($"{Heading}\n\n");
		markdown.Append($"Compares the report of {beforeDescription} with that of {afterDescription}.\n\n");
		WriteTotals(markdown, before, after);
		if (comparison is { Added.Count: 0, Removed.Count: 0, Changed.Count: 0 })
		{
			markdown.Append("\nNo requirement changed.\n");
			return markdown.ToString();
		}

		// Each requirement is listed once, under the first heading that fits it, with all its changes.
		List<RequirementChange> lost = [.. comparison.Changed.Where(change => change.LostLastTest)];
		List<RequirementChange> status = [.. comparison.Changed.Where(change => !change.LostLastTest && change.StatusChanged)];
		List<RequirementChange> untestable = [.. comparison.Changed.Where(change => !change.LostLastTest && !change.StatusChanged && change.BecameUntestable)];
		List<RequirementChange> other = [.. comparison.Changed.Where(change => !change.LostLastTest && !change.StatusChanged && !change.BecameUntestable)];
		WriteChanges(markdown, "Lost their last direct test", lost);
		WriteChanges(markdown, "Status changed", status);
		WriteChanges(markdown, "Declared untestable", untestable);
		if (comparison.Added.Count > 0)
		{
			markdown.Append($"\n### Added ({comparison.Added.Count})\n\n");
			foreach (ReportedRequirement requirement in comparison.Added)
			{
				markdown.Append($"- {requirement.Id}: {Status(requirement)}; {Tests(requirement)}{Untestable(requirement)}\n");
			}
		}

		if (comparison.Removed.Count > 0)
		{
			markdown.Append($"\n### Removed ({comparison.Removed.Count})\n\n");
			foreach (ReportedRequirement requirement in comparison.Removed)
			{
				markdown.Append($"- {requirement.Id}: was {Status(requirement)}; {Tests(requirement)}{Untestable(requirement)}\n");
			}
		}

		WriteChanges(markdown, "Other changes", other);
		return markdown.ToString();
	}

	public static string WriteWithoutBase(string reason, ReportDocument after, string beforeDescription, string afterDescription)
	{
		return $"{Heading}\n\nCompares the report of {beforeDescription} with that of {afterDescription}.\n\n{reason} There is nothing to compare with: "
			+ $"{Plural.Of(after.Requirements.Count, "requirement is", "requirements are")} new.\n";
	}

	private static void WriteChanges(StringBuilder markdown, string heading, List<RequirementChange> changes)
	{
		if (changes.Count is 0)
		{
			return;
		}

		markdown.Append($"\n### {heading} ({changes.Count})\n\n");
		foreach (RequirementChange change in changes)
		{
			markdown.Append($"- {change.Id}: {string.Join("; ", Describe(change))}\n");
		}
	}

	/// <summary>Writes, for each protocol, the number of the requirements that concern it by status, in the base and now.</summary>
	private static void WriteTotals(StringBuilder markdown, ReportDocument before, ReportDocument after)
	{
		List<string> known = [.. MarkdownReport.StatusOrder.Select(Names.Of), Names.Undetermined];
		bool header = false;
		foreach (Protocol protocol in Model.Protocols.All)
		{
			string key = Names.Of(protocol);
			Dictionary<string, int> old = Totals(before, key);
			Dictionary<string, int> now = Totals(after, key);
			List<string> statuses = [.. known.Where(name => now.ContainsKey(name) || old.ContainsKey(name)), .. now.Keys.Union(old.Keys).Where(name => !known.Contains(name)).Order(StringComparer.Ordinal)];
			if (statuses.Count is 0)
			{
				continue;
			}

			if (!header)
			{
				markdown.Append("| Protocol | Status | Base | Current | Change |\n| --- | --- | ---: | ---: | ---: |\n");
				header = true;
			}

			foreach (string name in statuses.Append("total"))
			{
				int a = name is "total" ? old.Values.Sum() : old.GetValueOrDefault(name);
				int b = name is "total" ? now.Values.Sum() : now.GetValueOrDefault(name);
				string delta = b - a is 0 ? "" : (b - a).ToString("+0;-0", CultureInfo.InvariantCulture);
				markdown.Append($"| {Names.Display(protocol)} | {name} | {a} | {b} | {delta} |\n");
			}
		}
	}

	private static Dictionary<string, int> Totals(ReportDocument document, string protocol)
	{
		Dictionary<string, int> totals = new(StringComparer.Ordinal);
		foreach (ReportedRequirement requirement in document.Requirements)
		{
			if (requirement.Protocols.GetValueOrDefault(protocol) is ReportedStatus status)
			{
				totals[status.Status] = totals.GetValueOrDefault(status.Status) + 1;
			}
		}

		return totals;
	}

	private static List<string> Describe(RequirementChange change)
	{
		List<string> parts = [];
		if (change.StatusChanged)
		{
			parts.Add(StatusChange(change));
		}

		if (change.ReportChanged)
		{
			parts.Add($"moved from report {change.Before.Report ?? "(none)"} to {change.After.Report ?? "(none)"}");
		}

		AddList(parts, "implementation", change.AddedImplementation, change.RemovedImplementation);
		AddList(parts, "tests", change.AddedTests, change.RemovedTests);
		AddList(parts, "indirect tests", change.AddedIndirectTests, change.RemovedIndirectTests);
		// The protocols are named only when the requirement keeps a direct test, or had one before, that runs another protocol.
		if (change.LostLastTest)
		{
			parts.Add(change.After.Tests.Count is 0 ? "no direct test left" : $"no direct test over {Model.Protocols.Display(change.LostLastTestFor)} left");
		}

		if (change.GainedFirstTest)
		{
			parts.Add(change.Before.Tests.Count is 0 ? "its first direct test" : $"its first direct test over {Model.Protocols.Display(change.GainedFirstTestFor)}");
		}

		// The untestable text is shown in full, as it exempts the requirement from tests, which review should see.
		foreach (((string label, string? old), (_, string? now)) in ReportComparison.Untestables(change.Before.Requirement).Zip(ReportComparison.Untestables(change.After.Requirement)))
		{
			string forProtocol = label.Length is 0 ? "" : $" for {label}";
			switch (old, now)
			{
				case (null, string text):
					parts.Add($"declared untestable{forProtocol}: \"{text}\"");
					break;
				case (string text, null):
					parts.Add($"no longer declared untestable{forProtocol} (was \"{text}\")");
					break;
				case (string was, string text) when was != text:
					parts.Add($"why untestable{forProtocol} changed: was \"{was}\", now \"{text}\"");
					break;
			}
		}

		List<string> fields = [.. change.Fields.Where(field => field is not "untestable" && !field.EndsWith(".untestable", StringComparison.Ordinal))];
		if (fields.Count > 0)
		{
			parts.Add($"{(fields.Count is 1 ? "field" : "fields")} {string.Join(", ", fields)} changed");
		}

		return parts;
	}

	/// <summary>The reasons of a requirement declared untestable, each after a separator; nothing for another.</summary>
	private static string Untestable(ReportedRequirement requirement)
	{
		return string.Concat(ReportComparison.Untestables(requirement.Requirement).Where(untestable => untestable.Text is not null)
			.Select(untestable => $"; declared untestable{(untestable.Label.Length is 0 ? "" : $" for {untestable.Label}")}: \"{untestable.Text}\""));
	}

	private static void AddList(List<string> parts, string name, IReadOnlyList<string> added, IReadOnlyList<string> removed)
	{
		List<string> items = [.. added.Select(item => "+" + Code(item)), .. removed.Select(item => "−" + Code(item))];
		if (items.Count > 0)
		{
			parts.Add($"{name} {string.Join(" ", items)}");
		}
	}

	/// <summary>The status of a requirement: one for all its protocols when they share it, else that of each, "TLS conforming (anchor), DTLS partial (written)".</summary>
	private static string Status(ReportedRequirement requirement)
	{
		List<(List<Protocol> Protocols, string Value)> groups = Model.Protocols.Group(ReportComparison.Concerned(requirement).Select(protocol => (protocol, Status(requirement.Protocols[Names.Of(protocol)]))));
		return groups switch
		{
			[] => "concerns no protocol",
			[(_, string single)] => single,
			_ => string.Join(", ", groups.Select(group => $"{Model.Protocols.Display(group.Protocols)} {group.Value}"))
		};
	}

	private static string Status(ReportedStatus status)
	{
		return status.StatusSource == status.Status ? status.Status : $"{status.Status} ({status.StatusSource})";
	}

	/// <summary>How the status changed: "status partial (written) → conforming (anchor)" when every protocol changed alike, else for each protocol that changed.</summary>
	private static string StatusChange(RequirementChange change)
	{
		List<Protocol> protocols = [.. Model.Protocols.All.Where(protocol => change.Before.Protocols.ContainsKey(Names.Of(protocol)) || change.After.Protocols.ContainsKey(Names.Of(protocol)))];
		List<(List<Protocol> Protocols, (string Before, string After) Value)> groups = Model.Protocols.Group(protocols.Select(protocol => (protocol, (Of(change.Before, protocol), Of(change.After, protocol)))));
		if (groups is [(_, (string before, string after))])
		{
			return $"status {before} → {after}";
		}

		return string.Join("; ", groups.Where(group => group.Value.Before != group.Value.After).Select(group => $"{Model.Protocols.Display(group.Protocols)} status {group.Value.Before} → {group.Value.After}"));

		static string Of(ReportedRequirement requirement, Protocol protocol)
		{
			return requirement.Protocols.GetValueOrDefault(Names.Of(protocol)) is ReportedStatus status ? Status(status) : "not concerned";
		}
	}

	private static string Tests(ReportedRequirement requirement)
	{
		int count = requirement.Tests.Count;
		return count is 0 ? "no direct test" : Plural.Of(count, "direct test", "direct tests");
	}

	private static string Code(string text)
	{
		return $"`{text}`";
	}
}
