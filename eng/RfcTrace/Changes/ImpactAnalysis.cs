using Microsoft.CodeAnalysis;
using RfcTrace.Anchors;
using RfcTrace.Checking;
using RfcTrace.Code;
using RfcTrace.Model;
using RfcTrace.Reporting;

namespace RfcTrace.Changes;

internal enum CodeChangeKind
{
	/// <summary>The code an anchor marks changed, beyond comments and whitespace.</summary>
	TargetChanged,

	/// <summary>An anchor names the requirement at a member where no anchor of the base did.</summary>
	AnchorAdded,

	/// <summary>An anchor that named the requirement in the base is gone from its member.</summary>
	AnchorRemoved,

	/// <summary>The declaration of a member that the text of the requirement mentions changed, appeared or disappeared.</summary>
	MentionChanged
}

/// <summary>Where code is: a file relative to the root and a 1-based line.</summary>
internal sealed record CodeLocation(string File, int Line)
{
	public override string ToString()
	{
		return $"{File}:{Line}";
	}
}

/// <param name="Kind">What changed, which tells whether <paramref name="Member"/> is the member of an anchor or a name that the text mentions.</param>
/// <param name="Member">The member the anchor is in (<see cref="Anchor.Member"/>), or the name the text mentions.</param>
/// <param name="Before">Where the code was in the base, or null when it was not there.</param>
/// <param name="After">Where the code is now, or null when it is gone.</param>
/// <param name="BeforeText">The code in the base, unindented, or null.</param>
/// <param name="AfterText">The code now, unindented, or null.</param>
internal sealed record CodeChange(CodeChangeKind Kind, string Member, CodeLocation? Before, CodeLocation? After, string? BeforeText, string? AfterText);

/// <param name="Id">The ID of the requirement, or one that only anchors name.</param>
/// <param name="Requirement">The requirement as the current version has it, or as the base had it when it is gone; null when no version has the ID.</param>
/// <param name="Removed">Whether the requirement is in the base only.</param>
/// <param name="Statuses">The status the current version derives for each protocol that the requirement concerns, or null when it is not in it.</param>
/// <param name="Tests">The tests of the current version that cover it directly.</param>
/// <param name="IndirectTests">The tests of the current version that cover it only indirectly.</param>
/// <param name="Changes">The changes of code that affect it.</param>
/// <param name="ReviewReasons">Why it needs review, in English; none when it is listed for information only.</param>
internal sealed record AffectedRequirement(string Id, LocatedRequirement? Requirement, bool Removed, IReadOnlyList<(Protocol Protocol, DerivedStatus Status)>? Statuses, IReadOnlyList<CoveringTest> Tests, IReadOnlyList<CoveringTest> IndirectTests, IReadOnlyList<CodeChange> Changes, IReadOnlyList<string> ReviewReasons)
{
	public bool NeedsReview => ReviewReasons.Count > 0;
}

/// <summary>Finds the requirements that the changes of code between two versions of the repository affect.</summary>
/// <remarks>
/// <para>A requirement is affected when, between the base and the current version:</para>
/// <list type="bullet">
/// <item>the target of an anchor that names it changed: its <see cref="SyntaxHash"/> differs, so comments and whitespace do not count;</item>
/// <item>an anchor that names it was added or removed;</item>
/// <item>the declaration of a member that its text (summary, reason, basis, fix, superseded-by, untestable, note, and those of the assessment of a protocol) mentions as `Type.Member` changed, as <see cref="TextChecker"/> recognizes such names.</item>
/// </list>
/// <para>
/// The anchors of an ID are matched by member and hash: one whose member and hash are on both sides is unchanged; then one whose member is on both sides, preferably in the same file, changed; the rest were added or removed.
/// An anchor that moves to another target in the same member counts as a change.
/// </para>
/// <para>
/// An affected requirement needs review when no requirement has its ID, when it is no longer in the requirement files, or when some protocol that it concerns lacks a conforming status or a direct test that runs that protocol.
/// A direct test counts only for the protocols that it runs, as for check, so a direct test over DTLS leaves TLS without one.
/// For a protocol without a direct test, a declared untestable reason is shown, for review to confirm that it still holds for the changed code.
/// The others are listed for information: their tests fail if the behavior regresses.
/// A reason that holds for some protocols only names them.
/// </para>
/// </remarks>
internal static class ImpactAnalysis
{
	public static List<AffectedRequirement> Compare(Workspace before, Workspace after)
	{
		Dictionary<string, List<CodeChange>> changes = new(StringComparer.Ordinal);
		Dictionary<string, List<AnchoredCode>> beforeAnchors = CollectAnchors(before.Code);
		Dictionary<string, List<AnchoredCode>> afterAnchors = CollectAnchors(after.Code);
		foreach (string id in beforeAnchors.Keys.Union(afterAnchors.Keys).Order(StringComparer.Ordinal))
		{
			List<CodeChange> found = CompareAnchors(beforeAnchors.GetValueOrDefault(id) ?? [], afterAnchors.GetValueOrDefault(id) ?? []);
			if (found.Count > 0)
			{
				changes.Add(id, found);
			}
		}

		List<LocatedRequirement> ordered = [.. Ordered(after), .. Ordered(before).Where(requirement => !after.Requirements.ContainsKey(requirement.Id))];
		MentionComparer mentions = new(before.Code, after.Code);
		foreach (LocatedRequirement requirement in ordered)
		{
			foreach (string name in mentions.FindNames(requirement.Requirement))
			{
				if (mentions.Compare(name) is not CodeChange change)
				{
					continue;
				}

				// An anchor on the whole member already shows the change.
				List<CodeChange> list = changes.GetOrAdd(requirement.Id);
				if (!list.Any(existing => existing.Member == name && existing.BeforeText == change.BeforeText && existing.AfterText == change.AfterText))
				{
					list.Add(change);
				}
			}
		}

		List<AffectedRequirement> affected = [];
		foreach (LocatedRequirement requirement in ordered)
		{
			if (changes.Remove(requirement.Id, out List<CodeChange>? list))
			{
				affected.Add(Describe(requirement.Id, requirement, after, list));
			}
		}

		foreach ((string id, List<CodeChange> list) in changes.OrderBy(pair => pair.Key, StringComparer.Ordinal))
		{
			affected.Add(Describe(id, null, after, list));
		}

		return affected;
	}

	private static IEnumerable<LocatedRequirement> Ordered(Workspace workspace)
	{
		return workspace.Files
			.SelectMany(file => file.Content.Requirements.Select(requirement => workspace.Requirements.GetValueOrDefault(requirement.Id)))
			.OfType<LocatedRequirement>()
			.Distinct();
	}

	private static AffectedRequirement Describe(string id, LocatedRequirement? requirement, Workspace after, List<CodeChange> changes)
	{
		IReadOnlyList<(TestMethod Test, bool Indirect)> coverage = after.Code.Tests.GetCoverage(id);
		List<CoveringTest> tests = CoveringTest.Of(coverage, indirect: false);
		List<CoveringTest> indirect = CoveringTest.Of(coverage, indirect: true);
		LocatedRequirement? current = after.Requirements.GetValueOrDefault(id);
		List<(Protocol Protocol, DerivedStatus Status)>? statuses = current is null ? null : after.Statuses.ResolveAll(current);
		List<string> reasons = [];
		if (requirement is null)
		{
			reasons.Add("no requirement has this ID");
		}
		else if (current is null)
		{
			reasons.Add("it is no longer in the requirement files");
		}
		else
		{
			List<(List<Protocol> Protocols, string Value)> nonconforming = Protocols.Group((statuses ?? []).Where(status => status.Status.Status is not RequirementStatus.Conforming)
				.Select(status => (status.Protocol, Names.Of(status.Status.Status))));
			bool alike = nonconforming is [{ } single] && single.Protocols.Count == current.Protocols.Count;
			foreach ((List<Protocol> protocols, string value) in nonconforming)
			{
				reasons.Add($"its status{(alike ? "" : $" for {Protocols.Display(protocols)}")} is {value}");
			}

			List<(List<Protocol> Protocols, string? Value)> untested = Protocols.Group(current.Protocols
				.Where(protocol => !tests.Any(test => test.Protocols.Contains(protocol)))
				.Select(protocol => (protocol, MarkdownReport.JoinSentences(current.Requirement.AssessmentFor(protocol).Untestable))));
			foreach ((List<Protocol> protocols, string? value) in untested)
			{
				string forProtocols = protocols.Count == current.Protocols.Count ? "" : $"for {Protocols.Display(protocols)}, ";
				reasons.Add(value is string text
					? $"{forProtocols}it is declared untestable, so no test covers it directly; confirm that the reason still holds for the changed code: {text}"
					: $"{forProtocols}no test covers it directly");
			}
		}

		return new AffectedRequirement(id, requirement, requirement is not null && current is null, statuses, tests, indirect, changes, reasons);
	}

	private static List<CodeChange> CompareAnchors(List<AnchoredCode> before, List<AnchoredCode> after)
	{
		List<AnchoredCode> removed = [.. before];
		List<AnchoredCode> added = [];
		foreach (AnchoredCode code in after)
		{
			int same = removed.FindIndex(old => old.Member == code.Member && old.Hash == code.Hash);
			if (same >= 0)
			{
				removed.RemoveAt(same);
			}
			else
			{
				added.Add(code);
			}
		}

		List<CodeChange> changes = [];
		foreach (AnchoredCode code in added)
		{
			int index = removed.FindIndex(old => old.Member == code.Member && old.Location.File == code.Location.File);
			if (index < 0)
			{
				index = removed.FindIndex(old => old.Member == code.Member);
			}

			if (index >= 0)
			{
				AnchoredCode old = removed[index];
				removed.RemoveAt(index);
				changes.Add(new CodeChange(CodeChangeKind.TargetChanged, code.Member, old.Location, code.Location, old.Text, code.Text));
			}
			else
			{
				changes.Add(new CodeChange(CodeChangeKind.AnchorAdded, code.Member, null, code.Location, null, code.Text));
			}
		}

		changes.AddRange(removed.Select(old => new CodeChange(CodeChangeKind.AnchorRemoved, old.Member, old.Location, null, old.Text, null)));
		return changes;
	}

	private static Dictionary<string, List<AnchoredCode>> CollectAnchors(CodeModel code)
	{
		Dictionary<string, List<AnchoredCode>> anchors = new(StringComparer.Ordinal);
		foreach ((SourceFile file, Anchor anchor) in code.Anchors)
		{
			if (anchor is not { Target: SyntaxNode target, Member: string member })
			{
				continue;
			}

			AnchoredCode anchored = new(member, new CodeLocation(file.Path, anchor.TargetLines.StartLinePosition.Line + 1), target);
			foreach (string id in anchor.Ids)
			{
				anchors.GetOrAdd(id).Add(anchored);
			}
		}

		return anchors;
	}

	/// <summary>The target of an anchor; the hash and text are computed once, when first needed.</summary>
	private sealed class AnchoredCode(string member, CodeLocation location, SyntaxNode target)
	{
		public string Member => member;

		public CodeLocation Location => location;

		public string Hash => field ??= SyntaxHash.Compute(target);

		public string Text => field ??= SyntaxHash.GetText(target);
	}

	/// <summary>Compares the declarations of the members that the text of requirements mentions, each name once.</summary>
	private sealed class MentionComparer(CodeModel before, CodeModel after)
	{
		private readonly Dictionary<string, CodeChange?> _compared = new(StringComparer.Ordinal);

		/// <summary>The member names in the text of a requirement, each once, in the order of the text.</summary>
		public IEnumerable<string> FindNames(Requirement requirement)
		{
			HashSet<string> seen = new(StringComparer.Ordinal);
			foreach (string paragraph in Checker.GetTexts(requirement).Select(text => text.Value).OfType<List<string>>().SelectMany(text => text))
			{
				foreach ((string name, string top) in TextChecker.FindDottedNames(paragraph))
				{
					if ((before.Declarations.IsTopType(top) || after.Declarations.IsTopType(top)) && seen.Add(name))
					{
						yield return name;
					}
				}
			}
		}

		public CodeChange? Compare(string name)
		{
			if (_compared.TryGetValue(name, out CodeChange? known))
			{
				return known;
			}

			IReadOnlyList<SyntaxNode> old = before.Declarations.Get(name);
			IReadOnlyList<SyntaxNode> now = after.Declarations.Get(name);
			CodeChange? change = null;
			if ((old.Count, now.Count) is not (0, 0) && (old.Count != now.Count || SyntaxHash.Compute(old) != SyntaxHash.Compute(now)))
			{
				change = new CodeChange(CodeChangeKind.MentionChanged, name, Locate(old), Locate(now), Text(old), Text(now));
			}

			_compared.Add(name, change);
			return change;
		}

		private static CodeLocation? Locate(IReadOnlyList<SyntaxNode> nodes)
		{
			return nodes is [SyntaxNode first, ..] ? new CodeLocation(first.SyntaxTree.FilePath, first.SyntaxTree.GetLineSpan(first.Span).StartLinePosition.Line + 1) : null;
		}

		private static string? Text(IReadOnlyList<SyntaxNode> nodes)
		{
			return nodes.Count is 0 ? null : string.Join("\n\n", nodes.Select(SyntaxHash.GetText));
		}
	}
}
