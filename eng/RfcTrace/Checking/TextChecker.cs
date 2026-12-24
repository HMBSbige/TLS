using RfcTrace.Anchors;
using RfcTrace.Code;
using RfcTrace.Text;
using System.Text.RegularExpressions;

namespace RfcTrace.Checking;

/// <summary>Checks what text written by hand refers to: members and files of the code, sections of RFCs, and requirement IDs.</summary>
/// <remarks>
/// <para>
/// A dotted code span starting with a top-level type in src or tests/Tls.Tests must resolve through its nested types and members (<see cref="DeclarationIndex.Has"/>).
/// A type name alone is not checked, so that words that happen to be type names pass.
/// A file (`src/Tls/Protocol/ExtensionType.cs`, or a path ending under src/Tls such as Engine/Reassembler.cs) must match exactly one; a file:line is reported, as text names members, not lines.
/// </para>
/// <para>
/// A test name outside a Markdown code span is reported.
/// A code span whose first name ends in Tests is checked even when no such type exists, so that the old name of a renamed test class is reported; the RFC structures that text names the same way (ClientHello.random) do not end in Tests.
/// </para>
/// <para>
/// An ID such as 9147-4.2.1-7 must belong to some requirement when its RFC number starts some ID, which keeps dates (2026-10-30) out.
/// </para>
/// </remarks>
internal sealed partial class TextChecker(CodeModel code, RfcLibrary rfcs, IReadOnlySet<string> ids, Problems problems)
{
	private const string LibraryPrefix = "src/Tls/";

	private readonly HashSet<string> _prefixes = new(ids.Select(id => id.Split('-')[0]), StringComparer.Ordinal);

	public void CheckCode(string file, string? where, string text)
	{
		foreach ((string name, string first) in FindDottedNames(text))
		{
			if ((code.Declarations.IsTopType(first) || TestClassName.IsMatch(first)) && !code.Declarations.Has(name))
			{
				problems.Add(ProblemCategory.CodeReference, file, where, $"No member {name} in src or {CodeModel.TestsDirectory}.");
			}
		}

		foreach (Match match in TestName.Matches(AnyCodeSpan.Replace(text, " ")))
		{
			string name = match.Groups["name"].Value;
			if (!FileExtension.IsMatch(name))
			{
				problems.Add(ProblemCategory.CodeReference, file, where, $"{name} is outside backticks; write `{name}` so that the test is checked.");
			}
		}

		foreach (Match match in FilePath.Matches(text))
		{
			string token = match.Groups["file"].Value;
			if (match.Groups["line"].Success)
			{
				problems.Add(ProblemCategory.CodeReference, file, where, $"{token} has a line number; name the member instead.");
				continue;
			}

			List<string> candidates = ResolvePath(token);
			if (candidates.Count is 0)
			{
				problems.Add(ProblemCategory.CodeReference, file, where, $"No file {token}.");
			}
			else if (candidates.Count > 1)
			{
				problems.Add(ProblemCategory.CodeReference, file, where, $"{token} is ambiguous: {string.Join(", ", candidates)}.");
			}
		}
	}

	/// <summary>The dotted names in the code spans of a text that are not files, each with its first name: member names when that is a type.</summary>
	public static IEnumerable<(string Name, string First)> FindDottedNames(string text)
	{
		return CodeSpan.Matches(text).Select(match => match.Groups["name"].Value)
			.Where(name => name.Contains('.', StringComparison.Ordinal) && !FileExtension.IsMatch(name))
			.Select(name => (name, name.Split('.')[0]));
	}

	/// <summary>
	/// Checks the references to sections of RFCs whose texts loaded.
	/// <paramref name="defaultRfc"/> is the RFC that a section without one refers to; none for text where only RFC NNNN opens a reference.
	/// </summary>
	public void CheckSections(string file, string? where, string text, DocumentId? defaultRfc)
	{
		foreach (SectionReference reference in SectionReferences.Find(text, defaultRfc))
		{
			if (rfcs.Get(reference.Rfc) is RfcText rfc && !rfc.HasSection(reference.Section))
			{
				problems.Add(ProblemCategory.SectionReference, file, where, $"{reference.Rfc.Display} has no {Sections.Format(reference.Section)}.");
			}
		}
	}

	public void CheckIds(string file, string? where, string text)
	{
		foreach (Match match in Mention.Matches(text))
		{
			string id = match.Groups["id"].Value;
			if (_prefixes.Contains(id.Split('-')[0]) && !ids.Contains(id))
			{
				problems.Add(ProblemCategory.IdReference, file, where, $"No requirement {id}.");
			}
		}
	}

	/// <summary>Checks everything in text of a requirement file, index.json or a configuration of the BoGo shim.</summary>
	public void CheckAll(string file, string? where, string text, DocumentId? defaultRfc)
	{
		CheckCode(file, where, text);
		CheckSections(file, where, text, defaultRfc);
		CheckIds(file, where, text);
	}

	private List<string> ResolvePath(string token)
	{
		string path = token.Replace('\\', '/').TrimStart('.', '/');
		if (RootedPath.IsMatch(path))
		{
			return code.Files.Contains(path) || File.Exists(Path.Combine(code.Root, path)) ? [path] : [];
		}

		string suffix = "/" + path;
		List<string> inLibrary = [.. code.Files.Where(file => file.StartsWith(LibraryPrefix, StringComparison.Ordinal) && ("/" + file).EndsWith(suffix, StringComparison.Ordinal))];
		return inLibrary.Count > 0 ? inLibrary : [.. code.Files.Where(file => ("/" + file).EndsWith(suffix, StringComparison.Ordinal))];
	}

	[GeneratedRegex(@"`(?<name>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?:\(\))?`")]
	private static partial Regex CodeSpan { get; }

	[GeneratedRegex("`[^`]*`")]
	private static partial Regex AnyCodeSpan { get; }

	[GeneratedRegex(@"(?<![\w.])(?<name>[A-Z]\w*Tests(?:\.[A-Za-z_]\w*)+)")]
	private static partial Regex TestName { get; }

	[GeneratedRegex(@"^[A-Z]\w*Tests$")]
	private static partial Regex TestClassName { get; }

	[GeneratedRegex(@"\.(?:cs|md|json|ps1)$")]
	private static partial Regex FileExtension { get; }

	[GeneratedRegex(@"(?<![\w./-])(?<file>(?:[\w.-]+/)*[\w-]+(?:\.[\w-]+)*?\.cs)(?![\w-])(?<line>:\d)?")]
	private static partial Regex FilePath { get; }

	[GeneratedRegex("^(?:src|tests|eng|docs)/")]
	private static partial Regex RootedPath { get; }

	[GeneratedRegex(@"(?<![\w.-])(?<id>" + DocumentId.Pattern + @"-(?:" + RequirementId.SectionPattern + @"-)?[CD]?\d+)(?![\w-]|\.\d)")]
	private static partial Regex Mention { get; }
}
