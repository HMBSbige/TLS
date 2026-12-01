namespace RfcTrace.Checking;

/// <summary>The kinds of problems, in the order check prints them.</summary>
internal enum ProblemCategory
{
	/// <summary>An RFC text missing from the cache that cannot be downloaded, or whose SHA-256 differs from the lock file.</summary>
	RfcText,

	/// <summary>A file of rfc/ that is not valid JSON, has an unknown property or misses a required one.</summary>
	Json,

	/// <summary>A file of rfc/ not in the form that format writes.</summary>
	Format,

	/// <summary>An ID not written RFC-section-number, RFC-section-Cnumber, RFC-Cnumber or RFC-Dnumber, of another RFC than its file, used twice, or whose section is not the first of its sections.</summary>
	Id,

	/// <summary>A section not written as the model says, that its RFC does not have, or of an RFC that the lock file does not list.</summary>
	Section,

	/// <summary>A quote that its sections do not have, or with Chinese text or full-width punctuation.</summary>
	Quote,

	/// <summary>A status that cannot be derived, a rollup with an unknown child or a cycle.</summary>
	Status,

	/// <summary>A field that the status or kind requires and is missing, or that it does not take.</summary>
	Field,

	/// <summary>Report parts, prose and related views: sections that no part has, prose before no requirement, related IDs that do not exist, notes on IDs that a related view does not list.</summary>
	Report,

	/// <summary>A sentence with a BCP 14 keyword (or, in an RFC that cites RFC 2119 alone, a lowercase one) in the scope of a file that no requirement quotes, or a scope that names what the RFC does not have.</summary>
	Completeness,

	/// <summary>An anchor not on its own line, malformed, without code after it that it can mark, naming an ID that does not exist, or outside src.</summary>
	Anchor,

	/// <summary>
	/// A [Covers] or [CoversIndirectly] that names an unknown ID, is not on a [Test] method, counts for no protocol or is on a test that may be skipped, or a [Covers] of an untestable requirement; a protocol tag, TestProtocol argument or skip attribute that the tool cannot apply to a test; and a test whose full name a test before it has.
	/// </summary>
	TestTag,

	/// <summary>A member name in text that src and tests/Tls.Tests do not declare, a file that does not exist or is ambiguous, a file:line, or a test name outside backticks.</summary>
	CodeReference,

	/// <summary>A reference to a section that its RFC does not have.</summary>
	SectionReference,

	/// <summary>A requirement ID mentioned in text that no requirement file has.</summary>
	IdReference,

	/// <summary>
	/// A conforming or partial requirement, not a rollup, that no direct test running a protocol it concerns covers, and that is not declared untestable for that protocol: one problem for each such protocol.
	/// </summary>
	/// <remarks>Last, as it says which tests are missing rather than what is wrong in what is written.</remarks>
	Coverage
}

/// <summary>
/// <paramref name="File"/> is the path relative to the root, with /, and <paramref name="Where"/> the requirement ID, line or other place in the file, if any.
/// </summary>
internal sealed record Problem(ProblemCategory Category, string File, string? Where, string Message)
{
	/// <summary>The file, and the place in it when there is one, as the commands name where a problem is.</summary>
	public string Place => Where is null ? File : $"{File} {Where}";
}

internal sealed class Problems
{
	private readonly List<Problem> _list = [];

	public int Count => _list.Count;

	public void Add(ProblemCategory category, string file, string? where, string message)
	{
		_list.Add(new Problem(category, file, where, message));
	}

	public IEnumerable<Problem> In(ProblemCategory category)
	{
		return _list.Where(problem => problem.Category == category);
	}

	public void Print(TextWriter writer)
	{
		foreach (ProblemCategory category in Enum.GetValues<ProblemCategory>())
		{
			List<Problem> problems = [.. In(category)];
			if (problems.Count is 0)
			{
				continue;
			}

			writer.WriteLine($"== {GetName(category)}: {Plural.Of(problems.Count, "problem", "problems")}");
			foreach (Problem problem in problems)
			{
				writer.WriteLine($"  {problem.Place}: {problem.Message}");
			}
		}
	}

	public static string GetName(ProblemCategory category)
	{
		return category switch
		{
			ProblemCategory.RfcText => "RFC texts",
			ProblemCategory.Json => "JSON",
			ProblemCategory.Format => "Format",
			ProblemCategory.Id => "IDs",
			ProblemCategory.Section => "Sections",
			ProblemCategory.Quote => "Quotes",
			ProblemCategory.Status => "Statuses",
			ProblemCategory.Field => "Fields",
			ProblemCategory.Report => "Report layout",
			ProblemCategory.Completeness => "Completeness",
			ProblemCategory.Anchor => "Anchors",
			ProblemCategory.TestTag => "Test tags",
			ProblemCategory.CodeReference => "Code references",
			ProblemCategory.SectionReference => "Section references",
			ProblemCategory.IdReference => "ID references",
			ProblemCategory.Coverage => "Test coverage",
			_ => category.ToString()
		};
	}
}
