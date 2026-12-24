using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Text;
using RfcTrace.Analyzers;
using System.Collections.Immutable;

namespace RfcTrace.Tests.Analyzers;

public class RfcTraceAnalyzerTests
{
	/// <summary>A requirement file with 9999-1-1, 9999-1-23, 9999-4-1 and 9999-4-2; its other IDs are not on requirement objects and define no requirement.</summary>
	private const string Requirements = """
		{
			"$schema": "../eng/RfcTrace/requirements.schema.json",
			"rfc": 9999,
			"title": "A \"quoted\" title with \"id\": \"9999-1-3\" in it",
			"reports": [
				{
					"name": "rfc9999",
					"related": [
						{
							"heading": "Related",
							"ids": ["9999-1-2"],
							"notes": [{ "id": "9999-1-2", "note": "A note." }]
						}
					]
				}
			],
			"requirements": [
				{ "id": "9999-1-1", "sections": ["1"], "quote": "It MUST \"work\".", "level": "MUST", "applies": "both" },
				{ "sections": ["4"], "id": "9999-4-1", "note": ["A", { "id": "9999-1-4" }], "children": [], "count": -1.5e+3, "flag": true, "none": null },
				{ "id": "9999-4-2", "sections": ["4"] },
				{ "id": "9999-1-23", "sections": ["1"] }
			]
		}
		""";

	private static readonly (string Path, string? Text)[] RequirementFiles = [("rfc/rfc9999.json", Requirements)];

	[Test]
	public async Task DraftAnchors_MustMatchThePinnedRevision()
	{
		const string source = """
			//= draft-ietf-example-06-1-1
			class Example { }
			""";
		(string Path, string? Text)[] files = [("rfc/draft-ietf-example-06.json", """{ "rfc": "draft-ietf-example-06", "requirements": [{ "id": "draft-ietf-example-06-1-1" }] }""")];
		await Assert.That(await AnalyzeAsync([source], files)).IsEmpty();
		await Assert.That(await AnalyzeAsync([source.Replace("-06-", "-05-")], files)).Contains("No requirement draft-ietf-example-05-1-1");
	}

	[Test]
	public async Task WellFormedAnchorsAndTags_ReportNothing()
	{
		string source = """
			//= 9999-1-1
			namespace Tls;

			/// <summary>Runs.</summary>
			//= 9999-4-1 9999-4-2
			[System.Obsolete]
			internal sealed class Session
			{
				public void Run(bool fast)
				{
					//= 9999-4-2
					if (fast)
					{
						return;
					}
					//= 9999-1-1
					else
					{
					}
				}
			}
			""";
		string tests = """
			namespace Tls.Tests;

			public class SessionTests
			{
				[Test]
				[Covers("9999-1-1")]
				[CoversAttribute("9999-4-1")]
				[Tls.Tests.CoversIndirectly("9999-4-2")]
				[global::Tls.Tests.CoversIndirectlyAttribute("9999-1-1")]
				[Other("9999-0-0")]
				public void Runs() { }
			}
			""";

		await Assert.That(await AnalyzeAsync([source, tests], RequirementFiles)).IsEqualTo("");
	}

	[Test]
	[Arguments("int a = 1; //= 9999-1-1", "RFC001 (3,12): An anchor goes on a line of its own, right before the code it marks.")]
	[Arguments("//=9999-1-1", "RFC001 (3,1): Write a space between //= and the first ID.")]
	[Arguments("//=", "RFC001 (3,1): The anchor names no requirement: write //= followed by IDs.")]
	[Arguments("//= 9999-1-1 see RFC", "RFC001 (3,1): Not a requirement ID: see, RFC. An anchor line has IDs only; explanations go in an ordinary comment.")]
	[Arguments("//= 9999-1-1 9999-1-1", "RFC001 (3,1): The anchor names 9999-1-1 twice.")]
	public async Task MalformedAnchor_IsReported(string line, string expected)
	{
		string source = $$"""
			class C
			{
			{{line}}
				void Run() { }
			}
			""";

		await Assert.That(await AnalyzeAsync([source], RequirementFiles)).IsEqualTo(expected);
	}

	[Test]
	public async Task AnchorWithoutCode_IsReported()
	{
		string source = """
			class C
			{
				void Run()
				{
					//= 9999-1-1
				}

				[System.Obsolete]
				//= 9999-1-1
				void Stop() { }
			}
			//= 9999-1-1
			""";

		await Assert.That(await AnalyzeAsync([source], RequirementFiles)).IsEqualTo("""
			RFC002 (5,3): Nothing follows the anchor: it goes right before the code it marks.
			RFC002 (9,2): The anchor is not right before a statement, clause, switch section or arm, or declaration (it is before 'void'); an anchor on a declaration goes before its attributes.
			RFC002 (12,1): Nothing follows the anchor: it goes right before the code it marks.
			""");
	}

	[Test]
	public async Task UnknownAnchorId_IsReportedAtTheId()
	{
		string source = """
			class C
			{
				//= 9999-4-1 9999-4-11 9999-4
				void Run() { }
			}
			""";

		await Assert.That(await AnalyzeAsync([source], RequirementFiles)).IsEqualTo("""
			RFC001 (3,2): Not a requirement ID: 9999-4. An anchor line has IDs only; explanations go in an ordinary comment.
			""");
		await Assert.That(await AnalyzeAsync([source.Replace(" 9999-4-11 9999-4", " 9999-4-11")], RequirementFiles)).IsEqualTo("RFC003 (3,15): No requirement 9999-4-11");
	}

	[Test]
	public async Task IdOnlyOutsideTheRequirements_IsNotARequirement()
	{
		string source = """
			class C
			{
				//= 9999-1-23 9999-1-2 9999-1-3 9999-1-4
				void Run() { }
			}
			""";

		await Assert.That(await AnalyzeAsync([source], RequirementFiles)).IsEqualTo("""
			RFC003 (3,16): No requirement 9999-1-2
			RFC003 (3,25): No requirement 9999-1-3
			RFC003 (3,34): No requirement 9999-1-4
			""");
	}

	[Test]
	public async Task UnknownTagId_IsReportedAtTheArgument()
	{
		string tests = """
			public class SessionTests
			{
				[Test]
				[Covers("9999-1-9")]
				[Tls.Tests.CoversIndirectlyAttribute("9999-1-8")]
				[Covers(Id)]
				[Covers(id: "9999-1-7")]
				[Other("9999-1-6")]
				public void Runs() { }
			}
			""";

		await Assert.That(await AnalyzeAsync([tests], RequirementFiles)).IsEqualTo("""
			RFC004 (4,10): [Covers] names 9999-1-9, which no requirement file has
			RFC004 (5,39): [CoversIndirectly] names 9999-1-8, which no requirement file has
			""");
	}

	[Test]
	public async Task IdsOfEveryRequirementFile_Exist()
	{
		string source = """
			class C
			{
				//= 9999-1-1 8888-1-1
				void Run() { }
			}
			""";
		(string, string?)[] files = [.. RequirementFiles, ("rfc/rfc8888.json", """{ "requirements": [{ "id": "8888-1-1" }] }"""), ("rfc/index.json", "not JSON"), ("other.txt", "")];

		await Assert.That(await AnalyzeAsync([source], files)).IsEqualTo("");
	}

	[Test]
	public async Task NoRequirementFile_ChecksOnlyTheForm()
	{
		string source = """
			class C
			{
				//= 9999-1-9
				void Run() { }

				//= 9999-1-9 x
				[Covers("9999-1-9")]
				void Stop() { }
			}
			""";

		await Assert.That(await AnalyzeAsync([source], [])).IsEqualTo("RFC001 (6,2): Not a requirement ID: x. An anchor line has IDs only; explanations go in an ordinary comment.");
	}

	[Test]
	[Arguments("""{ "requirements": [{ "id": "9999-1-1" }] } x""", "(1,44): rfc8888.json cannot be read, so no requirement ID is checked: Text follows the end of the JSON object.")]
	[Arguments("""{ "requirements": [{ "id": "9999-1-1" },] }""", "(1,41): rfc8888.json cannot be read, so no requirement ID is checked: Requirement 2 is not an object.")]
	[Arguments("""{ "requirements": [{ "sections": [] }] }""", "(1,20): rfc8888.json cannot be read, so no requirement ID is checked: Requirement 1 has no id.")]
	[Arguments("""{ "requirements": [{ "id": 1 }] }""", "(1,28): rfc8888.json cannot be read, so no requirement ID is checked: The id of requirement 1 is not a string.")]
	[Arguments("""{ "requirements": {} }""", "(1,19): rfc8888.json cannot be read, so no requirement ID is checked: requirements is not an array.")]
	[Arguments("""{ "rfc": 01 }""", "(1,11): rfc8888.json cannot be read, so no requirement ID is checked: Expected '}'.")]
	[Arguments("""{ "title": "\x" }""", "(1,13): rfc8888.json cannot be read, so no requirement ID is checked: Not a JSON escape sequence.")]
	[Arguments("""{ "title": "x""", "(1,14): rfc8888.json cannot be read, so no requirement ID is checked: The string does not end.")]
	[Arguments("[]", "(1,1): rfc8888.json cannot be read, so no requirement ID is checked: The file is not a JSON object.")]
	[Arguments(null, ": rfc8888.json cannot be read, so no requirement ID is checked: The file cannot be read.")]
	public async Task UnreadableRequirementFile_IsReportedAndIdsAreNotChecked(string? json, string expected)
	{
		string source = """
			class C
			{
				//= 9999-1-9
				[Covers("9999-1-9")]
				void Run() { }
			}
			""";
		(string, string?)[] files = [.. RequirementFiles, ("rfc/rfc8888.json", json)];

		await Assert.That(await AnalyzeAsync([source], files)).IsEqualTo($"RFC005 {(json is null ? "" : "rfc/rfc8888.json")}{expected}");
	}

	[Test]
	public async Task GeneratedCode_IsNotAnalyzed()
	{
		string source = """
			// <auto-generated/>
			class C
			{
				//= 9999-1-9
				[Covers("9999-1-9")]
				void Run() { }
			}
			""";

		await Assert.That(await AnalyzeAsync([source], RequirementFiles)).IsEqualTo("");
	}

	/// <summary>Runs the analyzer on sources and additional files, and returns its diagnostics as lines of ID path(line,column): message, ordered by path and source position.</summary>
	private static async Task<string> AnalyzeAsync(string[] sources, (string Path, string? Text)[] files)
	{
		CSharpParseOptions parseOptions = new(LanguageVersion.Preview);
		SyntaxTree[] trees = [.. sources.Select((source, i) => CSharpSyntaxTree.ParseText(source, parseOptions, $"src/File{i}.cs"))];
		CSharpCompilation compilation = CSharpCompilation.Create("Test", trees, [], new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
		List<Exception> exceptions = [];
		AnalyzerOptions options = new([.. files.Select(file => (AdditionalText)new TestAdditionalText(file.Path, file.Text))]);
		CompilationWithAnalyzersOptions analyzerOptions = new(options, (exception, _, _) => exceptions.Add(exception), false, false);
		ImmutableArray<Diagnostic> diagnostics = await compilation.WithAnalyzers([new RfcTraceAnalyzer()], analyzerOptions).GetAnalyzerDiagnosticsAsync();
		if (exceptions.Count > 0)
		{
			throw new AggregateException(exceptions);
		}

		IEnumerable<string> lines = diagnostics.OrderBy(diagnostic => diagnostic.Location.GetLineSpan().Path, StringComparer.Ordinal).ThenBy(diagnostic => diagnostic.Location.SourceSpan.Start).Select(Format);
		return string.Join("\n", lines);
	}

	private static string Format(Diagnostic diagnostic)
	{
		if (diagnostic.Location == Location.None)
		{
			return $"{diagnostic.Id} : {diagnostic.GetMessage()}";
		}

		FileLinePositionSpan span = diagnostic.Location.GetLineSpan();
		string path = diagnostic.Location.IsInSource ? "" : span.Path;
		return $"{diagnostic.Id} {path}({span.StartLinePosition.Line + 1},{span.StartLinePosition.Character + 1}): {diagnostic.GetMessage()}";
	}

	private sealed class TestAdditionalText(string path, string? text) : AdditionalText
	{
		public override string Path { get; } = path;

		public override SourceText? GetText(CancellationToken cancellationToken = default)
		{
			return text is null ? null : SourceText.From(text);
		}
	}
}
