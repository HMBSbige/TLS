using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using RfcTrace.Anchors;

namespace RfcTrace.Code;

/// <summary>A C# file of src or tests, parsed, at <paramref name="Path"/>, relative to the root, with /.</summary>
internal sealed record SourceFile(string Path, SyntaxTree Tree);

/// <summary>The code of the repository as far as the requirements are concerned, from syntax alone: nothing is compiled.</summary>
/// <remarks>
/// <list type="bullet">
/// <item>The files of src and tests (bin and obj left out), for file paths in text.</item>
/// <item>The declarations of src and tests/Tls.Tests, for member names in text (<see cref="DeclarationIndex"/>).</item>
/// <item>The anchors of src (<see cref="AnchorFinder"/>).</item>
/// <item>The tests of tests/Tls.Tests with their tags (<see cref="TestIndex"/>).</item>
/// <item>The comments of every C# file of src and tests, for references to RFC sections.</item>
/// </list>
/// </remarks>
internal sealed class CodeModel
{
	public const string TestsDirectory = "tests/Tls.Tests";

	/// <summary>
	/// How the C# files are parsed: with the symbols that the newest target framework of src/Tls defines and its code tests with #if, so that the anchors and tests of code that only that framework compiles, such as zstd from .NET 11 on, count.
	/// </summary>
	public static CSharpParseOptions ParseOptions { get; } = new(LanguageVersion.Preview, DocumentationMode.Parse, preprocessorSymbols: ["NET11_0_OR_GREATER"]);

	private CodeModel(string root, List<string> files, List<SourceFile> sources, DeclarationIndex declarations, List<(SourceFile File, Anchor Anchor)> anchors, TestIndex tests)
	{
		Root = root;
		Files = files;
		Sources = sources;
		Declarations = declarations;
		Anchors = anchors;
		Tests = tests;
	}

	public string Root { get; }

	/// <summary>Every file of src and tests, relative to the root, with /.</summary>
	public IReadOnlyList<string> Files { get; }

	/// <summary>The C# files of src and tests, parsed, in ordinal order of their paths.</summary>
	public IReadOnlyList<SourceFile> Sources { get; }

	public DeclarationIndex Declarations { get; }

	/// <summary>The anchors of src, in ordinal order of their files and then in the order of each file.</summary>
	public IReadOnlyList<(SourceFile File, Anchor Anchor)> Anchors { get; }

	public TestIndex Tests { get; }

	public static CodeModel Load(string root)
	{
		List<string> files = [];
		foreach (string directory in (string[])["src", "tests"])
		{
			string full = Path.Combine(root, directory);
			if (Directory.Exists(full))
			{
				AddFiles(root, full, files);
			}
		}

		files.Sort(StringComparer.Ordinal);
		List<SourceFile> sources = [];
		foreach (string file in files.Where(file => file.EndsWith(".cs", StringComparison.Ordinal)))
		{
			string text = File.ReadAllText(Path.Combine(root, file));
			sources.Add(new SourceFile(file, CSharpSyntaxTree.ParseText(text, ParseOptions, file)));
		}

		DeclarationIndex declarations = DeclarationIndex.Build(sources.Where(source => IsSource(source.Path) || IsTest(source.Path)));
		List<(SourceFile, Anchor)> anchors = [];
		foreach (SourceFile source in sources.Where(source => IsSource(source.Path)))
		{
			anchors.AddRange(AnchorFinder.Find(source.Tree.GetRoot(), source.Path).Select(anchor => (source, anchor)));
		}

		TestIndex tests = TestIndex.Build(sources.Where(source => IsTest(source.Path)));
		return new CodeModel(root, files, sources, declarations, anchors, tests);
	}

	public static bool IsSource(string path)
	{
		return path.StartsWith("src/", StringComparison.Ordinal);
	}

	public static bool IsTest(string path)
	{
		return path.StartsWith(TestsDirectory + "/", StringComparison.Ordinal);
	}

	private static void AddFiles(string root, string directory, List<string> files)
	{
		foreach (string file in Directory.EnumerateFiles(directory))
		{
			files.Add(Path.GetRelativePath(root, file).Replace('\\', '/'));
		}

		foreach (string child in Directory.EnumerateDirectories(directory))
		{
			string name = Path.GetFileName(child);
			if (name is not ("bin" or "obj"))
			{
				AddFiles(root, child, files);
			}
		}
	}
}
