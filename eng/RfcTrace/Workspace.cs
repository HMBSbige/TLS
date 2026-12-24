using RfcTrace.Anchors;
using RfcTrace.Checking;
using RfcTrace.Code;
using RfcTrace.Model;
using RfcTrace.Text;
using System.Text.Json;

namespace RfcTrace;

/// <summary>A requirement file as loaded from <paramref name="Path"/>, relative to the root, with /: rfc/rfc9147.json.</summary>
internal sealed record LoadedFile(string Path, RequirementFile Content);

internal sealed record LocatedRequirement(LoadedFile File, Requirement Requirement)
{
	public string Id => Requirement.Id;

	/// <summary>The protocols the requirement concerns: its own, else those of its file.</summary>
	public IReadOnlyList<Protocol> Protocols => Model.Protocols.Of(File.Content, Requirement);

	/// <summary>The RFC of the sections that name none (4.2.1 rather than rfc9846#4.3): that of the ID, else that of the file.</summary>
	public DocumentId Rfc => RequirementId.Parse(Id)?.Rfc ?? File.Content.Rfc;

	public IEnumerable<string> SectionsIn(DocumentId rfc)
	{
		return Requirement.Sections.Select(SectionRef.Parse).OfType<SectionRef>().Where(section => section.RfcOr(Rfc) == rfc).Select(section => section.Section);
	}
}

/// <summary>Everything check and report read: the files of rfc/, the RFC texts and the code; with the problems found loading them.</summary>
internal sealed class Workspace
{
	public const string DataDirectory = "rfc";

	private Workspace(string root, Problems problems, UpstreamLock? upstreamLock, RfcLibrary rfcs, List<LoadedFile> files, IndexFile? index, CodeModel code)
	{
		Root = root;
		Problems = problems;
		Lock = upstreamLock;
		Rfcs = rfcs;
		Files = files;
		Index = index;
		Code = code;
		Dictionary<string, LocatedRequirement> requirements = new(StringComparer.Ordinal);
		foreach (LoadedFile file in files)
		{
			foreach (Requirement requirement in file.Content.Requirements)
			{
				requirements.TryAdd(requirement.Id, new LocatedRequirement(file, requirement));
			}
		}

		Requirements = requirements;
		Ids = new HashSet<string>(requirements.Keys, StringComparer.Ordinal);
		HashSet<string> anchored = [.. code.Anchors.Where(pair => pair.Anchor.Target is not null).SelectMany(pair => pair.Anchor.Ids)];
		Statuses = new StatusResolver(id => Requirements.GetValueOrDefault(id), anchored.Contains);
	}

	public string Root { get; }

	/// <summary>The problems found loading; check adds the rest.</summary>
	public Problems Problems { get; }

	public UpstreamLock? Lock { get; }

	public RfcLibrary Rfcs { get; }

	/// <summary>The requirement files that parsed, in ordinal order of their paths.</summary>
	public IReadOnlyList<LoadedFile> Files { get; }

	public IndexFile? Index { get; }

	public CodeModel Code { get; }

	/// <summary>The requirements by ID; of an ID used twice, the first.</summary>
	public IReadOnlyDictionary<string, LocatedRequirement> Requirements { get; }

	public IReadOnlySet<string> Ids { get; }

	public StatusResolver Statuses { get; }

	/// <summary>Whether a file of rfc/ did not parse, so that what depends on all requirements is incomplete.</summary>
	public bool HasUnreadableFiles => Problems.In(ProblemCategory.Json).Any();

	/// <summary>Parse errors for requirement files omitted from <see cref="Requirements"/>, with source locations.</summary>
	public IEnumerable<Problem> UnreadableRequirementFiles => Problems.In(ProblemCategory.Json).Where(static problem => Path.GetFileName(problem.File) is not (RfcJson.LockFileName or RfcJson.IndexFileName));

	public static async Task<Workspace> LoadAsync(string root, RfcDownloader download, CancellationToken cancellationToken = default)
	{
		Problems problems = new();
		string directory = Path.Combine(root, DataDirectory);
		List<string> paths = Directory.Exists(directory) ? [.. Directory.EnumerateFiles(directory, "*.json").Order(StringComparer.Ordinal)] : [];
		UpstreamLock? upstreamLock = null;
		IndexFile? index = null;
		List<LoadedFile> files = [];
		foreach (string path in paths)
		{
			string name = Path.GetFileName(path);
			string relative = $"{DataDirectory}/{name}";
			string? text = await ReadJsonAsync(path, relative, problems, cancellationToken);
			if (text is null)
			{
				continue;
			}

			switch (name)
			{
				case RfcJson.LockFileName:
					upstreamLock = RfcJson.ParseLock(text);
					break;
				case RfcJson.IndexFileName:
					index = RfcJson.ParseIndex(text);
					break;
				default:
					files.Add(new LoadedFile(relative, RfcJson.ParseRequirements(text)));
					break;
			}
		}

		RfcLibrary rfcs;
		if (upstreamLock is null)
		{
			if (!problems.In(ProblemCategory.Json).Any(problem => problem.File.EndsWith(RfcJson.LockFileName, StringComparison.Ordinal)))
			{
				problems.Add(ProblemCategory.RfcText, $"{DataDirectory}/{RfcJson.LockFileName}", null, "The lock file is missing, so no RFC text is checked.");
			}

			rfcs = RfcLibrary.Empty;
		}
		else
		{
			rfcs = await RfcLibrary.LoadAsync(root, upstreamLock, download, problems, cancellationToken);
		}

		return new Workspace(root, problems, upstreamLock, rfcs, files, index, CodeModel.Load(root));
	}

	/// <summary>Reads a file of rfc/ and returns its text if it parses, reporting it when it is not in its canonical form.</summary>
	private static async Task<string?> ReadJsonAsync(string path, string relative, Problems problems, CancellationToken cancellationToken)
	{
		(string text, bool bom) = RfcJson.Decode(await File.ReadAllBytesAsync(path, cancellationToken));
		string canonical;
		try
		{
			canonical = RfcJson.Canonicalize(Path.GetFileName(path), text);
		}
		catch (JsonException exception)
		{
			string? line = exception.LineNumber is long number ? $"line {number + 1}" : null;
			if (exception.Path is { Length: > 1 } jsonPath)
			{
				line = line is null ? jsonPath : $"{line} ({jsonPath})";
			}

			problems.Add(ProblemCategory.Json, relative, line, exception.Message);
			return null;
		}

		if (bom || canonical != text)
		{
			problems.Add(ProblemCategory.Format, relative, FirstDifference(text, canonical, bom), "Not in its canonical form; run format.");
		}

		return text;
	}

	private static string FirstDifference(string text, string canonical, bool bom)
	{
		if (bom)
		{
			return "line 1 (byte order mark)";
		}

		string[] lines = text.Split('\n');
		string[] expected = canonical.Split('\n');
		int line = 0;
		while (line < lines.Length && line < expected.Length && lines[line] == expected[line])
		{
			++line;
		}

		return $"line {line + 1}";
	}
}
