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

	private Workspace(string root, Problems problems, RfcLibrary rfcs, List<LoadedFile> files, IndexFile? index, CodeModel code)
	{
		Root = root;
		Problems = problems;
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

	public UpstreamLock? Lock => Rfcs.Lock;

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

	public static IEnumerable<string> RequirementPaths(string root)
	{
		string directory = Path.Combine(root, DataDirectory);
		return Directory.Exists(directory)
			? Directory.EnumerateFiles(directory, "*.json").Where(path => Path.GetFileName(path) is not (RfcJson.IndexFileName or RfcJson.LockFileName)).Order(StringComparer.Ordinal)
			: [];
	}

	/// <summary>Diff and impact depend on requirements and code, not the index, lock or cached source texts.</summary>
	public static Task<Workspace> LoadForComparisonAsync(string root)
	{
		return LoadRequirementsAndCodeAsync(root, new Problems(), RfcLibrary.Empty, null, default);
	}

	public static async Task<Workspace> LoadAsync(string root, RfcDownloader download, CancellationToken cancellationToken = default)
	{
		Problems problems = new();
		string directory = Path.Combine(root, DataDirectory);
		string lockPath = Path.Combine(directory, RfcJson.LockFileName);
		RfcLibrary rfcs = RfcLibrary.Empty;
		if (!File.Exists(lockPath))
		{
			problems.Add(ProblemCategory.RfcText, $"{DataDirectory}/{RfcJson.LockFileName}", null, "The lock file is missing, so no RFC text is checked.");
		}
		else if (await ReadJsonAsync(lockPath, RfcJson.ParseLock, RfcJson.Serialize, problems, cancellationToken) is UpstreamLock locked)
		{
			rfcs = await RfcLibrary.LoadAsync(root, locked, download, problems, cancellationToken);
		}

		string indexPath = Path.Combine(directory, RfcJson.IndexFileName);
		IndexFile? index = File.Exists(indexPath) ? await ReadJsonAsync(indexPath, RfcJson.ParseIndex, RfcJson.Serialize, problems, cancellationToken) : null;
		return await LoadRequirementsAndCodeAsync(root, problems, rfcs, index, cancellationToken);
	}

	private static async Task<Workspace> LoadRequirementsAndCodeAsync(string root, Problems problems, RfcLibrary rfcs, IndexFile? index, CancellationToken cancellationToken)
	{
		List<LoadedFile> files = [];
		foreach (string path in RequirementPaths(root))
		{
			if (await ReadJsonAsync(path, RfcJson.ParseRequirements, RfcJson.Serialize, problems, cancellationToken) is RequirementFile file)
			{
				files.Add(new LoadedFile($"{DataDirectory}/{Path.GetFileName(path)}", file));
			}
		}

		return new Workspace(root, problems, rfcs, files, index, CodeModel.Load(root));
	}

	/// <summary>Reads a file of rfc/ once, reporting it when it is not in its canonical form.</summary>
	private static async Task<T?> ReadJsonAsync<T>(string path, Func<string, T> parse, Func<T, string> canonicalize, Problems problems, CancellationToken cancellationToken) where T : class
	{
		string relative = $"{DataDirectory}/{Path.GetFileName(path)}";
		(string text, bool bom) = RfcJson.Decode(await File.ReadAllBytesAsync(path, cancellationToken));
		T file;
		string canonical;
		try
		{
			file = parse(text);
			canonical = canonicalize(file);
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

		return file;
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
