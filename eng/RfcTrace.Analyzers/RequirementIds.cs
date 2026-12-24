using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Text;
using System.Collections.Concurrent;
using System.Collections.Immutable;

namespace RfcTrace.Analyzers;

/// <summary>The IDs of one requirement file, or why it cannot be read.</summary>
internal sealed class RequirementFile(List<string> ids, string? error = null, int errorPosition = 0)
{
	public List<string> Ids { get; } = ids;

	public string? Error { get; } = error;

	/// <summary>Where reading failed, as an offset in the text.</summary>
	public int ErrorPosition { get; } = errorPosition;
}

/// <summary>Requirement IDs collected from the compilation's additional files.</summary>
internal sealed class RequirementIds
{
	/// <summary>The files read so far, by content checksum, across compilations: a build reads each once, and an editor only what changed.</summary>
	private static readonly ConcurrentDictionary<string, RequirementFile> Cache = new(StringComparer.Ordinal);

	/// <summary>Bounds the cache in a long editor session, in which each edit of a file adds an entry.</summary>
	private const int MaxCached = 256;

	private readonly HashSet<string> _ids;

	private RequirementIds(HashSet<string> ids, Dictionary<string, RequirementFile> files, bool complete)
	{
		_ids = ids;
		Files = files;
		IsComplete = complete;
	}

	/// <summary>The requirement files by path, readable or not.</summary>
	public IReadOnlyDictionary<string, RequirementFile> Files { get; }

	/// <summary>Whether there is a requirement file and every one was read, so that an ID missing from them does not exist.</summary>
	public bool IsComplete { get; }

	public bool Contains(string id)
	{
		return _ids.Contains(id);
	}

	/// <summary>Whether an additional file is a requirement file: its name matches rfc*.json or draft-*.json, case-sensitively, in any directory.</summary>
	private static bool IsRequirementFile(string path)
	{
		string name = Path.GetFileName(path);
		return (name.StartsWith("rfc", StringComparison.Ordinal) || name.StartsWith("draft-", StringComparison.Ordinal)) && name.EndsWith(".json", StringComparison.Ordinal);
	}

	public static RequirementIds Load(ImmutableArray<AdditionalText> additionalFiles, CancellationToken cancellationToken)
	{
		HashSet<string> ids = new(StringComparer.Ordinal);
		Dictionary<string, RequirementFile> files = new(StringComparer.Ordinal);
		bool complete = true;
		foreach (AdditionalText file in additionalFiles)
		{
			if (!IsRequirementFile(file.Path) || files.ContainsKey(file.Path))
			{
				continue;
			}

			SourceText? text = file.GetText(cancellationToken);
			RequirementFile read = text is null ? new RequirementFile([], "The file cannot be read.") : Read(text);
			files.Add(file.Path, read);
			complete &= read.Error is null;
			ids.UnionWith(read.Ids);
		}

		return new RequirementIds(ids, files, complete && files.Count > 0);
	}

	private static RequirementFile Read(SourceText text)
	{
		string key = Convert.ToBase64String(text.GetChecksum().ToArray());
		if (Cache.TryGetValue(key, out RequirementFile? cached))
		{
			return cached;
		}

		RequirementFile read;
		try
		{
			read = new RequirementFile(RequirementJson.ReadIds(text.ToString()));
		}
		catch (RequirementJsonException exception)
		{
			read = new RequirementFile([], exception.Message, exception.Position);
		}

		if (Cache.Count >= MaxCached)
		{
			Cache.Clear();
		}

		Cache[key] = read;
		return read;
	}
}
