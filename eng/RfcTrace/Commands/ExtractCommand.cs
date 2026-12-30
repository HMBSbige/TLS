using RfcTrace.Anchors;
using RfcTrace.Checking;
using RfcTrace.Model;
using RfcTrace.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace RfcTrace.Commands;

/// <summary>
/// The extract command: appends to rfc/rfcNNNN.json a draft requirement for each sentence with a BCP 14 keyword in its scope that no requirement covers (<see cref="Completeness"/>).
/// </summary>
/// <remarks>
/// <para>
/// An ordinary draft uses the whole sentence as its quote and its first keyword as its level, and no status, so that check fails until someone decides it.
/// Partially covered sentences are drafted whole so the quote can be narrowed to the uncovered text.
/// A sentence whose keywords are lowercase, which count in an RFC that cites RFC 2119 alone, is drafted as a convention without a level, which is not known; many such sentences need no requirement and go to the exclusions of the scope instead.
/// </para>
/// <para>
/// An RFC that the lock file does not list is downloaded from its textUrl, cached and locked with its SHA-256.
/// A file that does not exist is created with the title from the first page of the text and a scope of the whole RFC; a file that exists needs a scope.
/// </para>
/// </remarks>
internal static partial class ExtractCommand
{
	public static Task<int> RunAsync(CommandContext context)
	{
		return RunAsync(context.Root, context.Arguments, RfcLibrary.DownloadAsync, Console.Out);
	}

	public static async Task<int> RunAsync(string root, IReadOnlyList<string> arguments, RfcDownloader download, TextWriter output)
	{
		if (arguments is not [string argument] || RfcArgument.Match(argument) is not { Success: true } match)
		{
			await output.WriteLineAsync("Usage: extract rfcNNNN | draft-name-NN");
			return 2;
		}

		DocumentId rfc = DocumentId.Parse(match.Groups["n"].Value);
		string lockPath = Path.Combine(root, Workspace.DataDirectory, RfcJson.LockFileName);
		if (!File.Exists(lockPath))
		{
			await output.WriteLineAsync($"No {Workspace.DataDirectory}/{RfcJson.LockFileName}.");
			return 2;
		}

		UpstreamLock upstreamLock;
		try
		{
			upstreamLock = RfcJson.ParseLock(await File.ReadAllTextAsync(lockPath));
		}
		catch (Exception exception) when (exception is IOException or JsonException or UnauthorizedAccessException)
		{
			await output.WriteLineAsync($"Could not read {Workspace.DataDirectory}/{RfcJson.LockFileName}: {exception.Message}");
			return 2;
		}

		if (upstreamLock.Hash(rfc) is null && !await LockAsync(root, upstreamLock, lockPath, rfc, download, output))
		{
			return 2;
		}

		Workspace workspace = await Workspace.LoadAsync(root, download);
		if (workspace.HasUnreadableFiles || workspace.Rfcs.Get(rfc) is not RfcText text)
		{
			workspace.Problems.Print(output);
			await output.WriteLineAsync(workspace.HasUnreadableFiles ? "Nothing extracted: a file of rfc/ does not parse." : $"Nothing extracted: the text of {rfc.Display} did not load.");
			return 1;
		}

		string relative = $"{Workspace.DataDirectory}/{rfc.FileStem}.json";
		RequirementFile file;
		if (workspace.Files.FirstOrDefault(loaded => loaded.Content.Rfc == rfc) is LoadedFile loaded)
		{
			if (loaded.Content.Scope is null)
			{
				await output.WriteLineAsync($"{loaded.Path} has no scope; add one to say which sections to extract from.");
				return 2;
			}

			file = loaded.Content;
			relative = loaded.Path;
		}
		else
		{
			string raw = await File.ReadAllTextAsync(Path.Combine(root, RfcLibrary.CacheDirectory, $"{rfc.FileStem}.txt"));
			file = new RequirementFile
			{
				Rfc = rfc,
				Title = FindTitle(raw) ?? rfc.Display,
				Scope = new Scope { Include = [text.Sections is [string first, .., string last] ? $"{first}-{last}" : text.Sections.FirstOrDefault() ?? "1"] }
			};
		}

		List<Requirement> drafts = Draft(rfc, Completeness.Find(text, file.Scope ?? new Scope(), workspace.Requirements.Values).Uncovered, workspace.Ids);
		if (drafts.Count is 0 && workspace.Files.Any(loaded => loaded.Content.Rfc == rfc))
		{
			await output.WriteLineAsync($"Every sentence with a BCP 14 keyword in the scope of {relative} is covered.");
			return 0;
		}

		file.Requirements.AddRange(drafts);
		await File.WriteAllTextAsync(Path.Combine(root, relative), RfcJson.Serialize(file));
		await output.WriteLineAsync($"Drafted {Plural.Of(drafts.Count, "requirement", "requirements")} at the end of {relative}:");
		foreach (Requirement draft in drafts)
		{
			await output.WriteLineAsync($"  {draft.Id} ({draft.Level ?? "convention"}): {draft.Quote}");
		}

		if (drafts.Count > 0)
		{
			await output.WriteLineAsync("Each needs a status, an anchor or a basis, and applies; check reports them until then.");
		}

		return 0;
	}

	/// <summary>
	/// Drafts a requirement per sentence, numbered after the highest number of its section among <paramref name="ids"/>, requirements and conventions (RFC-section-Cnumber) apart.
	/// </summary>
	public static List<Requirement> Draft(DocumentId rfc, IEnumerable<KeywordSentence> sentences, IEnumerable<string> ids)
	{
		Dictionary<string, int> highest = new(StringComparer.Ordinal);
		Dictionary<string, int> highestConvention = new(StringComparer.Ordinal);
		foreach (string id in ids)
		{
			if (RequirementId.Parse(id) is { Section: string section, Letter: null or 'C' } parsed && parsed.Rfc == rfc)
			{
				Dictionary<string, int> numbers = parsed.Letter is null ? highest : highestConvention;
				int number = int.Parse(id[(id.LastIndexOf('-') + 1)..].TrimStart('C'), CultureInfo.InvariantCulture);
				numbers[section] = Math.Max(numbers.GetValueOrDefault(section), number);
			}
		}

		List<Requirement> drafts = [];
		foreach (KeywordSentence sentence in sentences)
		{
			Dictionary<string, int> numbers = sentence.Lowercase ? highestConvention : highest;
			int number = numbers.GetValueOrDefault(sentence.Section) + 1;
			numbers[sentence.Section] = number;
			drafts.Add(sentence.Lowercase
				? new Requirement { Id = $"{rfc}-{sentence.Section}-C{number}", Kind = RequirementKind.Convention, Sections = [sentence.Section], Quote = sentence.Text }
				: new Requirement { Id = $"{rfc}-{sentence.Section}-{number}", Sections = [sentence.Section], Quote = sentence.Text, Level = sentence.Keywords[0].Value });
		}

		return drafts;
	}

	/// <summary>The title on the first page of an RFC: the indented lines right before the first Abstract or Status of heading, joined.</summary>
	public static string? FindTitle(string text)
	{
		string[] lines = text.ReplaceLineEndings("\n").Split('\n');
		int end = Array.FindIndex(lines, line => line.StartsWith("Abstract", StringComparison.Ordinal) || line.StartsWith("Status of", StringComparison.OrdinalIgnoreCase));
		while (end > 0 && (string.IsNullOrWhiteSpace(lines[end - 1]) || DocumentId.IsDraft(lines[end - 1].Trim())))
		{
			--end;
		}

		int start = end;
		while (start > 0 && lines[start - 1].StartsWith(' ') && !string.IsNullOrWhiteSpace(lines[start - 1]))
		{
			--start;
		}

		return start < end ? string.Join(' ', lines[start..end].Select(line => line.Trim())) : null;
	}

	/// <summary>Downloads the text of an RFC that the lock file does not list, caches it and adds its SHA-256 to the lock file.</summary>
	private static async Task<bool> LockAsync(string root, UpstreamLock upstreamLock, string lockPath, DocumentId rfc, RfcDownloader download, TextWriter output)
	{
		Uri url = new(upstreamLock.GetTextUrl(rfc));
		byte[] bytes;
		try
		{
			bytes = await download(url, CancellationToken.None);
		}
		catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or IOException)
		{
			await output.WriteLineAsync($"{rfc.Display} is not in {RfcJson.LockFileName}, and downloading {url} failed: {exception.Message}");
			return false;
		}

		string cache = Path.Combine(root, RfcLibrary.CacheDirectory);
		Directory.CreateDirectory(cache);
		await File.WriteAllBytesAsync(Path.Combine(cache, $"{rfc.FileStem}.txt"), bytes);
		string hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
		if (rfc.Draft is string draft)
		{
			(upstreamLock.Drafts ??= new(StringComparer.Ordinal))[draft] = new LockedDraft { Sha256 = hash };
		}
		else
		{
			upstreamLock.Rfcs[rfc.Number!.Value] = new LockedRfc { Sha256 = hash };
		}

		await File.WriteAllTextAsync(lockPath, RfcJson.Serialize(upstreamLock));
		await output.WriteLineAsync($"Added {rfc.Display} to {Workspace.DataDirectory}/{RfcJson.LockFileName}, from {url}.");
		return true;
	}

	[GeneratedRegex(@"\A(?:(?:rfc|RFC)?(?<n>\d{4,5})|(?<n>" + DocumentId.DraftPattern + @"))(?:\.json)?\z")]
	private static partial Regex RfcArgument { get; }
}
