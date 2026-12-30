using RfcTrace.Changes;
using RfcTrace.Model;
using RfcTrace.Text;
using RfcTrace.Upstream;
using System.Text.Json;
using System.Xml;

namespace RfcTrace.Commands;

/// <summary>
/// The upstream command: compares RFC, draft and registry metadata with the lock file (<see cref="UpstreamComparer"/>).
/// With --update, it records metadata unless a draft needs a manual change of pin.
/// </summary>
/// <remarks>
/// The Markdown goes to the output, and is appended to the file that GITHUB_STEP_SUMMARY names, if any, for the job summary.
/// The exit code is 0 without changes or after an update, 1 with outstanding changes, and 2 for a usage error or when something could not be fetched or read, so that a failed download is never taken for the absence of changes.
/// </remarks>
internal static class UpstreamCommand
{
	public static Task<int> RunAsync(CommandContext context)
	{
		return RunAsync(context.Root, context.Arguments, RfcLibrary.DownloadAsync, Console.Out, Environment.GetEnvironmentVariable(MarkdownOutput.SummaryVariable));
	}

	/// <summary>Runs the command, and appends the Markdown to the file <paramref name="summary"/>, if any.</summary>
	public static async Task<int> RunAsync(string root, IReadOnlyList<string> arguments, RfcDownloader download, TextWriter output, string? summary)
	{
		if (arguments is not ([] or ["--update"]))
		{
			await output.WriteLineAsync("Usage: upstream [--update]");
			return 2;
		}

		bool update = arguments is ["--update"];
		string lockPath = Path.Combine(root, Workspace.DataDirectory, RfcJson.LockFileName);
		string original;
		UpstreamLock locked;
		List<LocatedRequirement> requirements;
		try
		{
			original = await File.ReadAllTextAsync(lockPath);
			locked = RfcJson.ParseLock(original);
			requirements = await LoadRequirementsAsync(root);
		}
		catch (Exception exception) when (exception is IOException or JsonException or UnauthorizedAccessException)
		{
			return await FailAsync(output, summary, $"Could not read {Workspace.DataDirectory}/: {exception.Message}");
		}

		Dictionary<TrackedRegistry, List<CodePoint>> code = update ? TrackedRegistries.FindInCode(root) : [];
		List<string> urls = [.. (locked.Registries ?? []).Select(registry => registry.Url).Concat(code.Where(pair => pair.Value.Count > 0).Select(pair => pair.Key.Url)).Distinct(StringComparer.Ordinal)];
		HashSet<int> rfcs = [.. locked.Rfcs.Keys];
		UpstreamSnapshot now;
		string current = "";
		try
		{
			Dictionary<int, RfcIndexEntry> index = RfcIndex.Parse(await FetchAsync(RfcIndex.Url), rfcs);
			List<Erratum> errata = Errata.Parse(await FetchAsync(Errata.Url), rfcs);
			Dictionary<string, DraftSnapshot> drafts = await new DraftSources(FetchAsync).FetchAsync((locked.Drafts ?? []).Keys);
			Dictionary<string, IanaRegistry> registries = new(StringComparer.Ordinal);
			foreach (string url in urls)
			{
				foreach (IanaRegistry registry in IanaRegistries.Parse(url, await FetchAsync(url)).Values)
				{
					registries[UpstreamComparer.Key(url, registry.Id)] = registry;
				}
			}

			now = new UpstreamSnapshot(index, errata, drafts, registries);
		}
		catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or IOException or XmlException or JsonException)
		{
			return await FailAsync(output, summary, $"Could not fetch or read {current}: {exception.Message}");
		}

		List<UpstreamChange> changes = UpstreamComparer.Compare(locked, now, requirements);
		List<string> notes = [];
		bool write = update && !changes.Any(change => change.RequiresManualUpdate);
		if (write)
		{
			locked = UpstreamComparer.Update(locked, now, code, notes);
			string updated = RfcJson.Serialize(locked);
			if (updated != original)
			{
				await File.WriteAllTextAsync(lockPath, updated);
			}
		}

		string markdown = UpstreamComparer.ToMarkdown(changes, write, locked, notes);
		await output.WriteAsync(markdown);
		await AppendSummaryAsync(summary, markdown);
		return write || changes.Count is 0 ? 0 : 1;

		Task<byte[]> FetchAsync(string url)
		{
			current = url;
			return download(new Uri(url), CancellationToken.None);
		}
	}

	/// <summary>The requirements of every requirement file, for the errata to name the requirements they affect.</summary>
	private static async Task<List<LocatedRequirement>> LoadRequirementsAsync(string root)
	{
		List<LocatedRequirement> requirements = [];
		foreach (string path in Workspace.RequirementPaths(root))
		{
			LoadedFile file = new($"{Workspace.DataDirectory}/{Path.GetFileName(path)}", RfcJson.ParseRequirements(await File.ReadAllTextAsync(path)));
			requirements.AddRange(file.Content.Requirements.Select(requirement => new LocatedRequirement(file, requirement)));
		}

		return requirements;
	}

	private static async Task<int> FailAsync(TextWriter output, string? summary, string message)
	{
		string markdown = $"## Upstream check\n\nThe check failed. {message}\n";
		await output.WriteAsync(markdown);
		await AppendSummaryAsync(summary, markdown);
		return 2;
	}

	private static async Task AppendSummaryAsync(string? summary, string markdown)
	{
		if (!string.IsNullOrEmpty(summary))
		{
			await File.AppendAllTextAsync(summary, markdown);
		}
	}
}
