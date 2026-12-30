using RfcTrace.Model;
using System.Text.Json;

namespace RfcTrace.Commands;

/// <summary>The format command: rewrites each JSON file of rfc/ that is not in the canonical form that <see cref="RfcJson"/> writes.</summary>
/// <remarks>Requirement files and index.json receive their schema references; parse errors leave the affected files untouched.</remarks>
internal static class FormatCommand
{
	public static Task<int> RunAsync(CommandContext context)
	{
		return Task.FromResult(Run(context.Root, Console.Out));
	}

	public static int Run(string root, TextWriter output)
	{
		string directory = Path.Combine(root, Workspace.DataDirectory);
		if (!Directory.Exists(directory))
		{
			output.WriteLine($"No {Workspace.DataDirectory}/ directory.");
			return 0;
		}

		int failed = 0;
		List<string> written = [];
		foreach (string path in Directory.EnumerateFiles(directory, "*.json").Order(StringComparer.Ordinal))
		{
			string name = Path.GetFileName(path);
			(string text, bool bom) = RfcJson.Decode(File.ReadAllBytes(path));
			string canonical;
			try
			{
				canonical = RfcJson.Canonicalize(name, text);
			}
			catch (JsonException exception)
			{
				output.WriteLine($"{Workspace.DataDirectory}/{name}: {exception.Message}");
				++failed;
				continue;
			}

			if (bom || canonical != text)
			{
				File.WriteAllText(path, canonical);
				written.Add(name);
			}
		}

		if (written.Count > 0)
		{
			output.WriteLine($"Formatted {string.Join(", ", written)}.");
		}
		else if (failed is 0)
		{
			output.WriteLine("Every file was formatted already.");
		}

		return failed is 0 ? 0 : 1;
	}
}
