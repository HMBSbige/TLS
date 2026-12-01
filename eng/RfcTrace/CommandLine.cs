using System.Text;

namespace RfcTrace;

/// <summary>Shared command-line parsing and output encoding.</summary>
/// <remarks>Shared with Bogo, Fuzz and Interop, which compile this file.</remarks>
internal static class CommandLine
{
	/// <summary>Writes UTF-8 to a redirected output, which CI logs and pipes would otherwise get in the console code page.</summary>
	public static void UseUtf8WhenRedirected()
	{
		if (Console.IsOutputRedirected)
		{
			Console.OutputEncoding = new UTF8Encoding(false);
		}
	}

	/// <summary>Removes the leading command name, or returns the default if the arguments are empty or start with an option.</summary>
	public static string TakeCommand(List<string> arguments, string defaultCommand)
	{
		if (arguments is not [string first, ..] || first.StartsWith('-'))
		{
			return defaultCommand;
		}

		arguments.RemoveAt(0);
		return first;
	}

	/// <summary>Takes an option and its value off the arguments, or returns null when the option is not there or nothing follows it.</summary>
	public static string? TakeOption(List<string> arguments, string name)
	{
		int index = arguments.IndexOf(name);
		if (index < 0 || index + 1 >= arguments.Count)
		{
			return null;
		}

		string value = arguments[index + 1];
		arguments.RemoveRange(index, 2);
		return value;
	}

	/// <summary>Returns the nearest directory containing .git (a file in a worktree, else a directory), starting at the supplied path, or null.</summary>
	public static string? FindRoot(string directory)
	{
		for (DirectoryInfo? current = new(directory); current is not null; current = current.Parent)
		{
			string git = Path.Combine(current.FullName, ".git");
			if (Directory.Exists(git) || File.Exists(git))
			{
				return current.FullName;
			}
		}

		return null;
	}
}
