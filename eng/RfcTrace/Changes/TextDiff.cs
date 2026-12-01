namespace RfcTrace.Changes;

/// <summary>A line diff of two snippets, for showing what changed: unified, with three lines of context and a cap on its length.</summary>
internal static class TextDiff
{
	private const int Context = 3;

	/// <summary>Above this many cells, the middle that differs is shown as all removed and then all added.</summary>
	private const long MaxCells = 4_000_000;

	/// <summary>Returns the lines of the diff, each starting with ' ', '-' or '+', hunks separated by "@@"; at most <paramref name="maxLines"/> of them and a line that says how many were left out.</summary>
	public static List<string> Unified(string before, string after, int maxLines)
	{
		string[] a = Split(before);
		string[] b = Split(after);
		List<(char Kind, string Line)> edits = Diff(a, b);
		bool[] shown = new bool[edits.Count];
		for (int index = 0; index < edits.Count; ++index)
		{
			if (edits[index].Kind is not ' ')
			{
				for (int near = Math.Max(0, index - Context); near <= Math.Min(edits.Count - 1, index + Context); ++near)
				{
					shown[near] = true;
				}
			}
		}

		List<string> lines = [];
		for (int index = 0; index < edits.Count; ++index)
		{
			if (!shown[index])
			{
				continue;
			}

			if (index > 0 && !shown[index - 1])
			{
				lines.Add("@@");
			}

			lines.Add(edits[index].Kind + edits[index].Line);
		}

		if (lines.Count > 0 && !shown[^1])
		{
			lines.Add("@@");
		}

		return Cap(lines, maxLines);
	}

	public static List<string> Lines(string text, int maxLines)
	{
		return Cap([.. Split(text)], maxLines);
	}

	private static List<string> Cap(List<string> lines, int maxLines)
	{
		if (lines.Count <= maxLines)
		{
			return lines;
		}

		return [.. lines.Take(maxLines), $"… {Plural.Of(lines.Count - maxLines, "more line", "more lines")}"];
	}

	private static string[] Split(string text)
	{
		return text.Length is 0 ? [] : text.ReplaceLineEndings("\n").Split('\n');
	}

	private static List<(char Kind, string Line)> Diff(string[] a, string[] b)
	{
		int prefix = 0;
		while (prefix < a.Length && prefix < b.Length && a[prefix] == b[prefix])
		{
			++prefix;
		}

		int suffix = 0;
		while (suffix < a.Length - prefix && suffix < b.Length - prefix && a[^(suffix + 1)] == b[^(suffix + 1)])
		{
			++suffix;
		}

		List<(char, string)> edits = [.. a.Take(prefix).Select(line => (' ', line))];
		string[] middleA = a[prefix..^suffix];
		string[] middleB = b[prefix..^suffix];
		if ((long)middleA.Length * middleB.Length > MaxCells)
		{
			edits.AddRange(middleA.Select(line => ('-', line)));
			edits.AddRange(middleB.Select(line => ('+', line)));
		}
		else
		{
			edits.AddRange(LongestCommonSubsequence(middleA, middleB));
		}

		edits.AddRange(a.Skip(a.Length - suffix).Select(line => (' ', line)));
		return edits;
	}

	private static List<(char, string)> LongestCommonSubsequence(string[] a, string[] b)
	{
		int[,] lengths = new int[a.Length + 1, b.Length + 1];
		for (int i = a.Length - 1; i >= 0; --i)
		{
			for (int j = b.Length - 1; j >= 0; --j)
			{
				lengths[i, j] = a[i] == b[j] ? lengths[i + 1, j + 1] + 1 : Math.Max(lengths[i + 1, j], lengths[i, j + 1]);
			}
		}

		List<(char, string)> edits = [];
		int x = 0;
		int y = 0;
		while (x < a.Length || y < b.Length)
		{
			if (x < a.Length && y < b.Length && a[x] == b[y])
			{
				edits.Add((' ', a[x++]));
				++y;
			}
			else if (x < a.Length && (y == b.Length || lengths[x + 1, y] >= lengths[x, y + 1]))
			{
				edits.Add(('-', a[x++]));
			}
			else
			{
				edits.Add(('+', b[y++]));
			}
		}

		return edits;
	}
}
