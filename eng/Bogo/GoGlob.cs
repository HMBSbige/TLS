namespace Bogo;

/// <summary>The glob patterns of Go's path.Match, with which the runner matches -test and DisabledTests (through filepath.Match).</summary>
/// <remarks>
/// * matches any run of characters but /, ? one character but /, [a-z] and [^a-z] a class, and \ escapes.
/// filepath.Match on Windows takes \ for a separator rather than an escape; test names have neither, so the difference never shows.
/// ? and a class take one UTF-16 char where path.Match takes one rune, which differs only outside the BMP; test names are ASCII.
/// </remarks>
internal static class GoGlob
{
	public static bool IsPattern(string text)
	{
		return text.AsSpan().IndexOfAny("*?[\\") >= 0;
	}

	/// <summary>Whether a pattern is well formed, as path.Match checks while it matches.</summary>
	public static bool IsValid(string pattern)
	{
		return TryMatch(pattern, "", out _);
	}

	/// <summary>Whether a name matches; a malformed pattern, which the config reports, matches nothing.</summary>
	public static bool IsMatch(string pattern, string name)
	{
		return TryMatch(pattern, name, out bool matched) && matched;
	}

	/// <returns>False when the pattern is malformed.</returns>
	public static bool TryMatch(string pattern, string name, out bool matched)
	{
		ReadOnlySpan<char> rest = pattern;
		ReadOnlySpan<char> text = name;
		matched = false;
		while (rest.Length > 0)
		{
			bool star = ScanChunk(ref rest, out ReadOnlySpan<char> chunk);
			if (star && chunk.IsEmpty)
			{
				matched = text.IndexOf('/') < 0;
				return true;
			}

			// The last chunk must use up the text, or a star before it could still match.
			ChunkResult here = MatchChunk(chunk, text, out ReadOnlySpan<char> after);
			if (here is ChunkResult.Match && (after.IsEmpty || rest.Length > 0))
			{
				text = after;
				continue;
			}

			ChunkResult skipped = here is ChunkResult.Malformed ? here : star ? MatchAfterStar(chunk, text, rest.IsEmpty, out after) : ChunkResult.NoMatch;
			if (skipped is ChunkResult.Malformed)
			{
				return false;
			}

			if (skipped is ChunkResult.Match)
			{
				text = after;
				continue;
			}

			// Go validates the remaining pattern even after a mismatch.
			while (rest.Length > 0)
			{
				ScanChunk(ref rest, out chunk);
				if (MatchChunk(chunk, "", out _) is ChunkResult.Malformed)
				{
					return false;
				}
			}

			return true;
		}

		matched = text.IsEmpty;
		return true;
	}

	private enum ChunkResult
	{
		Match,
		NoMatch,
		Malformed
	}

	/// <summary>Matches a chunk after a star, which skips characters but /; the last chunk must use up the text.</summary>
	private static ChunkResult MatchAfterStar(scoped ReadOnlySpan<char> chunk, ReadOnlySpan<char> text, bool last, out ReadOnlySpan<char> after)
	{
		after = default;
		for (int i = 0; i < text.Length && text[i] is not '/'; ++i)
		{
			ChunkResult result = MatchChunk(chunk, text.Slice(i + 1), out after);
			if (result is ChunkResult.Malformed || (result is ChunkResult.Match && !(last && after.Length > 0)))
			{
				return result;
			}
		}

		return ChunkResult.NoMatch;
	}

	/// <summary>Takes the leading stars and the chunk up to the next star outside a class.</summary>
	/// <returns>Whether stars came before the chunk.</returns>
	private static bool ScanChunk(ref ReadOnlySpan<char> pattern, out ReadOnlySpan<char> chunk)
	{
		bool star = false;
		while (pattern.Length > 0 && pattern[0] is '*')
		{
			pattern = pattern.Slice(1);
			star = true;
		}

		bool inRange = false;
		int i = 0;
		for (; i < pattern.Length; ++i)
		{
			if (pattern[i] is '\\')
			{
				if (i + 1 < pattern.Length)
				{
					++i;
				}
			}
			else if (pattern[i] is '[')
			{
				inRange = true;
			}
			else if (pattern[i] is ']')
			{
				inRange = false;
			}
			else if (pattern[i] is '*' && !inRange)
			{
				break;
			}
		}

		chunk = pattern.Slice(0, i);
		pattern = pattern.Slice(i);
		return star;
	}

	/// <summary>Matches a chunk at the start of the text; after a mismatch it reads on through the chunk only to check its form.</summary>
	private static ChunkResult MatchChunk(scoped ReadOnlySpan<char> chunk, ReadOnlySpan<char> text, out ReadOnlySpan<char> rest)
	{
		rest = default;
		bool failed = false;
		while (chunk.Length > 0)
		{
			if (!failed && text.IsEmpty)
			{
				failed = true;
			}

			switch (chunk[0])
			{
				case '[':
				{
					char c = '\0';
					if (!failed)
					{
						c = text[0];
						text = text.Slice(1);
					}

					chunk = chunk.Slice(1);
					bool negated = false;
					if (chunk.Length > 0 && chunk[0] is '^')
					{
						negated = true;
						chunk = chunk.Slice(1);
					}

					bool match = false;
					int ranges = 0;
					while (true)
					{
						if (chunk.Length > 0 && chunk[0] is ']' && ranges > 0)
						{
							chunk = chunk.Slice(1);
							break;
						}

						if (!TryGetEscaped(ref chunk, out char low))
						{
							return ChunkResult.Malformed;
						}

						char high = low;
						if (chunk[0] is '-')
						{
							chunk = chunk.Slice(1);
							if (!TryGetEscaped(ref chunk, out high))
							{
								return ChunkResult.Malformed;
							}
						}

						if (low <= c && c <= high)
						{
							match = true;
						}

						++ranges;
					}

					if (match == negated)
					{
						failed = true;
					}

					break;
				}
				case '?':
					if (!failed)
					{
						if (text[0] is '/')
						{
							failed = true;
						}

						text = text.Slice(1);
					}

					chunk = chunk.Slice(1);
					break;
				default:
					if (chunk[0] is '\\')
					{
						chunk = chunk.Slice(1);
						if (chunk.IsEmpty)
						{
							return ChunkResult.Malformed;
						}
					}

					if (!failed)
					{
						if (chunk[0] != text[0])
						{
							failed = true;
						}

						text = text.Slice(1);
					}

					chunk = chunk.Slice(1);
					break;
			}
		}

		if (failed)
		{
			return ChunkResult.NoMatch;
		}

		rest = text;
		return ChunkResult.Match;
	}

	/// <summary>Takes one character of a class, escaped or not, which something must follow.</summary>
	private static bool TryGetEscaped(ref ReadOnlySpan<char> chunk, out char c)
	{
		c = '\0';
		if (chunk.IsEmpty || chunk[0] is '-' or ']')
		{
			return false;
		}

		if (chunk[0] is '\\')
		{
			chunk = chunk.Slice(1);
			if (chunk.IsEmpty)
			{
				return false;
			}
		}

		c = chunk[0];
		chunk = chunk.Slice(1);
		return !chunk.IsEmpty;
	}
}
