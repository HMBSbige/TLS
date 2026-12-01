using System.Text.RegularExpressions;

namespace Interop;

/// <summary>Globs: * matches any run of characters, ? any one.</summary>
/// <remarks>Fuzz compiles this file too.</remarks>
internal static class Glob
{
	public static bool Matches(string pattern, string text)
	{
		return Regex.IsMatch(text, "^" + Regex.Escape(pattern).Replace(@"\*", ".*", StringComparison.Ordinal).Replace(@"\?", ".", StringComparison.Ordinal) + "$", RegexOptions.CultureInvariant);
	}

	/// <summary>Whether any of the semicolon-separated globs matches.</summary>
	public static bool MatchesAny(string patterns, string text)
	{
		return patterns.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Any(pattern => Matches(pattern, text));
	}
}
