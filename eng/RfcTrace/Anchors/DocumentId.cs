using System.Globalization;
using System.Text.RegularExpressions;

namespace RfcTrace.Anchors;

/// <summary>An RFC number or an immutable Internet-Draft revision, shared with the analyzer.</summary>
internal readonly record struct DocumentId
{
	public const string DraftSeriesPattern = @"draft-[a-z0-9]+(?:-[a-z0-9]+)*";
	public const string DraftPattern = DraftSeriesPattern + @"-[0-9]{2}";
	public const string Pattern = @"(?:\d{4,5}|" + DraftPattern + ")";

	private DocumentId(int? number, string? draft)
	{
		Number = number;
		Draft = draft;
	}

	public int? Number { get; }
	public string? Draft { get; }

	public string FileStem => Draft ?? $"rfc{Number}";
	public string Display => Draft ?? $"RFC {Number}";

	public override string ToString()
	{
		return Draft ?? Number.GetValueOrDefault().ToString(CultureInfo.InvariantCulture);
	}

	public static implicit operator DocumentId(int number)
	{
		return new(number, null);
	}

	public static bool IsDraft(string name)
	{
		return Regex.IsMatch(name, @"\A" + DraftPattern + @"\z", RegexOptions.CultureInvariant);
	}

	public static DocumentId FromDraft(string name)
	{
		return IsDraft(name) ? new(null, name) : throw new ArgumentException("Expected a versioned Internet-Draft name.", nameof(name));
	}

	public static DocumentId Parse(string value)
	{
		return value.StartsWith("draft-", StringComparison.Ordinal) ? FromDraft(value) : int.Parse(value, CultureInfo.InvariantCulture);
	}
}
