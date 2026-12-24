using RfcTrace.Anchors;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace RfcTrace.Upstream;

/// <summary>An RFC as the RFC index lists it.</summary>
internal sealed record RfcIndexEntry(int Number, string Title, List<int> Updates, List<int> UpdatedBy, List<int> ObsoletedBy);

/// <summary>An erratum as errata.json gives it; <paramref name="Section"/> is the section as the submitter wrote it, if any.</summary>
internal sealed record Erratum(int Id, int Rfc, string Status, string Type, string? Section);

/// <summary>
/// A record of an IANA registry; a column the registry does not have is null.
/// <paramref name="Number"/> is the value as a number, or null for a range such as 0x00,0x5D-5F.
/// </summary>
internal sealed record IanaRecord(string Value, long? Number, string? Name, string? DtlsOk, string? Recommended, string? Tls13, string? DtlsOnly);

/// <summary>A registry of an IANA registry group.</summary>
internal sealed record IanaRegistry(string Url, string Id, string Title, List<IanaRecord> Records);

/// <summary>Reads the latest revision or published RFC for an Internet-Draft from the IETF Datatracker.</summary>
internal sealed class DatatrackerDraft(string pinned)
{
	// Datatracker looks up the series, without the -NN revision.
	private readonly string _name = pinned[..^3];

	public string Url => $"https://datatracker.ietf.org/doc/{_name}/doc.json";

	public DocumentId Parse(byte[] json)
	{
		using JsonDocument document = JsonDocument.Parse(json);
		JsonElement root = document.RootElement;
		if (Text(root, "name") != _name || Text(root, "state") is not { Length: > 0 } state)
		{
			throw new JsonException($"Expected Datatracker metadata for {_name}.");
		}

		if (state is "RFC")
		{
			// After publication, rev still names the last draft; the RFC is in rev_history.
			if (root.TryGetProperty("rev_history", out JsonElement history) && history.ValueKind is JsonValueKind.Array)
			{
				foreach (JsonElement entry in history.EnumerateArray())
				{
					if (Text(entry, "name") is ['r', 'f', 'c', .. string digits] && int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out int number) && number > 0)
					{
						return number;
					}
				}
			}

			throw new JsonException($"Datatracker reports {_name} as published but gives no RFC number.");
		}

		if (Text(root, "rev") is not [>= '0' and <= '9', >= '0' and <= '9'] revision)
		{
			throw new JsonException($"Invalid revision for {_name}.");
		}

		return DocumentId.FromDraft($"{_name}-{revision}");
	}

	private static string? Text(JsonElement item, string property)
	{
		return item.ValueKind is JsonValueKind.Object && item.TryGetProperty(property, out JsonElement value) && value.ValueKind is JsonValueKind.String ? value.GetString() : null;
	}
}

/// <summary>Reads https://www.rfc-editor.org/rfc-index.xml.</summary>
internal static class RfcIndex
{
	public const string Url = "https://www.rfc-editor.org/rfc-index.xml";

	/// <summary>Returns entries present in the index for the requested RFC numbers.</summary>
	/// <exception cref="XmlException">The index is not XML.</exception>
	public static Dictionary<int, RfcIndexEntry> Parse(byte[] xml, IReadOnlySet<int> wanted)
	{
		Dictionary<int, RfcIndexEntry> entries = [];
		using MemoryStream stream = new(xml);
		using XmlReader reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, IgnoreWhitespace = true });
		reader.MoveToContent();
		while (!reader.EOF)
		{
			if (reader is not { NodeType: XmlNodeType.Element, LocalName: "rfc-entry" })
			{
				reader.Read();
				continue;
			}

			XElement entry = (XElement)XNode.ReadFrom(reader);
			if (ToRfc(Child(entry, "doc-id")?.Value) is int number && wanted.Contains(number))
			{
				entries[number] = new RfcIndexEntry(number, Collapse(Child(entry, "title")?.Value ?? ""), DocIds(entry, "updates"), DocIds(entry, "updated-by"), DocIds(entry, "obsoleted-by"));
			}
		}

		return entries;
	}

	private static List<int> DocIds(XElement entry, string name)
	{
		return [.. (Child(entry, name)?.Elements() ?? []).Select(id => ToRfc(id.Value)).OfType<int>().Order()];
	}

	private static int? ToRfc(string? docId)
	{
		return docId is ['R', 'F', 'C', .. string digits] && int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out int number) ? number : null;
	}

	internal static XElement? Child(XElement element, string name)
	{
		return element.Elements().FirstOrDefault(child => child.Name.LocalName == name);
	}

	internal static string Collapse(string text)
	{
		return string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
	}
}

/// <summary>Reads https://www.rfc-editor.org/errata.json.</summary>
internal static partial class Errata
{
	public const string Url = "https://www.rfc-editor.org/errata.json";

	/// <exception cref="JsonException">The file is not JSON, or not an array of errata.</exception>
	public static List<Erratum> Parse(byte[] json, IReadOnlySet<int> wanted)
	{
		using JsonDocument document = JsonDocument.Parse(json);
		if (document.RootElement.ValueKind is not JsonValueKind.Array)
		{
			throw new JsonException("errata.json is not an array.");
		}

		List<Erratum> errata = [];
		foreach (JsonElement item in document.RootElement.EnumerateArray())
		{
			if (Text(item, "doc-id") is ['R', 'F', 'C', .. string digits] && int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out int rfc) && wanted.Contains(rfc)
				&& int.TryParse(Text(item, "errata_id"), NumberStyles.None, CultureInfo.InvariantCulture, out int id))
			{
				string? section = Text(item, "section")?.Trim();
				errata.Add(new Erratum(id, rfc, Text(item, "errata_status_code") ?? "", Text(item, "errata_type_code") ?? "", string.IsNullOrEmpty(section) ? null : section));
			}
		}

		return errata;
	}

	/// <summary>
	/// The sections that the section field of an erratum names: "4.2.1", "Appendix A.4", "4.3.2, B.3.2"; none for "GLOBAL" or "Meta-Data".
	/// Page numbers ("6, pg. 18") are not sections.
	/// </summary>
	public static List<string> GetSections(string? section)
	{
		return section is null ? [] : [.. SectionPattern.Matches(PageNumber.Replace(section, "")).Select(match => match.Value).Distinct(StringComparer.Ordinal)];
	}

	private static string? Text(JsonElement item, string name)
	{
		if (!item.TryGetProperty(name, out JsonElement value))
		{
			return null;
		}

		return value.ValueKind switch
		{
			JsonValueKind.String => value.GetString(),
			JsonValueKind.Number => value.GetRawText(),
			_ => null
		};
	}

	[GeneratedRegex(@"(?<![\w.])" + RequirementId.SectionPattern)]
	private static partial Regex SectionPattern { get; }

	[GeneratedRegex(@"\b(?:pg|pp?|pages?)\.?\s*\d+", RegexOptions.IgnoreCase)]
	private static partial Regex PageNumber { get; }
}

/// <summary>Reads the XML of an IANA registry group, such as https://www.iana.org/assignments/tls-parameters/tls-parameters.xml.</summary>
internal static class IanaRegistries
{
	/// <summary>The registries of the group by their ID, each with its records.</summary>
	/// <exception cref="XmlException">The file is not XML.</exception>
	public static Dictionary<string, IanaRegistry> Parse(string url, byte[] xml)
	{
		using MemoryStream stream = new(xml);
		using XmlReader reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
		XDocument document = XDocument.Load(reader);
		Dictionary<string, IanaRegistry> registries = new(StringComparer.Ordinal);
		foreach (XElement registry in document.Descendants().Where(element => element.Name.LocalName == "registry"))
		{
			if (registry.Attribute("id")?.Value is not string id)
			{
				continue;
			}

			List<IanaRecord> records = [];
			foreach (XElement record in registry.Elements().Where(element => element.Name.LocalName == "record"))
			{
				if (Field(record, "value") is string value)
				{
					records.Add(new IanaRecord(value, ParseValue(value), Field(record, "description") ?? Field(record, "name"), Field(record, "dtls"), Field(record, "rec") ?? Field(record, "recommended"), Field(record, "tls13"), Field(record, "dtls-only")));
				}
			}

			registries[id] = new IanaRegistry(url, id, RfcIndex.Collapse(RfcIndex.Child(registry, "title")?.Value ?? id), records);
		}

		return registries;
	}

	/// <summary>A value as a number: "23", "0x0403", "0x13,0x01", "{0x00, 0x01}"; null for a range or anything else.</summary>
	public static long? ParseValue(string value)
	{
		string compact = value.Replace(" ", "", StringComparison.Ordinal).Trim('{', '}');
		if (compact.Contains('-', StringComparison.Ordinal))
		{
			return null;
		}

		long number = 0;
		foreach (string part in compact.Split(','))
		{
			bool hex = part.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
			if (!long.TryParse(hex ? part[2..] : part, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out long byteOrNumber))
			{
				return null;
			}

			number = compact.Contains(',', StringComparison.Ordinal) ? (number << 8) | byteOrNumber : byteOrNumber;
		}

		return number;
	}

	/// <summary>The text of a field, whitespace collapsed; an empty field is null.</summary>
	private static string? Field(XElement record, string name)
	{
		string? text = RfcIndex.Child(record, name)?.Value;
		return string.IsNullOrWhiteSpace(text) ? null : RfcIndex.Collapse(text);
	}
}
