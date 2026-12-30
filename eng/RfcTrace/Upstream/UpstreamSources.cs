using RfcTrace.Anchors;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace RfcTrace.Upstream;

/// <summary>An RFC as the RFC index lists it.</summary>
internal sealed record RfcIndexEntry(string Title, string CurrentStatus, List<int> Updates, List<int> UpdatedBy, List<int> ObsoletedBy);

/// <summary>An erratum as errata.json gives it; <paramref name="Section"/> is the section as the submitter wrote it, if any.</summary>
internal sealed record Erratum(int Id, int Rfc, string Status, string Type, string? Section);

/// <summary>
/// A record of an IANA registry; a column the registry does not have is null.
/// <paramref name="Number"/> is the value as a number, or null for a range such as 0x00,0x5D-5F.
/// </summary>
internal sealed record IanaRecord(string Value, long? Number, string? Name, string? DtlsOk, string? Recommended, string? Tls13, string? DtlsOnly);

/// <summary>A registry of an IANA registry group.</summary>
internal sealed record IanaRegistry(string Url, string Id, string Title, List<IanaRecord> Records);

/// <summary>Reads https://www.rfc-editor.org/rfc-index.xml.</summary>
internal static class RfcIndex
{
	public const string Url = "https://www.rfc-editor.org/rfc-index.xml";

	/// <summary>Reads the requested RFCs. An incomplete index must not be recorded as a change.</summary>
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
				if (entries.ContainsKey(number) || entry.Elements(entry.Name.Namespace + "current-status").ToArray() is not [XElement status] || string.IsNullOrWhiteSpace(status.Value))
				{
					throw new XmlException($"RFC {number} has no unambiguous current-status.");
				}

				entries[number] = new RfcIndexEntry(Collapse(Child(entry, "title")?.Value ?? ""), Collapse(status.Value), DocIds(entry, "updates"), DocIds(entry, "updated-by"), DocIds(entry, "obsoleted-by"));
			}
		}

		if (entries.Count != wanted.Count)
		{
			throw new XmlException($"Missing from the RFC index: {string.Join(", ", wanted.Except(entries.Keys).Select(static number => $"RFC {number}"))}.");
		}

		return entries;
	}

	private static List<int> DocIds(XElement entry, string name)
	{
		return [.. (Child(entry, name)?.Elements() ?? []).Select(id => ToRfc(id.Value)).OfType<int>().Order()];
	}

	internal static int? ToRfc(string? docId)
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

	/// <exception cref="JsonException">The errata are incomplete or ambiguous.</exception>
	public static List<Erratum> Parse(byte[] json, IReadOnlySet<int> wanted)
	{
		Entry[] entries = JsonSerializer.Deserialize(json, ErrataJson.Default.Entries) ?? throw new JsonException("Missing errata.");
		HashSet<int> ids = [];
		List<Erratum> errata = [];
		foreach (Entry item in entries)
		{
			if (item is null || RfcIndex.ToRfc(item.DocId) is not int rfc || rfc <= 0)
			{
				throw new JsonException("Missing or invalid erratum document ID.");
			}

			if (!int.TryParse(item.ErrataId, NumberStyles.None, CultureInfo.InvariantCulture, out int id) || id <= 0 || !ids.Add(id)
				|| item.ErrataStatusCode is not ("Reported" or "Verified" or "Held for Document Update" or "Rejected")
				|| item.ErrataTypeCode is not ("Technical" or "Editorial"))
			{
				throw new JsonException($"Invalid or duplicate erratum {item.ErrataId} for RFC {rfc}.");
			}

			if (wanted.Contains(rfc))
			{
				string? section = item.Section?.Trim();
				errata.Add(new Erratum(id, rfc, item.ErrataStatusCode, item.ErrataTypeCode, string.IsNullOrEmpty(section) ? null : section));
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

	// The RFC Editor's ErrataItemSchema uses a string ID and a required, nullable section.
	private sealed record Entry([property: JsonPropertyName("doc-id")] string DocId, string ErrataId, string ErrataStatusCode, string ErrataTypeCode, string? Section);

	[JsonSourceGenerationOptions(JsonSerializerDefaults.Strict, PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip)]
	[JsonSerializable(typeof(Entry[]), TypeInfoPropertyName = "Entries")]
	private sealed partial class ErrataJson : JsonSerializerContext;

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
