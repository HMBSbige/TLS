using RfcTrace.Anchors;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RfcTrace.Model;

[JsonSourceGenerationOptions(
	PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
	DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
	UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
	RespectNullableAnnotations = true,
	WriteIndented = true,
	IndentCharacter = '\t',
	IndentSize = 1,
	NewLine = "\n")]
[JsonSerializable(typeof(RequirementFile))]
[JsonSerializable(typeof(IndexFile))]
[JsonSerializable(typeof(UpstreamLock))]
internal sealed partial class RfcJsonContext : JsonSerializerContext;

/// <summary>Reads and writes the files of rfc/ in their canonical form: tab indentation, LF line endings, properties in declaration order and relaxed escaping.</summary>
internal static class RfcJson
{
	public const string RequirementsSchema = "../eng/RfcTrace/requirements.schema.json";

	public const string IndexSchema = "../eng/RfcTrace/index.schema.json";

	public const string IndexFileName = "index.json";

	public const string LockFileName = "upstream.lock.json";

	private static readonly RfcJsonContext Context = new(new JsonSerializerOptions(RfcJsonContext.Default.Options) { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

	public static RequirementFile ParseRequirements(string json)
	{
		return JsonSerializer.Deserialize(json, Context.RequirementFile) ?? throw new JsonException("The file is null.");
	}

	public static IndexFile ParseIndex(string json)
	{
		return JsonSerializer.Deserialize(json, Context.IndexFile) ?? throw new JsonException("The file is null.");
	}

	public static UpstreamLock ParseLock(string json)
	{
		UpstreamLock result = JsonSerializer.Deserialize(json, Context.UpstreamLock) ?? throw new JsonException("The file is null.");
		if (result.Drafts?.Keys.Any(name => !DocumentId.IsDraft(name)) is true)
		{
			throw new JsonException("Expected a versioned Internet-Draft name in drafts.");
		}

		return result;
	}

	public static string Serialize(RequirementFile file)
	{
		return JsonSerializer.Serialize(file, Context.RequirementFile) + "\n";
	}

	public static string Serialize(IndexFile file)
	{
		return JsonSerializer.Serialize(file, Context.IndexFile) + "\n";
	}

	public static string Serialize(UpstreamLock file)
	{
		return JsonSerializer.Serialize(file, Context.UpstreamLock) + "\n";
	}

	/// <summary>Parses a file of rfc/ by its name and returns its canonical form: what format writes, with the $schema it should have.</summary>
	/// <exception cref="JsonException">The file is not valid JSON or does not fit the model.</exception>
	public static string Canonicalize(string fileName, string json)
	{
		if (fileName == LockFileName)
		{
			return Serialize(ParseLock(json));
		}

		if (fileName == IndexFileName)
		{
			IndexFile index = ParseIndex(json);
			index.Schema = IndexSchema;
			return Serialize(index);
		}

		RequirementFile file = ParseRequirements(json);
		file.Schema = RequirementsSchema;
		return Serialize(file);
	}

	/// <summary>The text of a file of rfc/ without its byte order mark, and whether it has one, which the canonical form does not.</summary>
	public static (string Text, bool HasByteOrderMark) Decode(byte[] bytes)
	{
		bool mark = bytes is [0xEF, 0xBB, 0xBF, ..];
		return (Encoding.UTF8.GetString(bytes.AsSpan(mark ? 3 : 0)), mark);
	}
}

internal sealed class DocumentIdConverter : JsonConverter<DocumentId>
{
	public override DocumentId Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
	{
		return reader.TokenType switch
		{
			JsonTokenType.Number => reader.GetInt32(),
			JsonTokenType.String when reader.GetString() is string name && DocumentId.IsDraft(name) => DocumentId.FromDraft(name),
			_ => throw new JsonException("Expected an RFC number or a versioned Internet-Draft name.")
		};
	}

	public override void Write(Utf8JsonWriter writer, DocumentId value, JsonSerializerOptions options)
	{
		if (value.Number is int number)
		{
			writer.WriteNumberValue(number);
		}
		else
		{
			writer.WriteStringValue(value.Draft);
		}
	}
}
