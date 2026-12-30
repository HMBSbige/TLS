using RfcTrace.Anchors;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace RfcTrace.Model;

[JsonSourceGenerationOptions(JsonSerializerDefaults.Strict,
	PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
	DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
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
		return Parse(json, Context.RequirementFile);
	}

	public static IndexFile ParseIndex(string json)
	{
		return Parse(json, Context.IndexFile);
	}

	public static UpstreamLock ParseLock(string json)
	{
		UpstreamLock result = Parse(json, Context.UpstreamLock);
		if (result.Drafts?.Keys.Any(name => !DocumentId.IsDraft(name)) is true)
		{
			throw new JsonException("Expected a versioned Internet-Draft name in drafts.");
		}

		try
		{
			if (!result.TextUrl.Contains("{0}", StringComparison.Ordinal) || !IsWebUrl(result.GetTextUrl(1)))
			{
				throw new JsonException("Expected an HTTP or HTTPS textUrl with {0} for the RFC number.");
			}
		}
		catch (FormatException exception)
		{
			throw new JsonException("Expected an RFC text URL with {0} for the RFC number.", exception);
		}

		if (result.Registries?.Any(registry => !IsWebUrl(registry.Url)) is true)
		{
			throw new JsonException("Expected an HTTP or HTTPS URL for each IANA registry.");
		}

		return result;

		static bool IsWebUrl(string value)
		{
			return Uri.TryCreate(value, UriKind.Absolute, out Uri? uri) && uri.Scheme is "http" or "https";
		}
	}

	private static T Parse<T>(string json, JsonTypeInfo<T> type) where T : class
	{
		// The files in rfc/ omit absent values. Even strict deserialization allows null collection elements.
		byte[] utf8 = Encoding.UTF8.GetBytes(json);
		Utf8JsonReader reader = new(utf8);
		while (reader.Read())
		{
			if (reader.TokenType is JsonTokenType.Null)
			{
				ReadOnlySpan<byte> prefix = utf8.AsSpan(0, (int)reader.TokenStartIndex);
				throw new JsonException($"Unexpected null at byte {reader.TokenStartIndex}. Omit optional fields instead.", null, prefix.Count((byte)'\n'), null);
			}
		}

		return JsonSerializer.Deserialize(utf8, type)!;
	}

	public static string Serialize(RequirementFile file)
	{
		file.Schema = RequirementsSchema;
		return JsonSerializer.Serialize(file, Context.RequirementFile) + "\n";
	}

	public static string Serialize(IndexFile file)
	{
		file.Schema = IndexSchema;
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
		return fileName switch
		{
			LockFileName => Serialize(ParseLock(json)),
			IndexFileName => Serialize(ParseIndex(json)),
			_ => Serialize(ParseRequirements(json))
		};
	}

	/// <summary>The text of a file of rfc/ without its byte order mark, and whether it has one, which the canonical form does not.</summary>
	public static (string Text, bool HasByteOrderMark) Decode(byte[] bytes)
	{
		bool mark = bytes is [0xEF, 0xBB, 0xBF, ..];
		return (Encoding.UTF8.GetString(bytes.AsSpan(mark ? 3 : 0)), mark);
	}
}

/// <summary>Accept exactly one schema name. JsonStringEnumConverter also combines comma-separated names as flags.</summary>
internal sealed class EnumNameConverter<T> : JsonConverter<T> where T : struct, Enum
{
	private static readonly Dictionary<string, T> Values = Enum.GetValues<T>().ToDictionary(Names.Of, StringComparer.Ordinal);

	public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
	{
		return reader.TokenType is JsonTokenType.String && reader.GetString() is string name && Values.TryGetValue(name, out T value)
			? value
			: throw new JsonException($"Expected a {typeof(T).Name} name.");
	}

	public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
	{
		writer.WriteStringValue(Names.Of(value));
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
