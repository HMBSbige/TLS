using System.Text.Json;
using System.Text.Json.Serialization;

namespace RfcTrace.Model;

/// <summary>Reads text written as a string or as an array of strings, and writes a single element as a string.</summary>
internal sealed class TextConverter : JsonConverter<List<string>>
{
	public override List<string> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
	{
		if (reader.TokenType is JsonTokenType.String)
		{
			return [reader.GetString() ?? ""];
		}

		if (reader.TokenType is not JsonTokenType.StartArray)
		{
			throw new JsonException("Expected a string or an array of strings.");
		}

		List<string> elements = [];
		while (reader.Read() && reader.TokenType is not JsonTokenType.EndArray)
		{
			if (reader.TokenType is not JsonTokenType.String)
			{
				throw new JsonException("Expected a string or an array of strings.");
			}

			elements.Add(reader.GetString() ?? "");
		}

		return elements;
	}

	public override void Write(Utf8JsonWriter writer, List<string> value, JsonSerializerOptions options)
	{
		if (value is [string single])
		{
			writer.WriteStringValue(single);
			return;
		}

		writer.WriteStartArray();
		foreach (string element in value)
		{
			writer.WriteStringValue(element);
		}

		writer.WriteEndArray();
	}
}
