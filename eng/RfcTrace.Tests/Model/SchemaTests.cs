using RfcTrace.Checking;
using RfcTrace.Model;
using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

namespace RfcTrace.Tests.Model;

/// <summary>Checks the JSON schemas of eng/RfcTrace against the model: the same properties, required ones and enum values.</summary>
public class SchemaTests
{
	private static JsonNode Load(string name)
	{
		return JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Schemas", name))) ?? throw new InvalidOperationException(name);
	}

	private static JsonNode Find(JsonNode schema, string? definition)
	{
		return definition is null ? schema : schema["$defs"]?[definition] ?? throw new InvalidOperationException($"No $defs/{definition}.");
	}

	private static IEnumerable<string> Strings(JsonNode schema, string property)
	{
		return schema[property]?.AsArray().Select(static value => value?.GetValue<string>() ?? "") ?? [];
	}

	[Test]
	[Arguments("requirements.schema.json", null, typeof(RequirementFile))]
	[Arguments("requirements.schema.json", "scope", typeof(Scope))]
	[Arguments("requirements.schema.json", "scopeExclusion", typeof(ScopeExclusion))]
	[Arguments("requirements.schema.json", "reportPart", typeof(ReportPart))]
	[Arguments("requirements.schema.json", "relatedView", typeof(RelatedView))]
	[Arguments("requirements.schema.json", "relatedNote", typeof(RelatedNote))]
	[Arguments("requirements.schema.json", "proseSection", typeof(ProseSection))]
	[Arguments("requirements.schema.json", "requirement", typeof(Requirement))]
	[Arguments("requirements.schema.json", "assessment", typeof(Assessment))]
	[Arguments("index.schema.json", null, typeof(IndexFile))]
	[Arguments("index.schema.json", "proseSection", typeof(ProseSection))]
	public async Task Properties_MatchTheModel(string file, string? definition, Type type)
	{
		JsonNode schema = Find(Load(file), definition);
		JsonTypeInfo info = RfcJsonContext.Default.GetTypeInfo(type) ?? throw new InvalidOperationException(type.Name);
		IEnumerable<string> properties = schema["properties"]?.AsObject().Select(static property => property.Key) ?? [];

		await Assert.That(properties).IsEquivalentTo(info.Properties.Select(static property => property.Name), StringComparer.Ordinal);
		await Assert.That(Strings(schema, "required")).IsEquivalentTo(info.Properties.Where(static property => property.IsRequired).Select(static property => property.Name), StringComparer.Ordinal);
		await Assert.That(schema["additionalProperties"]?.GetValue<bool>()).IsFalse();
	}

	public static IEnumerable<(string? Definition, string Property, ImmutableArray<string> Values)> Enums()
	{
		RfcJsonContext context = RfcJsonContext.Default;
		yield return ("requirement", "kind", Values(context.RequirementKind));
		yield return ("requirement", "applies", Values(context.Applicability));
		yield return (null, "status", Values(context.RequirementStatus));
		yield return (null, "severity", Values(context.Severity));
		yield return (null, "protocol", Values(context.Protocol));

		static ImmutableArray<string> Values<T>(JsonTypeInfo<T> info) where T : struct, Enum
		{
			return [.. Enum.GetValues<T>().Select(value => JsonSerializer.Serialize(value, info).Trim('"'))];
		}
	}

	[Test]
	[MethodDataSource(nameof(Enums))]
	public async Task Enums_MatchTheModel(string? definition, string property, ImmutableArray<string> values)
	{
		JsonNode schema = Find(Load("requirements.schema.json"), definition ?? property);
		if (definition is not null)
		{
			schema = schema["properties"]?[property] ?? throw new InvalidOperationException(property);
		}

		await Assert.That(Strings(schema, "enum")).IsEquivalentTo(values, StringComparer.Ordinal);
	}

	[Test]
	[Arguments("requirement", "status")]
	[Arguments("requirement", "severity")]
	[Arguments("assessment", "status")]
	[Arguments("assessment", "severity")]
	[Arguments("requirement", "tls")]
	[Arguments("requirement", "dtls")]
	[Arguments("requirement", "protocols")]
	[Arguments(null, "protocols")]
	public async Task SharedDefinitions_AreReferenced(string? definition, string property)
	{
		JsonNode schema = Load("requirements.schema.json");
		JsonNode properties = Find(schema, definition)["properties"] ?? throw new InvalidOperationException(property);
		string reference = properties[property]?["$ref"]?.GetValue<string>() ?? "";

		const string prefix = "#/$defs/";
		await Assert.That(reference).StartsWith(prefix);
		await Assert.That(schema["$defs"]?[reference[prefix.Length..]]).IsNotNull();
	}

	[Test]
	public async Task Levels_MatchTheCheck()
	{
		JsonNode schema = Find(Load("requirements.schema.json"), "requirement")["properties"]?["level"] ?? throw new InvalidOperationException("level");

		await Assert.That(Strings(schema, "enum")).IsEquivalentTo(Checker.Levels, StringComparer.Ordinal);
	}
}
