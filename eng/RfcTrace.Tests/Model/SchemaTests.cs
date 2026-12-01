using RfcTrace.Checking;
using RfcTrace.Model;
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

	private static string Describe(IEnumerable<string> names)
	{
		return string.Join(" ", names.Order(StringComparer.Ordinal));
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
		IEnumerable<string> properties = schema["properties"]?.AsObject().Select(property => property.Key) ?? [];
		IEnumerable<string> required = schema["required"]?.AsArray().Select(name => name?.GetValue<string>() ?? "") ?? [];

		await Assert.That(Describe(properties)).IsEqualTo(Describe(info.Properties.Select(property => property.Name)));
		await Assert.That(Describe(required)).IsEqualTo(Describe(info.Properties.Where(property => property.IsRequired).Select(property => property.Name)));
		await Assert.That(schema["additionalProperties"]?.GetValue<bool>() is false).IsTrue();
	}

	[Test]
	[Arguments("requirement", "kind", typeof(RequirementKind))]
	[Arguments("requirement", "applies", typeof(Applicability))]
	[Arguments(null, "status", typeof(RequirementStatus))]
	[Arguments(null, "severity", typeof(Severity))]
	[Arguments(null, "protocol", typeof(Protocol))]
	public async Task Enums_MatchTheModel(string? definition, string property, Type type)
	{
		JsonNode schema = definition is null ? Find(Load("requirements.schema.json"), property) : Find(Load("requirements.schema.json"), definition)["properties"]?[property] ?? throw new InvalidOperationException(property);
		JsonTypeInfo info = RfcJsonContext.Default.GetTypeInfo(type) ?? throw new InvalidOperationException(type.Name);
		IEnumerable<string> values = Enum.GetValuesAsUnderlyingType(type).Cast<object>().Select(value => JsonSerializer.Serialize(Enum.ToObject(type, value), info).Trim('"'));

		await Assert.That(Describe(schema["enum"]?.AsArray().Select(value => value?.GetValue<string>() ?? "") ?? [])).IsEqualTo(Describe(values));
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
		JsonNode properties = (definition is null ? schema : Find(schema, definition))["properties"] ?? throw new InvalidOperationException(property);
		string reference = properties[property]?["$ref"]?.GetValue<string>() ?? "";

		await Assert.That(schema["$defs"]?[reference.Replace("#/$defs/", "", StringComparison.Ordinal)] is not null).IsTrue();
		await Assert.That(reference).StartsWith("#/$defs/");
	}

	[Test]
	public async Task Levels_MatchTheCheck()
	{
		JsonNode schema = Find(Load("requirements.schema.json"), "requirement")["properties"]?["level"] ?? throw new InvalidOperationException("level");

		await Assert.That(Describe(schema["enum"]?.AsArray().Select(value => value?.GetValue<string>() ?? "") ?? [])).IsEqualTo(Describe(Checker.Levels));
	}
}
