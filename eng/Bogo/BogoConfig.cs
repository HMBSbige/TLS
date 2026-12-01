using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Bogo;

/// <summary>A category of ExpectedFailures: tests that fail for one reason, which check requires to go on failing unless the category is intermittent.</summary>
/// <param name="Id">Lowercase category key with hyphens between words.</param>
/// <param name="Kind">One of <see cref="BogoConfig.Kinds" />.</param>
/// <param name="Requirements">The IDs of the requirements in rfc/ that the reason rests on, if any.</param>
/// <param name="Reason">Why its tests fail.</param>
/// <param name="Tests">Test names, or Go globs over them.</param>
/// <param name="Intermittent">
/// Whether the outcome depends on timing, so that a pass is no problem and check --fix keeps its entry; a skipped, disabled or unselected test still is.
/// </param>
internal sealed record FailureCategory(string Id, string Kind, IReadOnlyList<string> Requirements, string Reason, IReadOnlyList<string> Tests, bool Intermittent);

internal sealed record DisabledPattern(string Pattern, string Reason);

/// <summary>
/// tests/Tls.BogoShim/bogo_config.json for DTLS, or bogo_config_tls.json for TLS.
/// The runner reads DisabledTests, ErrorMap, HalfRTTTickets and MaxACKBuffer and ignores other keys, as Go's json.Unmarshal does, so ExpectedFailures and Notes live in the same file.
/// </summary>
internal sealed partial class BogoConfig
{
	/// <summary>The kinds of expected failures, from the most to the least urgent, with what each means.</summary>
	public static readonly IReadOnlyList<(string Kind, string Meaning)> Kinds =
	[
		("bug", "The library does not do what the RFCs require."),
		("unimplemented", "The library lacks the feature that the test checks."),
		("runner-bug", "The runner does not do what the RFCs require."),
		("bogo-specific", "The test expects what BoringSSL does, where the RFCs allow or require what the library does.")
	];

	private static readonly HashSet<string> RootKeys = new(StringComparer.Ordinal) { "DisabledTests", "ErrorMap", "HalfRTTTickets", "MaxACKBuffer", "ExpectedFailures", "Notes" };

	private static readonly HashSet<string> CategoryKeys = new(StringComparer.Ordinal) { "Kind", "Intermittent", "Requirements", "Reason", "Tests" };

	private static readonly JsonWriterOptions WriterOptions = new()
	{
		Indented = true,
		IndentCharacter = ' ',
		IndentSize = 2,
		NewLine = "\n",
		Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
	};

	private readonly JsonObject _root;

	private readonly List<string> _errors = [];

	private BogoConfig(JsonObject root)
	{
		this._root = root;
		DisabledTests = ReadDisabledTests();
		ErrorMap = ReadErrorMap();
		ExpectedFailures = ReadExpectedFailures();
		Notes = ReadStrings("Notes");
		foreach (string key in root.Select(static property => property.Key).Where(static key => !RootKeys.Contains(key)))
		{
			_errors.Add($"Unknown key {key}: the runner would ignore it.");
		}
	}

	public IReadOnlyList<DisabledPattern> DisabledTests { get; }

	/// <summary>The BoringSSL error codes that ErrorMap translates.</summary>
	public IReadOnlyList<string> ErrorMap { get; }

	public IReadOnlyList<FailureCategory> ExpectedFailures { get; }

	/// <summary>Reasons for configuration settings, keyed by setting name.</summary>
	public IReadOnlyList<(string Key, string Text)> Notes { get; }

	public IReadOnlyList<string> Errors => _errors;

	/// <exception cref="JsonException">The file is not JSON, or not an object.</exception>
	public static BogoConfig Load(string path)
	{
		return Parse(File.ReadAllText(path));
	}

	/// <exception cref="JsonException">The text is not JSON, or not an object.</exception>
	public static BogoConfig Parse(string json)
	{
		BogoConfig config = JsonNode.Parse(json) is JsonObject root ? new BogoConfig(root) : throw new JsonException("bogo_config.json is not a JSON object.");
		config.IsFormatted = config.Format() == json.ReplaceLineEndings("\n");
		return config;
	}

	/// <summary>Whether the text, with LF line endings, is what <see cref="Format()" /> writes, so that check --fix changes only what it removes.</summary>
	public bool IsFormatted { get; private set; }

	/// <summary>The formatted text of the file without the given entries of ExpectedFailures and the categories that they leave empty.</summary>
	public string WithoutEntries(IEnumerable<(string Category, string Entry)> entries)
	{
		JsonObject copy = (JsonObject)_root.DeepClone();
		if (copy["ExpectedFailures"] is JsonObject categories)
		{
			foreach ((string category, string entry) in entries)
			{
				if (categories[category] is JsonObject entryCategory && entryCategory["Tests"] is JsonArray tests)
				{
					foreach (JsonNode? test in tests.Where(test => GetString(test) == entry).ToList())
					{
						tests.Remove(test);
					}
				}
			}

			foreach (string empty in categories.Where(static category => category.Value is JsonObject value && value["Tests"] is JsonArray { Count: 0 }).Select(static category => category.Key).ToList())
			{
				categories.Remove(empty);
			}
		}

		return Format(copy);
	}

	/// <summary>Formats JSON with two-space indentation, LF line endings and relaxed character escaping.</summary>
	public string Format()
	{
		return Format(_root);
	}

	private static string Format(JsonNode node)
	{
		using MemoryStream buffer = new();
		using (Utf8JsonWriter writer = new(buffer, WriterOptions))
		{
			node.WriteTo(writer);
		}

		return Encoding.UTF8.GetString(buffer.ToArray()) + "\n";
	}

	private List<DisabledPattern> ReadDisabledTests()
	{
		List<DisabledPattern> patterns = [];
		foreach ((string pattern, string reason) in ReadStrings("DisabledTests"))
		{
			if (!GoGlob.IsValid(pattern))
			{
				_errors.Add($"DisabledTests: {pattern} is not a valid pattern.");
			}

			patterns.Add(new DisabledPattern(pattern, reason));
		}

		return patterns;
	}

	private List<string> ReadErrorMap()
	{
		List<string> codes = [];
		if (ReadObject("ErrorMap") is not JsonObject entries)
		{
			return codes;
		}

		foreach ((string code, JsonNode? value) in entries)
		{
			if (value is not JsonArray alternatives || alternatives.Count is 0 || alternatives.Any(static alternative => GetString(alternative) is null))
			{
				_errors.Add($"ErrorMap: {code} does not map to a list of strings.");
			}

			codes.Add(code);
		}

		return codes;
	}

	private List<FailureCategory> ReadExpectedFailures()
	{
		List<FailureCategory> categories = [];
		if (ReadObject("ExpectedFailures") is not JsonObject entries)
		{
			return categories;
		}

		foreach ((string id, JsonNode? value) in entries)
		{
			string where = $"ExpectedFailures.{id}";
			if (!CategoryId.IsMatch(id))
			{
				_errors.Add($"{where}: the name of a category is lowercase words joined by -.");
			}

			if (value is not JsonObject category)
			{
				_errors.Add($"{where} is not an object.");
				continue;
			}

			foreach (string key in category.Select(static property => property.Key).Where(static key => !CategoryKeys.Contains(key)))
			{
				_errors.Add($"{where} has an unknown key {key}.");
			}

			string kind = GetString(category["Kind"]) ?? "";
			if (!Kinds.Any(known => known.Kind == kind))
			{
				_errors.Add($"{where}: Kind is one of {string.Join(", ", Kinds.Select(static known => known.Kind))}.");
			}

			string reason = GetString(category["Reason"]) ?? "";
			if (string.IsNullOrWhiteSpace(reason))
			{
				_errors.Add($"{where} has no Reason.");
			}

			List<string> tests = ReadList(category, "Tests", where);
			if (tests.Count is 0)
			{
				_errors.Add($"{where} has no Tests.");
			}

			foreach (string test in tests.Where(static test => GoGlob.IsPattern(test) && !GoGlob.IsValid(test)))
			{
				_errors.Add($"{where}: {test} is not a valid pattern.");
			}

			foreach (string duplicate in tests.GroupBy(static test => test, StringComparer.Ordinal).Where(static group => group.Count() > 1).Select(static group => group.Key))
			{
				_errors.Add($"{where} lists {duplicate} twice.");
			}

			bool intermittent = false;
			if (category["Intermittent"] is { } flag && !(flag is JsonValue boolean && boolean.TryGetValue(out intermittent)))
			{
				_errors.Add($"{where}.Intermittent is not true or false.");
			}

			categories.Add(new FailureCategory(id, kind, ReadList(category, "Requirements", where), reason, tests, intermittent));
		}

		return categories;
	}

	private List<string> ReadList(JsonObject parent, string key, string where)
	{
		if (parent[key] is not { } node)
		{
			return [];
		}

		if (node is JsonArray array && array.Select(GetString).ToList() is var items && !items.Contains(null))
		{
			return [.. items.OfType<string>()];
		}

		_errors.Add($"{where}.{key} is not a list of strings.");
		return [];
	}

	private List<(string Key, string Text)> ReadStrings(string key)
	{
		List<(string, string)> values = [];
		if (ReadObject(key) is not JsonObject entries)
		{
			return values;
		}

		foreach ((string name, JsonNode? value) in entries)
		{
			if (GetString(value) is { } text)
			{
				values.Add((name, text));
			}
			else
			{
				_errors.Add($"{key}: {name} is not a string.");
			}
		}

		return values;
	}

	/// <summary>The object under a key, or null when there is none; a value that is not an object is an error.</summary>
	private JsonObject? ReadObject(string key)
	{
		if (_root[key] is not null and not JsonObject)
		{
			_errors.Add($"{key} is not an object.");
		}

		return _root[key] as JsonObject;
	}

	private static string? GetString(JsonNode? node)
	{
		return node is JsonValue value && value.TryGetValue(out string? text) ? text : null;
	}

	[GeneratedRegex("^[a-z0-9]+(?:-[a-z0-9]+)*$")]
	private static partial Regex CategoryId { get; }
}
