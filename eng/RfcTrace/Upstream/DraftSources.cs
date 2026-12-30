using RfcTrace.Anchors;
using RfcTrace.Model;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;

namespace RfcTrace.Upstream;

/// <summary>The final or latest revision, any RFC it became, direct successors and the states of the pinned series.</summary>
internal sealed record DraftSnapshot(DocumentId Revision, int? PublishedAs, List<DocumentId> ReplacedBy, DraftStages Stages);

/// <summary>
/// Reads the Datatracker framework API (https://datatracker.ietf.org/api/) and the RFC Editor queue. The simplified doc.json
/// lacks WG states and its revision history mixes predecessors, successors and their RFCs.
/// </summary>
internal sealed partial class DraftSources(Func<string, Task<byte[]>> download)
{
	private const string Api = "https://datatracker.ietf.org/api/v1/doc/";
	private const string StateType = "/api/v1/doc/statetype/";
	private const string Relationship = "/api/v1/name/docrelationshipname/";

	public async Task<Dictionary<string, DraftSnapshot>> FetchAsync(IReadOnlyCollection<string> pins)
	{
		Dictionary<string, DraftSnapshot> snapshots = new(StringComparer.Ordinal);
		if (pins.Count is 0)
		{
			return snapshots;
		}

		// Relationships are between series, not revisions. Even an expired draft can have successors.
		ILookup<string, string> bySeries = pins.ToLookup(static pin => pin[..^3], StringComparer.Ordinal);
		string[] series = [.. bySeries.Select(static group => group.Key).Order(StringComparer.Ordinal)];
		Dictionary<string, State> catalog = await StatesAsync();
		Dictionary<string, HashSet<string>> successors = await ReplacementsAsync(series);
		Dictionary<string, ObservedDraft> documents = await DocumentsAsync(bySeries, successors, catalog);

		// Resolve only the pins' own publications. A successor may itself have become an RFC.
		Dictionary<string, int?> published = new(StringComparer.Ordinal);
		foreach (string name in series)
		{
			if (documents[name].State is "rfc")
			{
				published.Add(name, await PublishedAsAsync(name));
			}
		}

		RfcEditorQueue? queue = null;
		foreach (string name in series)
		{
			ObservedDraft document = documents[name];
			EditorStage? editor = document.Editor switch
			{
				null => null,
				{ Slug: "in_progress" or "blocked" } state => (queue ??= new RfcEditorQueue(await download(RfcEditorQueue.Url))).Get(name, state.Name),
				State state => new EditorStage(state.Name)
			};
			List<DocumentId> replacedBy = [.. (successors.GetValueOrDefault(name) ?? []).Order(StringComparer.Ordinal).Select(source => documents[source].Revision)];
			DraftSnapshot snapshot = new(document.Revision, published.GetValueOrDefault(name), replacedBy, new DraftStages(document.Wg, document.Iesg, editor));
			foreach (string pin in bySeries[name])
			{
				snapshots.Add(pin, snapshot);
			}
		}

		return snapshots;
	}

	private async Task<Dictionary<string, State>> StatesAsync()
	{
		Dictionary<string, State> catalog = new(StringComparer.Ordinal);
		foreach (State state in await GetAsync("state/?limit=0", ApiJson.Default.States))
		{
			if (string.IsNullOrWhiteSpace(state.Name) || string.IsNullOrWhiteSpace(state.Slug) || !state.Type.StartsWith(StateType, StringComparison.Ordinal)
				|| !state.Type.EndsWith('/') || !catalog.TryAdd(state.ResourceUri, state))
			{
				throw new JsonException($"Invalid or duplicate Datatracker state {state.ResourceUri}.");
			}
		}

		return catalog;
	}

	private async Task<Dictionary<string, HashSet<string>>> ReplacementsAsync(string[] series)
	{
		Dictionary<string, HashSet<string>> successors = new(StringComparer.Ordinal);
		string query = $"relateddocument/?limit=0&relationship=replaces&target__name__in={string.Join(',', series)}";
		foreach (Relation relation in await GetAsync(query, ApiJson.Default.Relations))
		{
			// "source replaces target": the pin must be the target, never the source.
			string target = DraftName(relation.Target);
			string source = DraftName(relation.Source);
			if (relation.Relationship != Relationship + "replaces/" || !series.Contains(target, StringComparer.Ordinal) || source == target)
			{
				throw new JsonException($"Invalid replaces relationship from {source} to {target}.");
			}

			successors.GetOrAdd(target).Add(source);
		}

		return successors;
	}

	private async Task<Dictionary<string, ObservedDraft>> DocumentsAsync(ILookup<string, string> pins, Dictionary<string, HashSet<string>> successors, Dictionary<string, State> catalog)
	{
		SortedSet<string> names = new(pins.Select(static group => group.Key), StringComparer.Ordinal);
		names.UnionWith(successors.Values.SelectMany(static list => list));
		Dictionary<string, ObservedDraft> documents = new(StringComparer.Ordinal);
		string query = $"document/?limit=0&name__in={string.Join(',', names)}";
		foreach (Document document in await GetAsync(query, ApiJson.Default.Documents))
		{
			string name = document.Name;
			if (!names.Remove(name) || document.Rev is not [>= '0' and <= '9', >= '0' and <= '9'])
			{
				throw new JsonException($"Unexpected draft or invalid revision: {name}-{document.Rev}.");
			}

			ObservedDraft observed = ResolveStates(document, catalog);
			if (observed.State is "repl" && pins.Contains(name) && !successors.ContainsKey(name))
			{
				throw new JsonException($"Datatracker reports {name} as replaced but gives no successor.");
			}

			if (pins[name].Any(pin => string.CompareOrdinal(observed.Revision.Draft, pin) < 0))
			{
				throw new JsonException($"Datatracker revision {observed.Revision} predates a pinned revision.");
			}

			documents.Add(name, observed);
		}

		if (names.Count > 0)
		{
			throw new JsonException($"Missing Datatracker documents: {string.Join(", ", names)}.");
		}

		return documents;
	}

	private static ObservedDraft ResolveStates(Document document, Dictionary<string, State> catalog)
	{
		Dictionary<string, State> states = new(StringComparer.Ordinal);
		foreach (string uri in document.States)
		{
			if (uri is null || !catalog.TryGetValue(uri, out State? state) || !states.TryAdd(state.Type, state))
			{
				throw new JsonException($"Unresolved or conflicting Datatracker state {uri} for {document.Name}.");
			}
		}

		State draft = states.GetValueOrDefault(StateType + "draft/") ?? throw new JsonException($"Missing draft state for {document.Name}.");
		DocumentId revision = DocumentId.FromDraft($"{document.Name}-{document.Rev}");
		return new ObservedDraft(revision, draft.Slug, states.GetValueOrDefault(StateType + "draft-stream-ietf/")?.Name,
			states.GetValueOrDefault(StateType + "draft-iesg/")?.Name, states.GetValueOrDefault(StateType + "draft-rfceditor/"));
	}

	private async Task<int> PublishedAsAsync(string series)
	{
		// The RFC number belongs to the RFC document, not to the draft.
		string query = $"relateddocument/?limit=0&relationship=became_rfc&source__name={series}";
		if (await GetAsync(query, ApiJson.Default.Relations) is [Relation relation] && relation.Relationship == Relationship + "became_rfc/"
			&& DraftName(relation.Source) == series && RfcUri.Match(relation.Target) is { Success: true } match
			&& int.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int number) && number > 0)
		{
			return number;
		}

		throw new JsonException($"Datatracker reports {series} as published but gives no unambiguous RFC number.");
	}

	private static string DraftName(string uri)
	{
		return DraftUri.Match(uri) is { Success: true } match ? match.Groups[1].Value : throw new JsonException($"Invalid draft URI: {uri}.");
	}

	private async Task<T[]> GetAsync<T>(string query, JsonTypeInfo<Page<T>> type) where T : class
	{
		// limit=0 still has a server-side cap. Never interpret a partial list as a removal.
		Page<T>? page = JsonSerializer.Deserialize(await download(Api + query), type);
		if (page is not { Meta.Next: null } || page.Objects.Length != page.Meta.TotalCount || page.Objects.Contains(null))
		{
			throw new JsonException("Incomplete Datatracker response.");
		}

		return page.Objects;
	}

	[GeneratedRegex(@"\A/api/v1/doc/document/(" + DocumentId.DraftSeriesPattern + @")/\z")]
	private static partial Regex DraftUri { get; }

	[GeneratedRegex(@"\A/api/v1/doc/document/rfc([0-9]+)/\z")]
	private static partial Regex RfcUri { get; }

	private sealed record Page<T>(Meta Meta, T[] Objects);
	private sealed record Meta(int TotalCount, string? Next);
	private sealed record State(string ResourceUri, string Type, string Slug, string Name);
	private sealed record ObservedDraft(DocumentId Revision, string State, string? Wg, string? Iesg, State? Editor);
	private sealed record Relation(string Relationship, string Source, string Target);
	private sealed record Document(string Name, string Rev, string[] States);

	[JsonSourceGenerationOptions(JsonSerializerDefaults.Strict, PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip)]
	[JsonSerializable(typeof(Page<State>), TypeInfoPropertyName = "States")]
	[JsonSerializable(typeof(Page<Document>), TypeInfoPropertyName = "Documents")]
	[JsonSerializable(typeof(Page<Relation>), TypeInfoPropertyName = "Relations")]
	private sealed partial class ApiJson : JsonSerializerContext;
}
