using RfcTrace.Model;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RfcTrace.Upstream;

/// <summary>The publication queue distinguishes editing, final review and holds even when Datatracker says "In Progress".</summary>
internal sealed partial class RfcEditorQueue
{
	public const string Url = "https://queue.rfc-editor.org/api/v1/queue/index.json";

	private readonly Dictionary<string, Item> _items = new(StringComparer.Ordinal);

	public RfcEditorQueue(byte[] json)
	{
		Queue queue = JsonSerializer.Deserialize(json, QueueJson.Default.Queue) ?? throw new JsonException("Missing RFC Editor queue.");
		foreach (Item item in queue.Items)
		{
			if (item is null || !_items.TryAdd(item.Name, item))
			{
				throw new JsonException("Invalid or duplicate RFC Editor queue entry.");
			}
		}
	}

	/// <summary>The queue can lag a revision. Its activities apply to the series; it is not a source of revisions or RFC numbers.</summary>
	public EditorStage Get(string series, string state)
	{
		if (_items.GetValueOrDefault(series) is not { AssignmentsByRoles: { } roles, PendingActivities: { } pending, IsBlocked: bool blocked } item
			|| blocked != (item.BlockingReasons is { Length: > 0 }) || item.IanaStatus is { } iana && string.IsNullOrWhiteSpace(iana.Slug))
		{
			throw new JsonException($"Missing or incomplete RFC Editor queue entry for {series}.");
		}

		string[]? assigned = Slugs(roles.Select(static role => role?.Role));
		string[]? awaiting = Slugs(pending.Select(static activity => activity?.Slug).Except(assigned ?? [], StringComparer.Ordinal));
		string[] reasons = Slugs((item.BlockingReasons ?? []).Select(static block => block?.Reason.Slug)) ?? [];
		// The queue's first-edit indicator is distinct from a blocking reason named "IANA Hold".
		// https://datatracker.ietf.org/doc/help/state/draft-rfceditor/
		bool ianaHold = item.IanaStatus?.Slug is "not_completed" && assigned?.Contains("first_editor", StringComparer.Ordinal) is true;
		return new EditorStage(state, assigned, awaiting, reasons, ianaHold);
	}

	private static string[]? Slugs(IEnumerable<string?> values)
	{
		SortedSet<string> slugs = new(StringComparer.Ordinal);
		foreach (string? value in values)
		{
			if (string.IsNullOrWhiteSpace(value))
			{
				throw new JsonException("Invalid RFC Editor activity or blocking reason.");
			}

			slugs.Add(value);
		}

		return slugs.Count is 0 ? null : [.. slugs];
	}

	private sealed record Queue(Item[] Items);
	private sealed record Item(string Name, Assignment[]? AssignmentsByRoles = null, Activity[]? PendingActivities = null, bool? IsBlocked = null, Block[]? BlockingReasons = null, Activity? IanaStatus = null);
	private sealed record Assignment(string Role);
	private sealed record Activity(string Slug);
	private sealed record Block(Activity Reason);

	[JsonSourceGenerationOptions(JsonSerializerDefaults.Strict, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip)]
	[JsonSerializable(typeof(Queue))]
	private sealed partial class QueueJson : JsonSerializerContext;
}
