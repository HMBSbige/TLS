using RfcTrace.Anchors;
using RfcTrace.Model;
using RfcTrace.Text;
using System.Globalization;
using System.Text;

namespace RfcTrace.Upstream;

/// <summary>What upstream fetched: the index entries and errata, metadata by pinned draft, and registries by <see cref="UpstreamComparer.Key"/>.</summary>
internal sealed record UpstreamSnapshot(Dictionary<int, RfcIndexEntry> Index, List<Erratum> Errata, Dictionary<string, DraftSnapshot> Drafts, Dictionary<string, IanaRegistry> Registries);

/// <summary>A difference from the lock file, listed under its heading: an RFC, a draft or a registry.</summary>
internal sealed record UpstreamChange(string Heading, string Text, bool RequiresManualUpdate = false);

/// <summary>Compares what upstream fetched with the lock file, and makes the lock file that upstream --update writes.</summary>
/// <remarks>
/// <para>
/// Reports changes to Current Status, Updates, Updated by and Obsoleted by, and added, removed or revised errata, including changes to status, type or section.
/// Errata list requirements from any file that cite an affected section or subsection.
/// </para>
/// <para>
/// Reports registration, removal and changes to the name, DTLS-OK, Recommended, TLS 1.3 or DTLS-Only columns of locked entries.
/// </para>
/// </remarks>
internal static class UpstreamComparer
{
	public static string Key(string url, string id)
	{
		return url + "#" + id;
	}

	public static List<UpstreamChange> Compare(UpstreamLock locked, UpstreamSnapshot now, IReadOnlyCollection<LocatedRequirement> requirements)
	{
		List<UpstreamChange> changes = [];
		foreach ((int number, LockedRfc rfc) in locked.Rfcs)
		{
			RfcIndexEntry entry = now.Index[number];
			string heading = $"RFC {number}: {entry.Title}";
			if (rfc.CurrentStatus != entry.CurrentStatus)
			{
				changes.Add(new UpstreamChange(heading, $"Current Status: {rfc.CurrentStatus ?? "(not recorded)"} → {entry.CurrentStatus}."));
			}

			CompareRfcs(changes, heading, "Updates", rfc.Updates, entry.Updates, null);
			CompareRfcs(changes, heading, "Updated by", rfc.UpdatedBy, entry.UpdatedBy, "it may change requirements of this RFC or need a requirement file of its own.");
			CompareRfcs(changes, heading, "Obsoleted by", rfc.ObsoletedBy, entry.ObsoletedBy, "its requirements may replace those of this RFC.");

			Dictionary<int, Erratum> errata = now.Errata.Where(erratum => erratum.Rfc == number).ToDictionary(erratum => erratum.Id);
			SortedDictionary<int, LockedErratum> before = rfc.Errata ?? [];
			foreach (Erratum erratum in errata.Values.OrderBy(erratum => erratum.Id))
			{
				string link = Link(erratum.Id);
				string affected = Affected(number, erratum.Section, requirements);
				if (!before.TryGetValue(erratum.Id, out LockedErratum? old))
				{
					changes.Add(new UpstreamChange(heading, $"New erratum {link}: {erratum.Type}, {erratum.Status}, section {erratum.Section ?? "(none)"}. {affected}"));
					continue;
				}

				List<string> differences = [];
				AddDifference(differences, "status", old.Status, erratum.Status);
				AddDifference(differences, "type", old.Type, erratum.Type);
				AddDifference(differences, "section", old.Section, erratum.Section);
				if (differences.Count > 0)
				{
					changes.Add(new UpstreamChange(heading, $"Erratum {link}: {string.Join("; ", differences)}. {affected}"));
				}
			}

			foreach (int id in before.Keys.Where(id => !errata.ContainsKey(id)))
			{
				changes.Add(new UpstreamChange(heading, $"Erratum {Link(id)} is no longer in errata.json."));
			}
		}

		foreach ((string pinned, LockedDraft draft) in locked.Drafts ?? [])
		{
			DraftSnapshot current = now.Drafts[pinned];
			if (current.Revision.Draft != pinned)
			{
				Review("Latest revision", current.Revision);
			}

			if (current.PublishedAs is int rfc)
			{
				Review("Published as", rfc);
			}

			foreach (DocumentId successor in current.ReplacedBy)
			{
				Review("Replaced by", successor);
			}

			if (CompareStages(draft.Stages, current.Stages) is string stages)
			{
				changes.Add(new UpstreamChange(pinned, stages));
			}

			void Review(string label, DocumentId next)
			{
				string diff = $"https://author-tools.ietf.org/iddiff?url1={pinned}&url2={next.FileStem}";
				changes.Add(new UpstreamChange(pinned, $"{label} [{next.Display}]({locked.GetTextUrl(next)}). [Compare texts]({diff}).", RequiresManualUpdate: true));
			}
		}

		foreach (LockedRegistry registry in locked.Registries ?? [])
		{
			string heading = $"IANA {registry.Title} ({registry.Id})";
			if (now.Registries.GetValueOrDefault(Key(registry.Url, registry.Id)) is not IanaRegistry current)
			{
				changes.Add(new UpstreamChange(heading, $"The registry is not in <{registry.Url}>."));
				continue;
			}

			foreach (LockedEntry entry in registry.Entries)
			{
				IanaRecord? record = Find(current, entry.Value);
				string label = entry.Name is null ? entry.Value : $"{entry.Value} {entry.Name}";
				if (record is null)
				{
					if (entry.Name is not null)
					{
						changes.Add(new UpstreamChange(heading, $"{label}: no longer in the registry."));
					}

					continue;
				}

				List<string> differences = [];
				if (entry.Name is null)
				{
					differences.Add($"registered as {record.Name ?? "(no name)"}");
				}
				else
				{
					AddDifference(differences, "name", entry.Name, record.Name);
				}

				AddDifference(differences, "DTLS-OK", entry.DtlsOk, record.DtlsOk);
				AddDifference(differences, "Recommended", entry.Recommended, record.Recommended);
				AddDifference(differences, "TLS 1.3", entry.Tls13, record.Tls13);
				AddDifference(differences, "DTLS-Only", entry.DtlsOnly, record.DtlsOnly);
				if (differences.Count > 0)
				{
					changes.Add(new UpstreamChange(heading, $"{label}: {string.Join("; ", differences)}."));
				}
			}
		}

		return changes;
	}

	/// <summary>
	/// Keeps pins, hashes and textUrl; records the index entries and errata of each RFC, draft stages and the registry entries the lock file or src uses.
	/// <paramref name="notes"/> gets the values of src that could not be tracked, such as a cipher suite name that no entry has.
	/// </summary>
	public static UpstreamLock Update(UpstreamLock locked, UpstreamSnapshot now, Dictionary<TrackedRegistry, List<CodePoint>> code, List<string> notes)
	{
		UpstreamLock updated = new() { TextUrl = locked.TextUrl };
		if (locked.Drafts is not null)
		{
			updated.Drafts = new(StringComparer.Ordinal);
			foreach ((string pin, LockedDraft draft) in locked.Drafts)
			{
				updated.Drafts.Add(pin, draft with { Stages = now.Drafts[pin].Stages });
			}
		}

		foreach ((int number, LockedRfc rfc) in locked.Rfcs)
		{
			RfcIndexEntry entry = now.Index[number];
			List<Erratum> errata = [.. now.Errata.Where(erratum => erratum.Rfc == number)];
			updated.Rfcs[number] = new LockedRfc
			{
				Sha256 = rfc.Sha256,
				CurrentStatus = entry.CurrentStatus,
				Updates = NullIfEmpty(entry.Updates),
				UpdatedBy = NullIfEmpty(entry.UpdatedBy),
				ObsoletedBy = NullIfEmpty(entry.ObsoletedBy),
				Errata = errata.Count is 0 ? null : new SortedDictionary<int, LockedErratum>(errata.ToDictionary(erratum => erratum.Id, erratum => new LockedErratum { Status = erratum.Status, Type = erratum.Type, Section = erratum.Section }))
			};
		}

		List<LockedRegistry> registries = [];
		List<(string Url, string Id)> keys = [.. TrackedRegistries.All.Select(registry => (registry.Url, registry.Id)).Concat((locked.Registries ?? []).Select(registry => (registry.Url, registry.Id))).Distinct()];
		foreach ((string url, string id) in keys)
		{
			TrackedRegistry? tracked = TrackedRegistries.All.FirstOrDefault(registry => registry.Url == url && registry.Id == id);
			LockedRegistry? old = locked.Registries?.FirstOrDefault(registry => registry.Url == url && registry.Id == id);
			if (now.Registries.GetValueOrDefault(Key(url, id)) is not IanaRegistry current)
			{
				if (old is not null)
				{
					registries.Add(old);
				}

				continue;
			}

			// The values to track: those of the lock file and those of src, as numbers where they are; a value that is not a number stays as written.
			Dictionary<string, (long? Number, LockedEntry? Old)> values = new(StringComparer.Ordinal);
			foreach (LockedEntry entry in old?.Entries ?? [])
			{
				long? number = IanaRegistries.ParseValue(entry.Value);
				values[number?.ToString(CultureInfo.InvariantCulture) ?? entry.Value] = (number, entry);
			}

			foreach (CodePoint point in tracked is null ? [] : code.GetValueOrDefault(tracked) ?? [])
			{
				long? number = point.Number ?? current.Records.FirstOrDefault(record => record.Name == point.Name && record.Number is not null)?.Number;
				if (number is long value)
				{
					values.TryAdd(value.ToString(CultureInfo.InvariantCulture), (value, null));
				}
				else
				{
					notes.Add($"{tracked?.Source}.{point.Name} is not in {current.Title}, so it is not tracked.");
				}
			}

			if (values.Count is 0)
			{
				continue;
			}

			List<LockedEntry> entries = [];
			foreach ((long? number, LockedEntry? oldEntry) in values.Values.OrderBy(value => value.Number ?? long.MaxValue))
			{
				IanaRecord? record = number is long value ? current.Records.FirstOrDefault(record => record.Number == value) : Find(current, oldEntry?.Value ?? "");
				entries.Add(record is null
					? new LockedEntry { Value = oldEntry?.Value ?? tracked?.FormatValue(number ?? 0) ?? "", Name = null }
					: new LockedEntry { Value = record.Value, Name = record.Name, DtlsOk = record.DtlsOk, Recommended = record.Recommended, Tls13 = record.Tls13, DtlsOnly = record.DtlsOnly });
			}

			registries.Add(new LockedRegistry { Url = url, Id = id, Title = current.Title, Entries = entries });
		}

		updated.Registries = registries.Count is 0 ? null : registries;
		return updated;
	}

	/// <summary>The Markdown of the changes, for the console and the job summary.</summary>
	public static string ToMarkdown(List<UpstreamChange> changes, bool updated, UpstreamLock locked, List<string> notes)
	{
		StringBuilder markdown = new();
		markdown.Append("## Upstream check\n\n");
		string drafts = locked.Drafts is { Count: > 0 } pinned ? $", {Plural.Of(pinned.Count, "Internet-Draft", "Internet-Drafts")}" : "";
		string compared = $"the RFC index and the errata of {Plural.Of(locked.Rfcs.Count, "RFC", "RFCs")}{drafts}, and {Plural.Of(locked.Registries?.Count ?? 0, "IANA registry", "IANA registries")}";
		string lockFile = $"`{Workspace.DataDirectory}/{RfcJson.LockFileName}`";
		if (changes.Count is 0)
		{
			markdown.Append(CultureInfo.InvariantCulture, $"No changes: {compared} match {lockFile}.\n");
		}
		else if (updated)
		{
			markdown.Append(CultureInfo.InvariantCulture, $"Recorded {Plural.Of(changes.Count, "change", "changes")} in {lockFile}, comparing {compared}.\n");
		}
		else
		{
			string advice = changes.Any(change => change.RequiresManualUpdate)
				? "Review the changed drafts and their requirements, then update the pins and hashes manually. `--update` writes nothing while draft pins need review."
				: "Once reviewed, `dotnet run --project eng/RfcTrace -- upstream --update` records them.";
			markdown.Append(CultureInfo.InvariantCulture, $"{Plural.Of(changes.Count, "change", "changes")} since {lockFile}, comparing {compared}. {advice}\n");
		}

		foreach (IGrouping<string, UpstreamChange> group in changes.GroupBy(change => change.Heading))
		{
			markdown.Append(CultureInfo.InvariantCulture, $"\n### {group.Key}\n\n");
			foreach (UpstreamChange change in group)
			{
				markdown.Append(CultureInfo.InvariantCulture, $"- {change.Text}\n");
			}
		}

		if (notes.Count > 0)
		{
			markdown.Append("\n### Notes\n\n");
			foreach (string note in notes)
			{
				markdown.Append(CultureInfo.InvariantCulture, $"- {note}\n");
			}
		}

		return markdown.ToString();
	}

	private static IanaRecord? Find(IanaRegistry registry, string value)
	{
		long? number = IanaRegistries.ParseValue(value);
		return number is null ? registry.Records.FirstOrDefault(record => record.Value == value) : registry.Records.FirstOrDefault(record => record.Number == number);
	}

	private static void CompareRfcs(List<UpstreamChange> changes, string heading, string relation, List<int>? before, List<int> now, string? why)
	{
		HashSet<int> old = [.. before ?? []];
		foreach (int added in now.Where(rfc => !old.Contains(rfc)))
		{
			changes.Add(new UpstreamChange(heading, $"{relation} RFC {added} (new){(why is null ? "." : ": " + why)}"));
		}

		foreach (int removed in old.Where(rfc => !now.Contains(rfc)).Order())
		{
			changes.Add(new UpstreamChange(heading, $"No longer {char.ToLowerInvariant(relation[0])}{relation[1..]} RFC {removed}."));
		}
	}

	private static string? CompareStages(DraftStages? before, DraftStages now)
	{
		if (before is null)
		{
			return $"Stages not yet recorded: {now}.";
		}

		List<string> differences = [];
		AddDifference(differences, "WG:", before.Wg, now.Wg);
		AddDifference(differences, "IESG:", before.Iesg, now.Iesg);
		if (!SameEditorStage(before.RfcEditor, now.RfcEditor))
		{
			differences.Add($"RFC Editor: {before.RfcEditor?.ToString() ?? "(none)"} → {now.RfcEditor?.ToString() ?? "(none)"}");
		}

		return differences.Count is 0 ? null : $"{string.Join("; ", differences)}.";
	}

	private static bool SameEditorStage(EditorStage? before, EditorStage? now)
	{
		return before?.State == now?.State && before?.IanaHold == now?.IanaHold
			&& Same(before?.Assigned, now?.Assigned) && Same(before?.Awaiting, now?.Awaiting)
			&& Same(before?.BlockingReasons, now?.BlockingReasons);

		static bool Same(string[]? old, string[]? current)
		{
			return old is null ? current is null : current is not null && old.SequenceEqual(current);
		}
	}

	private static void AddDifference(List<string> differences, string name, string? before, string? now)
	{
		if (!string.Equals(before, now, StringComparison.Ordinal))
		{
			differences.Add($"{name} {before ?? "(none)"} → {now ?? "(none)"}");
		}
	}

	private static string Link(int id)
	{
		return $"[{id}](https://www.rfc-editor.org/errata/eid{id})";
	}

	/// <summary>The requirements whose sections are a section that the erratum names, or under one.</summary>
	private static string Affected(int rfc, string? section, IReadOnlyCollection<LocatedRequirement> requirements)
	{
		List<string> sections = Errata.GetSections(section);
		if (sections.Count is 0)
		{
			return "It names no section; check the whole RFC.";
		}

		List<string> ids = [.. requirements.Where(located => located.SectionsIn(rfc).Any(named => sections.Any(erratum => Sections.IsUnder(named, erratum)))).Select(located => located.Id)];
		return ids.Count is 0 ? $"No requirement is in {string.Join(", ", sections.Select(Sections.Format))}." : $"Requirements: {string.Join(", ", ids)}.";
	}

	private static List<int>? NullIfEmpty(List<int> list)
	{
		return list.Count is 0 ? null : list;
	}
}
