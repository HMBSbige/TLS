using RfcTrace.Anchors;
using System.Globalization;

namespace RfcTrace.Model;

/// <summary>rfc/upstream.lock.json: what was last confirmed upstream of the RFCs and the IANA registries the library relies on.</summary>
/// <remarks>
/// The upstream command compares the RFC index, the errata and the IANA registries with this file; upstream --update writes what it found, keeping <see cref="TextUrl"/> and the hash of each text.
/// The updater omits optional empty collections such as RFC errata.
/// </remarks>
internal sealed class UpstreamLock
{
	/// <summary>The URL of the text of an RFC, with {0} for its number.</summary>
	public required string TextUrl { get; set; }

	/// <summary>The RFCs the requirement files may quote and refer to, by number.</summary>
	public SortedDictionary<int, LockedRfc> Rfcs { get; set; } = [];

	/// <summary>SHA-256 hashes keyed by versioned Internet-Draft names.</summary>
	public SortedDictionary<string, string>? Drafts { get; set; }

	public IEnumerable<DocumentId> Documents()
	{
		foreach (int number in Rfcs.Keys)
		{
			yield return number;
		}

		if (Drafts is not null)
		{
			foreach (string name in Drafts.Keys)
			{
				yield return DocumentId.FromDraft(name);
			}
		}
	}

	public string? Hash(DocumentId id)
	{
		return id.Draft is string draft ? Drafts?.GetValueOrDefault(draft) : Rfcs.GetValueOrDefault(id.Number!.Value)?.Sha256;
	}

	/// <summary>The IANA registries with the entries the library uses (<see cref="Upstream.TrackedRegistries"/>).</summary>
	public List<LockedRegistry>? Registries { get; set; }

	public string GetTextUrl(DocumentId rfc)
	{
		return rfc.Draft is string draft ? $"https://www.ietf.org/archive/id/{draft}.txt" : string.Format(CultureInfo.InvariantCulture, TextUrl, rfc.Number);
	}
}

internal sealed class LockedRfc
{
	/// <summary>The SHA-256 of the text, in lowercase hexadecimal.</summary>
	public required string Sha256 { get; set; }

	/// <summary>The RFCs this one updates, as the RFC index lists them.</summary>
	public List<int>? Updates { get; set; }

	/// <summary>The RFCs that update this one: each may change requirements or need a requirement file of its own.</summary>
	public List<int>? UpdatedBy { get; set; }

	public List<int>? ObsoletedBy { get; set; }

	public SortedDictionary<int, LockedErratum>? Errata { get; set; }
}

/// <summary>An erratum as errata.json gives it.</summary>
internal sealed class LockedErratum
{
	/// <summary>Reported, Verified, Held for Document Update or Rejected.</summary>
	public required string Status { get; set; }

	/// <summary>Technical or Editorial.</summary>
	public required string Type { get; set; }

	/// <summary>The section as the submitter wrote it: "4.2.1", "Appendix A.4", "GLOBAL"; none when empty.</summary>
	public string? Section { get; set; }
}

/// <summary>An IANA registry and the entries of it that the library uses.</summary>
internal sealed class LockedRegistry
{
	/// <summary>The XML of the registry group: https://www.iana.org/assignments/tls-parameters/tls-parameters.xml.</summary>
	public required string Url { get; set; }

	/// <summary>The ID of the registry in it: tls-parameters-4.</summary>
	public required string Id { get; set; }

	public required string Title { get; set; }

	/// <summary>The entries, in the order of their values.</summary>
	public List<LockedEntry> Entries { get; set; } = [];
}

/// <summary>An entry of an IANA registry; a column the registry does not have is left out.</summary>
internal sealed class LockedEntry
{
	/// <summary>The value as the registry writes it: "0x13,0x01", "0x0403", "23".</summary>
	public required string Value { get; set; }

	/// <summary>The description or name; none while the value is not registered.</summary>
	public string? Name { get; set; }

	/// <summary>The DTLS-OK column: Y or N.</summary>
	public string? DtlsOk { get; set; }

	/// <summary>The Recommended column: Y, N or D.</summary>
	public string? Recommended { get; set; }

	/// <summary>The TLS 1.3 column of the ExtensionType registry: the messages the extension may appear in.</summary>
	public string? Tls13 { get; set; }

	/// <summary>The DTLS-Only column of the ExtensionType registry.</summary>
	public string? DtlsOnly { get; set; }
}
