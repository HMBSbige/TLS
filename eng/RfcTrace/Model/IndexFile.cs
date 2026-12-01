using System.Text.Json.Serialization;

namespace RfcTrace.Model;

/// <summary>rfc/index.json: what applies to all the requirement files, and the prose of the index of the report.</summary>
internal sealed class IndexFile
{
	[JsonPropertyName("$schema")]
	public string? Schema { get; set; }

	public required string Title { get; set; }

	public List<ProseSection>? Prose { get; set; }
}
