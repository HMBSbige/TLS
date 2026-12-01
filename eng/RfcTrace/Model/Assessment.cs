using System.Text.Json.Serialization;

namespace RfcTrace.Model;

/// <summary>Assessment fields that can differ between TLS and DTLS.</summary>
internal interface IAssessment
{
	RequirementStatus? Status { get; }

	List<string>? Reason { get; }

	List<string>? Basis { get; }

	Severity? Severity { get; }

	List<string>? Fix { get; }

	List<string>? SupersededBy { get; }

	List<string>? Untestable { get; }

	List<string>? Note { get; }
}

/// <summary>The assessment of a requirement for one protocol, where it differs from the main fields of the requirement (<see cref="Requirement.Tls"/>, <see cref="Requirement.Dtls"/>).</summary>
/// <remarks>
/// It replaces the main status, reason, basis, severity, fix, supersededBy and untestable as a whole, so that none of them carries over from an assessment that does not hold for the protocol; without a status, the status is derived from it as from the main fields.
/// Only an omitted note inherits its main value (<see cref="Requirement.AssessmentFor"/>).
/// </remarks>
internal sealed record Assessment : IAssessment
{
	public RequirementStatus? Status { get; set; }

	[JsonConverter(typeof(TextConverter))]
	public List<string>? Reason { get; set; }

	[JsonConverter(typeof(TextConverter))]
	public List<string>? Basis { get; set; }

	public Severity? Severity { get; set; }

	[JsonConverter(typeof(TextConverter))]
	public List<string>? Fix { get; set; }

	[JsonConverter(typeof(TextConverter))]
	public List<string>? SupersededBy { get; set; }

	[JsonConverter(typeof(TextConverter))]
	public List<string>? Untestable { get; set; }

	[JsonConverter(typeof(TextConverter))]
	public List<string>? Note { get; set; }
}
