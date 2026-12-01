using System.Text.Json.Serialization;

namespace RfcTrace.Model;

/// <summary>An RFC requirement and the library's assessment of it.</summary>
/// <remarks>
/// <para>
/// Without <see cref="Status"/>, the status is derived: for a rollup, from the statuses of its children (<see cref="StatusResolver.Rollup"/>); otherwise conforming when an anchor in src names the requirement or <see cref="Basis"/> is given.
/// </para>
/// <para>
/// The requirement concerns the protocols of <see cref="Protocols"/>, else those of its file.
/// TLS and DTLS use the main assessment fields unless a protocol supplies its own assessment (<see cref="AssessmentFor"/>); the status is derived for each protocol from its assessment.
/// </para>
/// </remarks>
internal sealed class Requirement : IAssessment
{
	/// <summary>RFC-section-number, such as 9147-5.5-5, 9147-5.1-C4, 7250-C1 or 9847-D1; never reused.</summary>
	public required string Id { get; set; }

	/// <summary>None for a sentence with a BCP 14 keyword.</summary>
	public RequirementKind? Kind { get; set; }

	/// <summary>Source sections such as 4.2.1, A.1 or rfc9846#4.3 may include a table N suffix; a section-qualified ID must match the first section.</summary>
	public List<string> Sections { get; set; } = [];

	/// <summary>Quoted RFC text with omissions marked by ..., …, [...] or […].</summary>
	public string? Quote { get; set; }

	/// <summary>Requirement summary, mandatory when the quote is absent.</summary>
	[JsonConverter(typeof(TextConverter))]
	public List<string>? Summary { get; set; }

	/// <summary>The BCP 14 keyword: MUST, MUST NOT, SHOULD and so on.</summary>
	public string? Level { get; set; }

	public Applicability? Applies { get; set; }

	/// <summary>The protocols the requirement concerns, some of those of its file; none means those of the file.</summary>
	public List<Protocol>? Protocols { get; set; }

	public RequirementStatus? Status { get; set; }

	/// <summary>Why the status is what it is; required for a written status other than conforming.</summary>
	[JsonConverter(typeof(TextConverter))]
	public List<string>? Reason { get; set; }

	/// <summary>Explains conformance without a source anchor.</summary>
	[JsonConverter(typeof(TextConverter))]
	public List<string>? Basis { get; set; }

	/// <summary>Required for a written status of partial, deviation or unimplemented.</summary>
	public Severity? Severity { get; set; }

	/// <summary>Remediation required for a written status of partial, deviation or unimplemented.</summary>
	[JsonConverter(typeof(TextConverter))]
	public List<string>? Fix { get; set; }

	/// <summary>The erratum or RFC that superseded the sentence; required for superseded.</summary>
	[JsonConverter(typeof(TextConverter))]
	public List<string>? SupersededBy { get; set; }

	/// <summary>The IDs of the requirements a rollup sums up.</summary>
	public List<string>? Children { get; set; }

	/// <summary>
	/// Why no test can verify the requirement for the protocols that take this assessment, as it cannot be triggered in practice, cannot be observed from outside the library or cannot be broken; only for a conforming or partial requirement that is not a rollup and that no test covers directly.
	/// </summary>
	[JsonConverter(typeof(TextConverter))]
	public List<string>? Untestable { get; set; }

	[JsonConverter(typeof(TextConverter))]
	public List<string>? Note { get; set; }

	/// <summary>The assessment for TLS where it differs from the main fields, which then hold that of DTLS.</summary>
	public Assessment? Tls { get; set; }

	/// <summary>The assessment for DTLS where it differs from the main fields, which then hold that of TLS.</summary>
	public Assessment? Dtls { get; set; }

	/// <summary>The assessment of its own that a protocol has, or null when it takes the main fields.</summary>
	public Assessment? OwnAssessment(Protocol protocol)
	{
		return protocol switch
		{
			Protocol.Tls => Tls,
			Protocol.Dtls => Dtls,
			_ => throw new ArgumentOutOfRangeException(nameof(protocol))
		};
	}

	/// <summary>The assessments of their own that protocols have, in the order of <see cref="Model.Protocols.All"/>.</summary>
	public IEnumerable<(Protocol Protocol, Assessment Assessment)> OwnAssessments()
	{
		foreach (Protocol protocol in Model.Protocols.All)
		{
			if (OwnAssessment(protocol) is Assessment own)
			{
				yield return (protocol, own);
			}
		}
	}

	/// <summary>The assessment of a protocol: its own (<see cref="Assessment"/>) with the main note when it has none, else the main fields.</summary>
	public IAssessment AssessmentFor(Protocol protocol)
	{
		return OwnAssessment(protocol) is Assessment own ? own with { Note = own.Note ?? Note } : this;
	}
}

[JsonConverter(typeof(JsonStringEnumConverter<RequirementKind>))]
internal enum RequirementKind
{
	/// <summary>A sentence without a BCP 14 keyword that constrains the implementation all the same, such as a wire format.</summary>
	[JsonStringEnumMemberName("convention")]
	Convention,

	/// <summary>A row that sums up other requirements.</summary>
	[JsonStringEnumMemberName("rollup")]
	Rollup
}

[JsonConverter(typeof(JsonStringEnumConverter<Applicability>))]
internal enum Applicability
{
	[JsonStringEnumMemberName("client")]
	Client,

	[JsonStringEnumMemberName("server")]
	Server,

	[JsonStringEnumMemberName("both")]
	Both
}

/// <summary>The statuses; partial, deviation and unimplemented make the nonconforming list.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<RequirementStatus>))]
internal enum RequirementStatus
{
	[JsonStringEnumMemberName("conforming")]
	Conforming,

	[JsonStringEnumMemberName("not-applicable")]
	NotApplicable,

	[JsonStringEnumMemberName("optional-unimplemented")]
	OptionalUnimplemented,

	[JsonStringEnumMemberName("superseded")]
	Superseded,

	[JsonStringEnumMemberName("partial")]
	Partial,

	[JsonStringEnumMemberName("deviation")]
	Deviation,

	[JsonStringEnumMemberName("unimplemented")]
	Unimplemented
}

[JsonConverter(typeof(JsonStringEnumConverter<Severity>))]
internal enum Severity
{
	[JsonStringEnumMemberName("high")]
	High,

	[JsonStringEnumMemberName("medium")]
	Medium,

	[JsonStringEnumMemberName("low")]
	Low
}
