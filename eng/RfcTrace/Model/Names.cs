namespace RfcTrace.Model;

/// <summary>The names of the values of the enums, as the requirement files write them.</summary>
internal static class Names
{
	public const string Undetermined = "undetermined";

	/// <summary>The name of a derived status, or <see cref="Undetermined"/> for none.</summary>
	public static string Of(RequirementStatus? status)
	{
		return status is RequirementStatus value ? Of(value) : Undetermined;
	}

	public static string Of(RequirementStatus status)
	{
		return status switch
		{
			RequirementStatus.Conforming => "conforming",
			RequirementStatus.NotApplicable => "not-applicable",
			RequirementStatus.OptionalUnimplemented => "optional-unimplemented",
			RequirementStatus.Superseded => "superseded",
			RequirementStatus.Partial => "partial",
			RequirementStatus.Deviation => "deviation",
			RequirementStatus.Unimplemented => "unimplemented",
			_ => throw new ArgumentOutOfRangeException(nameof(status))
		};
	}

	public static string Of(RequirementKind kind)
	{
		return kind switch
		{
			RequirementKind.Convention => "convention",
			RequirementKind.Rollup => "rollup",
			_ => throw new ArgumentOutOfRangeException(nameof(kind))
		};
	}

	public static string Of(Applicability applicability)
	{
		return applicability switch
		{
			Applicability.Client => "client",
			Applicability.Server => "server",
			Applicability.Both => "both",
			_ => throw new ArgumentOutOfRangeException(nameof(applicability))
		};
	}

	public static string Of(Severity severity)
	{
		return severity switch
		{
			Severity.High => "high",
			Severity.Medium => "medium",
			Severity.Low => "low",
			_ => throw new ArgumentOutOfRangeException(nameof(severity))
		};
	}

	public static string Of(Protocol protocol)
	{
		return protocol switch
		{
			Protocol.Tls => "tls",
			Protocol.Dtls => "dtls",
			_ => throw new ArgumentOutOfRangeException(nameof(protocol))
		};
	}

	public static string Display(Protocol protocol)
	{
		return protocol switch
		{
			Protocol.Tls => "TLS",
			Protocol.Dtls => "DTLS",
			_ => throw new ArgumentOutOfRangeException(nameof(protocol))
		};
	}

	/// <summary>Whether a status makes the nonconforming list.</summary>
	public static bool IsNonconforming(RequirementStatus? status)
	{
		return status is RequirementStatus.Partial or RequirementStatus.Deviation or RequirementStatus.Unimplemented;
	}
}
