using System.Text.Json;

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

	public static string Of<T>(T value) where T : struct, Enum
	{
		return EnumNames<T>.ByValue[value];
	}

	private static class EnumNames<T> where T : struct, Enum
	{
		public static readonly Dictionary<T, string> ByValue = Enum.GetValues<T>()
			.ToDictionary(static value => value, static value => JsonNamingPolicy.KebabCaseLower.ConvertName(value.ToString()));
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
