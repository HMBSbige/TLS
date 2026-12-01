using System.Text.Json.Serialization;

namespace RfcTrace.Model;

/// <summary>The protocols of the library: TLS over streams and DTLS over datagrams, which a requirement may concern one or both of.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<Protocol>))]
internal enum Protocol
{
	[JsonStringEnumMemberName("tls")]
	Tls,

	[JsonStringEnumMemberName("dtls")]
	Dtls
}

internal static class Protocols
{
	/// <summary>Both protocols, in the order that the reports list them.</summary>
	public static readonly IReadOnlyList<Protocol> All = [Protocol.Tls, Protocol.Dtls];

	/// <summary>The protocols that the requirements of a file concern unless they say otherwise: those of the file, or both.</summary>
	public static IReadOnlyList<Protocol> Of(RequirementFile file)
	{
		return Normalize(file.Protocols) ?? All;
	}

	/// <summary>The protocols that a requirement concerns: its own, else those of its file.</summary>
	public static IReadOnlyList<Protocol> Of(RequirementFile file, Requirement requirement)
	{
		return Normalize(requirement.Protocols) ?? Of(file);
	}

	/// <summary>The protocols of a list without repeats, in the order of <see cref="All"/>; null for none.</summary>
	private static List<Protocol>? Normalize(List<Protocol>? protocols)
	{
		return protocols is { Count: > 0 } ? [.. All.Where(protocols.Contains)] : null;
	}

	public static string Display(IEnumerable<Protocol> protocols)
	{
		return string.Join(", ", protocols.Select(Names.Display));
	}

	/// <summary>Groups the protocols whose values are equal, in the order of the first protocol of each group.</summary>
	public static List<(List<Protocol> Protocols, T Value)> Group<T>(IEnumerable<(Protocol Protocol, T Value)> values)
	{
		List<(List<Protocol> Protocols, T Value)> groups = [];
		foreach ((Protocol protocol, T value) in values)
		{
			int index = groups.FindIndex(group => EqualityComparer<T>.Default.Equals(group.Value, value));
			if (index >= 0)
			{
				groups[index].Protocols.Add(protocol);
			}
			else
			{
				groups.Add(([protocol], value));
			}
		}

		return groups;
	}
}
