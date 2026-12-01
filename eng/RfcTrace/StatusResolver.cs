using RfcTrace.Model;

namespace RfcTrace;

internal enum StatusSource
{
	/// <summary>No status could be derived; <see cref="DerivedStatus.Problem"/> says why.</summary>
	Undetermined,

	Written,

	/// <summary>Conforming, from an anchor in src.</summary>
	Anchor,

	/// <summary>Conforming, from the basis field.</summary>
	Basis,

	/// <summary>The rollup of the children (<see cref="StatusResolver.Rollup"/>).</summary>
	Rollup
}

internal sealed record DerivedStatus(RequirementStatus? Status, StatusSource Source, string? Problem = null);

/// <summary>Derives the status of each requirement, for each protocol it concerns.</summary>
/// <param name="find">Finds a requirement by ID, in any file.</param>
/// <param name="hasAnchor">Whether an anchor in src names the ID.</param>
internal sealed class StatusResolver(Func<string, LocatedRequirement?> find, Func<string, bool> hasAnchor)
{
	private readonly Dictionary<(string Id, Protocol Protocol), DerivedStatus> _derived = [];

	/// <summary>The requirements being resolved, outermost first, to find cycles of rollups.</summary>
	private readonly List<string> _resolving = [];

	/// <summary>Derives the status of a requirement for each protocol it concerns, in the order of <see cref="LocatedRequirement.Protocols"/>.</summary>
	public List<(Protocol Protocol, DerivedStatus Status)> ResolveAll(LocatedRequirement requirement)
	{
		return [.. requirement.Protocols.Select(protocol => (protocol, Resolve(requirement, protocol)))];
	}

	/// <summary>Derives the status of a requirement for a protocol, from the assessment of that protocol (<see cref="Requirement.AssessmentFor"/>).</summary>
	/// <remarks>
	/// <list type="number">
	/// <item>A requirement that does not concern the protocol has no status for it.</item>
	/// <item>A written status is the status; any status may have anchors, a partial one pointing at the incomplete code.</item>
	/// <item>A rollup takes the <see cref="Rollup"/> of the statuses for the protocol of its children that concern it, which may be in other files and rollups themselves.
	/// An unknown child, a child without a status, a cycle, or no child that concerns the protocol leaves the rollup undetermined.</item>
	/// <item>Otherwise an anchor in src naming the requirement makes it conforming.</item>
	/// <item>Otherwise a basis (why it holds without code to point at, such as a thing the library never does) makes it conforming.</item>
	/// <item>Otherwise the status is undetermined.</item>
	/// </list>
	/// </remarks>
	public DerivedStatus Resolve(LocatedRequirement requirement, Protocol protocol)
	{
		if (_derived.TryGetValue((requirement.Id, protocol), out DerivedStatus? known))
		{
			return known;
		}

		int start = _resolving.IndexOf(requirement.Id);
		if (start >= 0)
		{
			return new DerivedStatus(null, StatusSource.Undetermined, $"{CyclePrefix}{string.Join(" -> ", _resolving[start..])} -> {requirement.Id}.");
		}

		_resolving.Add(requirement.Id);
		DerivedStatus status = Derive(requirement, protocol);
		_resolving.RemoveAt(_resolving.Count - 1);
		_derived[(requirement.Id, protocol)] = status;
		return status;
	}

	/// <summary>The status that a rollup takes from those of its children.</summary>
	/// <remarks>
	/// <list type="bullet">
	/// <item>The first status present wins in descending order of severity: unimplemented, deviation, partial.</item>
	/// <item>Otherwise any conforming child makes the rollup conforming: what it sums up is met where it applies.</item>
	/// <item>Otherwise every child is not-applicable, optional-unimplemented or superseded: their status if they all share it, else not-applicable.</item>
	/// </list>
	/// </remarks>
	/// <returns>The status, or null for no children.</returns>
	public static RequirementStatus? Rollup(IEnumerable<RequirementStatus> children)
	{
		List<RequirementStatus> statuses = [.. children];
		if (statuses.Count is 0)
		{
			return null;
		}

		foreach (RequirementStatus worst in (RequirementStatus[])[RequirementStatus.Unimplemented, RequirementStatus.Deviation, RequirementStatus.Partial, RequirementStatus.Conforming])
		{
			if (statuses.Contains(worst))
			{
				return worst;
			}
		}

		return statuses.Distinct().Count() is 1 ? statuses[0] : RequirementStatus.NotApplicable;
	}

	private const string CyclePrefix = "The rollups form a cycle: ";

	private DerivedStatus Derive(LocatedRequirement located, Protocol protocol)
	{
		Requirement requirement = located.Requirement;
		if (!located.Protocols.Contains(protocol))
		{
			return new DerivedStatus(null, StatusSource.Undetermined, $"Undetermined: the requirement does not concern {Names.Display(protocol)}.");
		}

		IAssessment assessment = requirement.AssessmentFor(protocol);
		if (assessment.Status is RequirementStatus written)
		{
			return new DerivedStatus(written, StatusSource.Written);
		}

		if (requirement.Kind is RequirementKind.Rollup)
		{
			return DeriveRollup(requirement, protocol);
		}

		if (hasAnchor(requirement.Id))
		{
			return new DerivedStatus(RequirementStatus.Conforming, StatusSource.Anchor);
		}

		if (assessment.Basis is { Count: > 0 })
		{
			return new DerivedStatus(RequirementStatus.Conforming, StatusSource.Basis);
		}

		return new DerivedStatus(null, StatusSource.Undetermined, "Undetermined: no status, no anchor in src and no basis.");
	}

	private DerivedStatus DeriveRollup(Requirement requirement, Protocol protocol)
	{
		if (requirement.Children is not { Count: > 0 } children)
		{
			return new DerivedStatus(null, StatusSource.Undetermined, "Undetermined: the rollup has no children.");
		}

		List<RequirementStatus> statuses = [];
		foreach (string id in children)
		{
			if (find(id) is not LocatedRequirement child)
			{
				return new DerivedStatus(null, StatusSource.Undetermined, $"Undetermined: the child {id} does not exist.");
			}

			if (!child.Protocols.Contains(protocol))
			{
				continue;
			}

			DerivedStatus status = Resolve(child, protocol);
			if (status.Status is not RequirementStatus childStatus)
			{
				bool cycle = status.Problem?.StartsWith(CyclePrefix, StringComparison.Ordinal) is true;
				return new DerivedStatus(null, StatusSource.Undetermined, cycle ? status.Problem : $"Undetermined: the child {id} has no status.");
			}

			statuses.Add(childStatus);
		}

		return statuses.Count is 0
			? new DerivedStatus(null, StatusSource.Undetermined, $"Undetermined: no child concerns {Names.Display(protocol)}.")
			: new DerivedStatus(Rollup(statuses), StatusSource.Rollup);
	}
}
