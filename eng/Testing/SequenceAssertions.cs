global using Testing;
using System.Runtime.CompilerServices;
using TUnit.Assertions.Collections;
using TUnit.Assertions.Conditions;
using TUnit.Assertions.Core;
using TUnit.Assertions.Enums;
using TUnit.Assertions.Sources;

namespace Testing;

// Forward the test expression rather than reporting the wrapper parameter as the expected value.
#pragma warning disable TUnitAssertions0003
internal static class SequenceAssertions
{
	// TUnit's overload without a comparer uses reflection, which is incompatible with trimming.
	public static IsEquivalentToAssertion<TCollection, T> IsSequenceEqualTo<TCollection, T>(this IAssertionSource<TCollection> source, IEnumerable<T> expected, [CallerArgumentExpression(nameof(expected))] string? expression = null)
		where TCollection : IEnumerable<T>
	{
		return source.IsEquivalentTo(expected, EqualityComparer<T>.Default, CollectionOrdering.Matching, expression);
	}

	public static MemoryIsEquivalentToAssertion<TMemory, T> IsSequenceEqualTo<TMemory, T>(this MemoryAssertionBase<TMemory, T> source, IEnumerable<T> expected, [CallerArgumentExpression(nameof(expected))] string? expression = null)
	{
		return source.IsEquivalentTo(expected, EqualityComparer<T>.Default, CollectionOrdering.Matching, expression);
	}
}
#pragma warning restore TUnitAssertions0003
