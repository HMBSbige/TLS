using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace RfcTrace.Anchors;

/// <summary>Reads the tags of tests from syntax: attributes by their simple names, and the ID that [Covers] and [CoversIndirectly] name.</summary>
/// <remarks>
/// Check and the analyzer both read tags through this, so that the analyzer reports what check would fail on; shared with the analyzer, as <see cref="Anchor"/> is.
/// </remarks>
internal static class TagSyntax
{
	public const string Covers = "Covers";

	public const string CoversIndirectly = "CoversIndirectly";

	private const string Suffix = "Attribute";

	/// <summary>The last identifier of a name: TestProtocol for Tls.Tests.TestProtocol.</summary>
	public static string GetSimpleName(NameSyntax name)
	{
		return name switch
		{
			QualifiedNameSyntax qualified => qualified.Right.Identifier.ValueText,
			AliasQualifiedNameSyntax alias => alias.Name.Identifier.ValueText,
			SimpleNameSyntax plain => plain.Identifier.ValueText,
			_ => name.ToString()
		};
	}

	/// <summary>The simple name of an attribute without the Attribute suffix: Covers for global::Tls.Tests.CoversAttribute.</summary>
	public static string GetName(AttributeSyntax attribute)
	{
		return WithoutSuffix(GetSimpleName(attribute.Name));
	}

	public static string WithoutSuffix(string name)
	{
		return name.Length > Suffix.Length && name.EndsWith(Suffix, StringComparison.Ordinal) ? name.Substring(0, name.Length - Suffix.Length) : name;
	}

	/// <summary>Returns the string literal of a single positional coverage argument, or null.</summary>
	public static LiteralExpressionSyntax? GetId(AttributeSyntax attribute)
	{
		// A list pattern would need System.Index, which netstandard2.0 lacks.
		return attribute.ArgumentList is { Arguments: { Count: 1 } arguments } && arguments[0] is { NameEquals: null, NameColon: null, Expression: LiteralExpressionSyntax literal } && literal.IsKind(SyntaxKind.StringLiteralExpression) ? literal : null;
	}
}
