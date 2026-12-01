using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Text;

namespace RfcTrace.Anchors;

/// <summary>An anchor: a //= line in src, such as //= 9147-5.5-5 9147-5.5-6, that names the requirements the code after it implements.</summary>
/// <remarks>
/// The analyzer also compiles this file against netstandard2.0 and Microsoft.CodeAnalysis.CSharp 5.0, so it uses no API that either lacks and no language feature that needs a polyfill.
/// </remarks>
internal sealed class Anchor(IReadOnlyList<string> ids, Location location, AnchorError error, string? message, AnchorTargetKind kind, SyntaxNode? target, string? member)
{
	/// <summary>The well-formed IDs on the line in their order, up to a repeated one; kept even when <see cref="Error"/> is <see cref="AnchorError.Malformed"/>.</summary>
	public IReadOnlyList<string> Ids { get; } = ids;

	/// <summary>Source location of the anchor comment.</summary>
	public Location Location { get; } = location;

	/// <summary>One-based line number of the anchor.</summary>
	public int Line => Location.GetLineSpan().StartLinePosition.Line + 1;

	public AnchorError Error { get; } = error;

	/// <summary>What is wrong, in English, when <see cref="Error"/> is not <see cref="AnchorError.None"/>.</summary>
	public string? Message { get; } = message;

	public AnchorTargetKind TargetKind { get; } = kind;

	/// <summary>The node the anchor marks: a statement, clause, switch section or arm, declaration, or the compilation unit for a file.</summary>
	public SyntaxNode? Target { get; } = target;

	/// <summary>Where the code is, as the report names it: Type.Member (nested types in full, a constructor as T.T), a type, or the path of a file.</summary>
	public string? Member { get; } = member;

	/// <summary>Target span excluding outer trivia, except that a file target includes the entire file.</summary>
	public TextSpan TargetSpan => Target is null ? default : TargetKind is AnchorTargetKind.File ? Target.FullSpan : Target.Span;

	public FileLinePositionSpan TargetLines => Target is null ? default : Target.SyntaxTree.GetLineSpan(TargetSpan);
}

internal enum AnchorTargetKind
{
	None,

	/// <summary>The whole file: an anchor before the first token of the file or before a namespace declaration.</summary>
	File,

	/// <summary>A class, struct, interface, record, enum, delegate or extension block.</summary>
	Type,

	/// <summary>A method, constructor, property, indexer, field, event, operator or enum member.</summary>
	Member,

	Accessor,

	Statement,

	/// <summary>A section of a switch statement, from its first case label.</summary>
	SwitchSection,

	SwitchArm,

	/// <summary>An else, catch or finally clause.</summary>
	Clause
}

internal enum AnchorError
{
	None,

	/// <summary>Code or another comment stands before the anchor on its line.</summary>
	NotOnOwnLine,

	/// <summary>The marker lacks a space or the ID list is empty, malformed or contains duplicates.</summary>
	Malformed,

	/// <summary>Nothing follows the anchor in its block or file.</summary>
	NoCode,

	/// <summary>What follows is not the start of a statement, clause, switch section or arm, or declaration, such as a modifier after attributes.</summary>
	NoTarget
}
