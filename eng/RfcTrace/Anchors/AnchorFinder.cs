using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;

namespace RfcTrace.Anchors;

/// <summary>Finds the anchors of a syntax tree and what each marks.</summary>
/// <remarks>
/// <para>
/// An anchor occupies its own line and begins with //= followed by a space and one or more distinct requirement IDs separated by spaces or tabs.
/// The anchor marks the outermost node whose first token owns the comment as leading trivia and that is one of:
/// </para>
/// <list type="bullet">
/// <item>the compilation unit or a namespace declaration: the whole file;</item>
/// <item>a type or member declaration, an accessor, or an enum member, from its attributes: an anchor after the documentation comment and before the attributes marks the declaration, one after the attributes marks nothing;</item>
/// <item>a statement, a switch section (from its first label), a switch expression arm, or an else, catch or finally clause.</item>
/// </list>
/// <para>Shared with the analyzer, as <see cref="Anchor"/> is.</para>
/// </remarks>
internal static class AnchorFinder
{
	public const string Marker = "//=";

	/// <summary>Whether a trivia is an anchor, well formed or not.</summary>
	public static bool IsAnchor(SyntaxTrivia trivia)
	{
		return trivia.IsKind(SyntaxKind.SingleLineCommentTrivia) && trivia.ToString().StartsWith(Marker, StringComparison.Ordinal);
	}

	/// <summary>
	/// Returns the anchors of a tree in the order of the file.
	/// <paramref name="path"/> names the file when an anchor marks all of it.
	/// </summary>
	public static List<Anchor> Find(SyntaxNode root, string path)
	{
		List<Anchor> anchors = [];
		foreach (SyntaxTrivia trivia in root.DescendantTrivia())
		{
			if (IsAnchor(trivia))
			{
				anchors.Add(Resolve(trivia, path));
			}
		}

		return anchors;
	}

	/// <summary>Parses the IDs of an anchor comment, or returns why it is malformed.</summary>
	/// <param name="comment">The text of the comment, starting with //=.</param>
	/// <param name="ids">Receives the well-formed IDs.</param>
	public static string? ParseIds(string comment, List<string> ids)
	{
		string text = comment.Substring(Marker.Length);
		if (text.Length is 0 || text.Trim().Length is 0)
		{
			return "The anchor names no requirement: write //= followed by IDs.";
		}

		if (text[0] is not ' ')
		{
			return "Write a space between //= and the first ID.";
		}

		List<string> wrong = [];
		foreach (string word in text.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
		{
			if (RequirementId.Parse(word) is null)
			{
				wrong.Add(word);
			}
			else if (ids.Contains(word))
			{
				return $"The anchor names {word} twice.";
			}
			else
			{
				ids.Add(word);
			}
		}

		return wrong.Count is 0 ? null : $"Not a requirement ID: {string.Join(", ", wrong)}. An anchor line has IDs only; explanations go in an ordinary comment.";
	}

	private static Anchor Resolve(SyntaxTrivia trivia, string path)
	{
		List<string> ids = [];
		string? malformed = ParseIds(trivia.ToString().TrimEnd(), ids);
		Location location = trivia.GetLocation();
		SyntaxToken token = trivia.Token;
		if (trivia.SpanStart >= token.SpanStart || !StandsAlone(trivia))
		{
			return new Anchor(ids, location, AnchorError.NotOnOwnLine, "An anchor goes on a line of its own, right before the code it marks.", AnchorTargetKind.None, null, null);
		}

		if (malformed is not null)
		{
			return new Anchor(ids, location, AnchorError.Malformed, malformed, AnchorTargetKind.None, null, null);
		}

		if (token.IsKind(SyntaxKind.EndOfFileToken) || token.IsKind(SyntaxKind.CloseBraceToken))
		{
			return new Anchor(ids, location, AnchorError.NoCode, "Nothing follows the anchor: it goes right before the code it marks.", AnchorTargetKind.None, null, null);
		}

		SyntaxNode? target = null;
		AnchorTargetKind kind = AnchorTargetKind.None;
		for (SyntaxNode? node = token.Parent; node is not null && node.GetFirstToken() == token; node = node.Parent)
		{
			AnchorTargetKind nodeKind = GetKind(node);
			if (nodeKind is not AnchorTargetKind.None)
			{
				target = node;
				kind = nodeKind;
			}
		}

		if (target is null)
		{
			return new Anchor(ids, location, AnchorError.NoTarget, $"The anchor is not right before a statement, clause, switch section or arm, or declaration (it is before '{token}'); an anchor on a declaration goes before its attributes.", AnchorTargetKind.None, null, null);
		}

		if (kind is AnchorTargetKind.File)
		{
			target = target.SyntaxTree.GetRoot();
		}

		return new Anchor(ids, location, AnchorError.None, null, kind, target, GetMember(target, kind, path));
	}

	private static bool StandsAlone(SyntaxTrivia trivia)
	{
		if (trivia.SyntaxTree is not SyntaxTree tree)
		{
			return true;
		}

		SourceText text = tree.GetText();
		int start = text.Lines.GetLineFromPosition(trivia.SpanStart).Start;
		for (int position = start; position < trivia.SpanStart; ++position)
		{
			if (!char.IsWhiteSpace(text[position]))
			{
				return false;
			}
		}

		return true;
	}

	private static AnchorTargetKind GetKind(SyntaxNode node)
	{
		return node switch
		{
			CompilationUnitSyntax or BaseNamespaceDeclarationSyntax => AnchorTargetKind.File,
			BaseTypeDeclarationSyntax or DelegateDeclarationSyntax => AnchorTargetKind.Type,
			GlobalStatementSyntax => AnchorTargetKind.Statement,
			MemberDeclarationSyntax => AnchorTargetKind.Member,
			AccessorDeclarationSyntax => AnchorTargetKind.Accessor,
			StatementSyntax => AnchorTargetKind.Statement,
			SwitchSectionSyntax => AnchorTargetKind.SwitchSection,
			SwitchExpressionArmSyntax => AnchorTargetKind.SwitchArm,
			ElseClauseSyntax or CatchClauseSyntax or FinallyClauseSyntax => AnchorTargetKind.Clause,
			_ => AnchorTargetKind.None
		};
	}

	/// <summary>Names the code an anchor marks: the file, the type, or the member that contains the target.</summary>
	public static string GetMember(SyntaxNode target, AnchorTargetKind kind, string path)
	{
		if (kind is AnchorTargetKind.File)
		{
			return path;
		}

		for (SyntaxNode? node = target; node is not null; node = node.Parent)
		{
			switch (node)
			{
				case BaseTypeDeclarationSyntax or DelegateDeclarationSyntax:
					return GetTypeName(node);
				case BaseNamespaceDeclarationSyntax or GlobalStatementSyntax:
					return path;
				case MemberDeclarationSyntax { Parent: BaseTypeDeclarationSyntax type } member when GetMemberName(member) is string name:
					return GetTypeName(type) + "." + name;
			}
		}

		return path;
	}

	/// <summary>The name of a type with the types it is nested in: EngineCore.ServerHandshake.</summary>
	/// <remarks>An extension block has no name, so its members are named after the class that declares it: EchOutcomes.Confirms.</remarks>
	public static string GetTypeName(SyntaxNode type)
	{
		List<string> names = [];
		for (SyntaxNode? node = type; node is not null; node = node.Parent)
		{
			switch (node)
			{
				case BaseTypeDeclarationSyntax declaration when declaration is not ExtensionBlockDeclarationSyntax:
					names.Add(declaration.Identifier.ValueText);
					break;
				case DelegateDeclarationSyntax declaration:
					names.Add(declaration.Identifier.ValueText);
					break;
			}
		}

		names.Reverse();
		return string.Join(".", names);
	}

	/// <summary>The name of a member as Type.Member writes it: a constructor by its type, an indexer as this[], a field by its first variable.</summary>
	public static string? GetMemberName(MemberDeclarationSyntax member)
	{
		return member switch
		{
			MethodDeclarationSyntax method => method.Identifier.ValueText,
			ConstructorDeclarationSyntax constructor => constructor.Identifier.ValueText,
			DestructorDeclarationSyntax destructor => "~" + destructor.Identifier.ValueText,
			PropertyDeclarationSyntax property => property.Identifier.ValueText,
			EventDeclarationSyntax @event => @event.Identifier.ValueText,
			IndexerDeclarationSyntax => "this[]",
			BaseFieldDeclarationSyntax field => field.Declaration.Variables.FirstOrDefault()?.Identifier.ValueText,
			OperatorDeclarationSyntax @operator => "operator " + @operator.OperatorToken.ValueText,
			ConversionOperatorDeclarationSyntax conversion => conversion.ImplicitOrExplicitKeyword.ValueText + " operator " + conversion.Type,
			EnumMemberDeclarationSyntax enumMember => enumMember.Identifier.ValueText,
			BaseTypeDeclarationSyntax type => type.Identifier.ValueText,
			DelegateDeclarationSyntax @delegate => @delegate.Identifier.ValueText,
			_ => null
		};
	}
}
