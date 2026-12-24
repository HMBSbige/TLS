using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Text;
using RfcTrace.Anchors;
using System.Collections.Immutable;

namespace RfcTrace.Analyzers;

/// <summary>Reports, as the code is written, what check would fail on: malformed or misplaced anchors, unknown requirement IDs in anchors and coverage attributes, and unreadable requirement files.</summary>
/// <remarks>
/// The analyzer reads additional files whose names match rfc*.json or draft-*.json.
/// Anchor syntax and placement checks also run when missing or unreadable requirement files prevent ID lookups.
/// Coverage attributes are matched by syntax alone through <see cref="TagSyntax"/>, as check matches them.
/// </remarks>
[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class RfcTraceAnalyzer : DiagnosticAnalyzer
{
	private const string Category = "RfcTrace";

	internal static readonly DiagnosticDescriptor MalformedAnchor = new("RFC001", "Malformed anchor", "{0}", Category, DiagnosticSeverity.Warning, true, "An anchor is a line of its own: //= followed by requirement IDs separated by spaces.");

	internal static readonly DiagnosticDescriptor AnchorWithoutCode = new("RFC002", "Anchor marks no code", "{0}", Category, DiagnosticSeverity.Warning, true, "An anchor goes right before the statement, clause, switch section or arm, or declaration that it marks.");

	internal static readonly DiagnosticDescriptor UnknownAnchorId = new("RFC003", "Unknown requirement in anchor", "No requirement {0}", Category, DiagnosticSeverity.Warning, true, "Every ID of an anchor is the id of a requirement in rfc/rfcNNNN.json.");

	internal static readonly DiagnosticDescriptor UnknownTagId = new("RFC004", "Unknown requirement in test tag", "{0} names {1}, which no requirement file has", Category, DiagnosticSeverity.Warning, true, "The ID of [Covers] or [CoversIndirectly] is the id of a requirement in rfc/rfcNNNN.json.");

	internal static readonly DiagnosticDescriptor UnreadableFile = new("RFC005", "Unreadable requirement file", "{0} cannot be read, so no requirement ID is checked: {1}", Category, DiagnosticSeverity.Warning, true, "The analyzer reads the id of each requirement from the requirement files; when one cannot be read, it does not check whether IDs exist.");

	/// <inheritdoc />
	public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } = [MalformedAnchor, AnchorWithoutCode, UnknownAnchorId, UnknownTagId, UnreadableFile];

	/// <inheritdoc />
	public override void Initialize(AnalysisContext context)
	{
		context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
		context.EnableConcurrentExecution();
		context.RegisterCompilationStartAction(start =>
		{
			RequirementIds ids = RequirementIds.Load(start.Options.AdditionalFiles, start.CancellationToken);
			start.RegisterAdditionalFileAction(file => ReportUnreadable(file, ids));
			start.RegisterSyntaxTreeAction(tree => AnalyzeAnchors(tree, ids));
			if (ids.IsComplete)
			{
				start.RegisterSyntaxNodeAction(node => AnalyzeTag(node, ids), SyntaxKind.Attribute);
			}
		});
	}

	private static void ReportUnreadable(AdditionalFileAnalysisContext context, RequirementIds ids)
	{
		string path = context.AdditionalFile.Path;
		if (!ids.Files.TryGetValue(path, out RequirementFile? file) || file.Error is not string error)
		{
			return;
		}

		Location location = Location.None;
		if (context.AdditionalFile.GetText(context.CancellationToken) is SourceText text)
		{
			TextSpan span = new(Math.Min(file.ErrorPosition, text.Length), 0);
			location = Location.Create(path, span, text.Lines.GetLinePositionSpan(span));
		}

		context.ReportDiagnostic(Diagnostic.Create(UnreadableFile, location, Path.GetFileName(path), error));
	}

	private static void AnalyzeAnchors(SyntaxTreeAnalysisContext context, RequirementIds ids)
	{
		SyntaxNode root = context.Tree.GetRoot(context.CancellationToken);
		SourceText? text = null;
		foreach (Anchor anchor in AnchorFinder.Find(root, context.Tree.FilePath))
		{
			switch (anchor.Error)
			{
				case AnchorError.NotOnOwnLine or AnchorError.Malformed:
					context.ReportDiagnostic(Diagnostic.Create(MalformedAnchor, anchor.Location, anchor.Message));
					continue;
				case AnchorError.NoCode or AnchorError.NoTarget:
					context.ReportDiagnostic(Diagnostic.Create(AnchorWithoutCode, anchor.Location, anchor.Message));
					continue;
			}

			if (!ids.IsComplete)
			{
				continue;
			}

			foreach (string id in anchor.Ids)
			{
				if (!ids.Contains(id))
				{
					text ??= context.Tree.GetText(context.CancellationToken);
					context.ReportDiagnostic(Diagnostic.Create(UnknownAnchorId, GetIdLocation(context.Tree, text, anchor.Location, id), id));
				}
			}
		}
	}

	private static void AnalyzeTag(SyntaxNodeAnalysisContext context, RequirementIds ids)
	{
		AttributeSyntax attribute = (AttributeSyntax)context.Node;
		string name = TagSyntax.GetName(attribute);
		if (name is TagSyntax.Covers or TagSyntax.CoversIndirectly && TagSyntax.GetId(attribute) is LiteralExpressionSyntax literal && !ids.Contains(literal.Token.ValueText))
		{
			context.ReportDiagnostic(Diagnostic.Create(UnknownTagId, literal.GetLocation(), $"[{name}]", literal.Token.ValueText));
		}
	}

	/// <summary>The span of an ID in its anchor, or the whole anchor if the ID is not found as a word of it.</summary>
	private static Location GetIdLocation(SyntaxTree tree, SourceText text, Location anchor, string id)
	{
		TextSpan span = anchor.SourceSpan;
		string comment = text.ToString(span);
		for (int index = comment.IndexOf(id, StringComparison.Ordinal); index >= 0; index = comment.IndexOf(id, index + 1, StringComparison.Ordinal))
		{
			int end = index + id.Length;
			if (index > 0 && char.IsWhiteSpace(comment[index - 1]) && (end == comment.Length || char.IsWhiteSpace(comment[end])))
			{
				return Location.Create(tree, new TextSpan(span.Start + index, id.Length));
			}
		}

		return anchor;
	}
}
