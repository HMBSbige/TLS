using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace RfcTrace.Changes;

/// <summary>Hashes code by its tokens, so that comments, whitespace and anchors do not count.</summary>
/// <remarks>
/// The hash covers the text of every token, and that of preprocessor directives and of the tokens of the code they disable, since those change what is compiled.
/// Comments (documentation comments and anchors included), whitespace and line breaks are left out, in disabled code too.
/// </remarks>
internal static class SyntaxHash
{
	/// <summary>Hashes nodes in order, as one.</summary>
	public static string Compute(IEnumerable<SyntaxNode> nodes)
	{
		using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
		foreach (SyntaxNode node in nodes)
		{
			foreach (SyntaxToken token in node.DescendantTokens())
			{
				AppendDirectives(hash, token.LeadingTrivia);
				Append(hash, token.Text);
				AppendDirectives(hash, token.TrailingTrivia);
			}

			hash.AppendData(NodeEnd);
		}

		return Convert.ToHexStringLower(hash.GetHashAndReset());
	}

	public static string Compute(SyntaxNode node)
	{
		return Compute([node]);
	}

	/// <summary>The text of a node from the start of its first line, without its leading and trailing trivia, unindented.</summary>
	/// <remarks>Compilation units use their full span, including outer trivia.</remarks>
	public static string GetText(SyntaxNode node)
	{
		SourceText text = node.SyntaxTree.GetText();
		TextSpan span = node is CompilationUnitSyntax ? node.FullSpan : node.Span;
		int start = text.Lines.GetLineFromPosition(span.Start).Start;
		string[] lines = text.ToString(TextSpan.FromBounds(start, span.End)).ReplaceLineEndings("\n").Split('\n');
		int indent = lines.Where(line => line.Trim().Length > 0).Select(line => line.Length - line.TrimStart().Length).DefaultIfEmpty(0).Min();
		return string.Join('\n', lines.Select(line => line.Length >= indent && line[..indent].Trim().Length is 0 ? line[indent..] : line.TrimStart()));
	}

	private static void AppendDirectives(IncrementalHash hash, SyntaxTriviaList trivia)
	{
		foreach (SyntaxTrivia item in trivia)
		{
			if (item.IsDirective && item.GetStructure() is SyntaxNode directive)
			{
				foreach (SyntaxToken token in directive.DescendantTokens())
				{
					Append(hash, token.Text);
				}
			}
			else if (item.IsKind(SyntaxKind.DisabledTextTrivia))
			{
				// Code that the parse symbols disable, such as the #if !NET11_0_OR_GREATER branch that net10.0 compiles, counts by its tokens as enabled code does, so a string literal counts whole and a comment does not.
				foreach (SyntaxToken token in SyntaxFactory.ParseTokens(item.ToString()))
				{
					Append(hash, token.Text);
				}
			}
		}
	}

	/// <summary>
	/// Appends the token text as UTF-16 followed by a NUL delimiter.
	/// The byte order does not matter, as hashes are compared within a run.
	/// </summary>
	private static void Append(IncrementalHash hash, string text)
	{
		hash.AppendData(MemoryMarshal.AsBytes(text.AsSpan()));
		hash.AppendData(TokenEnd);
	}

	private static ReadOnlySpan<byte> TokenEnd => [0, 0];

	private static ReadOnlySpan<byte> NodeEnd => [1, 0];
}
