using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using RfcTrace.Changes;

namespace RfcTrace.Tests.Changes;

public class SyntaxHashTests
{
	private static string Hash(string method)
	{
		return SyntaxHash.Compute(CSharpSyntaxTree.ParseText($"class C {{ {method} }}").GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>().Single());
	}

	[Test]
	public async Task CommentsWhitespaceAndAnchors_DoNotCount()
	{
		string hash = Hash("void M() { X(); }");

		await Assert.That(Hash("void M()\n{\n\t// Calls X.\n\tX(); /* done */\n}")).IsEqualTo(hash);
		await Assert.That(Hash("/// <summary>M.</summary>\nvoid M() {\n\t//= 9999-1-1\n\tX();\n}")).IsEqualTo(hash);
	}

	[Test]
	public async Task Statements_Count()
	{
		string hash = Hash("void M() { X(); }");

		await Assert.That(Hash("void M() { Y(); }")).IsNotEqualTo(hash);
		await Assert.That(Hash("void M() { X(); X(); }")).IsNotEqualTo(hash);
		await Assert.That(Hash("void M() { X(1); }")).IsNotEqualTo(hash);
	}

	[Test]
	public async Task Tokens_AreNotRunTogether()
	{
		await Assert.That(Hash("void M() { int a = b; }")).IsNotEqualTo(Hash("void M() { inta = b; }"));
	}

	[Test]
	public async Task Directives_Count()
	{
		string hash = Hash("void M()\n{\n#if A\n\tX();\n#endif\n}");

		await Assert.That(Hash("void M()\n{\n#if B\n\tX();\n#endif\n}")).IsNotEqualTo(hash);
		await Assert.That(Hash("void M()\n{\n#if A // why\n\tX();\n#endif\n}")).IsEqualTo(hash);
	}

	[Test]
	public async Task DisabledCode_CountsByItsTokens()
	{
		string hash = Hash("void M()\n{\n#if A\n\tX(\"a  b\", 1);\n#endif\n}");

		await Assert.That(Hash("void M()\n{\n#if A\n\tX( \"a  b\",1 ); // Calls X.\n#endif\n}")).IsEqualTo(hash);
		await Assert.That(Hash("void M()\n{\n#if A\n\tX(\"a b\", 1);\n#endif\n}")).IsNotEqualTo(hash);
		await Assert.That(Hash("void M()\n{\n#if A\n\tX(\"a  b\", 2);\n#endif\n}")).IsNotEqualTo(hash);
	}

	[Test]
	public async Task GetText_UnindentsFromTheFirstLine()
	{
		MethodDeclarationSyntax method = (await CSharpSyntaxTree.ParseText("class C\n{\n\t/// <summary>M.</summary>\n\tvoid M()\n\t{\n\t\tX();\n\t}\n}").GetRootAsync()).DescendantNodes().OfType<MethodDeclarationSyntax>().Single();

		await Assert.That(SyntaxHash.GetText(method)).IsEqualTo("void M()\n{\n\tX();\n}");
	}
}
