using Microsoft.CodeAnalysis.CSharp;
using RfcTrace.Anchors;
using RfcTrace.Code;

namespace RfcTrace.Tests.Anchors;

public class AnchorFinderTests
{
	private static Anchor Single(string code)
	{
		List<Anchor> anchors = AnchorFinder.Find(CSharpSyntaxTree.ParseText(code).GetRoot(), "src/Tls/File.cs");
		return anchors.Count is 1 ? anchors[0] : throw new InvalidOperationException($"{anchors.Count} anchors.");
	}

	[Test]
	public async Task Statement_IsMarked_WithItsMember()
	{
		Anchor anchor = Single("""
			namespace N;

			class Outer
			{
				class Inner
				{
					void Run()
					{
						int a = 1;
						//= 9147-5.5-5 9147-5.5-6
						if (a > 0)
						{
							a++;
						}
					}
				}
			}
			""");

		await Assert.That(anchor.Error).IsEqualTo(AnchorError.None);
		await Assert.That(string.Join(" ", anchor.Ids)).IsEqualTo("9147-5.5-5 9147-5.5-6");
		await Assert.That(anchor.TargetKind).IsEqualTo(AnchorTargetKind.Statement);
		await Assert.That(anchor.Member).IsEqualTo("Outer.Inner.Run");
		await Assert.That(anchor.Line).IsEqualTo(10);
		await Assert.That(anchor.TargetLines.StartLinePosition.Line + 1).IsEqualTo(11);
		await Assert.That(anchor.TargetLines.EndLinePosition.Line + 1).IsEqualTo(14);
	}

	[Test]
	public async Task Member_AfterItsDocumentationAndBeforeItsAttributes_IsMarked()
	{
		Anchor anchor = Single("""
			class C
			{
				/// <summary>Runs.</summary>
				//= 9147-5.5-5
				[Obsolete]
				public void Run() { }
			}
			""");

		await Assert.That(anchor.TargetKind).IsEqualTo(AnchorTargetKind.Member);
		await Assert.That(anchor.Member).IsEqualTo("C.Run");
	}

	[Test]
	[Arguments("//= 9147-1-1\n\tpublic C() { }", "Member", "C.C")]
	[Arguments("//= 9147-1-1\n\tint a, b;", "Member", "C.a")]
	[Arguments("//= 9147-1-1\n\tpublic int P { get; set; }", "Member", "C.P")]
	[Arguments("public int P\n\t{\n\t\t//= 9147-1-1\n\t\tget => 1;\n\t}", "Accessor", "C.P")]
	[Arguments("//= 9147-1-1\n\tpublic int this[int i] => i;", "Member", "C.this[]")]
	[Arguments("//= 9147-1-1\n\tenum E { A }", "Type", "C.E")]
	[Arguments("enum E\n\t{\n\t\t//= 9147-1-1\n\t\tA\n\t}", "Member", "C.E.A")]
	[Arguments("//= 9147-1-1\n\tdelegate void D();", "Type", "C.D")]
	[Arguments("int M(int x) => x switch\n\t{\n\t\t//= 9147-1-1\n\t\t1 => 2,\n\t\t_ => 0\n\t};", "SwitchArm", "C.M")]
	[Arguments("void M(int x)\n\t{\n\t\tswitch (x)\n\t\t{\n\t\t\t//= 9147-1-1\n\t\t\tcase 1:\n\t\t\tcase 2:\n\t\t\t\tbreak;\n\t\t}\n\t}", "SwitchSection", "C.M")]
	[Arguments("void M(bool x)\n\t{\n\t\tif (x) { }\n\t\t//= 9147-1-1\n\t\telse { }\n\t}", "Clause", "C.M")]
	[Arguments("void M()\n\t{\n\t\ttry { }\n\t\t//= 9147-1-1\n\t\tcatch { }\n\t\t//= 9147-1-2\n\t\tfinally { }\n\t}", "Clause", "C.M")]
	[Arguments("void M()\n\t{\n\t\tvoid Local()\n\t\t{\n\t\t\t//= 9147-1-1\n\t\t\treturn;\n\t\t}\n\t}", "Statement", "C.M")]
	[Arguments("int f = Run(() =>\n\t{\n\t\t//= 9147-1-1\n\t\treturn 1;\n\t});", "Statement", "C.f")]
	public async Task Target_AndMember(string member, string kindName, string name)
	{
		AnchorTargetKind kind = Enum.Parse<AnchorTargetKind>(kindName);
		List<Anchor> anchors = AnchorFinder.Find(await CSharpSyntaxTree.ParseText($"class C\n{{\n\t{member}\n}}\n").GetRootAsync(), "src/Tls/File.cs");

		await Assert.That(anchors.Select(anchor => anchor.Error)).DoesNotContain(error => error is not AnchorError.None);
		await Assert.That(anchors.Select(anchor => anchor.TargetKind)).DoesNotContain(found => found != kind);
		await Assert.That(anchors[0].Member).IsEqualTo(name);
	}

	[Test]
	public async Task PrimaryConstructorType_IsMarkedAsAType()
	{
		Anchor anchor = Single("namespace N;\n\n//= 9147-1-1\ninternal sealed class C(int x)\n{\n\tclass D { }\n}\n");

		await Assert.That(anchor.TargetKind).IsEqualTo(AnchorTargetKind.Type);
		await Assert.That(anchor.Member).IsEqualTo("C");
	}

	[Test]
	[Arguments("//= 9147-1-1\nusing System;\n\nnamespace N;\n\nclass C { }\n")]
	[Arguments("using System;\n\n//= 9147-1-1\nnamespace N;\n\nclass C { }\n")]
	[Arguments("using System;\n\n//= 9147-1-1\nnamespace N\n{\n\tclass C { }\n}\n")]
	public async Task File_IsMarked_BeforeTheFirstTokenOrTheNamespace(string code)
	{
		Anchor anchor = Single(code);

		await Assert.That(anchor.TargetKind).IsEqualTo(AnchorTargetKind.File);
		await Assert.That(anchor.Member).IsEqualTo("src/Tls/File.cs");
		await Assert.That(anchor.TargetSpan.Length).IsEqualTo(code.Length);
	}

	[Test]
	[Arguments("class C\n{\n\tint a; //= 9147-1-1\n\tint b;\n}\n", "NotOnOwnLine")]
	[Arguments("class C\n{\n\t/* x */ //= 9147-1-1\n\tint b;\n}\n", "NotOnOwnLine")]
	[Arguments("class C\n{\n\t//= 9147-1-1 retransmits\n\tint b;\n}\n", "Malformed")]
	[Arguments("class C\n{\n\t//=9147-1-1\n\tint b;\n}\n", "Malformed")]
	[Arguments("class C\n{\n\t//=\n\tint b;\n}\n", "Malformed")]
	[Arguments("class C\n{\n\t//= 9147-1-1 9147-1-1\n\tint b;\n}\n", "Malformed")]
	[Arguments("class C\n{\n\t//======\n\tint b;\n}\n", "Malformed")]
	[Arguments("class C\n{\n\tvoid M()\n\t{\n\t\tM();\n\t\t//= 9147-1-1\n\t}\n}\n", "NoCode")]
	[Arguments("class C { }\n//= 9147-1-1\n", "NoCode")]
	[Arguments("class C\n{\n\t[Obsolete]\n\t//= 9147-1-1\n\tvoid M() { }\n}\n", "NoTarget")]
	[Arguments("class C\n{\n\tvoid M()\n\t{\n\t\tM(\n\t\t\t//= 9147-1-1\n\t\t\t1);\n\t}\n}\n", "NoTarget")]
	public async Task Errors(string code, string errorName)
	{
		AnchorError error = Enum.Parse<AnchorError>(errorName);
		Anchor anchor = Single(code);

		await Assert.That(anchor.Error).IsEqualTo(error);
		await Assert.That(anchor.Message).IsNotNull();
		await Assert.That(anchor.Target).IsNull();
	}

	[Test]
	public async Task MalformedAnchor_KeepsItsWellFormedIds()
	{
		Anchor anchor = Single("class C\n{\n\t//= 9147-1-1 x 9147-1-2\n\tint b;\n}\n");

		await Assert.That(string.Join(" ", anchor.Ids)).IsEqualTo("9147-1-1 9147-1-2");
		await Assert.That(anchor.Message).Contains("x");
	}

	/// <summary>An extension block has no name: anchors and the declaration index name its members after the declaring class, and the block itself is not indexed as a type.</summary>
	[Test]
	public async Task ExtensionBlockMembers_AreNamedAfterTheDeclaringClass()
	{
		const string path = "src/Tls/Engine/EchOutcomes.cs";
		SourceFile source = new(path, CSharpSyntaxTree.ParseText("""
			namespace Tls.Engine;

			internal static class EchOutcomes
			{
				extension(EchOutcome outcome)
				{
					//= 9849-7.2-1
					public bool Confirms => outcome is EchOutcome.Accepted;

					public void Check()
					{
						//= 9849-7.2-2
						Run();
					}
				}
			}
			""", CodeModel.ParseOptions, path));
		DeclarationIndex declarations = DeclarationIndex.Build([source]);

		await Assert.That(string.Join(", ", AnchorFinder.Find(await source.Tree.GetRootAsync(), source.Path).Select(static anchor => anchor.Member))).IsEqualTo("EchOutcomes.Confirms, EchOutcomes.Check");
		await Assert.That(declarations.Has("EchOutcomes.Confirms")).IsTrue();
		await Assert.That(declarations.Has("EchOutcomes.Check")).IsTrue();
		await Assert.That(declarations.Get("EchOutcomes")).HasSingleItem();
	}
}
