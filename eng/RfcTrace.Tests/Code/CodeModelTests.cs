using Microsoft.CodeAnalysis.CSharp;
using RfcTrace.Code;

namespace RfcTrace.Tests.Code;

public class CodeModelTests
{
	private const string Tests = """
		using TUnit.Core;

		namespace Tls.Tests;

		[Explicit]
		public class InteropTests
		{
			[Test]
			[Covers("9147-1-1")]
			public async Task Runs() { }
		}

		public class RecordTests
		{
			[Test]
			[Tls.Tests.CoversAttribute("9147-1-1")]
			[global::Tls.Tests.CoversIndirectly("9147-1-2")]
			[CoversIndirectlyAttribute("9147-1-3")]
			[CoversIndirectly("9147-1-3")]
			public async Task Writes() { }

			[TUnit.Core.Test, Explicit]
			[Covers("9147-1-3")]
			[CoversIndirectly("9147-1-1")]
			public async Task Reads() { }

			public class Nested
			{
				[TestAttribute]
				[Covers("9147-1-1")]
				public void Inner() { }
			}

			[Covers("9147-1-4")]
			public void Helper() { }

			[Test]
			[Covers(Id)]
			public void Constant() { }
		}

		[Covers("9147-1-5")]
		public class Tagged { }
		""";

	private static SourceFile Parse(string path, string code)
	{
		return new SourceFile(path, CSharpSyntaxTree.ParseText(code, path: path));
	}

	private static string Show(IReadOnlyList<(TestMethod Test, bool Indirect)> coverage)
	{
		return string.Join(" ", coverage.Select(entry => entry.Test.Name + (entry.Indirect ? "(indirect)" : "")));
	}

	[Test]
	public async Task Tests_AreNamedByTheirInnermostClass_WithExplicitFromTheMethodOrAClass()
	{
		TestIndex index = TestIndex.Build([Parse("tests/Tls.Tests/T.cs", Tests)]);

		await Assert.That(index.Tests.Values.Select(static test => test.Name)).IsEquivalentTo(["InteropTests.Runs", "Nested.Inner", "RecordTests.Constant", "RecordTests.Reads", "RecordTests.Writes"], StringComparer.Ordinal);
		await Assert.That(index.Tests.Keys).IsEquivalentTo(["Tls.Tests.InteropTests.Runs()", "Tls.Tests.RecordTests+Nested.Inner()", "Tls.Tests.RecordTests.Constant()", "Tls.Tests.RecordTests.Reads()", "Tls.Tests.RecordTests.Writes()"], StringComparer.Ordinal);
		await Assert.That(index.Tests["Tls.Tests.InteropTests.Runs()"].Explicit).IsTrue();
		await Assert.That(index.Tests["Tls.Tests.RecordTests.Reads()"].Explicit).IsTrue();
		await Assert.That(index.Tests["Tls.Tests.RecordTests.Writes()"].Explicit).IsFalse();
		await Assert.That(index.Tests["Tls.Tests.RecordTests.Writes()"].Line).IsEqualTo(20);
	}

	[Test]
	public async Task Coverage_InOrdinalOrder_DirectWhenTaggedBothWays()
	{
		TestIndex index = TestIndex.Build([Parse("tests/Tls.Tests/T.cs", Tests)]);

		await Assert.That(Show(index.GetCoverage("9147-1-1"))).IsEqualTo("InteropTests.Runs Nested.Inner RecordTests.Reads(indirect) RecordTests.Writes");
		await Assert.That(Show(index.GetCoverage("9147-1-2"))).IsEqualTo("RecordTests.Writes(indirect)");
		await Assert.That(Show(index.GetCoverage("9147-1-3"))).IsEqualTo("RecordTests.Reads RecordTests.Writes(indirect)");
		await Assert.That(index.GetCoverage("9147-1-4")).IsEmpty();
	}

	[Test]
	public async Task Load_ReadsTheCodeThatOnlyTheNewestFrameworkCompiles()
	{
		using TestRepository repository = new TestRepository().Write("src/Tls/Zstd.cs", """
			namespace Tls;

			#if NET11_0_OR_GREATER
			internal static class Zstd
			{
				//= 9999-1-1
				public static void Compress() { }
			}
			#endif
			""").Write("tests/Tls.Tests/ZstdTests.cs", """
			namespace Tls.Tests;

			public class ZstdTests
			{
			#if NET11_0_OR_GREATER
				[Test]
				[Covers("9999-1-1")]
				public void Compresses() { }
			#endif
			}
			""");

		CodeModel code = (await repository.LoadAsync()).Code;

		await Assert.That(code.Anchors.SelectMany(static entry => entry.Anchor.Ids)).IsSequenceEqualTo(["9999-1-1"]);
		await Assert.That(Show(code.Tests.GetCoverage("9999-1-1"))).IsEqualTo("ZstdTests.Compresses");
	}

	[Test]
	public async Task SkippedTest_CountsForNoCoverage()
	{
		const string source = """
			public class Tests {
			  [Test, Skip("Disabled indefinitely"), Covers("9147-1-1")]
			  public void NeverRuns() { throw new Exception(); }
			}
			""";

		TestIndex index = TestIndex.Build([Parse("tests/Tls.Tests/Repro.cs", source)]);

		// TUnit skips it wherever it runs, so it covers nothing; the reports keep its tag and reason.
		await Assert.That(index.GetCoverage("9147-1-1")).IsEmpty();
		await Assert.That(Show(index.GetSkippedCoverage("9147-1-1"))).IsEqualTo("Tests.NeverRuns");
		await Assert.That(index.Tests["Tests.NeverRuns()"].Skip?.Reason).IsEqualTo("Disabled indefinitely");
	}

	[Test]
	public async Task Skips_OnTheMethod_ItsClasses_OrTheAssembly_AndThoseThatMaySkip_AreTold()
	{
		TestIndex index = TestIndex.Build([
			Parse("tests/Tls.Tests/A.cs", """
				using TUnit.Core;

				namespace Tls.Tests;

				[TUnit.Core.SkipAttribute("Flaky")]
				public partial class SkippedTests
				{
					[Test]
					[Covers("9147-1-1")]
					public void InASkippedClass() { }

					public class Inner
					{
						[Test]
						[Covers("9147-1-1")]
						public void InAClassInASkippedClass() { }
					}
				}

				public partial class SkippedTests
				{
					[Test]
					[Covers("9147-1-1")]
					public void InAnotherPart() { }
				}

				public class SocketTests
				{
					[Test]
					[NotInParallel("sockets")]
					[ParallelLimiter<SocketLimit>]
					[Explicit]
					[Covers("9147-1-1")]
					public void Limited() { }

					[Test]
					[RunOn(OS.Windows)]
					[Covers("9147-1-2")]
					public void OnWindows() { }

					[Test]
					[SkipOnMacOs]
					[CoversIndirectly("9147-1-2")]
					public void NotOnMacOs() { }

					[Test]
					[Covers("9147-1-2")]
					public void WhenSlow() { Skip.When(Slow, "Slow"); }

					[Test]
					[RunOn(OS.Windows)]
					[Skip("Broken")]
					[Covers("9147-1-2")]
					public void SkippedAnyway() { }
				}

				public class SkipOnMacOsAttribute() : PlatformSkipAttribute("macOS") { }

				public class PlatformSkipAttribute(string platform) : SkipAttribute(platform) { }
				"""),
			Parse("tests/Tls.Tests/B.cs", """
				namespace Tls.Tests;

				public class OtherTests
				{
					[Test]
					[Covers("9147-1-3")]
					public void Runs() { }
				}
				"""),
			Parse("tests/Tls.Tests/C.cs", """
				[assembly: ExcludeOn(OS.Linux)]

				namespace Tls.Tests.Assembly;

				public class Placeholder { }
				""")]);

		static string Skip(TestMethod test)
		{
			return $"{test.Name}: {test.Skip?.By} {test.Skip?.Reason}".TrimEnd();
		}

		// Class skips apply across partial declarations and to nested tests.
		// An unconditional skip takes precedence over conditional ones, such as the [ExcludeOn] of the assembly, which may skip every test here.
		// [NotInParallel], [ParallelLimiter] and [Explicit] skip nothing.
		await Assert.That(string.Join("\n", index.Tests.Values.OrderBy(test => test.Name, StringComparer.Ordinal).Select(Skip))).IsEqualTo("""
			Inner.InAClassInASkippedClass: [TUnit.Core.SkipAttribute("Flaky")] Flaky
			OtherTests.Runs: [ExcludeOn(OS.Linux)]
			SkippedTests.InASkippedClass: [TUnit.Core.SkipAttribute("Flaky")] Flaky
			SkippedTests.InAnotherPart: [TUnit.Core.SkipAttribute("Flaky")] Flaky
			SocketTests.Limited: [ExcludeOn(OS.Linux)]
			SocketTests.NotOnMacOs: [SkipOnMacOs]
			SocketTests.OnWindows: [RunOn(OS.Windows)]
			SocketTests.SkippedAnyway: [Skip("Broken")] Broken
			SocketTests.WhenSlow: [ExcludeOn(OS.Linux)]
			""".ReplaceLineEndings("\n"));
		await Assert.That(index.GetCoverage("9147-1-1")).IsEmpty();
		await Assert.That(Show(index.GetSkippedCoverage("9147-1-2"))).IsEqualTo("SocketTests.NotOnMacOs(indirect) SocketTests.OnWindows SocketTests.SkippedAnyway SocketTests.WhenSlow");
	}

	[Test]
	public async Task SkipTest_ThatTheBodyCallsWhateverHappens_Skips_WhileCallsUnderAConditionAndOtherAttributesDoNot()
	{
		TestIndex index = TestIndex.Build([Parse("tests/Tls.Tests/A.cs", """
			namespace Tls.Tests;

			[NotInParallel("sockets")]
			public class SocketTests
			{
				[Test]
				[Covers("9147-1-1")]
				public void Binds() { }

				[Test]
				[Covers("9147-1-1")]
				public void OnSomePlatforms() { if (!AesCcm.IsSupported) { TUnit.Core.Skip.Test("No CCM"); } Skip.Unless(Fast, "Slow"); var rest = items.Skip(1); }

				[Test]
				[Covers("9147-1-2")]
				public void Disabled() { global::TUnit.Core.Skip.Test("Disabled for now"); }

				[Test]
				[Covers("9147-1-2")]
				public void DisabledInOneLine() => Skip.Test(Reason);
			}
			""")]);

		// A Skip.Test call at the top level of the body skips the test as [Skip] does; a test that skips under a condition runs where it does not hold, and [NotInParallel] skips nothing.
		await Assert.That(Show(index.GetCoverage("9147-1-1"))).IsEqualTo("SocketTests.Binds SocketTests.OnSomePlatforms");
		await Assert.That(index.GetCoverage("9147-1-2")).IsEmpty();
		await Assert.That(string.Join(" ", index.GetSkippedCoverage("9147-1-2").Select(entry => $"{entry.Test.Name}:{entry.Test.Skip?.By}:{entry.Test.Skip?.Reason}:{entry.Test.Skip?.Line}"))).IsEqualTo("SocketTests.Disabled:global::TUnit.Core.Skip.Test:Disabled for now:16 SocketTests.DisabledInOneLine:Skip.Test:Reason:20");
	}

	[Test]
	public async Task Tags_OffTestsOrWithoutALiteral_AreKept()
	{
		TestIndex index = TestIndex.Build([Parse("tests/Tls.Tests/T.cs", Tests)]);

		TestTag helper = index.Tags.Single(tag => tag.Id == "9147-1-4");
		TestTag type = index.Tags.Single(tag => tag.Id == "9147-1-5");
		TestTag constant = index.Tags.Single(tag => tag.Id is null);

		await Assert.That(helper.Test).IsNull();
		await Assert.That(helper.Target).Contains("Helper");
		await Assert.That(type.Test).IsNull();
		await Assert.That(type.Target).Contains("Tagged");
		await Assert.That(constant.Test?.Name).IsEqualTo("RecordTests.Constant");
	}

	[Test]
	public async Task Protocols_FromTheMethod_ElseFromItsClass_ElseDtls()
	{
		TestIndex index = TestIndex.Build([
			Parse("tests/Tls.Tests/A.cs", """
				namespace Tls.Tests;

				[RunsTls]
				public partial class StreamTests
				{
					[Test]
					public void Inherits() { }

					[Test]
					[Tls.Tests.RunsDtlsAttribute]
					public void Overrides() { }

					[Test]
					[RunsDtls, RunsTls]
					public void Both() { }

					public class Inner
					{
						[Test]
						public void Nested() { }
					}
				}

				public class DatagramTests
				{
					[Test]
					public void Untagged() { }

					[Test]
					[global::Tls.Tests.RunsTls]
					public void OverTls() { }
				}
				"""),
			Parse("tests/Tls.Tests/B.cs", """
				namespace Tls.Tests;

				[RunsDtls]
				public partial class StreamTests
				{
					[Test]
					public void OtherPart() { }
				}
				""")]);

		static string Protocols(TestMethod test)
		{
			return $"{test.Name}: {string.Join(" ", test.Protocols)}";
		}

		await Assert.That(string.Join("\n", index.Tests.Values.OrderBy(test => test.Name, StringComparer.Ordinal).Select(Protocols))).IsEqualTo("""
			DatagramTests.OverTls: Tls
			DatagramTests.Untagged: Dtls
			Inner.Nested: Dtls
			StreamTests.Both: Tls Dtls
			StreamTests.Inherits: Tls Dtls
			StreamTests.OtherPart: Tls Dtls
			StreamTests.Overrides: Dtls
			""".ReplaceLineEndings("\n"));
		await Assert.That(string.Join(" ", index.ProtocolTags.Select(tag => $"{tag.Protocol}:{tag.Test?.Name ?? tag.Type}:{tag.TypeHasTests}"))).IsEqualTo("Tls:StreamTests:True Dtls:StreamTests.Overrides:False Dtls:StreamTests.Both:False Tls:StreamTests.Both:False Tls:DatagramTests.OverTls:False Dtls:StreamTests:True");
	}

	[Test]
	public async Task Protocols_OfAClass_DoNotReachAClassOfTheSameNameInAnotherNamespaceOrNestedElsewhere()
	{
		TestIndex index = TestIndex.Build([
			Parse("tests/Tls.Tests/A.cs", """
				namespace A
				{
					[RunsTls]
					public class Same
					{
						[Test]
						public void First() { }
					}

					[RunsTls]
					public class Inner
					{
						[Test]
						public void Top() { }
					}
				}

				namespace B
				{
					public class Same
					{
						[Test]
						[Covers("9147-1-1")]
						public void Second() { }
					}

					public class Outer
					{
						[RunsTls]
						public class Same { }
					}
				}
				"""),
			Parse("tests/Tls.Tests/C.cs", """
				namespace A;

				public class Outer
				{
					public class Inner
					{
						[Test]
						public void Nested() { }
					}
				}
				""")]);

		static string Describe(TestMethod test)
		{
			return $"{test.Name}: {string.Join(" ", test.Protocols)} from {test.Source}";
		}

		// The tags of A.Same and A.Inner count for their own tests alone: B.Same and A.Outer.Inner run DTLS by default.
		await Assert.That(string.Join("\n", index.Tests.Values.OrderBy(test => test.Name, StringComparer.Ordinal).Select(Describe))).IsEqualTo("""
			Inner.Nested: Dtls from Default
			Inner.Top: Tls from ClassTags
			Same.First: Tls from ClassTags
			Same.Second: Dtls from Default
			""".ReplaceLineEndings("\n"));
		await Assert.That(Describe(index.GetCoverage("9147-1-1").Single().Test)).IsEqualTo("Same.Second: Dtls from Default");
		await Assert.That(index.ProtocolTags.Select(static tag => (tag.Type ?? "", tag.TypeHasTests))).IsSequenceEqualTo([("Same", true), ("Inner", true), ("Same", false)]);
	}

	[Test]
	public async Task Tests_OfTheSameName_AreToldApart_ByTheirTypesOrParameters()
	{
		TestIndex index = TestIndex.Build([
			Parse("tests/Tls.Tests/A.cs", """
				namespace A
				{
					[RunsTls]
					public class Same
					{
						[Test]
						[Covers("9147-1-1")]
						public void Run() { }
					}
				}

				namespace B
				{
					public partial class Same
					{
						[Test]
						[Covers("9147-1-1")]
						public void Run() { }
					}

					public class Overloads
					{
						[Test]
						[RunsTls]
						[Covers("9147-1-2")]
						public void Run(int count) { }

						[Test]
						[Covers("9147-1-3")]
						public void Run(ref Dictionary<string, int> names) { }
					}

					public class Generic<T>
					{
						[Test]
						public void Run() { }
					}

					public class Generic
					{
						[Test]
						public void Run() { }
					}
				}
				"""),
			Parse("tests/Tls.Tests/B.cs", """
				namespace B;

				[RunsTls]
				public partial class Same
				{
					[Test]
					public void Other() { }
				}
				""")]);

		static string Describe(TestMethod test)
		{
			return $"{test.Key} as {test.Name}: {string.Join(" ", test.Protocols)}";
		}

		// A shared name takes the namespace for tests in two types, the parameters for overloads, and the full key when it still repeats; the partial B.Same takes the tag of its other declaration.
		await Assert.That(string.Join("\n", index.Tests.Values.OrderBy(test => test.Key, StringComparer.Ordinal).Select(Describe))).IsEqualTo("""
			A.Same.Run() as A.Same.Run: Tls
			B.Generic.Run() as B.Generic.Run(): Dtls
			B.Generic`1.Run() as B.Generic`1.Run(): Dtls
			B.Overloads.Run(int) as Overloads.Run(int): Tls
			B.Overloads.Run(ref Dictionary<string,int>) as Overloads.Run(ref Dictionary<string, int>): Dtls
			B.Same.Other() as Same.Other: Tls
			B.Same.Run() as B.Same.Run: Tls
			""".ReplaceLineEndings("\n"));
		await Assert.That(Show(index.GetCoverage("9147-1-1"))).IsEqualTo("A.Same.Run B.Same.Run");
		await Assert.That(Show(index.GetCoverage("9147-1-2"))).IsEqualTo("Overloads.Run(int)");
		await Assert.That(Show(index.GetCoverage("9147-1-3"))).IsEqualTo("Overloads.Run(ref Dictionary<string, int>)");
	}

	[Test]
	public async Task Tests_OfAPartialClass_WhoseFilesAliasTheirParameterTypesApart_AreToldApart()
	{
		TestIndex index = TestIndex.Build([
			Parse("tests/Tls.Tests/A.cs", """
				using Value = System.Int32;

				namespace N;

				public partial class Tests
				{
					[Test]
					[RunsTls]
					[Covers("9147-1-1")]
					public void Run(Value value) { }
				}
				"""),
			Parse("tests/Tls.Tests/B.cs", """
				using Value = System.Int64;

				namespace N;

				public partial class Tests
				{
					[Test]
					[Covers("9147-1-2")]
					public void Run(Value value) { }
				}
				""")]);

		static string Describe(TestMethod test)
		{
			return $"{test.Key}: {string.Join(" ", test.Protocols)}";
		}

		await Assert.That(string.Join("\n", index.Tests.Values.OrderBy(test => test.Key, StringComparer.Ordinal).Select(Describe))).IsEqualTo("""
			N.Tests.Run(System.Int32): Tls
			N.Tests.Run(System.Int64): Dtls
			""".ReplaceLineEndings("\n"));
		await Assert.That(Show(index.GetCoverage("9147-1-1"))).IsEqualTo("N.Tests.Run(System.Int32)");
		await Assert.That(Show(index.GetCoverage("9147-1-2"))).IsEqualTo("N.Tests.Run(System.Int64)");
		await Assert.That(index.Duplicates).IsEmpty();
	}

	[Test]
	public async Task Aliases_OfTheNamespace_GoBeforeThoseOfTheFile_ThenTheGlobalOnes_AndNoneStandsForATypeParameter()
	{
		TestIndex index = TestIndex.Build([
			Parse("tests/Tls.Tests/Global.cs", """
				global using Count = System.Int16;
				global using global::System.Text;
				"""),
			Parse("tests/Tls.Tests/A.cs", """
				using Count = System.Int32;

				namespace N
				{
					using Count = System.Int64;

					public class Inner
					{
						[Test]
						public void Run(Count count, List<Count> counts, Count[] array, Count? maybe, global::System.Byte value) { }

						[Test]
						public void Generic<Count>(Count count) { }
					}
				}

				namespace M
				{
					public class File
					{
						[Test]
						public void Run(Count count) { }
					}
				}
				"""),
			Parse("tests/Tls.Tests/B.cs", """
				namespace M;

				public class Global
				{
					[Test]
					public void Run(Count count, Count.Nested nested) { }
				}
				""")]);

		// Type parameters shadow aliases, and inner aliases shadow outer ones in parameter type keys; global:: and spaces drop out.
		await Assert.That(string.Join("\n", index.Tests.Keys.Order(StringComparer.Ordinal))).IsEqualTo("""
			M.File.Run(System.Int32)
			M.Global.Run(System.Int16,System.Int16.Nested)
			N.Inner.Generic`1(Count)
			N.Inner.Run(System.Int64,List<System.Int64>,System.Int64[],System.Int64?,System.Byte)
			""".ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Tests_ThatTheSourceNamesAlike_StayTestsOfTheirOwn_AndAreListedAsDuplicates()
	{
		TestIndex index = TestIndex.Build([
			Parse("tests/Tls.Tests/A.cs", """
				using N.First;

				namespace N;

				public partial class Tests
				{
					[Test]
					[RunsTls]
					[Covers("9147-1-1")]
					public void Run(Thing thing) { }
				}
				"""),
			Parse("tests/Tls.Tests/B.cs", """
				using N.Second;

				namespace N;

				public partial class Tests
				{
					[Test]
					[Covers("9147-1-2")]
					public void Run(Thing thing) { }
				}
				""")]);

		static string Describe(TestMethod test)
		{
			return $"{test.Key}: {string.Join(" ", test.Protocols)}";
		}

		// The imports of the two files bring two types of one name, which the source cannot tell apart: the second test keeps its tags and protocols under a key with its location, and is listed as a duplicate.
		await Assert.That(string.Join("\n", index.Tests.Values.OrderBy(test => test.Key, StringComparer.Ordinal).Select(Describe))).IsEqualTo("""
			N.Tests.Run(Thing): Tls
			N.Tests.Run(Thing)@tests/Tls.Tests/B.cs:9: Dtls
			""".ReplaceLineEndings("\n"));
		await Assert.That(Show(index.GetCoverage("9147-1-1"))).IsEqualTo("N.Tests.Run(Thing)");
		await Assert.That(Show(index.GetCoverage("9147-1-2"))).IsEqualTo("N.Tests.Run(Thing)@tests/Tls.Tests/B.cs:9");
		await Assert.That(string.Join(" ", index.Duplicates.Select(duplicate => $"{duplicate.Key} {duplicate.Test.File}:{duplicate.Test.Line} {duplicate.First.File}:{duplicate.First.Line}"))).IsEqualTo("N.Tests.Run(Thing) tests/Tls.Tests/B.cs:9 tests/Tls.Tests/A.cs:10");
	}

	[Test]
	public async Task Protocols_FromTestProtocolArguments_GoBeforeTheTags()
	{
		TestIndex index = TestIndex.Build([
			Parse("tests/Tls.Tests/A.cs", """
				namespace Tls.Tests;

				[RunsTls]
				public class HandshakeTests
				{
					[Test]
					[Arguments(TestProtocol.Tls12, "a")]
					[Arguments(TestProtocol.Dtls13, "b")]
					public void Both(TestProtocol protocol, string name) { }

					[Test]
					[Arguments(Tls.Tests.TestProtocol.Dtls)]
					[RunsTls]
					public void OverDtls(TestProtocol protocol) { }

					[Test]
					[MatrixDataSource]
					public void Matrix([Matrix(TestProtocol.Tls13, global::Tls.Tests.TestProtocol.Tls)] TestProtocol protocol, [Matrix(1, 2)] int count) { }

					[Test]
					[Arguments(new[] { TestProtocol.Dtls12 })]
					public void InAnArray(TestProtocol[] protocols) { }

					[Test]
					[Arguments(TestProtocol.Quic)]
					public void Unknown(TestProtocol protocol) { }

					[Test]
					[MethodDataSource(nameof(Protocols))]
					public void FromAMethod(TestProtocol protocol) { }

					[Test]
					[Arguments(DtlsProtocols.Dtls12)]
					public void OtherEnum(DtlsProtocols protocol) { }
				}

				[Arguments(TestProtocol.Tls)]
				[Arguments(TestProtocol.Dtls)]
				[RunsDtls]
				public class ClassTests(TestProtocol protocol)
				{
					[Test]
					public void OfTheClass() { }

					[Test]
					[Arguments(TestProtocol.Dtls13)]
					public void AndTheMethod(TestProtocol other) { }
				}
				""")]);

		static string Show(TestMethod test)
		{
			return $"{test.Name}: {string.Join(" ", test.Protocols)} from {test.Source}{(test.TakesProtocol ? ", takes it" : "")}";
		}

		await Assert.That(string.Join("\n", index.Tests.Values.OrderBy(test => test.Name, StringComparer.Ordinal).Select(Show))).IsEqualTo("""
			ClassTests.AndTheMethod: Tls Dtls from Arguments, takes it
			ClassTests.OfTheClass: Tls Dtls from Arguments
			HandshakeTests.Both: Tls Dtls from Arguments, takes it
			HandshakeTests.FromAMethod: Tls from ClassTags, takes it
			HandshakeTests.InAnArray: Dtls from Arguments
			HandshakeTests.Matrix: Tls from Arguments, takes it
			HandshakeTests.OtherEnum: Tls from ClassTags
			HandshakeTests.OverDtls: Dtls from Arguments, takes it
			HandshakeTests.Unknown: Tls from ClassTags, takes it
			""".ReplaceLineEndings("\n"));
		await Assert.That(string.Join(" ", index.ProtocolArguments.Select(argument => $"{argument.Member}:{argument.Protocol?.ToString() ?? "-"}:{argument.Test?.Name ?? "class"}:{argument.Line}"))).IsEqualTo(
			"Tls:Tls:class:37 Dtls:Dtls:class:38 Tls12:Tls:HandshakeTests.Both:7 Dtls13:Dtls:HandshakeTests.Both:8 Dtls:Dtls:HandshakeTests.OverDtls:12 Tls13:Tls:HandshakeTests.Matrix:18 Tls:Tls:HandshakeTests.Matrix:18 Dtls12:Dtls:HandshakeTests.InAnArray:21 Quic:-:HandshakeTests.Unknown:25 Dtls13:Dtls:ClassTests.AndTheMethod:46");
	}

	[Test]
	public async Task Protocols_CountOnlyTheValuesThatTheArgumentsAre_AndExpressionsThatOnlyNameTestProtocol_AreUnread()
	{
		TestIndex index = TestIndex.Build([
			Parse("tests/Tls.Tests/A.cs", """
				namespace Tls.Tests;

				public class Cases
				{
					[Test, Arguments(true ? TestProtocol.Dtls13 : TestProtocol.Tls13)]
					[Covers("9846-1-1")]
					public void Conditional(TestProtocol protocol) { }

					[Test, Arguments(nameof(TestProtocol.Tls13))]
					public void Named(string protocol) { }

					[Test, Arguments((TestProtocol)3)]
					public void Cast(TestProtocol protocol) { }

					[Test, Arguments(new[] { TestProtocol.Tls12, (TestProtocol.Dtls12) }, new object[] { 1, Tls.Tests.TestProtocol.Dtls13 })]
					public void InArrays(TestProtocol[] protocols, object[] more) { }

					[Test, Arguments([TestProtocol.Tls13, .. Others])]
					public void InACollection(TestProtocol[] protocols) { }

					[Test, Arguments(TestProtocol.Tls13, "TestProtocol.Dtls13")]
					public void Plain(TestProtocol protocol, string name) { }
				}
				""")]);

		static string Show(TestMethod test)
		{
			return $"{test.Name}: {string.Join(" ", test.Protocols)} from {test.Source}";
		}

		await Assert.That(string.Join("\n", index.Tests.Values.OrderBy(test => test.Name, StringComparer.Ordinal).Select(Show))).IsEqualTo("""
			Cases.Cast: Dtls from Default
			Cases.Conditional: Dtls from Default
			Cases.InACollection: Tls from Arguments
			Cases.InArrays: Tls Dtls from Arguments
			Cases.Named: Dtls from Default
			Cases.Plain: Tls from Arguments
			""".ReplaceLineEndings("\n"));
		await Assert.That(string.Join("\n", index.ProtocolArguments.Select(argument => $"{argument.Owner}:{argument.Line}: {argument.Member ?? $"unread {argument.Expression}"}"))).IsEqualTo("""
			Cases.Conditional:5: unread true ? TestProtocol.Dtls13 : TestProtocol.Tls13
			Cases.Named:9: unread nameof(TestProtocol.Tls13)
			Cases.Cast:12: unread (TestProtocol)3
			Cases.InArrays:15: Tls12
			Cases.InArrays:15: Dtls12
			Cases.InArrays:15: Dtls13
			Cases.InACollection:18: Tls13
			Cases.Plain:21: Tls13
			""".ReplaceLineEndings("\n"));
		await Assert.That(string.Join(" ", index.GetCoverage("9846-1-1").Single().Test.Protocols)).IsEqualTo("Dtls");
	}

	[Test]
	[Arguments("Session", true)]
	[Arguments("Session.Run", true)]
	[Arguments("Session.Session", true)]
	[Arguments("Session.Count", true)]
	[Arguments("Session.limit", true)]
	[Arguments("Session.other", true)]
	[Arguments("Session.Changed", true)]
	[Arguments("Session.Handshake", true)]
	[Arguments("Session.Handshake.Continue", true)]
	[Arguments("Session.Handshake.Handshake", true)]
	[Arguments("Session.Callback", true)]
	[Arguments("Session.Kind.First", true)]
	[Arguments("Session.Missing", false)]
	[Arguments("Session.Handshake.Continue.More", false)]
	[Arguments("Other", false)]
	[Arguments("Pair.Left", true)]
	[Arguments("Pair.Pair", true)]
	[Arguments("Holder.Holder", true)]
	[Arguments("Holder.value", false)]
	public async Task Declarations(string name, bool expected)
	{
		DeclarationIndex index = DeclarationIndex.Build([
			Parse("src/A.cs", """
				namespace N;

				internal sealed partial class Session
				{
					public Session() { }
					public void Run() { }
					public int Count { get; }
					private const int limit = 3, other = 4;
					public event EventHandler? Changed;
					public delegate void Callback();
					public enum Kind { First, Second }
					private sealed class Handshake(int value)
					{
						public void Continue() { }
					}
				}
				"""),
			Parse("src/B.cs", """
				namespace N;

				internal sealed record Pair(int Left, int Right);
				internal sealed class Holder(int value);
				""")]);

		await Assert.That(index.Has(name)).IsEqualTo(expected);
	}
}
