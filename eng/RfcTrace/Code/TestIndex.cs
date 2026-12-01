using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using RfcTrace.Anchors;
using RfcTrace.Model;

namespace RfcTrace.Code;

/// <summary>Where the protocols that a test runs come from, in the order that <see cref="TestIndex"/> looks for them.</summary>
internal enum ProtocolSource
{
	/// <summary>The TestProtocol values of its arguments: the [Arguments] of the method and of its class, and the [Matrix] of its parameters.</summary>
	Arguments,

	/// <summary>Its own [RunsTls] and [RunsDtls].</summary>
	Tags,

	/// <summary>The [RunsTls] and [RunsDtls] of the class that declares it.</summary>
	ClassTags,

	/// <summary>None of them: <see cref="TestIndex.DefaultProtocols"/>.</summary>
	Default
}

/// <summary>A [Test] method.</summary>
/// <param name="Key">
/// Its full name, which no other test has: namespace, enclosing types (each generic one with its arity), method and parameter types, as in N.Outer`1+Inner.Run(ref int), with the using aliases in scope expanded and without global::.
/// A test that the source names as one before it gets the suffix @file:line, as in N.Tests.Run(Thing)@tests/Tls.Tests/B.cs:9 (<see cref="DuplicateTest"/>).
/// </param>
/// <param name="Name">
/// The name that messages and reports give it: ClassName.MethodName, after its innermost class, unless another test has that name (<see cref="TestIndex.Build"/>).
/// </param>
/// <param name="Explicit">Whether [Explicit] is on the method or a class it is in, so that it runs only when selected.</param>
/// <param name="Protocols">The protocols it runs, in the order of <see cref="Model.Protocols.All"/>, as <see cref="TestIndex"/> finds them.</param>
/// <param name="Source">Where <paramref name="Protocols"/> come from.</param>
/// <param name="TakesProtocol">Whether the method declares a TestProtocol parameter, whose values its arguments should give.</param>
/// <param name="File">The file, relative to the root, with /.</param>
/// <param name="Line">The 1-based line of its name.</param>
/// <param name="Skip">What skips it, or may, as <see cref="TestIndex"/> finds it; null when nothing does, and then it counts for what it covers.</param>
internal sealed record TestMethod(string Key, string Name, bool Explicit, IReadOnlyList<Protocol> Protocols, ProtocolSource Source, bool TakesProtocol, string File, int Line, TestSkip? Skip = null);

/// <summary>An attribute or a call of TUnit that skips a test, or may.</summary>
/// <param name="By">What skips it as written, as in [Skip("Not yet")], [RunOn(OS.Windows)] or Skip.Test.</param>
/// <param name="Reason">
/// The reason of a [Skip], or of a Skip.Test call that is a statement of the test's own body, which skip it wherever it runs: the value of its string literal, or else its argument as written.
/// Null for an attribute that may skip the test or not: [RunOn], [ExcludeOn], or one that derives from SkipAttribute or from those.
/// </param>
/// <param name="File">The file, relative to the root, with /.</param>
/// <param name="Line">The 1-based line where it starts.</param>
internal sealed record TestSkip(string By, string? Reason, string File, int Line)
{
	/// <summary>Whether it skips the test wherever the test runs.</summary>
	public bool Always => Reason is not null;
}

/// <summary>An attribute that may skip tests on a type that declares no [Test] method, which the tool does not follow to the tests that it may skip.</summary>
/// <param name="By">The attribute as written.</param>
/// <param name="Type">The name of the type.</param>
/// <param name="File">The file, relative to the root, with /.</param>
/// <param name="Line">The 1-based line where it starts.</param>
internal sealed record StraySkip(string By, string Type, string File, int Line);

/// <summary>A [Covers] or [CoversIndirectly] tag.</summary>
/// <param name="Test">The test the tag is on, or null when it is not on a [Test] method.</param>
/// <param name="Id">The ID, or null when the argument is not a string literal.</param>
/// <param name="Indirect">Whether the tag is [CoversIndirectly].</param>
/// <param name="File">The file, relative to the root, with /.</param>
/// <param name="Line">The 1-based line where it starts.</param>
/// <param name="Target">What the tag is on, for messages: a method, class or other declaration.</param>
internal sealed record TestTag(string? Id, bool Indirect, TestMethod? Test, string File, int Line, string Target);

/// <summary>A [RunsTls] or [RunsDtls] tag.</summary>
/// <param name="Protocol">The protocol that the tag names.</param>
/// <param name="Test">The test the tag is on, or null when it is not on a [Test] method.</param>
/// <param name="Type">The name of the type the tag is on, or null when it is not on a type.</param>
/// <param name="TypeHasTests">Whether that type declares a [Test] method, in any of its declarations.</param>
/// <param name="File">The file, relative to the root, with /.</param>
/// <param name="Line">The 1-based line where it starts.</param>
/// <param name="Target">What the tag is on, for messages: a method, class or other declaration.</param>
internal sealed record ProtocolTag(Protocol Protocol, TestMethod? Test, string? Type, bool TypeHasTests, string File, int Line, string Target);

/// <summary>
/// A TestProtocol expression from method or class [Arguments] or parameter [Matrix], including expressions with an unresolved value.
/// </summary>
/// <param name="Expression">The expression as written, as in TestProtocol.Tls13.</param>
/// <param name="Member">The name of the value, as in Tls13; null for an expression that is no value of TestProtocol written as such, which gives no protocol.</param>
/// <param name="Protocol">The protocol that the value runs (<see cref="TestIndex.GetArgumentProtocol"/>), or null when it gives none.</param>
/// <param name="Test">The test whose arguments have it, or null when it is in the [Arguments] of a class.</param>
/// <param name="Owner">What has it, for messages: the name of the test, or the class whose [Arguments] have it.</param>
/// <param name="File">The file, relative to the root, with /.</param>
/// <param name="Line">The 1-based line where it starts.</param>
internal sealed record ProtocolArgument(string Expression, string? Member, Protocol? Protocol, TestMethod? Test, string Owner, string File, int Line);

/// <summary>A [Test] method whose full name, as far as the source tells, is that of a test before it, in the ordinal order of the files and then of each file.</summary>
/// <remarks>
/// Identically written parameter types can resolve to different imported types across partial declarations.
/// Each test retains its own coverage and protocols, but a note using the ambiguous name cannot distinguish them.
/// </remarks>
/// <param name="Key">The full name that they share.</param>
/// <param name="Test">The test, whose own key is <paramref name="Key"/> followed by @, its file and its line.</param>
/// <param name="First">The test before it of that name, which has <paramref name="Key"/> as its own.</param>
internal sealed record DuplicateTest(string Key, TestMethod Test, TestMethod First);

/// <summary>The tests of tests/Tls.Tests, the protocols they run and the requirements they cover.</summary>
/// <remarks>
/// <para>
/// Attributes are matched by name, with or without the Attribute suffix and a namespace or alias (<see cref="TagSyntax"/>): Test, TUnit.Core.Test, global::Tls.Tests.CoversAttribute.
/// A test tagged both [Covers] and [CoversIndirectly] with the same ID covers it directly.
/// </para>
/// <para>
/// Qualified and unqualified TestProtocol.Name values in method or class [Arguments] and parameter [Matrix] attributes determine the protocols, including values in arrays and collection expressions.
/// Any other expression there that names TestProtocol, such as a conditional, nameof, cast or call, counts for no protocol and is kept in <see cref="ProtocolArguments"/> without a member for check to report, so that the index never claims a protocol that the source does not tell.
/// A test without such values runs the protocols of its [RunsTls] and [RunsDtls], else those of its class, else <see cref="DefaultProtocols"/>, as RunsProtocolAttribute in tests/Tls.Tests has it.
/// The tags and the [Arguments] of a class count for the [Test] methods that it declares, in any of its declarations, and not for those of its nested or derived classes.
/// A method counts for the protocols of all its arguments together, where TUnit gives each test case the protocol of its own.
/// </para>
/// <para>
/// A [Skip] on the method, an enclosing class or the assembly, or a top-level Skip.Test call, excludes the test from coverage and preserves its tags in <see cref="GetSkippedCoverage"/>.
/// [RunOn] and [ExcludeOn], which skip by the system, and attributes that the sources derive from SkipAttribute or from those, which may override ShouldSkip, may skip the test or not; they too exclude it from coverage, and are kept in <see cref="TestMethod.Skip"/> for check to report.
/// Attributes are known by their names, as the tags are, so one of another name that does not derive from them in the sources, such as [NotInParallel] or [ParallelLimiter], skips nothing.
/// The index reads no condition in the code of a test: a Skip.Test call under one, or a Skip.When or Skip.Unless call, leaves the coverage in place, as the tests skip so only on a platform that lacks what they need.
/// </para>
/// <para>
/// Full names distinguish types across namespaces and nesting levels, and parameter lists distinguish method overloads (<see cref="TestMethod.Key"/>).
/// Parameter types expand namespace, file and global using aliases in scope at each declaration.
/// When syntax alone yields duplicate keys, the index records each test separately and reports the collision in <see cref="Duplicates"/>.
/// </para>
/// </remarks>
internal sealed class TestIndex
{
	/// <summary>The protocols of a test without tags: DTLS, as RunsProtocolAttribute in tests/Tls.Tests has it.</summary>
	public static readonly IReadOnlyList<Protocol> DefaultProtocols = [Protocol.Dtls];

	public const string ProtocolArgumentType = "TestProtocol";

	private static readonly Dictionary<string, Protocol> ProtocolTagNames = new(StringComparer.Ordinal)
	{
		["RunsTls"] = Protocol.Tls,
		["RunsDtls"] = Protocol.Dtls
	};

	/// <summary>TUnit's attribute that skips a test wherever it runs, without the Attribute suffix, and the class of Skip.Test.</summary>
	private const string SkipAttributeName = "Skip";

	/// <summary>TUnit's attributes that derive from SkipAttribute and skip by the system that the test runs on, without the Attribute suffix.</summary>
	private static readonly string[] SystemSkipAttributeNames = ["RunOn", "ExcludeOn"];

	private const string SkipTestMethod = "Test";

	private readonly Dictionary<string, Dictionary<string, bool>> _coverage;

	private readonly Dictionary<string, Dictionary<string, bool>> _skippedCoverage;

	private TestIndex(Dictionary<string, TestMethod> tests, List<TestTag> tags, List<ProtocolTag> protocolTags, List<ProtocolArgument> protocolArguments, List<DuplicateTest> duplicates, List<StraySkip> straySkips, Dictionary<string, Dictionary<string, bool>> coverage, Dictionary<string, Dictionary<string, bool>> skippedCoverage)
	{
		Tests = tests;
		Tags = tags;
		ProtocolTags = protocolTags;
		ProtocolArguments = protocolArguments;
		Duplicates = duplicates;
		StraySkips = straySkips;
		this._coverage = coverage;
		this._skippedCoverage = skippedCoverage;
	}

	/// <summary>The tests by their full names (<see cref="TestMethod.Key"/>).</summary>
	public IReadOnlyDictionary<string, TestMethod> Tests { get; }

	/// <summary>Every [Covers] and [CoversIndirectly], on a test or not.</summary>
	public IReadOnlyList<TestTag> Tags { get; }

	/// <summary>Every [RunsTls] and [RunsDtls], on a test, a type or elsewhere.</summary>
	public IReadOnlyList<ProtocolTag> ProtocolTags { get; }

	/// <summary>
	/// Every TestProtocol value in the [Arguments] of a test or a type and in the [Matrix] of the parameters of a test, and every other expression there that names TestProtocol, without a member.
	/// </summary>
	public IReadOnlyList<ProtocolArgument> ProtocolArguments { get; }

	/// <summary>The tests whose full names, as far as the source tells, are those of tests before them.</summary>
	public IReadOnlyList<DuplicateTest> Duplicates { get; }

	/// <summary>The attributes that may skip tests on types that declare no [Test] method, such as a base class, whose tests the tool does not find.</summary>
	public IReadOnlyList<StraySkip> StraySkips { get; }

	/// <summary>
	/// The tests that cover a requirement, in ordinal order of their names, each with whether it covers it only indirectly; a test that is skipped, or may be, is not among them (<see cref="GetSkippedCoverage"/>).
	/// </summary>
	public IReadOnlyList<(TestMethod Test, bool Indirect)> GetCoverage(string id)
	{
		return Order(_coverage, id);
	}

	/// <summary>
	/// The tests that would cover a requirement but are skipped, or may be (<see cref="TestMethod.Skip"/>), in ordinal order of their names, each with whether its tag is indirect; they count for no coverage.
	/// </summary>
	public IReadOnlyList<(TestMethod Test, bool Indirect)> GetSkippedCoverage(string id)
	{
		return Order(_skippedCoverage, id);
	}

	private IReadOnlyList<(TestMethod Test, bool Indirect)> Order(Dictionary<string, Dictionary<string, bool>> covering, string id)
	{
		if (!covering.TryGetValue(id, out Dictionary<string, bool>? tests))
		{
			return [];
		}

		return [.. tests.Select(pair => (Test: Tests[pair.Key], Indirect: pair.Value)).OrderBy(entry => entry.Test.Name, StringComparer.Ordinal).ThenBy(entry => entry.Test.Key, StringComparer.Ordinal)];
	}

	/// <remarks>
	/// Display names add namespace and nesting for collisions between types, parameter types for overloads, and finally the full <see cref="TestMethod.Key"/> for remaining collisions.
	/// </remarks>
	public static TestIndex Build(IEnumerable<SourceFile> sources)
	{
		List<SourceFile> files = [.. sources];

		// The tags, the protocol arguments and the skips of each class, and whether it declares a test, from all its declarations, before the tests that take them.
		Dictionary<string, HashSet<Protocol>> typeProtocols = new(StringComparer.Ordinal);
		Dictionary<string, HashSet<Protocol>> typeArguments = new(StringComparer.Ordinal);
		Dictionary<string, List<TestSkip>> typeSkips = new(StringComparer.Ordinal);
		Dictionary<string, string> typeNames = new(StringComparer.Ordinal);
		HashSet<string> typesWithTests = new(StringComparer.Ordinal);
		List<ProtocolArgument> protocolArguments = [];
		HashSet<string> conditionalSkips = GetConditionalSkipAttributes(files);
		List<TestSkip> assemblySkips = [];
		foreach (SourceFile source in files)
		{
			if (source.Tree.GetRoot() is CompilationUnitSyntax unit)
			{
				assemblySkips.AddRange(GetSkips(unit.AttributeLists.Where(static list => list.Target?.Identifier.IsKind(SyntaxKind.AssemblyKeyword) is true), conditionalSkips, source));
			}

			foreach (TypeDeclarationSyntax type in source.Tree.GetRoot().DescendantNodes().OfType<TypeDeclarationSyntax>())
			{
				string key = GetTypeKey(type);
				typeSkips.GetOrAdd(key).AddRange(GetSkips(type.AttributeLists, conditionalSkips, source));
				typeNames.TryAdd(key, type.Identifier.ValueText);
				if (type.Members.OfType<MethodDeclarationSyntax>().Any(method => HasAttribute(method.AttributeLists, "Test")))
				{
					typesWithTests.Add(key);
				}

				typeProtocols.GetOrAdd(key).UnionWith(GetProtocols(type.AttributeLists));
				foreach ((string expression, string? member, int line) in GetProtocolValues(GetAttributes(type.AttributeLists, "Arguments")))
				{
					Protocol? protocol = member is null ? null : GetArgumentProtocol(member);
					protocolArguments.Add(new ProtocolArgument(expression, member, protocol, null, $"type {type.Identifier.ValueText}", source.Path, line));
					if (protocol is Protocol named)
					{
						typeArguments.GetOrAdd(key).Add(named);
					}
				}
			}
		}

		List<StraySkip> straySkips = [.. typeSkips.Where(pair => !typesWithTests.Contains(pair.Key)).SelectMany(pair => pair.Value.Select(skip => new StraySkip(skip.By, typeNames[pair.Key], skip.File, skip.Line)))];
		Dictionary<string, string> globalAliases = GetGlobalAliases(files);
		List<DeclaredTest> declared = [];
		Dictionary<string, DeclaredTest> byKey = new(StringComparer.Ordinal);
		List<(string Key, DeclaredTest Test, DeclaredTest First)> repeated = [];
		foreach (SourceFile source in files)
		{
			foreach (MethodDeclarationSyntax method in source.Tree.GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>())
			{
				if (!HasAttribute(method.AttributeLists, "Test") || method.Parent is not TypeDeclarationSyntax type)
				{
					continue;
				}

				string key = GetMethodKey(method, type, globalAliases);
				DeclaredTest test = new(source, method, type, GetTypeKey(type), key);
				if (byKey.TryGetValue(key, out DeclaredTest? first))
				{
					// The source names it as the test before it, though C# compiles them apart: it stays a test of its own, under a key with its location.
					test = test with { Key = $"{key}@{source.Path}:{GetLine(method.Identifier.GetLocation())}" };
					repeated.Add((key, test, first));
				}
				else
				{
					byKey.Add(key, test);
				}

				declared.Add(test);
			}
		}

		Dictionary<string, string> names = NameTests(declared);
		Dictionary<string, TestMethod> tests = new(StringComparer.Ordinal);
		Dictionary<MethodDeclarationSyntax, TestMethod> byMethod = [];
		foreach ((SourceFile source, MethodDeclarationSyntax method, _, string typeKey, string key) in declared)
		{
			bool isExplicit = HasAttribute(method.AttributeLists, "Explicit") || method.Ancestors().OfType<TypeDeclarationSyntax>().Any(parent => HasAttribute(parent.AttributeLists, "Explicit"));
			IEnumerable<AttributeSyntax> arguments = GetAttributes(method.AttributeLists, "Arguments").Concat(GetAttributes(method.ParameterList.Parameters.SelectMany(parameter => parameter.AttributeLists), "Matrix"));
			List<(string Expression, string? Member, int Line)> values = [.. GetProtocolValues(arguments)];
			HashSet<Protocol> fromArguments = [.. values.Select(value => value.Member is null ? null : GetArgumentProtocol(value.Member)).OfType<Protocol>(), .. typeArguments.GetValueOrDefault(typeKey) ?? []];
			List<Protocol> own = GetProtocols(method.AttributeLists);
			HashSet<Protocol> ofType = typeProtocols.GetValueOrDefault(typeKey) ?? [];
			(IReadOnlyList<Protocol> protocols, ProtocolSource origin) = (fromArguments, own, ofType) switch
			{
				({ Count: > 0 }, _, _) => ([.. Protocols.All.Where(fromArguments.Contains)], ProtocolSource.Arguments),
				(_, { Count: > 0 }, _) => (own, ProtocolSource.Tags),
				(_, _, { Count: > 0 }) => ([.. Protocols.All.Where(ofType.Contains)], ProtocolSource.ClassTags),
				_ => (DefaultProtocols, ProtocolSource.Default)
			};
			bool takesProtocol = method.ParameterList.Parameters.Any(parameter => IsProtocolType(parameter.Type));
			// A skip wherever the test runs settles it before one that may skip it or not; the method's own come first, then its classes' from the innermost out.
			IEnumerable<TestSkip> skips = GetSkips(method.AttributeLists, conditionalSkips, source)
				.Concat(method.Ancestors().OfType<TypeDeclarationSyntax>().SelectMany(type => typeSkips.GetValueOrDefault(GetTypeKey(type)) ?? []))
				.Concat(assemblySkips)
				.Concat(GetSkipCall(method, source) is { } call ? [call] : []);
			TestSkip? skip = skips.OrderBy(static found => found.Always ? 0 : 1).FirstOrDefault();
			TestMethod test = new(key, names[key], isExplicit, protocols, origin, takesProtocol, source.Path, GetLine(method.Identifier.GetLocation()), skip);
			tests.Add(key, test);
			byMethod.Add(method, test);
			protocolArguments.AddRange(values.Select(value => new ProtocolArgument(value.Expression, value.Member, value.Member is null ? null : GetArgumentProtocol(value.Member), test, test.Name, source.Path, value.Line)));
		}

		List<DuplicateTest> duplicates = [.. repeated.Select(entry => new DuplicateTest(entry.Key, tests[entry.Test.Key], tests[entry.First.Key]))];

		List<TestTag> tags = [];
		List<ProtocolTag> protocolTags = [];
		Dictionary<string, Dictionary<string, bool>> coverage = new(StringComparer.Ordinal);
		Dictionary<string, Dictionary<string, bool>> skippedCoverage = new(StringComparer.Ordinal);
		foreach (SourceFile source in files)
		{
			foreach (AttributeSyntax attribute in source.Tree.GetRoot().DescendantNodes().OfType<AttributeSyntax>())
			{
				string attributeName = TagSyntax.GetName(attribute);
				bool isProtocol = ProtocolTagNames.TryGetValue(attributeName, out Protocol protocol);
				if (!isProtocol && attributeName is not (TagSyntax.Covers or TagSyntax.CoversIndirectly))
				{
					continue;
				}

				SyntaxNode? owner = attribute.Parent?.Parent;
				TestMethod? test = owner is MethodDeclarationSyntax method ? byMethod.GetValueOrDefault(method) : null;

				int line = GetLine(attribute.GetLocation());
				if (isProtocol)
				{
					BaseTypeDeclarationSyntax? tagged = owner as BaseTypeDeclarationSyntax;
					protocolTags.Add(new ProtocolTag(protocol, test, tagged?.Identifier.ValueText, tagged is not null && typesWithTests.Contains(GetTypeKey(tagged)), source.Path, line, Describe(owner)));
					continue;
				}

				bool indirect = attributeName is TagSyntax.CoversIndirectly;
				string? id = TagSyntax.GetId(attribute)?.Token.ValueText;
				tags.Add(new TestTag(id, indirect, test, source.Path, line, Describe(owner)));
				if (test is null || id is null)
				{
					continue;
				}

				Dictionary<string, bool> covering = (test.Skip is null ? coverage : skippedCoverage).GetOrAdd(id);
				covering[test.Key] = covering.TryGetValue(test.Key, out bool was) ? was && indirect : indirect;
			}
		}

		return new TestIndex(tests, tags, protocolTags, protocolArguments, duplicates, straySkips, coverage, skippedCoverage);
	}

	/// <summary>
	/// Returns attribute names without the Attribute suffix for [RunOn], [ExcludeOn] and source-declared classes that transitively derive from either or SkipAttribute.
	/// </summary>
	private static HashSet<string> GetConditionalSkipAttributes(List<SourceFile> files)
	{
		HashSet<string> names = new(SystemSkipAttributeNames, StringComparer.Ordinal);
		List<(string Name, string Base)> derived = [];
		foreach (SourceFile source in files)
		{
			foreach (ClassDeclarationSyntax type in source.Tree.GetRoot().DescendantNodes().OfType<ClassDeclarationSyntax>())
			{
				if (type.BaseList?.Types.FirstOrDefault()?.Type is NameSyntax baseType)
				{
					derived.Add((TagSyntax.WithoutSuffix(type.Identifier.ValueText), TagSyntax.WithoutSuffix(TagSyntax.GetSimpleName(baseType))));
				}
			}
		}

		for (bool grew = true; grew;)
		{
			grew = false;
			foreach ((string name, string baseName) in derived)
			{
				if ((baseName == SkipAttributeName || names.Contains(baseName)) && name != SkipAttributeName && names.Add(name))
				{
					grew = true;
				}
			}
		}

		return names;
	}

	/// <summary>The attributes among <paramref name="lists"/> that skip a test or may: [Skip], and those of <paramref name="conditional"/>.</summary>
	private static IEnumerable<TestSkip> GetSkips(IEnumerable<AttributeListSyntax> lists, HashSet<string> conditional, SourceFile source)
	{
		foreach (AttributeSyntax attribute in lists.SelectMany(static list => list.Attributes))
		{
			string name = TagSyntax.GetName(attribute);
			if (name == SkipAttributeName)
			{
				yield return new TestSkip($"[{attribute}]", GetReason(attribute.ArgumentList?.Arguments.FirstOrDefault()?.Expression), source.Path, GetLine(attribute.GetLocation()));
			}
			else if (conditional.Contains(name))
			{
				yield return new TestSkip($"[{attribute}]", null, source.Path, GetLine(attribute.GetLocation()));
			}
		}
	}

	/// <summary>
	/// The Skip.Test call, with or without a namespace, that is the expression body or a statement of the body of a test itself, or null; whether a statement before it returns or throws is not analyzed.
	/// </summary>
	private static TestSkip? GetSkipCall(MethodDeclarationSyntax method, SourceFile source)
	{
		IEnumerable<ExpressionSyntax> unconditional = method.ExpressionBody is { Expression: var body } ? [body] : method.Body?.Statements.OfType<ExpressionStatementSyntax>().Select(static statement => statement.Expression) ?? [];
		foreach (ExpressionSyntax expression in unconditional)
		{
			if (expression is not InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax { Expression: var type, Name.Identifier.ValueText: SkipTestMethod } } call)
			{
				continue;
			}

			// Skip, TUnit.Core.Skip or global::TUnit.Core.Skip, which an expression writes as a member access after its first dot.
			string? name = type switch
			{
				MemberAccessExpressionSyntax access => access.Name.Identifier.ValueText,
				NameSyntax written => TagSyntax.GetSimpleName(written),
				_ => null
			};
			if (name == SkipAttributeName)
			{
				return new TestSkip($"{type}.{SkipTestMethod}", GetReason(call.ArgumentList.Arguments.FirstOrDefault()?.Expression), source.Path, GetLine(call.GetLocation()));
			}
		}

		return null;
	}

	/// <summary>The reason that a skip gives: the text of a string literal, or else the expression as written.</summary>
	private static string GetReason(ExpressionSyntax? argument)
	{
		return argument is LiteralExpressionSyntax literal && literal.IsKind(SyntaxKind.StringLiteralExpression) ? literal.Token.ValueText : argument?.ToString() ?? "";
	}

	private static Dictionary<string, string> NameTests(List<DeclaredTest> declared)
	{
		Dictionary<string, string> names = new(StringComparer.Ordinal);
		foreach (IGrouping<string, DeclaredTest> group in declared.GroupBy(test => $"{test.Type.Identifier.ValueText}.{test.Method.Identifier.ValueText}", StringComparer.Ordinal))
		{
			foreach (DeclaredTest test in group)
			{
				bool inOtherTypes = group.Any(other => other.TypeKey != test.TypeKey);
				bool overloaded = group.Any(other => other.TypeKey == test.TypeKey && other.Key != test.Key);
				string typeName = inOtherTypes ? GetTypeName(test.Type) : test.Type.Identifier.ValueText;
				names.Add(test.Key, $"{typeName}.{test.Method.Identifier.ValueText}{(overloaded ? GetParameters(test.Method) : "")}");
			}
		}

		foreach (string key in names.GroupBy(pair => pair.Value, pair => pair.Key, StringComparer.Ordinal).Where(group => group.Count() > 1).SelectMany(group => group).ToList())
		{
			names[key] = key;
		}

		return names;
	}

	/// <summary>The full name of a type, which merges the declarations of a partial type and nothing else: N.Outer`1+Inner.</summary>
	private static string GetTypeKey(BaseTypeDeclarationSyntax type)
	{
		string name = type is TypeDeclarationSyntax { TypeParameterList.Parameters.Count: > 0 and var arity } ? $"{type.Identifier.ValueText}`{arity}" : type.Identifier.ValueText;
		return type.Parent switch
		{
			BaseTypeDeclarationSyntax outer => $"{GetTypeKey(outer)}+{name}",
			BaseNamespaceDeclarationSyntax space => $"{GetNamespace(space)}.{name}",
			_ => name
		};
	}

	/// <summary>The name of a type with its namespace and the types it is nested in, which tells two tests of one class name apart: N.Outer.Inner.</summary>
	private static string GetTypeName(BaseTypeDeclarationSyntax type)
	{
		return type.Parent switch
		{
			BaseTypeDeclarationSyntax outer => $"{GetTypeName(outer)}.{type.Identifier.ValueText}",
			BaseNamespaceDeclarationSyntax space => $"{GetNamespace(space)}.{type.Identifier.ValueText}",
			_ => type.Identifier.ValueText
		};
	}

	private static string GetNamespace(BaseNamespaceDeclarationSyntax space)
	{
		return space.Parent is BaseNamespaceDeclarationSyntax outer ? $"{GetNamespace(outer)}.{space.Name}" : space.Name.ToString();
	}

	/// <summary>The full name of a test (<see cref="TestMethod.Key"/>), whose parameter types tell its overloads apart.</summary>
	private static string GetMethodKey(MethodDeclarationSyntax method, TypeDeclarationSyntax type, IReadOnlyDictionary<string, string> globalAliases)
	{
		string arity = method.TypeParameterList is { Parameters.Count: > 0 and var count } ? $"`{count}" : "";
		Func<string, string?> resolve = GetAliasResolver(method, globalAliases);
		IEnumerable<string> parameters = method.ParameterList.Parameters.Select(parameter => string.Join(" ", parameter.Modifiers.Select(modifier => modifier.ValueText).Append(parameter.Type is { } written ? NormalizeType(written, resolve) : "")));
		return $"{GetTypeKey(type)}.{method.Identifier.ValueText}{arity}({string.Join(",", parameters)})";
	}

	/// <summary>The modifiers and types of the parameters of a method as written, for the name of an overload.</summary>
	private static string GetParameters(MethodDeclarationSyntax method)
	{
		return $"({string.Join(", ", method.ParameterList.Parameters.Select(parameter => string.Join(" ", parameter.Modifiers.Select(modifier => modifier.ValueText).Append(parameter.Type?.ToString() ?? ""))))})";
	}

	/// <summary>The using aliases that any file declares with global, which every file sees, by name, with their targets normalized.</summary>
	private static Dictionary<string, string> GetGlobalAliases(List<SourceFile> files)
	{
		Dictionary<string, string> aliases = new(StringComparer.Ordinal);
		foreach (SourceFile source in files)
		{
			if (source.Tree.GetRoot() is not CompilationUnitSyntax unit)
			{
				continue;
			}

			foreach (UsingDirectiveSyntax directive in unit.Usings)
			{
				if (directive is { Alias.Name.Identifier.ValueText: var name } && directive.GlobalKeyword.IsKind(SyntaxKind.GlobalKeyword))
				{
					aliases.TryAdd(name, NormalizeType(directive.NamespaceOrType, static _ => null));
				}
			}
		}

		return aliases;
	}

	/// <summary>
	/// Resolves aliases from the innermost enclosing namespace, then the file, then global imports, unless a type parameter shadows the name; null for a name that is no alias there.
	/// </summary>
	private static Func<string, string?> GetAliasResolver(MethodDeclarationSyntax method, IReadOnlyDictionary<string, string> globalAliases)
	{
		HashSet<string> typeParameters = new(StringComparer.Ordinal);
		List<SyntaxList<UsingDirectiveSyntax>> scopes = [];
		foreach (SyntaxNode node in method.AncestorsAndSelf())
		{
			switch (node)
			{
				case MethodDeclarationSyntax { TypeParameterList: { } list }:
					typeParameters.UnionWith(list.Parameters.Select(static parameter => parameter.Identifier.ValueText));
					break;
				case TypeDeclarationSyntax { TypeParameterList: { } list }:
					typeParameters.UnionWith(list.Parameters.Select(static parameter => parameter.Identifier.ValueText));
					break;
				case BaseNamespaceDeclarationSyntax space:
					scopes.Add(space.Usings);
					break;
				case CompilationUnitSyntax unit:
					scopes.Add(unit.Usings);
					break;
			}
		}

		return name =>
		{
			if (typeParameters.Contains(name))
			{
				return null;
			}

			foreach (SyntaxList<UsingDirectiveSyntax> usings in scopes)
			{
				foreach (UsingDirectiveSyntax directive in usings)
				{
					if (directive is { Alias.Name.Identifier.ValueText: var alias } && alias == name)
					{
						return NormalizeType(directive.NamespaceOrType, static _ => null);
					}
				}
			}

			return globalAliases.GetValueOrDefault(name);
		};
	}

	/// <summary>
	/// Normalizes parameter type names by expanding leading aliases with <paramref name="resolve"/> and removing whitespace and global:: qualifiers.
	/// </summary>
	private static string NormalizeType(TypeSyntax type, Func<string, string?> resolve)
	{
		return type switch
		{
			IdentifierNameSyntax name => resolve(name.Identifier.ValueText) ?? name.Identifier.ValueText,
			GenericNameSyntax generic => NormalizeSimpleName(generic, resolve),
			QualifiedNameSyntax qualified => $"{NormalizeType(qualified.Left, resolve)}.{NormalizeSimpleName(qualified.Right, resolve)}",
			AliasQualifiedNameSyntax { Alias.Identifier: var alias } aliased when alias.IsKind(SyntaxKind.GlobalKeyword) => NormalizeSimpleName(aliased.Name, resolve),
			AliasQualifiedNameSyntax aliased => $"{resolve(aliased.Alias.Identifier.ValueText) ?? aliased.Alias.Identifier.ValueText}.{NormalizeSimpleName(aliased.Name, resolve)}",
			ArrayTypeSyntax array => NormalizeType(array.ElementType, resolve) + string.Concat(array.RankSpecifiers.Select(static rank => WithoutSpaces(rank.ToString()))),
			NullableTypeSyntax nullable => $"{NormalizeType(nullable.ElementType, resolve)}?",
			PointerTypeSyntax pointer => $"{NormalizeType(pointer.ElementType, resolve)}*",
			TupleTypeSyntax tuple => $"({string.Join(",", tuple.Elements.Select(element => element.Identifier.IsKind(SyntaxKind.None) ? NormalizeType(element.Type, resolve) : $"{NormalizeType(element.Type, resolve)} {element.Identifier.ValueText}"))})",
			_ => WithoutSpaces(type.ToString())
		};
	}

	/// <summary>The last name of a qualified one, which no alias stands for, with its type arguments normalized.</summary>
	private static string NormalizeSimpleName(SimpleNameSyntax name, Func<string, string?> resolve)
	{
		return name is GenericNameSyntax generic ? $"{generic.Identifier.ValueText}<{string.Join(",", generic.TypeArgumentList.Arguments.Select(argument => NormalizeType(argument, resolve)))}>" : name.Identifier.ValueText;
	}

	private static string WithoutSpaces(string text)
	{
		return string.Concat(text.Where(static character => !char.IsWhiteSpace(character)));
	}

	/// <summary>The protocol that a TestProtocol value runs, by the start of its name: DTLS for Dtls, Dtls12 and so on, TLS for Tls, Tls13 and so on; null for another name.</summary>
	public static Protocol? GetArgumentProtocol(string member)
	{
		return member.StartsWith("Dtls", StringComparison.Ordinal) ? Protocol.Dtls
			: member.StartsWith("Tls", StringComparison.Ordinal) ? Protocol.Tls
			: null;
	}

	private static IEnumerable<AttributeSyntax> GetAttributes(IEnumerable<AttributeListSyntax> lists, string name)
	{
		return lists.SelectMany(list => list.Attributes).Where(attribute => TagSyntax.GetName(attribute) == name);
	}

	/// <summary>
	/// The TestProtocol values that the arguments of attributes are, each with its line: an argument written TestProtocol.Name with or without a namespace, and each element of an array or a collection expression that an argument is, so written.
	/// Any other argument or element that names TestProtocol, as a conditional, a nameof, a cast or a call does, comes with no member, as the source does not tell what it gives; one that does not name it gives nothing.
	/// </summary>
	private static IEnumerable<(string Expression, string? Member, int Line)> GetProtocolValues(IEnumerable<AttributeSyntax> attributes)
	{
		return attributes
			.SelectMany(attribute => attribute.ArgumentList?.Arguments ?? [])
			.SelectMany(argument => GetArgumentValues(argument.Expression))
			.Where(value => value.DescendantNodesAndSelf().OfType<IdentifierNameSyntax>().Any(name => name.Identifier.ValueText == ProtocolArgumentType))
			.Select(value => (value.ToString(), GetProtocolMember(value), GetLine(value.GetLocation())));
	}

	/// <summary>
	/// The values that an argument passes: the elements of an array or a collection expression, and of what such an element spreads, at any depth, else the argument itself, without parentheses.
	/// An element of a kind it does not know stays whole, so that what it names is still seen.
	/// </summary>
	private static IEnumerable<SyntaxNode> GetArgumentValues(SyntaxNode argument)
	{
		IEnumerable<SyntaxNode>? elements = argument switch
		{
			ParenthesizedExpressionSyntax { Expression: var inner } => [inner],
			ArrayCreationExpressionSyntax { Initializer: { } initializer } => initializer.Expressions,
			ImplicitArrayCreationExpressionSyntax { Initializer: var initializer } => initializer.Expressions,
			CollectionExpressionSyntax collection => collection.Elements,
			ExpressionElementSyntax { Expression: var value } => [value],
			SpreadElementSyntax { Expression: var spread } => [spread],
			_ => null
		};
		return elements?.SelectMany(GetArgumentValues) ?? [argument];
	}

	/// <summary>The name of the TestProtocol value that an expression is, written TestProtocol.Name with or without a namespace, or null when it is none.</summary>
	private static string? GetProtocolMember(SyntaxNode value)
	{
		return value is MemberAccessExpressionSyntax access && access.Expression switch
		{
			// An expression writes Tls.Tests.TestProtocol as member accesses, not as a qualified name.
			MemberAccessExpressionSyntax type => type.Name.Identifier.ValueText == ProtocolArgumentType,
			NameSyntax type => TagSyntax.GetSimpleName(type) == ProtocolArgumentType,
			_ => false
		}
			? access.Name.Identifier.ValueText
			: null;
	}

	private static bool IsProtocolType(TypeSyntax? type)
	{
		return type switch
		{
			NullableTypeSyntax { ElementType: var element } => IsProtocolType(element),
			NameSyntax name => TagSyntax.GetSimpleName(name) == ProtocolArgumentType,
			_ => false
		};
	}

	/// <summary>The protocols that the [RunsTls] and [RunsDtls] of a declaration name, in the order of <see cref="Protocols.All"/>.</summary>
	private static List<Protocol> GetProtocols(SyntaxList<AttributeListSyntax> lists)
	{
		HashSet<Protocol> named = [];
		foreach (AttributeSyntax attribute in lists.SelectMany(list => list.Attributes))
		{
			if (ProtocolTagNames.TryGetValue(TagSyntax.GetName(attribute), out Protocol protocol))
			{
				named.Add(protocol);
			}
		}

		return [.. Protocols.All.Where(named.Contains)];
	}

	private static bool HasAttribute(SyntaxList<AttributeListSyntax> lists, string name)
	{
		return GetAttributes(lists, name).Any();
	}

	private static int GetLine(Location location)
	{
		return location.GetLineSpan().StartLinePosition.Line + 1;
	}

	private static string Describe(SyntaxNode? owner)
	{
		return owner switch
		{
			MethodDeclarationSyntax method => $"method {method.Identifier.ValueText}, which has no [Test]",
			BaseTypeDeclarationSyntax type => $"type {type.Identifier.ValueText}",
			_ => owner?.Kind().ToString() ?? "nothing"
		};
	}

	/// <summary>A [Test] method as <see cref="Build"/> finds it, before it knows the protocols and the name.</summary>
	private sealed record DeclaredTest(SourceFile Source, MethodDeclarationSyntax Method, TypeDeclarationSyntax Type, string TypeKey, string Key);
}
