using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using RfcTrace.Anchors;

namespace RfcTrace.Code;

/// <summary>The declarations of src and tests/Tls.Tests by name: Type, Type.Member, T.T.</summary>
/// <remarks>
/// <para>
/// A type is a class, struct, interface, record, enum or delegate, named without its namespace and with the types it is nested in: EngineCore.ServerHandshake.
/// Its members are its methods, properties, fields, constants, events, enum members, nested types, the parameters of a record, the members of its extension blocks, and its constructors, which are named after the type (T.T), primary constructors included.
/// </para>
/// <para>
/// A name has every declaration that bears it, in the order of the sources and then of each file, including the parts of a partial type, overloads, the field declaration of each variable, a primary constructor by its parameter list and a record parameter.
/// </para>
/// </remarks>
internal sealed class DeclarationIndex
{
	private readonly Dictionary<string, List<SyntaxNode>> _declarations;

	private readonly HashSet<string> _topTypes;

	private DeclarationIndex(Dictionary<string, List<SyntaxNode>> declarations)
	{
		this._declarations = declarations;
		_topTypes = new HashSet<string>(declarations.Keys.Select(name => name.Split('.')[0]), StringComparer.Ordinal);
	}

	public static DeclarationIndex Build(IEnumerable<SourceFile> sources)
	{
		Dictionary<string, List<SyntaxNode>> declarations = new(StringComparer.Ordinal);
		foreach (SourceFile source in sources)
		{
			foreach (MemberDeclarationSyntax type in source.Tree.GetRoot().DescendantNodes().OfType<MemberDeclarationSyntax>().Where(static node => node is BaseTypeDeclarationSyntax and not ExtensionBlockDeclarationSyntax or DelegateDeclarationSyntax))
			{
				string name = AnchorFinder.GetTypeName(type);
				declarations.GetOrAdd(name).Add(type);
				foreach ((string member, SyntaxNode declaration) in GetMembers(type))
				{
					declarations.GetOrAdd($"{name}.{member}").Add(declaration);
				}
			}
		}

		return new DeclarationIndex(declarations);
	}

	/// <summary>Whether a top-level type has this name, which makes a dotted name that starts with it a member name.</summary>
	public bool IsTopType(string name)
	{
		return _topTypes.Contains(name);
	}

	/// <summary>Whether a dotted name is a declared type, a member of one, or a constructor (T.T).</summary>
	public bool Has(string name)
	{
		return _declarations.ContainsKey(name);
	}

	public IReadOnlyList<SyntaxNode> Get(string name)
	{
		return _declarations.GetValueOrDefault(name) ?? [];
	}

	/// <summary>The members that a type declares itself, each with its declaration; a nested type is a type of its own.</summary>
	private static IEnumerable<(string Name, SyntaxNode Declaration)> GetMembers(MemberDeclarationSyntax type)
	{
		if (type is EnumDeclarationSyntax enumeration)
		{
			return enumeration.Members.Select(member => (member.Identifier.ValueText, (SyntaxNode)member));
		}

		if (type is not TypeDeclarationSyntax declaration)
		{
			return [];
		}

		List<(string, SyntaxNode)> members = [];
		if (declaration.ParameterList is { } parameters)
		{
			members.Add((declaration.Identifier.ValueText, parameters));
			if (declaration is RecordDeclarationSyntax)
			{
				members.AddRange(parameters.Parameters.Select(parameter => (parameter.Identifier.ValueText, (SyntaxNode)parameter)));
			}
		}

		AddMembers(declaration.Members);
		return members;

		void AddMembers(SyntaxList<MemberDeclarationSyntax> declared)
		{
			foreach (MemberDeclarationSyntax member in declared)
			{
				switch (member)
				{
					case BaseFieldDeclarationSyntax field:
						members.AddRange(field.Declaration.Variables.Select(variable => (variable.Identifier.ValueText, (SyntaxNode)field)));
						break;
					case ExtensionBlockDeclarationSyntax extension:
						AddMembers(extension.Members);
						break;
					case BaseTypeDeclarationSyntax or DelegateDeclarationSyntax:
						break;
					default:
						if (AnchorFinder.GetMemberName(member) is string name)
						{
							members.Add((name, member));
						}

						break;
				}
			}
		}
	}
}
