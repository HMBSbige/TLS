using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using RfcTrace.Code;
using System.Globalization;

namespace RfcTrace.Upstream;

/// <summary>How a registry writes its values, for a value that it does not list.</summary>
internal enum ValueFormat
{
	/// <summary>23.</summary>
	Decimal,

	/// <summary>0x0403.</summary>
	Hex,

	/// <summary>0x13,0x01.</summary>
	BytePair,

	/// <summary>{0x00, 0x01}.</summary>
	BracedBytePair
}

/// <summary>An IANA registry whose entries the library uses, and where in src they are.</summary>
/// <remarks>
/// <paramref name="Source"/> is the name of an enum declared in src whose members are the values; or, with <paramref name="ByName"/>, of a type whose members src names (TlsCipherSuite.TLS_AES_128_GCM_SHA256), which are the descriptions of the entries.
/// With <paramref name="ByName"/>, <paramref name="AlsoSource"/> is a second type whose members src names for entries of the same registry: TlsCipherSuites, which names the cipher suites that the BCL's TlsCipherSuite lacks (TlsCipherSuites.TLS_SM4_GCM_SM3).
/// </remarks>
internal sealed record TrackedRegistry(string Url, string Id, ValueFormat Format, string Source, bool ByName = false, string? AlsoSource = null)
{
	public string FormatValue(long value)
	{
		return Format switch
		{
			ValueFormat.Hex => string.Create(CultureInfo.InvariantCulture, $"0x{value:X4}"),
			ValueFormat.BytePair => string.Create(CultureInfo.InvariantCulture, $"0x{value >> 8:X2},0x{value & 0xFF:X2}"),
			ValueFormat.BracedBytePair => string.Create(CultureInfo.InvariantCulture, $"{{0x{value >> 8:X2}, 0x{value & 0xFF:X2}}}"),
			_ => value.ToString(CultureInfo.InvariantCulture)
		};
	}
}

/// <summary>A value the library uses: a number, or the description of the entry.</summary>
internal readonly record struct CodePoint(long? Number, string? Name);

/// <summary>The IANA registries whose entries the library uses, and how to find those entries in src.</summary>
/// <remarks>
/// The updater discovers code points from source enums and cipher suites from names used in src; comparison checks only entries already in the lock file, so a newly registered value is not reported.
/// --update adds the values that src has gained and keeps those it has lost until they are deleted from the lock file.
/// </remarks>
internal static class TrackedRegistries
{
	private const string TlsParameters = "https://www.iana.org/assignments/tls-parameters/tls-parameters.xml";

	private const string TlsExtensions = "https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xml";

	private const string SrtpProtection = "https://www.iana.org/assignments/srtp-protection/srtp-protection.xml";

	public static IReadOnlyList<TrackedRegistry> All { get; } =
	[
		new(TlsParameters, "tls-parameters-4", ValueFormat.BytePair, "TlsCipherSuite", ByName: true, AlsoSource: "TlsCipherSuites"),
		new(TlsParameters, "tls-parameters-5", ValueFormat.Decimal, "ContentType"),
		new(TlsParameters, "tls-parameters-6", ValueFormat.Decimal, "TlsAlertDescription"),
		new(TlsParameters, "tls-parameters-7", ValueFormat.Decimal, "HandshakeType"),
		new(TlsParameters, "tls-parameters-8", ValueFormat.Decimal, "TlsKeyExchangeGroup"),
		new(TlsParameters, "tls-signaturescheme", ValueFormat.Hex, "TlsSignatureScheme"),
		new(TlsExtensions, "tls-extensiontype-values-1", ValueFormat.Decimal, "ExtensionType"),
		new(TlsExtensions, "tls-extensiontype-values-3", ValueFormat.Decimal, "TlsCertificateType"),
		new(TlsExtensions, "tls-certificate-compression-algorithm-ids", ValueFormat.Decimal, "TlsCertificateCompressionAlgorithm"),
		new(SrtpProtection, "srtp-protection-1", ValueFormat.BracedBytePair, "DtlsSrtpProfile")
	];

	public static Dictionary<TrackedRegistry, List<CodePoint>> FindInCode(string root)
	{
		Dictionary<TrackedRegistry, List<CodePoint>> found = All.ToDictionary(registry => registry, _ => new List<CodePoint>());
		string src = Path.Combine(root, "src");
		if (!Directory.Exists(src))
		{
			return found;
		}

		foreach (string path in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
		{
			string text = File.ReadAllText(path);
			List<TrackedRegistry> mentioned = [.. All.Where(registry => text.Contains(registry.Source, StringComparison.Ordinal))];
			if (mentioned.Count is 0)
			{
				continue;
			}

			SyntaxNode tree = CSharpSyntaxTree.ParseText(text, CodeModel.ParseOptions, path).GetRoot();
			foreach (TrackedRegistry registry in mentioned)
			{
				found[registry].AddRange(registry.ByName ? FindNames(tree, registry.Source) : FindEnum(tree, registry.Source));
				if (registry is { ByName: true, AlsoSource: string also })
				{
					found[registry].AddRange(FindNames(tree, also));
				}
			}
		}

		foreach (List<CodePoint> values in found.Values)
		{
			List<CodePoint> distinct = [.. values.Distinct()];
			values.Clear();
			values.AddRange(distinct);
		}

		return found;
	}

	/// <summary>The members of an enum, numbered as C# numbers them: a member without a value is one more than the one before, from zero.</summary>
	/// <remarks>A member whose value is not a number literal (A = B | C) is left out and does not advance the numbering.</remarks>
	private static IEnumerable<CodePoint> FindEnum(SyntaxNode tree, string name)
	{
		foreach (EnumDeclarationSyntax declaration in tree.DescendantNodes().OfType<EnumDeclarationSyntax>().Where(declaration => declaration.Identifier.Text == name))
		{
			long next = 0;
			foreach (EnumMemberDeclarationSyntax member in declaration.Members)
			{
				if (member.EqualsValue is EqualsValueClauseSyntax equals)
				{
					if (equals.Value is not LiteralExpressionSyntax { Token.Value: object literal } || literal is string or char or bool)
					{
						continue;
					}

					next = Convert.ToInt64(literal, CultureInfo.InvariantCulture);
				}

				yield return new CodePoint(next, null);
				++next;
			}
		}
	}

	private static IEnumerable<CodePoint> FindNames(SyntaxNode tree, string type)
	{
		return tree.DescendantNodes().OfType<MemberAccessExpressionSyntax>()
			.Where(access => access.Expression is IdentifierNameSyntax identifier && identifier.Identifier.Text == type)
			.Select(access => new CodePoint(null, access.Name.Identifier.Text));
	}
}
