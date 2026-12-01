namespace Tls.Tests;

/// <summary>Names a requirement of rfc/rfcNNNN.json whose rule the test checks.</summary>
/// <remarks>
/// <para>
/// <c>dotnet run --project eng/RfcTrace -- report</c> lists the tests of each requirement from these attributes.
/// Protocol selection uses <see cref="TestProtocol"/> arguments, then method or class <see cref="RunsTlsAttribute"/> and <see cref="RunsDtlsAttribute"/> markers, defaulting to DTLS.
/// The checker rejects unknown IDs, tags outside test methods and tags with no applicable protocol.
/// Each conforming or partial requirement needs direct coverage or an untestable declaration for each applicable protocol.
/// </para>
/// <para>It is the test property Covers: <c>dotnet test --treenode-filter "/*/*/*/*[Covers=9147-7.1-7]"</c> runs the tests of a requirement.</para>
/// </remarks>
public sealed class CoversAttribute(string id) : PropertyAttribute("Covers", id);

/// <summary>Names a requirement that the test reaches only on the way to what it checks, listed as (indirect) in the report.</summary>
/// <remarks>
/// It counts for the protocols that the test runs, as <see cref="CoversAttribute"/> does, but does not take a requirement off the untested lists.
/// It is the test property CoversIndirectly.
/// </remarks>
public sealed class CoversIndirectlyAttribute(string id) : PropertyAttribute("CoversIndirectly", id);
