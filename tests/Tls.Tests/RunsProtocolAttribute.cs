using System.Reflection;
using TUnit.Core.Interfaces;

[assembly: Tls.Tests.RunsProtocolOfArguments]

namespace Tls.Tests;

/// <summary>Marks the test as running TLS (<see cref="RunsProtocolAttribute"/>).</summary>
public sealed class RunsTlsAttribute() : RunsProtocolAttribute("tls");

/// <summary>
/// Marks the test as running DTLS, which an untagged test is taken to run.
/// It is needed only beside <see cref="RunsTlsAttribute"/>, or on a DTLS method of a class tagged <see cref="RunsTlsAttribute"/>.
/// </summary>
public sealed class RunsDtlsAttribute() : RunsProtocolAttribute("dtls");

/// <summary>The protocols that a test runs, for which its [Covers] and [CoversIndirectly] count in the conformance report.</summary>
/// <remarks>
/// <para>
/// A test with a <see cref="TestProtocol"/> argument runs the protocols its arguments name and needs no tag.
/// Otherwise the tags of each [Test] overload count, else those of the declaring class (not inherited), else the test runs DTLS.
/// A test of what no protocol frames, such as HPKE, has both tags.
/// RfcTrace reads the arguments and tags from the source: a requirement counts as tested for a protocol only by tests that run it.
/// </para>
/// <para>
/// The protocols are the test property Runs, tls or dtls: <c>dotnet test --treenode-filter "/*/*/*/*[Runs=tls]"</c> runs the TLS tests, and <c>[(Runs!=tls)|(Runs=dtls)]</c> the DTLS ones, untagged ones included.
/// </para>
/// </remarks>
/// <param name="protocol">The protocol as the requirement files name it: tls or dtls.</param>
public abstract class RunsProtocolAttribute(string protocol) : PropertyAttribute(PropertyName, protocol), ITestDiscoveryEventReceiver
{
	public const string PropertyName = "Runs";

	/// <summary>Adds all the test's protocols in place of this tag's one value; every tag receives the event, and the first adds them.</summary>
	ValueTask ITestDiscoveryEventReceiver.OnTestDiscovered(DiscoveredTestContext context)
	{
		AddProperty(context);
		return ValueTask.CompletedTask;
	}

	/// <summary>Gives a test the Runs values of its <see cref="TestProtocol"/> arguments, else of its method's tags, else of its class's, unless it has them already.</summary>
	internal static void AddProperty(DiscoveredTestContext context)
	{
		TestDetails details = context.TestDetails;
		if (details.CustomProperties.ContainsKey(PropertyName))
		{
			return;
		}

		List<string> protocols = [.. details.TestClassArguments.Concat(details.TestMethodArguments).OfType<TestProtocol>().Select(static protocol => protocol.IsStream ? "tls" : "dtls").Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
		if (protocols.Count is 0)
		{
			// By parameter types, as another overload is a test of its own with its own tags.
			MethodMetadata metadata = details.MethodMetadata;
			Type[] parameters = [.. metadata.Parameters.Select(static parameter => parameter.Type)];
			MethodInfo method = metadata.Type.GetMethod(details.MethodName, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.ExactBinding, parameters)
				?? throw new InvalidOperationException($"No method {details.MethodName}({string.Join(", ", parameters.Select(static type => type.Name))}) in {metadata.Type}.");
			protocols = Values([method]);
			if (protocols.Count is 0 && method.DeclaringType is { } declaring)
			{
				protocols = Values([declaring]);
			}
		}

		foreach (string value in protocols)
		{
			context.AddProperty(PropertyName, value);
		}
	}

	private static List<string> Values(IEnumerable<MemberInfo> members)
	{
		return [.. members.SelectMany(member => member.GetCustomAttributes<RunsProtocolAttribute>(false)).Select(tag => tag.Value).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
	}
}

/// <summary>On the assembly, so that every test gets its Runs property (<see cref="RunsProtocolAttribute"/>), tagged or not.</summary>
[AttributeUsage(AttributeTargets.Assembly)]
public sealed class RunsProtocolOfArgumentsAttribute : Attribute, ITestDiscoveryEventReceiver
{
	ValueTask ITestDiscoveryEventReceiver.OnTestDiscovered(DiscoveredTestContext context)
	{
		RunsProtocolAttribute.AddProperty(context);
		return ValueTask.CompletedTask;
	}
}
