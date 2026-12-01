namespace Tls.Tests;

/// <summary>Checks the Runs property used to filter tests by protocol.</summary>
public class RunsProtocolTests
{
	[Test]
	[Arguments(TestProtocol.Tls13, "tls")]
	[Arguments(TestProtocol.Dtls, "dtls")]
	public async Task TestProtocolArgument_GivesEachTestCaseItsProtocol(TestProtocol protocol, string expected)
	{
		await Assert.That(Runs()).IsEqualTo(expected);
		await Assert.That(protocol.IsStream).IsEqualTo(expected is "tls");
	}

	[Test]
	[MatrixDataSource]
	public async Task TestProtocolInAMatrix_GivesEachTestCaseItsProtocol([Matrix(TestProtocol.Tls12, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(1, 2)] int count)
	{
		await Assert.That(Runs()).IsEqualTo(protocol.IsStream ? "tls" : "dtls");
		await Assert.That(count).IsGreaterThan(0);
	}

	[Test]
	[RunsTls]
	[RunsDtls]
	public async Task Tags_GiveTheirProtocols()
	{
		await Assert.That(Runs()).IsEqualTo("dtls,tls");
	}

	[Test]
	[Arguments(1)]
	[RunsTls]
	public async Task OverloadsTaggedApart_KeepTheirOwnProtocols(int value)
	{
		await Assert.That(Runs()).IsEqualTo("tls");
		await Assert.That(value).IsEqualTo(1);
	}

	[Test]
	[Arguments("one")]
	[RunsDtls]
	public async Task OverloadsTaggedApart_KeepTheirOwnProtocols(string value)
	{
		await Assert.That(Runs()).IsEqualTo("dtls");
		await Assert.That(value).IsEqualTo("one");
	}

	[Test]
	[Arguments(1)]
	[RunsTls]
	public async Task OverloadOfATaggedOne_TakesNotItsTag(int value)
	{
		await Assert.That(Runs()).IsEqualTo("tls");
		await Assert.That(value).IsEqualTo(1);
	}

	[Test]
	[Arguments("one")]
	public async Task OverloadOfATaggedOne_TakesNotItsTag(string value)
	{
		await Assert.That(Runs()).IsEqualTo("");
		await Assert.That(value).IsEqualTo("one");
	}

	[Test]
	public async Task NeitherArgumentNorTag_GivesNoProperty()
	{
		await Assert.That(Runs()).IsEqualTo("");
	}

	[Test]
	[Arguments(TestProtocol.Tls, DtlsProtocols.Dtls13, TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13, DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13, TestProtocol.Dtls)]
	public async Task WithVersions_KeepsTheProtocol(TestProtocol protocol, DtlsProtocols versions, TestProtocol expected)
	{
		await Assert.That(protocol.WithVersions(versions)).IsEqualTo(expected);
		await Assert.That(expected.Versions).IsEqualTo(versions);
	}

	private static string Runs()
	{
		TestContext context = TestContext.Current ?? throw new InvalidOperationException("No test context.");
		return string.Join(",", context.Metadata.TestDetails.CustomProperties.GetValueOrDefault(RunsProtocolAttribute.PropertyName) ?? []);
	}
}
