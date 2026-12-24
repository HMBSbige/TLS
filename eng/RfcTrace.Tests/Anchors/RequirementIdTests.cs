using RfcTrace.Anchors;

namespace RfcTrace.Tests.Anchors;

public class RequirementIdTests
{
	[Test]
	[Arguments("9147-5.5-5", 9147, "5.5", null)]
	[Arguments("9147-4.2.1-12", 9147, "4.2.1", null)]
	[Arguments("9147-5.1-C4", 9147, "5.1", 'C')]
	[Arguments("9147-4-C4", 9147, "4", 'C')]
	[Arguments("5246-E.1-3", 5246, "E.1", null)]
	[Arguments("5246-E-3", 5246, "E", null)]
	[Arguments("7250-C1", 7250, null, 'C')]
	[Arguments("9847-D1", 9847, null, 'D')]
	[Arguments("10015-3-1", 10015, "3", null)]
	public async Task WellFormed(string text, int rfc, string? section, char? letter)
	{
		RequirementId id = await Assert.That(RequirementId.Parse(text)).IsNotNull();

		await Assert.That(id.Rfc.Number).IsEqualTo(rfc);
		await Assert.That(id.Section).IsEqualTo(section);
		await Assert.That(id.Letter).IsEqualTo(letter);
	}

	[Test]
	[Arguments("9147")]
	[Arguments("9147-5.5")]
	[Arguments("147-5.5-5")]
	[Arguments("9147-5.5-")]
	[Arguments("9147-5.5-D4")]
	[Arguments("9147-E1")]
	[Arguments("9147-5.5-5 ")]
	[Arguments("rfc9147-5.5-5")]
	public async Task Malformed(string text)
	{
		await Assert.That(RequirementId.Parse(text)).IsNull();
	}
}
