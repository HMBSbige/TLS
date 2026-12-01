using RfcTrace.Upstream;

namespace RfcTrace.Tests.Upstream;

public class UpstreamSourcesTests
{
	[Test]
	[Arguments("4.2.1", "4.2.1")]
	[Arguments("4.2.10.", "4.2.10")]
	[Arguments("Appendix A.4", "A.4")]
	[Arguments("4.3.2, B.3.2", "4.3.2 B.3.2")]
	[Arguments("4.3 Vectors", "4.3")]
	[Arguments("6, pg. 18", "6")]
	[Arguments("GLOBAL", "")]
	[Arguments("Meta-Data", "")]
	[Arguments("4055", "")]
	public async Task ErratumSection_GivesTheSectionsItNames(string section, string expected)
	{
		await Assert.That(string.Join(' ', Errata.GetSections(section))).IsEqualTo(expected);
	}

	[Test]
	[Arguments("23", 23L)]
	[Arguments("0x0403", 0x0403L)]
	[Arguments("0x13,0x01", 0x1301L)]
	[Arguments("{0x00, 0x07}", 7L)]
	[Arguments("0x13,0x06-FF", null)]
	[Arguments("65282-65535", null)]
	public async Task RegistryValue_IsReadAsANumber(string value, long? expected)
	{
		await Assert.That(IanaRegistries.ParseValue(value)).IsEqualTo(expected);
	}

	[Test]
	[Arguments("Decimal", "23")]
	[Arguments("Hex", "0x0017")]
	[Arguments("BytePair", "0x00,0x17")]
	[Arguments("BracedBytePair", "{0x00, 0x17}")]
	public async Task UnregisteredValue_IsWrittenAsTheRegistryWritesValues(string format, string expected)
	{
		TrackedRegistry registry = new("https://example.invalid/r.xml", "r", Enum.Parse<ValueFormat>(format), "Values");

		await Assert.That(registry.FormatValue(23)).IsEqualTo(expected);
	}
}
