using RfcTrace.Model;
using System.Text.Json;

namespace RfcTrace.Tests.Model;

public class RfcJsonTests
{
	[Test]
	public async Task RequirementFile_RoundTripsInItsCanonicalForm()
	{
		const string json = """
			{
				"$schema": "../eng/RfcTrace/requirements.schema.json",
				"rfc": 9147,
				"title": "The Datagram Transport Layer Security (DTLS) Protocol Version 1.3",
				"requirements": [
					{
						"id": "9147-4.2.1-4",
						"sections": [
							"4.2.1"
						],
						"quote": "they SHOULD be buffered and processed once the handshake completes",
						"level": "SHOULD",
						"applies": "both",
						"status": "not-applicable",
						"reason": "Reliable transports are not supported.",
						"note": [
							"First sentence.",
							"Second sentence, with “quotes” and 中文."
						]
					}
				]
			}

			""";

		RequirementFile file = RfcJson.ParseRequirements(json);

		await Assert.That(file.Requirements[0].Status).IsEqualTo(RequirementStatus.NotApplicable);
		await Assert.That(RfcJson.Serialize(file)).IsEqualTo(json.ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Untestable_IsTextLikeTheNote_AndGoesRightBeforeIt()
	{
		const string json = """
			{ "rfc": 9147, "title": "T", "requirements": [
				{ "id": "9147-8-7", "note": "A note.", "untestable": ["It takes 2^48 KeyUpdates.", "So it cannot be tested."], "basis": "Never.", "sections": ["8"] },
				{ "id": "9147-8-8", "untestable": "Unobservable.", "sections": ["8"] }
			] }
			""";

		RequirementFile file = RfcJson.ParseRequirements(json);

		await Assert.That(string.Join("|", file.Requirements[0].Untestable ?? [])).IsEqualTo("It takes 2^48 KeyUpdates.|So it cannot be tested.");
		await Assert.That(RfcJson.Serialize(file)).IsEqualTo("""
			{
				"rfc": 9147,
				"title": "T",
				"requirements": [
					{
						"id": "9147-8-7",
						"sections": [
							"8"
						],
						"basis": "Never.",
						"untestable": [
							"It takes 2^48 KeyUpdates.",
							"So it cannot be tested."
						],
						"note": "A note."
					},
					{
						"id": "9147-8-8",
						"sections": [
							"8"
						],
						"untestable": "Unobservable."
					}
				]
			}

			""".ReplaceLineEndings("\n"));
		await Assert.That(RfcJson.Serialize(RfcJson.ParseRequirements(RfcJson.Serialize(file)))).IsEqualTo(RfcJson.Serialize(file));
	}

	[Test]
	public async Task UnknownProperty_IsRefused()
	{
		const string json = """{ "rfc": 9147, "title": "T", "requirements": [{ "id": "9147-1-1", "staus": "partial" }] }""";

		await Assert.That(() => RfcJson.ParseRequirements(json)).Throws<JsonException>();
	}
}
