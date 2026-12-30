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

		await Assert.That(file.Requirements[0].Untestable ?? []).IsSequenceEqualTo(["It takes 2^48 KeyUpdates.", "So it cannot be tested."]);
		await Assert.That(RfcJson.Serialize(file)).IsEqualTo("""
			{
				"$schema": "../eng/RfcTrace/requirements.schema.json",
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
	[Arguments("\"staus\": \"partial\"")]
	[Arguments("\"status\": 1")]
	[Arguments("\"status\": \"1\"")]
	[Arguments("\"status\": \"partial, deviation\"")]
	[Arguments("\"status\": \" partial \"")]
	[Arguments("\"status\": null")]
	[Arguments("\"status\": \"conforming\", \"status\": \"partial\"")]
	[Arguments("\"protocols\": [0]")]
	[Arguments("\"sections\": [\"1\", null]")]
	public async Task InvalidFields_AreNotNormalizedIntoValidAssessments(string fields)
	{
		string json = $$"""{ "rfc": 9147, "title": "T", "requirements": [{ "id": "9147-1-1", {{fields}} }] }""";

		await Assert.That(() => RfcJson.ParseRequirements(json)).Throws<JsonException>();
	}

	[Test]
	[Arguments("index.json", """{"title":"T","prose":[null]}""")]
	[Arguments("upstream.lock.json", """{"textUrl":"https://example.invalid/rfc{0}.txt","registries":[null]}""")]
	public async Task Format_RejectsNullCollectionElements(string name, string json)
	{
		await Assert.That(() => RfcJson.Canonicalize(name, json)).Throws<JsonException>();
	}

	[Test]
	public async Task RepeatedDraftPins_AreNotSilentlyOverwritten()
	{
		const string json = """
			{"textUrl":"https://example.invalid/rfc{0}.txt","drafts":{
				"draft-example-00":{"sha256":"first"},
				"draft-example-00":{"sha256":"second"}
			}}
			""";

		await Assert.That(() => RfcJson.ParseLock(json)).Throws<JsonException>();
	}
}
