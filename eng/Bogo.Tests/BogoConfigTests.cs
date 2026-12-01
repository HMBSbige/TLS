namespace Bogo.Tests;

public class BogoConfigTests
{
	/// <summary>A configuration in the form that Format writes: two-space indentation, LF and relaxed escaping.</summary>
	internal const string Sample = """
		{
		  "DisabledTests": {
		    "*-TLS1-*": "DTLS 1.0 is not implemented on purpose: RFC 8996 deprecates it."
		  },
		  "ExpectedFailures": {
		    "timing": {
		      "Kind": "bogo-specific",
		      "Intermittent": true,
		      "Requirements": [
		        "9147-5.8.2-7"
		      ],
		      "Reason": "The library keeps the backed-off timer; `PskBinderEntry<32..255>` and 'quotes' stay as they are.",
		      "Tests": [
		        "Retransmit-A",
		        "Retransmit-B"
		      ]
		    },
		    "alert": {
		      "Kind": "bogo-specific",
		      "Reason": "The library sends illegal_parameter.",
		      "Tests": [
		        "Duplicate-*"
		      ]
		    }
		  },
		  "ErrorMap": {
		    ":NO_SHARED_CIPHER:": [
		      "local alert handshake_failure"
		    ]
		  },
		  "MaxACKBuffer": 4092,
		  "Notes": {
		    "MaxACKBuffer": "The ACK of one datagram holds 4092 record numbers."
		  }
		}

		""";

	[Test]
	public async Task Parse_ReadsTheSections()
	{
		BogoConfig config = BogoConfig.Parse(Sample);

		await Assert.That(config.Errors).IsEmpty();
		await Assert.That(config.IsFormatted).IsTrue();
		await Assert.That(config.DisabledTests).HasSingleItem();
		await Assert.That(config.DisabledTests[0]).IsEqualTo(new DisabledPattern("*-TLS1-*", "DTLS 1.0 is not implemented on purpose: RFC 8996 deprecates it."));
		await Assert.That(string.Join(",", config.ErrorMap)).IsEqualTo(":NO_SHARED_CIPHER:");
		await Assert.That(string.Join(",", config.ExpectedFailures.Select(static category => category.Id))).IsEqualTo("timing,alert");
		await Assert.That(string.Join(",", config.ExpectedFailures[0].Tests)).IsEqualTo("Retransmit-A,Retransmit-B");
		await Assert.That(string.Join(",", config.ExpectedFailures[0].Requirements)).IsEqualTo("9147-5.8.2-7");
		await Assert.That(config.ExpectedFailures[1].Requirements).IsEmpty();
		await Assert.That(config.ExpectedFailures[0].Intermittent).IsTrue();
		await Assert.That(config.ExpectedFailures[1].Intermittent).IsFalse();
		await Assert.That(config.Notes).HasSingleItem();
	}

	[Test]
	public async Task Format_WritesTheCanonicalForm()
	{
		string compact = Sample.Replace("\n  ", "\n    ", StringComparison.Ordinal).Replace("\n", "\r\n", StringComparison.Ordinal);
		BogoConfig config = BogoConfig.Parse(compact);

		await Assert.That(config.IsFormatted).IsFalse();
		await Assert.That(config.Format()).IsEqualTo(Sample.ReplaceLineEndings("\n"));
		await Assert.That(BogoConfig.Parse(Sample.Replace("\n", "\r\n", StringComparison.Ordinal)).IsFormatted).IsTrue();
	}

	[Test]
	public async Task WithoutEntries_RemovesThemAndTheCategoriesTheyEmpty()
	{
		BogoConfig config = BogoConfig.Parse(Sample);

		string text = config.WithoutEntries([("timing", "Retransmit-B"), ("alert", "Duplicate-*")]);

		BogoConfig fixedConfig = BogoConfig.Parse(text);
		await Assert.That(fixedConfig.IsFormatted).IsTrue();
		await Assert.That(fixedConfig.ExpectedFailures).HasSingleItem();
		await Assert.That(string.Join(",", fixedConfig.ExpectedFailures[0].Tests)).IsEqualTo("Retransmit-A");
		await Assert.That(fixedConfig.ExpectedFailures[0].Intermittent).IsTrue();
		await Assert.That(text).Contains("\"MaxACKBuffer\": 4092,\n");
		await Assert.That(config.Format()).IsEqualTo(Sample.ReplaceLineEndings("\n"));
	}

	[Test]
	public async Task Errors_NameWhatIsMalformed()
	{
		BogoConfig config = BogoConfig.Parse("""
			{
			  "DisabledTests": { "[x-]": "A bad pattern." },
			  "ExpectedFailures": {
			    "Bad_Name": { "Kind": "flaky", "Tests": ["A", "A", "b["], "Extra": 1, "Intermittent": "yes" },
			    "empty": { "Kind": "bug", "Reason": "Something.", "Tests": [] }
			  },
			  "ErrorMap": { ":X:": "not a list" },
			  "Unknown": true
			}
			""");

		await Assert.That(string.Join("\n", config.Errors)).IsEqualTo("""
			DisabledTests: [x-] is not a valid pattern.
			ErrorMap: :X: does not map to a list of strings.
			ExpectedFailures.Bad_Name: the name of a category is lowercase words joined by -.
			ExpectedFailures.Bad_Name has an unknown key Extra.
			ExpectedFailures.Bad_Name: Kind is one of bug, unimplemented, runner-bug, bogo-specific.
			ExpectedFailures.Bad_Name has no Reason.
			ExpectedFailures.Bad_Name: b[ is not a valid pattern.
			ExpectedFailures.Bad_Name lists A twice.
			ExpectedFailures.Bad_Name.Intermittent is not true or false.
			ExpectedFailures.empty has no Tests.
			Unknown key Unknown: the runner would ignore it.
			""".ReplaceLineEndings("\n"));
	}
}
