using RfcTrace.Anchors;
using RfcTrace.Commands;
using RfcTrace.Model;
using RfcTrace.Upstream;
using System.Text;

namespace RfcTrace.Tests.Upstream;

public class UpstreamCommandTests
{
	private const string TlsParameters = "https://www.iana.org/assignments/tls-parameters/tls-parameters.xml";

	private const string TlsExtensions = "https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xml";

	private const string Api = "https://datatracker.ietf.org/api/v1/doc/";
	private const string States = Api + "state/?limit=0";
	private const string Documents = Api + "document/?limit=0&name__in=";
	private const string Replacements = Api + "relateddocument/?limit=0&relationship=replaces&target__name__in=";
	private const string Publication = Api + "relateddocument/?limit=0&relationship=became_rfc&source__name=";
	private const string Mlkem = "draft-ietf-tls-mlkem";
	private const string EcdheMlkem = "draft-ietf-tls-ecdhe-mlkem";

	private static readonly string DraftHash = new('a', 64);

	/// <summary>Sample code points include an unregistered alert, a signature scheme, implicitly numbered extensions and cipher suites referenced by name.</summary>
	private const string Source = """
		using System.Net.Security;

		namespace Tls;

		public enum TlsAlertDescription : byte
		{
			CloseNotify = 0,
			UnexpectedMessage = 10,
			Private = 200
		}

		public enum TlsSignatureScheme : ushort
		{
			EcdsaSecp256r1Sha256 = 0x0403
		}

		internal enum ExtensionType : ushort
		{
			ServerName,
			MaxFragmentLength
		}

		internal static class Suites
		{
			public static readonly TlsCipherSuite[] All = [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_NOT_REGISTERED];
		}
		""";

	private static string Page(params string[] items)
	{
		return $$"""{"meta":{"next":null,"total_count":{{items.Length}}},"objects":[{{string.Join(',', items)}}]}""";
	}

	private static string Draft(string name, string revision, params int[] states)
	{
		string uris = string.Join(',', states.Select(static id => $"\"/api/v1/doc/state/{id}/\""));
		return $$"""{"name":"{{name}}","rev":"{{revision}}","states":[{{uris}}]}""";
	}

	private static string Relation(string name, string source, string target)
	{
		return $$"""{"relationship":"/api/v1/name/docrelationshipname/{{name}}/","source":"/api/v1/doc/document/{{source}}/","target":"/api/v1/doc/document/{{target}}/"}""";
	}

	/// <summary>Serves editable upstream samples and rejects unknown URLs.</summary>
	private sealed class FakeUpstream
	{
		public Dictionary<string, string> Files { get; } = new(StringComparer.Ordinal)
		{
			[RfcIndex.Url] = Sample("rfc-index.xml"),
			[Errata.Url] = Sample("errata.json"),
			[States] = Sample("states.json"),
			[Replacements + Mlkem] = Page(),
			[Documents + Mlkem] = Page(Draft(Mlkem, "11", 1, 17, 216, 44)),
			[RfcEditorQueue.Url] = """
				{"items":[{"name":"draft-ietf-tls-mlkem","rev":"11","isBlocked":false,"assignmentsByRoles":[],"pendingActivities":[{"slug":"first_editor"}]}]}
				""",
			[TlsParameters] = Sample("tls-parameters.xml"),
			[TlsExtensions] = Sample("tls-extensiontype-values.xml")
		};

		public List<string> Requested { get; } = [];

		public void Change(string url, string from, string to)
		{
			string text = Files[url];
			if (!text.Contains(from, StringComparison.Ordinal))
			{
				throw new InvalidOperationException($"The sample of {url} has no {from}.");
			}

			Files[url] = text.Replace(from, to, StringComparison.Ordinal);
		}

		public Task<byte[]> DownloadAsync(Uri url, CancellationToken _)
		{
			Requested.Add(url.ToString());
			return Files.TryGetValue(url.ToString(), out string? text) ? Task.FromResult(Encoding.UTF8.GetBytes(text)) : throw new HttpRequestException("offline");
		}

		private static string Sample(string name)
		{
			return File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Upstream", "Samples", name));
		}
	}

	private static TestRepository Repository()
	{
		Requirement padded = new() { Id = "9999-4-1", Sections = ["4"], Quote = "Records MAY be padded.", Level = "MAY", Basis = ["Test."] };
		Requirement buffered = new() { Id = "9999-4.2.1-1", Sections = ["4.2.1"], Quote = "they SHOULD be buffered", Level = "SHOULD", Basis = ["Test."] };
		return new TestRepository().Write(TestRepository.File9999(TestRepository.Valid(), padded, buffered)).Write("src/Tls/Codes.cs", Source);
	}

	private static async Task<(int Exit, string Output)> RunAsync(TestRepository repository, FakeUpstream upstream, bool update = false, string? summary = null)
	{
		StringWriter output = new();
		int exit = await UpstreamCommand.RunAsync(repository.Root, update ? ["--update"] : [], upstream.DownloadAsync, output, summary);
		return (exit, output.ToString());
	}

	private static UpstreamLock ReadLock(TestRepository repository)
	{
		return RfcJson.ParseLock(repository.Read($"rfc/{RfcJson.LockFileName}"));
	}

	private static void Pin(TestRepository repository, params string[] drafts)
	{
		UpstreamLock locked = ReadLock(repository);
		locked.Drafts = new(StringComparer.Ordinal);
		foreach (string draft in drafts)
		{
			locked.Drafts.Add(draft, new LockedDraft { Sha256 = DraftHash });
		}

		repository.Write($"rfc/{RfcJson.LockFileName}", RfcJson.Serialize(locked));
	}

	[Test]
	public async Task Update_KeepsTheDraftInTheRfcEditorQueue_AndChecksItsReferencesToRfcSections()
	{
		using TestRepository repository = Repository();
		const string pinned = "draft-ietf-tls-mlkem-11";
		Pin(repository, pinned);
		Requirement requirement = TestRepository.Valid($"{pinned}-1-1");
		requirement.Sections = ["rfc9999#4"];
		repository.Write(new RequirementFile { Rfc = DocumentId.FromDraft(pinned), Title = "Test draft", Requirements = [requirement] });
		FakeUpstream upstream = new();

		(int exit, string output) = await RunAsync(repository, upstream, update: true);

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(output).Contains($"Requirements: {requirement.Id}, 9999-4-1, 9999-4.2.1-1.");
		LockedDraft? recorded = ReadLock(repository).Drafts?.GetValueOrDefault(pinned);
		await Assert.That(recorded?.Sha256).IsEqualTo(DraftHash);
		await Assert.That(recorded?.Stages?.Wg).IsEqualTo("Submitted to IESG for Publication");
		await Assert.That(recorded?.Stages?.Iesg).IsEqualTo("RFC Ed Queue");
		await Assert.That(recorded?.Stages?.RfcEditor?.State).IsEqualTo("In Progress");
		await Assert.That(recorded?.Stages?.RfcEditor?.Awaiting ?? []).IsSequenceEqualTo(["first_editor"]);
		(int after, string summary) = await RunAsync(repository, upstream);
		await Assert.That(after).IsEqualTo(0);
		await Assert.That(summary).Contains("1 Internet-Draft");
	}

	[Test]
	public async Task FirstUpdate_RecordsABaselineEvenWhenNoStageIsSet()
	{
		using TestRepository repository = Repository();
		Pin(repository, Mlkem + "-11");
		string original = repository.Read($"rfc/{RfcJson.LockFileName}");
		FakeUpstream upstream = new();
		upstream.Files[Documents + Mlkem] = Page(Draft(Mlkem, "11", 1));
		upstream.Files.Remove(RfcEditorQueue.Url);

		(int exit, string output) = await RunAsync(repository, upstream);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output).Contains("Stages not yet recorded: WG: (none); IESG: (none); RFC Editor: (none).");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(original);
		await Assert.That((await RunAsync(repository, upstream, update: true)).Exit).IsEqualTo(0);
		await Assert.That(ReadLock(repository).Drafts?[Mlkem + "-11"]?.Stages).IsEqualTo(new DraftStages());
		await Assert.That((await RunAsync(repository, upstream)).Exit).IsEqualTo(0);
	}

	[Test]
	public async Task DraftStages_ChangeIndependentlyOfTheRevision_AndOnlyUpdateAfterReview()
	{
		using TestRepository repository = Repository();
		Pin(repository, Mlkem + "-11");
		FakeUpstream upstream = new();
		upstream.Files[Documents + Mlkem] = Page(Draft(Mlkem, "11", 1, 150, 38));
		await RunAsync(repository, upstream, update: true);
		string locked = repository.Read($"rfc/{RfcJson.LockFileName}");
		upstream.Files[Documents + Mlkem] = Page(Draft(Mlkem, "11", 1, 41, 150, 112));

		(int exit, string output) = await RunAsync(repository, upstream);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output).Contains("- WG: WG Document → In WG Last Call.");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(locked);
		await Assert.That((await RunAsync(repository, upstream, update: true)).Exit).IsEqualTo(0);
		upstream.Files[Documents + Mlkem] = Page(Draft(Mlkem, "11", 150, 41, 1));
		await Assert.That((await RunAsync(repository, upstream)).Exit).IsEqualTo(0);

		upstream.Files[Documents + Mlkem] = Page(Draft(Mlkem, "11", 1, 44, 17, 216));
		(int recorded, string report) = await RunAsync(repository, upstream, update: true);
		await Assert.That(recorded).IsEqualTo(0);
		await Assert.That(report).Contains("WG: In WG Last Call → Submitted to IESG for Publication; IESG: I-D Exists → RFC Ed Queue; RFC Editor: (none) → In Progress (awaiting: first editor; not blocked).");
		await Assert.That(ReadLock(repository).Hash(DocumentId.FromDraft(Mlkem + "-11"))).IsEqualTo(DraftHash);
		await Assert.That((await RunAsync(repository, upstream)).Exit).IsEqualTo(0);

		upstream.Files[Documents + Mlkem] = Page(Draft(Mlkem, "11", 1, 44, 17));
		(int cleared, string removal) = await RunAsync(repository, upstream, update: true);
		await Assert.That(cleared).IsEqualTo(0);
		await Assert.That(removal).Contains("RFC Editor: In Progress (awaiting: first editor; not blocked) → (none).");
		await Assert.That((await RunAsync(repository, upstream)).Exit).IsEqualTo(0);
	}

	[Test]
	public async Task EditorQueue_ReportsFinalReviewAndHolds_EvenWhileDatatrackerStillSaysInProgress()
	{
		using TestRepository repository = Repository();
		Pin(repository, Mlkem + "-11");
		FakeUpstream upstream = new();
		await RunAsync(repository, upstream, update: true);
		upstream.Files[RfcEditorQueue.Url] = """
			{"items":[{"name":"draft-ietf-tls-mlkem","rev":"10","rfcNumber":12345,"isBlocked":true,
			 "assignmentsByRoles":[{"role":"final_review_editor"}],"pendingActivities":[{"slug":"final_review_editor"}],
			 "blockingReasons":[{"reason":{"slug":"final_approval_pending"}},{"reason":{"slug":"actionholder_active"}}]}]}
			""";

		(int exit, string output) = await RunAsync(repository, upstream);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output).Contains("1 change since");
		await Assert.That(output).Contains("RFC Editor: In Progress (awaiting: first editor; not blocked) → In Progress (assigned: final review editor; blocked: actionholder active, final approval pending).");
		await Assert.That((await RunAsync(repository, upstream, update: true)).Exit).IsEqualTo(0);
		upstream.Change(RfcEditorQueue.Url, "\"rev\":\"10\",\"rfcNumber\":12345,", "");
		const string approval = """{"reason":{"slug":"final_approval_pending"}},""";
		upstream.Change(RfcEditorQueue.Url, approval, """{"reason":{"slug":"actionholder_active"}},""" + approval);
		await Assert.That((await RunAsync(repository, upstream)).Exit).IsEqualTo(0);

		upstream.Change(RfcEditorQueue.Url, approval, "");
		(int approved, string change) = await RunAsync(repository, upstream);
		await Assert.That(approved).IsEqualTo(1);
		await Assert.That(change).Contains("blocked: actionholder active, final approval pending) → In Progress (assigned: final review editor; blocked: actionholder active)");
	}

	[Test]
	public async Task IanaHold_IsASeparateQueueSignalOnlyDuringFirstEditing()
	{
		using TestRepository repository = Repository();
		Pin(repository, Mlkem + "-11");
		FakeUpstream upstream = new();
		await RunAsync(repository, upstream, update: true);
		upstream.Change(RfcEditorQueue.Url, "\"isBlocked\":false", """ "isBlocked":false,"ianaStatus":{"slug":"not_completed"}""");
		await Assert.That((await RunAsync(repository, upstream)).Exit).IsEqualTo(0);

		upstream.Change(RfcEditorQueue.Url, "\"assignmentsByRoles\":[]", """ "assignmentsByRoles":[{"role":"first_editor"}]""");
		(int recorded, string output) = await RunAsync(repository, upstream, update: true);
		await Assert.That(recorded).IsEqualTo(0);
		await Assert.That(output).Contains("In Progress (assigned: first editor; IANA hold).");
		upstream.Change(RfcEditorQueue.Url, "not_completed", "completed");
		(int exit, string cleared) = await RunAsync(repository, upstream);
		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(cleared).Contains("IANA hold) → In Progress (assigned: first editor; not blocked).");
	}

	[Test]
	[Arguments(false, 4)]
	[Arguments(true, 2)]
	public async Task DirectReplacements_BlockTheWholeUpdate_EvenWhenTheDraftIsExpired(bool update, int state)
	{
		const string old = "draft-ietf-idr-segment-routing-te-policy";
		const string first = "draft-ietf-idr-bgp-sr-segtypes-ext";
		const string second = "draft-ietf-idr-sr-policy-safi";
		using TestRepository repository = Repository();
		Pin(repository, old + "-26");
		string locked = repository.Read($"rfc/{RfcJson.LockFileName}");
		string summary = Path.Combine(repository.Root, "summary.md");
		FakeUpstream upstream = new();
		upstream.Files[Replacements + old] = Page(Relation("replaces", second, old), Relation("replaces", first, old));
		upstream.Files[Documents + first + "," + old + "," + second] = Page(Draft(old, "26", state, 150), Draft(second, "13", 3, 7), Draft(first, "08", 3, 7));

		(int exit, string output) = await RunAsync(repository, upstream, update, summary);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output).Contains($"### {old}-26");
		await Assert.That(output).Contains($"Replaced by [{first}-08](https://www.ietf.org/archive/id/{first}-08.txt)");
		await Assert.That(output).Contains($"Replaced by [{second}-13]");
		await Assert.That(output).Contains($"https://author-tools.ietf.org/iddiff?url1={old}-26&url2={second}-13");
		await Assert.That(output).Contains("Current Status:");
		await Assert.That(output).DoesNotContain("Published as");
		await Assert.That(output).DoesNotContain("Obsoleted by");
		await Assert.That(await File.ReadAllTextAsync(summary)).IsEqualTo(output);
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(locked);
	}

	[Test]
	[Arguments(false, "05")]
	[Arguments(true, "04")]
	public async Task NewDraftRevisionAndRfcPublication_RequireReview_AndNeverRewriteTheLock(bool update, string revision)
	{
		using TestRepository repository = Repository();
		Pin(repository, "draft-ietf-tls-mlkem-10", $"{EcdheMlkem}-{revision}");
		string locked = repository.Read($"rfc/{RfcJson.LockFileName}");
		const string series = EcdheMlkem + "," + Mlkem;
		FakeUpstream upstream = new();
		upstream.Files[Replacements + series] = Page();
		upstream.Files[Documents + series] = Page(Draft(Mlkem, "11", 1, 17, 216, 44), Draft(EcdheMlkem, "05", 3, 7, 44));
		upstream.Files[Publication + EcdheMlkem] = Page(Relation("became_rfc", EcdheMlkem, "rfc10024"));

		(int exit, string output) = await RunAsync(repository, upstream, update);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output).Contains("Latest revision [draft-ietf-tls-mlkem-11]");
		await Assert.That(output).Contains("https://author-tools.ietf.org/iddiff?url1=draft-ietf-tls-mlkem-10&url2=draft-ietf-tls-mlkem-11");
		await Assert.That(output).Contains("Published as [RFC 10024]");
		await Assert.That(output).Contains($"https://author-tools.ietf.org/iddiff?url1={EcdheMlkem}-{revision}&url2=rfc10024");
		if (revision is "04")
		{
			await Assert.That(output).Contains($"https://author-tools.ietf.org/iddiff?url1={EcdheMlkem}-04&url2={EcdheMlkem}-05");
		}
		await Assert.That(output).Contains("`--update` writes nothing while draft pins need review.");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(locked);
	}

	public static IEnumerable<(string Url, string? Response)> InvalidDraftSources()
	{
		yield return (States, null);
		yield return (Replacements + Mlkem, """{"meta":{"next":"?offset=20","total_count":20},"objects":[]}""");
		yield return (Replacements + Mlkem, """{"meta":{"next":null,"total_count":1},"objects":[]}""");
		yield return (Replacements + Mlkem, Page(Relation("replaces", Mlkem, EcdheMlkem)));
		yield return (Replacements + Mlkem, Page(Relation("possibly-replaces", EcdheMlkem, Mlkem)));

		const string document = Documents + Mlkem;
		yield return (document, Page());
		yield return (document, Page(Draft("draft-other", "11", 1)));
		yield return (document, Page(Draft(Mlkem, "10", 1)));
		yield return (document, Page("""{"name":"draft-ietf-tls-mlkem","rev":11,"states":["/api/v1/doc/state/1/"]}"""));
		yield return (document, Page("""{"name":"draft-ietf-tls-mlkem","rev":"11"}"""));
		yield return (document, Page("""{"name":"draft-ietf-tls-mlkem","rev":"11","states":null}"""));
		yield return (document, Page(Draft(Mlkem, "11")));
		yield return (document, Page(Draft(Mlkem, "11", 1, 999)));
		yield return (document, Page(Draft(Mlkem, "11", 1, 17, 150)));
		yield return (document, Page(Draft(Mlkem, "11", 4)));

		yield return (RfcEditorQueue.Url, """{"items":[]}""");
		yield return (RfcEditorQueue.Url, """{"items":[{"name":"draft-ietf-tls-mlkem","assignmentsByRoles":[],"isBlocked":false}]}""");
		yield return (RfcEditorQueue.Url, QueueEntry("true"));
		yield return (RfcEditorQueue.Url, QueueEntry("""true,"blockingReasons":[]"""));
		yield return (RfcEditorQueue.Url, QueueEntry("""false,"blockingReasons":[{"reason":{"slug":"actionholder_active"}}]"""));
		yield return (RfcEditorQueue.Url, QueueEntry("""true,"blockingReasons":[{"reason":null}]"""));

		static string QueueEntry(string blocking)
		{
			return $$"""{"items":[{"name":"{{Mlkem}}","assignmentsByRoles":[],"pendingActivities":[],"isBlocked":{{blocking}}}]}""";
		}
	}

	[Test]
	[MethodDataSource(nameof(InvalidDraftSources))]
	public async Task InvalidDraftSources_NeverReportOrRecordChanges(string url, string? data)
	{
		using TestRepository repository = Repository();
		Pin(repository, Mlkem + "-11");
		FakeUpstream upstream = new();
		await RunAsync(repository, upstream, update: true);
		string locked = repository.Read($"rfc/{RfcJson.LockFileName}");
		if (data is null)
		{
			upstream.Files.Remove(url);
		}
		else
		{
			upstream.Files[url] = data;
		}

		(int exit, string output) = await RunAsync(repository, upstream, update: true);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains($"Could not fetch or read {url}");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(locked);
	}

	[Test]
	public async Task PublishedDraft_RequiresItsOwnRfcNumber()
	{
		using TestRepository repository = Repository();
		Pin(repository, Mlkem + "-11");
		FakeUpstream upstream = new();
		upstream.Files[Documents + Mlkem] = Page(Draft(Mlkem, "11", 3, 7));
		upstream.Files[Publication + Mlkem] = Page(Relation("became_rfc", EcdheMlkem, "rfc10024"));

		(int exit, string output) = await RunAsync(repository, upstream, update: true);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains($"Could not fetch or read {Publication + Mlkem}");
	}

	[Test]
	public async Task MultiplePinsOfOneSeries_ShareQueriesButHaveSeparateComparisons()
	{
		using TestRepository repository = Repository();
		Pin(repository, Mlkem + "-10", Mlkem + "-11");
		FakeUpstream upstream = new();
		(int exit, string output) = await RunAsync(repository, upstream);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(upstream.Requested).IsSequenceEqualTo([RfcIndex.Url, Errata.Url, States, Replacements + Mlkem, Documents + Mlkem, RfcEditorQueue.Url]);
		await Assert.That(output).Contains($"### {Mlkem}-10\n\n- Latest revision [{Mlkem}-11]");
		await Assert.That(output).Contains($"### {Mlkem}-11\n\n- Stages not yet recorded:");
	}

	[Test]
	public async Task MissingDraftState_IsAttributedToTheDocumentSource_NotAnotherDraftInTheEditorQueue()
	{
		const string other = "draft-ietf-tls-trust-anchor-ids";
		const string names = Mlkem + "," + other;
		using TestRepository repository = Repository();
		Pin(repository, Mlkem + "-11", other + "-08");
		FakeUpstream upstream = new();
		upstream.Files[Replacements + names] = Page();
		upstream.Files[Documents + names] = Page(Draft(Mlkem, "11", 1, 17, 216), Draft(other, "08", 38, 150));

		(int exit, string output) = await RunAsync(repository, upstream);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains($"Could not fetch or read {Documents + names}");
		await Assert.That(output).Contains($"Missing draft state for {other}");
	}

	[Test]
	[Arguments("""{"textUrl":"https://example.invalid/{0}","drafts":{"draft-example-00":null}}""")]
	[Arguments("""{"textUrl":"https://example.invalid/{0}","drafts":{"draft-example-00":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}}""")]
	[Arguments("""{"textUrl":"https://example.invalid/{0}","drafts":{"draft-example-00":{"sha256":"hash","stages":{"rfcEditor":{}}}}}""")]
	[Arguments("""{"textUrl":"https://example.invalid/{0}","registries":[{"url":"not a URL","id":"test","title":"Test"}]}""")]
	public async Task InvalidLock_FailsBeforeAnyDownloadOrUpdate(string invalid)
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		string path = $"rfc/{RfcJson.LockFileName}";
		repository.Write(path, invalid);

		(int exit, string output) = await RunAsync(repository, upstream, update: true);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains("Could not read rfc/");
		await Assert.That(upstream.Requested).IsEmpty();
		await Assert.That(repository.Read(path)).IsEqualTo(invalid);
	}

	[Test]
	public async Task Update_RecordsTheIndexAndErrata_KeepingTheHashAndTextUrl()
	{
		using TestRepository repository = Repository();
		string sha256 = ReadLock(repository).Rfcs[9999].Sha256;

		(int exit, _) = await RunAsync(repository, new FakeUpstream(), update: true);
		UpstreamLock upstreamLock = ReadLock(repository);
		LockedRfc rfc = upstreamLock.Rfcs[9999];

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(upstreamLock.TextUrl).IsEqualTo("https://example.invalid/rfc{0}.txt");
		await Assert.That(rfc.Sha256).IsEqualTo(sha256);
		await Assert.That(rfc.Updates ?? []).IsSequenceEqualTo([5246]);
		await Assert.That(rfc.UpdatedBy ?? []).IsSequenceEqualTo([9998]);
		await Assert.That(rfc.ObsoletedBy).IsNull();
		await Assert.That((rfc.Errata ?? []).Select(static pair => (pair.Key, pair.Value.Status, pair.Value.Type, pair.Value.Section ?? ""))).IsSequenceEqualTo([(100, "Reported", "Technical", "4"), (101, "Verified", "Editorial", "GLOBAL")]);
	}

	[Test]
	public async Task CurrentStatus_CanChangeIndependentlyOfPublicationStatusAndObsolescence()
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		await RunAsync(repository, upstream, update: true);
		upstream.Change(RfcIndex.Url, "<current-status>PROPOSED STANDARD", "<current-status>INTERNET STANDARD");

		(int exit, string output) = await RunAsync(repository, upstream);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output).Contains("1 change since");
		await Assert.That(output).Contains("Current Status: PROPOSED STANDARD → INTERNET STANDARD.");
		await Assert.That((await RunAsync(repository, upstream, update: true)).Exit).IsEqualTo(0);
		upstream.Change(RfcIndex.Url, "<publication-status>PROPOSED STANDARD", "<publication-status>EXPERIMENTAL");
		await Assert.That((await RunAsync(repository, upstream)).Exit).IsEqualTo(0);
	}

	[Test]
	[Arguments("")]
	[Arguments("<current-status>  </current-status>")]
	public async Task MissingCurrentStatus_DoesNotClearTheLockOrFallBackToPublicationStatus(string field)
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		await RunAsync(repository, upstream, update: true);
		string locked = repository.Read($"rfc/{RfcJson.LockFileName}");
		upstream.Change(RfcIndex.Url, "<current-status>PROPOSED STANDARD</current-status>", field);

		(int exit, string output) = await RunAsync(repository, upstream, update: true);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains("RFC 9999");
		await Assert.That(output).Contains("current-status");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(locked);
	}

	[Test]
	public async Task Update_TracksTheEntriesThatSrcUses()
	{
		using TestRepository repository = Repository();

		(_, string output) = await RunAsync(repository, new FakeUpstream(), update: true);
		List<LockedRegistry> registries = ReadLock(repository).Registries ?? [];

		await Assert.That(string.Join("\n", registries.Select(registry => $"{registry.Id}: " + string.Join(", ", registry.Entries.Select(entry => $"{entry.Value} {entry.Name ?? "-"} {entry.DtlsOk ?? "-"} {entry.Recommended ?? "-"} {entry.Tls13 ?? "-"} {entry.DtlsOnly ?? "-"}"))))).IsEqualTo("""
			tls-parameters-4: 0x13,0x01 TLS_AES_128_GCM_SHA256 Y Y - -
			tls-parameters-6: 0 close_notify Y - - -, 10 unexpected_message Y - - -, 200 - - - - -
			tls-signaturescheme: 0x0403 ecdsa_secp256r1_sha256 - Y - -
			tls-extensiontype-values-1: 0 server_name - Y CH, EE, CR N, 1 max_fragment_length - N CH, EE N
			""");
		await Assert.That(output).Contains("TlsCipherSuite.TLS_NOT_REGISTERED is not in TLS Cipher Suites, so it is not tracked.");
	}

	[Test]
	public async Task Update_TracksTheEntriesOfCodeThatOnlyTheNewestFrameworkCompiles()
	{
		using TestRepository repository = new TestRepository().Write(TestRepository.File9999(TestRepository.Valid())).Write("src/Tls/Codes.cs", """
			namespace Tls;

			internal enum ExtensionType : ushort
			{
				ServerName,
			#if NET11_0_OR_GREATER
				MaxFragmentLength
			#endif
			}
			""");

		await RunAsync(repository, new FakeUpstream(), update: true);
		LockedRegistry extensions = (ReadLock(repository).Registries ?? []).Single(static registry => registry.Id == "tls-extensiontype-values-1");

		await Assert.That(extensions.Entries.Select(static entry => (entry.Value, entry.Name ?? ""))).IsSequenceEqualTo([("0", "server_name"), ("1", "max_fragment_length")]);
	}

	[Test]
	public async Task AfterUpdate_ThereAreNoChanges()
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		await RunAsync(repository, upstream, update: true);
		string locked = repository.Read($"rfc/{RfcJson.LockFileName}");

		(int exit, string output) = await RunAsync(repository, upstream);

		await Assert.That(exit).IsEqualTo(0);
		await Assert.That(output).Contains("No changes: the RFC index and the errata of 1 RFC, and 4 IANA registries match");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(locked);
	}

	[Test]
	public async Task Changes_AreReportedInMarkdown_AndFailTheCommand_WithoutTouchingTheLockFile()
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		await RunAsync(repository, upstream, update: true);
		string locked = repository.Read($"rfc/{RfcJson.LockFileName}");
		upstream.Change(RfcIndex.Url, "<current-status>", "<obsoleted-by><doc-id>RFC9997</doc-id></obsoleted-by><current-status>");
		upstream.Change(RfcIndex.Url, "<doc-id>STD99</doc-id>", "<doc-id>RFC9996</doc-id>");
		upstream.Change(Errata.Url, "\"errata_id\": \"100\", \"doc-id\": \"RFC9999\", \"errata_status_code\": \"Reported\"", "\"errata_id\": \"100\", \"doc-id\": \"RFC9999\", \"errata_status_code\": \"Verified\"");
		upstream.Change(Errata.Url, "\n]", ",\n{\"errata_id\": \"103\", \"doc-id\": \"RFC9999\", \"errata_status_code\": \"Reported\", \"errata_type_code\": \"Technical\", \"section\": \"Section 4.2.1, pg. 7\"}\n]");
		upstream.Change(TlsParameters, "<rec>Y</rec>\n      <xref type=\"rfc\" data=\"rfc9846\"/>", "<rec>D</rec>");
		upstream.Change(TlsParameters, "<value>11-19</value>", "<value>200</value><description>private_alert</description></record><record><value>11-19</value>");
		upstream.Change(TlsParameters, "<value>0x13,0x06-FF</value>", "<value>0x13,0x06</value><description>TLS_NEW_SUITE</description></record><record><value>0x13,0x07-FF</value>");

		(int exit, string output) = await RunAsync(repository, upstream);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output).IsEqualTo("""
			## Upstream check

			6 changes since `rfc/upstream.lock.json`, comparing the RFC index and the errata of 1 RFC, and 4 IANA registries. Once reviewed, `dotnet run --project eng/RfcTrace -- upstream --update` records them.

			### RFC 9999: Test Protocol

			- Updated by RFC 9996 (new): it may change requirements of this RFC or need a requirement file of its own.
			- Obsoleted by RFC 9997 (new): its requirements may replace those of this RFC.
			- Erratum [100](https://www.rfc-editor.org/errata/eid100): status Reported → Verified. Requirements: 9999-4-1, 9999-4.2.1-1.
			- New erratum [103](https://www.rfc-editor.org/errata/eid103): Technical, Reported, section Section 4.2.1, pg. 7. Requirements: 9999-4.2.1-1.

			### IANA TLS Cipher Suites (tls-parameters-4)

			- 0x13,0x01 TLS_AES_128_GCM_SHA256: Recommended Y → D.

			### IANA TLS Alerts (tls-parameters-6)

			- 200: registered as private_alert.

			""");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(locked);
	}

	[Test]
	[Arguments("\"100\"", "100")]
	[Arguments("\"101\"", "\"100\"")]
	[Arguments("\"102\"", "\"100\"")]
	[Arguments("\"RFC9999\"", "9999")]
	[Arguments("\"Reported\"", "0")]
	[Arguments("\"Verified\"", "\"Unknown\"")]
	[Arguments("\"Technical\"", "null")]
	[Arguments("\"Editorial\"", "\"Unknown\"")]
	[Arguments("\"section\": \"4\",", "")]
	public async Task InvalidErrata_CannotOverwriteOrRemoveExistingEntries(string from, string to)
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		await Assert.That((await RunAsync(repository, upstream, update: true)).Exit).IsEqualTo(0);
		string original = repository.Read($"rfc/{RfcJson.LockFileName}");
		upstream.Change(Errata.Url, from, to);

		(int exit, string output) = await RunAsync(repository, upstream, update: true);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains($"Could not fetch or read {Errata.Url}");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(original);
	}

	[Test]
	public async Task NullAndBlankErrataSections_BothMeanNoSection()
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		upstream.Change(Errata.Url, "\"section\": \"4\"", "\"section\": null");
		await Assert.That((await RunAsync(repository, upstream, update: true)).Exit).IsEqualTo(0);
		await Assert.That(ReadLock(repository).Rfcs[9999].Errata?[100].Section).IsNull();

		upstream.Change(Errata.Url, "\"section\": null", "\"section\": \"\"");
		await Assert.That((await RunAsync(repository, upstream)).Exit).IsEqualTo(0);
	}

	[Test]
	public async Task FailedDownload_IsAnError_NotTheAbsenceOfChanges()
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		upstream.Files.Remove(Errata.Url);
		string summary = Path.Combine(repository.Root, "summary.md");

		(int exit, string output) = await RunAsync(repository, upstream, summary: summary);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains("The check failed. Could not fetch or read https://www.rfc-editor.org/errata.json: offline");
		await Assert.That(await File.ReadAllTextAsync(summary)).IsEqualTo(output);
	}

	[Test]
	[Arguments("<rfc-index>")]
	[Arguments("<rfc-index/>")]
	[Arguments("<rfc-index><rfc-entry><doc-id>RFC9999</doc-id><current-status>EXPERIMENTAL</current-status><current-status>HISTORIC</current-status></rfc-entry></rfc-index>")]
	[Arguments("<rfc-index><rfc-entry><doc-id>RFC9999</doc-id><current-status>EXPERIMENTAL</current-status></rfc-entry><rfc-entry><doc-id>RFC9999</doc-id><current-status>HISTORIC</current-status></rfc-entry></rfc-index>")]
	public async Task MalformedIncompleteOrAmbiguousRfcIndex_IsAnError(string index)
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		string locked = repository.Read($"rfc/{RfcJson.LockFileName}");
		upstream.Files[RfcIndex.Url] = index;

		(int exit, string output) = await RunAsync(repository, upstream, update: true);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains("Could not fetch or read https://www.rfc-editor.org/rfc-index.xml");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(locked);
	}

	[Test]
	public async Task Markdown_IsAppendedToTheJobSummary()
	{
		using TestRepository repository = Repository();
		string summary = Path.Combine(repository.Root, "summary.md");
		await File.WriteAllTextAsync(summary, "# Earlier step\n");

		(_, string output) = await RunAsync(repository, new FakeUpstream(), summary: summary);

		await Assert.That(await File.ReadAllTextAsync(summary)).IsEqualTo("# Earlier step\n" + output);
	}

	[Test]
	public async Task WithoutUpdate_OnlyTheRegistriesOfTheLockFileAreFetched()
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();

		await RunAsync(repository, upstream);

		await Assert.That(upstream.Requested).IsSequenceEqualTo([RfcIndex.Url, Errata.Url]);
	}

	[Test]
	public async Task UnknownArgument_IsAnError()
	{
		using TestRepository repository = Repository();
		StringWriter output = new();

		int exit = await UpstreamCommand.RunAsync(repository.Root, ["--updat"], new FakeUpstream().DownloadAsync, output, null);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output.ToString()).Contains("Usage: upstream [--update]");
	}
}
