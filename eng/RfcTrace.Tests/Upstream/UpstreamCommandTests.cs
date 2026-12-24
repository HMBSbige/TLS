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

	private const string Mlkem = "https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/doc.json";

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

	/// <summary>Serves editable registry and RFC samples and rejects unknown URLs.</summary>
	private sealed class FakeUpstream
	{
		public Dictionary<string, string> Files { get; } = new(StringComparer.Ordinal)
		{
			[RfcIndex.Url] = Sample("rfc-index.xml"),
			[Errata.Url] = Sample("errata.json"),
			[Mlkem] = """{"name":"draft-ietf-tls-mlkem","rev":"11","state":"Active","iesg_state":"RFC Ed Queue"}""",
			["https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/doc.json"] = """
				{
				  "name": "draft-ietf-tls-ecdhe-mlkem",
				  "rev": "05",
				  "state": "RFC",
				  "rev_history": [
				    {"name":"draft-ietf-tls-ecdhe-mlkem","rev":"05"},
				    {"name":"rfc10024","rev":"rfc10024"}
				  ]
				}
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
			locked.Drafts.Add(draft, DraftHash);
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
		await Assert.That(ReadLock(repository).Drafts?.GetValueOrDefault(pinned)).IsEqualTo(DraftHash);
		(int after, string summary) = await RunAsync(repository, upstream);
		await Assert.That(after).IsEqualTo(0);
		await Assert.That(summary).Contains("1 Internet-Draft");
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task NewDraftRevisionAndRfcPublication_RequireReview_AndNeverRewriteTheLock(bool update)
	{
		using TestRepository repository = Repository();
		Pin(repository, "draft-ietf-tls-mlkem-10", "draft-ietf-tls-ecdhe-mlkem-05");
		string locked = repository.Read($"rfc/{RfcJson.LockFileName}");

		(int exit, string output) = await RunAsync(repository, new FakeUpstream(), update);

		await Assert.That(exit).IsEqualTo(1);
		await Assert.That(output).Contains("Latest revision [draft-ietf-tls-mlkem-11]");
		await Assert.That(output).Contains("https://author-tools.ietf.org/iddiff?url1=draft-ietf-tls-mlkem-10&url2=draft-ietf-tls-mlkem-11");
		await Assert.That(output).Contains("Published as [RFC 10024]");
		await Assert.That(output).Contains("https://author-tools.ietf.org/iddiff?url1=draft-ietf-tls-ecdhe-mlkem-05&url2=rfc10024");
		await Assert.That(output).Contains("`--update` writes nothing while drafts differ.");
		await Assert.That(repository.Read($"rfc/{RfcJson.LockFileName}")).IsEqualTo(locked);
	}

	[Test]
	[Arguments("""{"name":"draft-other","rev":"11","state":"Active"}""")]
	[Arguments("""{"name":"draft-ietf-tls-mlkem","rev":11,"state":"Active"}""")]
	[Arguments("""{"name":"draft-ietf-tls-mlkem","rev":"11","state":"RFC","rev_history":[]}""")]
	public async Task InvalidDatatrackerMetadata_IsAnError(string metadata)
	{
		using TestRepository repository = Repository();
		Pin(repository, "draft-ietf-tls-mlkem-11");
		FakeUpstream upstream = new();
		upstream.Files[Mlkem] = metadata;

		(int exit, string output) = await RunAsync(repository, upstream, update: true);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains($"Could not fetch or read {Mlkem}");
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
		upstream.Change(Errata.Url, "\n]", ",\n{\"errata_id\": 103, \"doc-id\": \"RFC9999\", \"errata_status_code\": \"Reported\", \"errata_type_code\": \"Technical\", \"section\": \"Section 4.2.1, pg. 7\"}\n]");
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
	public async Task UnreadableData_IsAnError()
	{
		using TestRepository repository = Repository();
		FakeUpstream upstream = new();
		upstream.Files[RfcIndex.Url] = "<rfc-index>";

		(int exit, string output) = await RunAsync(repository, upstream);

		await Assert.That(exit).IsEqualTo(2);
		await Assert.That(output).Contains("Could not fetch or read https://www.rfc-editor.org/rfc-index.xml");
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
