using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using RfcTrace.Anchors;
using RfcTrace.Code;
using RfcTrace.Model;
using RfcTrace.Reporting;
using RfcTrace.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace RfcTrace.Checking;

/// <summary>Runs the checks of the check command over a loaded <see cref="Workspace"/>, adding the problems to <see cref="Workspace.Problems"/>.</summary>
internal sealed class Checker
{
	public static readonly IReadOnlySet<string> Levels = new HashSet<string>(StringComparer.Ordinal)
	{
		"MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", "OPTIONAL"
	};

	/// <summary>The runner's configuration of the BoGo shim for DTLS, whose reasons cite members, sections and requirements as requirement texts do.</summary>
	public const string BogoConfigPath = "tests/Tls.BogoShim/bogo_config.json";

	public const string BogoTlsConfigPath = "tests/Tls.BogoShim/bogo_config_tls.json";

	/// <summary>The configurations of the BoGo shim, each with the protocol whose tests it configures; either may be absent.</summary>
	public static readonly IReadOnlyList<(string Path, Protocol Protocol)> BogoConfigs = [(BogoConfigPath, Protocol.Dtls), (BogoTlsConfigPath, Protocol.Tls)];

	private readonly Workspace _workspace;

	private readonly Problems _problems;

	private readonly TextChecker _text;

	public Checker(Workspace workspace)
	{
		this._workspace = workspace;
		_problems = workspace.Problems;
		_text = new TextChecker(workspace.Code, workspace.Rfcs, workspace.Ids, _problems);
		CheckedIds = workspace.Files.Count > 0 && !workspace.HasUnreadableFiles;
	}

	/// <summary>Whether the requirement IDs of anchors, test tags and BoGo configurations were checked: not when there is no requirement file yet, or a file of rfc/ did not parse.</summary>
	public bool CheckedIds { get; }

	public void Run()
	{
		CheckIds();
		foreach (LoadedFile file in _workspace.Files)
		{
			CheckFile(file);
		}

		CheckReportNames();
		CheckIndex();
		CheckAnchors();
		CheckTags();
		CheckCoverage();
		CheckDocuments();
		foreach ((string path, Protocol protocol) in BogoConfigs)
		{
			CheckBogoConfig(path, protocol);
		}

		CheckComments();
	}

	private void CheckIds()
	{
		Dictionary<string, string> seen = new(StringComparer.Ordinal);
		foreach (LoadedFile file in _workspace.Files)
		{
			foreach (Requirement requirement in file.Content.Requirements)
			{
				string id = requirement.Id;
				if (seen.TryGetValue(id, out string? first))
				{
					_problems.Add(ProblemCategory.Id, file.Path, id, first == file.Path ? "The ID is used twice in the file." : $"The ID is also used in {first}.");
					continue;
				}

				seen.Add(id, file.Path);
				if (RequirementId.Parse(id) is not RequirementId parsed)
				{
					_problems.Add(ProblemCategory.Id, file.Path, id, "Not written RFC-section-number, RFC-section-Cnumber, RFC-Cnumber or RFC-Dnumber.");
					continue;
				}

				if (parsed.Rfc != file.Content.Rfc)
				{
					_problems.Add(ProblemCategory.Id, file.Path, id, $"The ID is not of {file.Content.Rfc.Display}, the document of the file.");
				}
				else if (parsed.Section is string section && (requirement.Sections is not [string firstText, ..] || SectionRef.Parse(firstText) is not SectionRef firstSection || firstSection.RfcOr(file.Content.Rfc) != parsed.Rfc || firstSection.Section != section))
				{
					_problems.Add(ProblemCategory.Id, file.Path, id, $"The first of the sections must be {section}, the section of the ID.");
				}
			}
		}
	}

	private void CheckFile(LoadedFile file)
	{
		RequirementFile content = file.Content;
		if (content.Protocols is { } protocols && CheckProtocolList(file.Path, "protocols", protocols, "the file concerns both TLS and DTLS") && protocols.Count == Protocols.All.Count)
		{
			_problems.Add(ProblemCategory.Field, file.Path, "protocols", "protocols lists both TLS and DTLS, which is what no protocols means; remove it.");
		}

		CheckScope(file);
		foreach (Requirement requirement in content.Requirements)
		{
			CheckRequirement(file, requirement);
		}

		List<ReportDefinition> reports = ReportLayout.GetReports(file);
		foreach (ReportPart part in content.Reports ?? [])
		{
			foreach (string range in (part.Sections ?? []).Where(range => !Sections.IsRange(range)))
			{
				_problems.Add(ProblemCategory.Report, file.Path, part.Name, $"Sections \"{range}\" is not a section or a range such as 1-5.7.");
			}

			foreach (RelatedView view in part.Related ?? [])
			{
				foreach (string id in view.Ids.Where(id => !_workspace.Ids.Contains(id) && !_workspace.HasUnreadableFiles))
				{
					_problems.Add(ProblemCategory.Report, file.Path, part.Name, $"The related view \"{view.Heading}\" lists {id}, which no requirement file has.");
				}

				CheckProseText(file.Path, $"{part.Name} related \"{view.Heading}\"", view.Intro);
				HashSet<string> noted = new(StringComparer.Ordinal);
				foreach (RelatedNote note in view.Notes ?? [])
				{
					string where = $"{part.Name} related \"{view.Heading}\" note {note.Id}";
					if (!view.Ids.Contains(note.Id, StringComparer.Ordinal))
					{
						_problems.Add(ProblemCategory.Report, file.Path, part.Name, $"The related view \"{view.Heading}\" has a note on {note.Id}, which it does not list.");
					}
					else if (!noted.Add(note.Id))
					{
						_problems.Add(ProblemCategory.Report, file.Path, part.Name, $"The related view \"{view.Heading}\" has more than one note on {note.Id}.");
					}

					_text.CheckAll(file.Path, where, string.Join(' ', note.Note), RequirementId.Parse(note.Id)?.Rfc);
				}
			}
		}

		foreach (Requirement requirement in content.Requirements.Where(requirement => ReportLayout.Place(reports, requirement) is null))
		{
			_problems.Add(ProblemCategory.Report, file.Path, requirement.Id, "No report has the section of the requirement.");
		}

		CheckProse(file, content.Prose, content.Requirements, null);
		foreach (ReportDefinition report in reports)
		{
			if (report.Part is not null)
			{
				CheckProse(file, report.Part.Prose, [.. content.Requirements.Where(requirement => ReportLayout.Place(reports, requirement) == report)], report.Name);
			}

			if (report.Prose.Count(section => section.BeforeConventions is true) > 1)
			{
				_problems.Add(ProblemCategory.Report, file.Path, report.Name, "More than one prose goes before the conventions.");
			}
		}
	}

	/// <summary>Checks prose of a file or a report, which goes before the requirements of its section or before the conventions when it says so.</summary>
	private void CheckProse(LoadedFile file, List<ProseSection>? prose, List<Requirement> listed, string? report)
	{
		foreach (ProseSection section in prose ?? [])
		{
			string where = (report is null ? "" : report + " ") + (section.Heading is null ? "prose" : $"prose \"{section.Heading}\"");
			CheckProseText(file.Path, where, section.Body);
			if (section.Heading is not null)
			{
				CheckProseText(file.Path, where, [section.Heading]);
			}

			if ((section.Section is null ? 0 : 1) + (section.BeforeConventions is true ? 1 : 0) + (section.AtEnd is true ? 1 : 0) > 1)
			{
				_problems.Add(ProblemCategory.Report, file.Path, where, "Prose goes before a section, before the conventions or at the end, only one of them.");
			}
			else if (section.BeforeConventions is true && !listed.Any(requirement => requirement.Kind is RequirementKind.Convention))
			{
				_problems.Add(ProblemCategory.Report, file.Path, where, "No convention to place the prose before.");
			}
			else if (section.Section is string placing)
			{
				if (SectionRef.Parse(placing) is not { Rfc: null, Table: null })
				{
					_problems.Add(ProblemCategory.Report, file.Path, where, $"\"{placing}\" is not a section.");
				}
				else if (!listed.Any(requirement => ReportLayout.GetPlacingSection(requirement, file.Content.Rfc) is string first && Sections.IsUnder(first, placing)))
				{
					_problems.Add(ProblemCategory.Report, file.Path, where, $"No requirement in {Sections.Format(placing)} to place the prose before.");
				}
			}
		}
	}

	/// <summary>Checks the scope of a file, and that every sentence with a BCP 14 keyword in it, lowercase ones included where they count, is covered (<see cref="Completeness"/>).</summary>
	/// <remarks>Without the text of the RFC, completeness is not checked; the text is reported missing already.</remarks>
	private void CheckScope(LoadedFile file)
	{
		if (file.Content.Scope is not Scope scope)
		{
			return;
		}

		foreach (string range in scope.Include.Concat((scope.Exclude ?? []).SelectMany(exclusion => exclusion.Sections ?? [])).Where(range => !Sections.IsRange(range)))
		{
			_problems.Add(ProblemCategory.Report, file.Path, "scope", $"\"{range}\" is not a section or a range such as 1-14.");
		}

		foreach (ScopeExclusion exclusion in scope.Exclude ?? [])
		{
			CheckProseText(file.Path, "scope", exclusion.Reason);
			if (exclusion.Sections is null && exclusion.Quotes is null)
			{
				_problems.Add(ProblemCategory.Report, file.Path, "scope", "An exclusion names neither sections nor quotes.");
			}
		}

		if (_workspace.Rfcs.Get(file.Content.Rfc) is not RfcText text)
		{
			return;
		}

		CompletenessResult result = Completeness.Find(text, scope, _workspace.Requirements.Values);
		foreach (string section in result.UnknownSections)
		{
			_problems.Add(ProblemCategory.Completeness, file.Path, "scope", $"{file.Content.Rfc.Display} has no {Sections.Format(section)}.");
		}

		foreach (string quote in result.UnmatchedQuotes)
		{
			_problems.Add(ProblemCategory.Completeness, file.Path, "scope", $"No section in scope has the excluded quote \"{quote}\".");
		}

		foreach (KeywordSentence sentence in result.Uncovered)
		{
			string message = sentence.Lowercase
				? $"No requirement quotes \"{sentence.Text}\", whose lowercase \"{sentence.Keywords[0].Value}\" may be meant as a keyword, since {file.Content.Rfc.Display} cites RFC 2119 alone; run extract {file.Content.Rfc.FileStem} to draft a convention, or exclude it in the scope."
				: $"No requirement quotes \"{sentence.Text}\"; run extract {file.Content.Rfc.FileStem} to draft one, or exclude it in the scope.";
			_problems.Add(ProblemCategory.Completeness, file.Path, Sections.Format(sentence.Section), message);
		}
	}

	private void CheckRequirement(LoadedFile file, Requirement requirement)
	{
		string path = file.Path;
		string id = requirement.Id;
		LocatedRequirement located = new(file, requirement);
		DocumentId rfc = located.Rfc;
		List<string> sectionTexts = [];
		if (requirement.Sections.Count is 0)
		{
			_problems.Add(ProblemCategory.Field, path, id, "No sections.");
		}

		foreach (string sectionText in requirement.Sections)
		{
			if (SectionRef.Parse(sectionText) is not SectionRef section)
			{
				_problems.Add(ProblemCategory.Section, path, id, $"\"{sectionText}\" is not written 4.2.1, A.1 or rfc9846#4.3, optionally followed by \" table N\".");
				continue;
			}

			DocumentId sectionRfc = section.RfcOr(rfc);
			if (!_workspace.Rfcs.IsLocked(sectionRfc))
			{
				_problems.Add(ProblemCategory.Section, path, id, $"{sectionRfc.Display} is not in rfc/{RfcJson.LockFileName}.");
			}
			else if (_workspace.Rfcs.Get(sectionRfc) is RfcText rfcText)
			{
				if (rfcText.GetSection(section.Section) is string sectionBody)
				{
					sectionTexts.Add(sectionBody);
				}
				else
				{
					_problems.Add(ProblemCategory.Section, path, id, $"{sectionRfc.Display} has no {Sections.Format(section.Section)}.");
				}
			}
		}

		CheckQuote(file, requirement, rfc, sectionTexts);
		CheckFields(path, requirement);
		CheckProtocols(located);
		List<(Protocol Protocol, DerivedStatus Status)> statuses = _workspace.Statuses.ResolveAll(located);
		List<(Protocol Protocol, DerivedStatus Status)> undetermined = [.. statuses.Where(status => status.Status.Status is null)];
		if (undetermined.Count == statuses.Count && undetermined.Select(status => status.Status.Problem).Distinct(StringComparer.Ordinal).Count() is 1)
		{
			_problems.Add(ProblemCategory.Status, path, id, undetermined[0].Status.Problem ?? "Undetermined.");
		}
		else
		{
			foreach ((Protocol protocol, DerivedStatus status) in undetermined)
			{
				_problems.Add(ProblemCategory.Status, path, $"{id} {Names.Of(protocol)}", status.Problem ?? "Undetermined.");
			}
		}

		foreach ((string where, IAssessment assessment, DerivedStatus? status) in GetAssessments(located, statuses))
		{
			CheckUntestable(path, where, requirement, assessment, status);
		}

		foreach ((string name, List<string>? value) in GetTexts(requirement))
		{
			if (value is not null)
			{
				_text.CheckAll(path, $"{id} {name}", string.Join(' ', value), rfc);
			}
		}
	}

	private void CheckQuote(LoadedFile file, Requirement requirement, DocumentId rfc, List<string> sectionTexts)
	{
		string path = file.Path;
		string id = requirement.Id;
		if (requirement.Quote is not string quote)
		{
			if (requirement.Summary is not { Count: > 0 })
			{
				_problems.Add(ProblemCategory.Field, path, id, "Neither a quote nor a summary.");
			}

			return;
		}

		if (QuoteMatcher.HasCjk(quote))
		{
			_problems.Add(ProblemCategory.Quote, path, id, "The quote has Chinese text or full-width punctuation; notes go in note.");
			return;
		}

		if (!QuoteMatcher.HasText(quote))
		{
			_problems.Add(ProblemCategory.Quote, path, id, "The quote has no text outside omission markers.");
			return;
		}

		if (sectionTexts.Count is 0 || QuoteMatcher.IsIn(quote, string.Join(' ', sectionTexts)))
		{
			return;
		}

		List<string> elsewhere = [];
		foreach (DocumentId number in requirement.Sections.Select(SectionRef.Parse).OfType<SectionRef>().Select(section => section.RfcOr(rfc)).Distinct())
		{
			if (_workspace.Rfcs.Get(number) is RfcText rfcText)
			{
				elsewhere.AddRange(rfcText.Sections.Where(section => QuoteMatcher.IsIn(quote, rfcText.GetSection(section) ?? "")).Select(section => $"{number.Display} {Sections.Format(section)}"));
			}
		}

		_problems.Add(ProblemCategory.Quote, path, id, elsewhere.Count > 0 ? $"The quote is in {string.Join(", ", elsewhere)}, not in its sections." : "Its sections do not have the quote.");
	}

	/// <summary>Checks the fields that the kind and the written status require or rule out.</summary>
	private void CheckFields(string path, Requirement requirement)
	{
		string id = requirement.Id;
		bool convention = requirement.Kind is RequirementKind.Convention;
		bool rollup = requirement.Kind is RequirementKind.Rollup;
		if (requirement.Level is string level)
		{
			if (!Levels.Contains(level))
			{
				_problems.Add(ProblemCategory.Field, path, id, $"The level \"{level}\" is not one of {string.Join(", ", Levels)}.");
			}
		}
		else if (!convention)
		{
			_problems.Add(ProblemCategory.Field, path, id, "No level; only a convention may go without one.");
		}

		if (rollup && requirement.Children is not { Count: > 0 })
		{
			_problems.Add(ProblemCategory.Field, path, id, "A rollup needs children.");
		}
		else if (!rollup && requirement.Children is not null)
		{
			_problems.Add(ProblemCategory.Field, path, id, "Only a rollup has children.");
		}

		CheckAssessment(path, id, requirement, rollup);
		foreach ((Protocol protocol, Assessment own) in requirement.OwnAssessments())
		{
			CheckAssessment(path, $"{id} {Names.Of(protocol)}", own, rollup);
		}
	}

	/// <summary>Checks the fields that the written status of an assessment, the main fields or those of a protocol, requires or rules out.</summary>
	private void CheckAssessment(string path, string where, IAssessment assessment, bool rollup)
	{
		RequirementStatus? status = assessment.Status;
		if (status is RequirementStatus written and not RequirementStatus.Conforming && IsEmpty(assessment.Reason))
		{
			_problems.Add(ProblemCategory.Field, path, where, $"A {Names.Of(written)} requirement needs a reason.");
		}

		if (status is RequirementStatus nonconforming and (RequirementStatus.Partial or RequirementStatus.Deviation or RequirementStatus.Unimplemented))
		{
			if (assessment.Severity is null)
			{
				_problems.Add(ProblemCategory.Field, path, where, $"A {Names.Of(nonconforming)} requirement needs a severity.");
			}

			if (IsEmpty(assessment.Fix))
			{
				_problems.Add(ProblemCategory.Field, path, where, $"A {Names.Of(nonconforming)} requirement needs a fix.");
			}
		}
		else if (!rollup && (assessment.Severity is not null || assessment.Fix is not null))
		{
			_problems.Add(ProblemCategory.Field, path, where, "Only a partial, deviation or unimplemented requirement has a severity and a fix.");
		}

		if (status is RequirementStatus.Superseded)
		{
			if (IsEmpty(assessment.SupersededBy))
			{
				_problems.Add(ProblemCategory.Field, path, where, "A superseded requirement needs supersededBy.");
			}
		}
		else if (assessment.SupersededBy is not null)
		{
			_problems.Add(ProblemCategory.Field, path, where, "Only a superseded requirement has supersededBy.");
		}
	}

	/// <summary>Checks the protocols of a requirement against those of its file, and that an assessment of a protocol is only for one of the two protocols of a requirement that concerns both.</summary>
	/// <remarks>
	/// An assessment of a protocol goes where the main fields hold that of the other protocol, so a requirement that concerns one protocol has none, nor does one with assessments for both, whose main fields no protocol would take.
	/// </remarks>
	private void CheckProtocols(LocatedRequirement located)
	{
		string path = located.File.Path;
		Requirement requirement = located.Requirement;
		string id = requirement.Id;
		IReadOnlyList<Protocol> ofFile = Protocols.Of(located.File.Content);
		if (requirement.Protocols is { } protocols && CheckProtocolList(path, id, protocols, "the requirement concerns the protocols of its file"))
		{
			List<Protocol> outside = [.. protocols.Where(protocol => !ofFile.Contains(protocol))];
			if (outside.Count > 0)
			{
				_problems.Add(ProblemCategory.Field, path, id, $"protocols has {string.Join(" and ", outside.Select(Names.Of))}, which the file does not concern.");
			}
			else if (protocols.Count == ofFile.Count)
			{
				_problems.Add(ProblemCategory.Field, path, id, "protocols lists the protocols of the file, which is what no protocols means; remove it.");
			}
		}

		IReadOnlyList<Protocol> concerned = located.Protocols;
		List<Protocol> own = [.. requirement.OwnAssessments().Select(assessment => assessment.Protocol)];
		foreach (Protocol protocol in own)
		{
			string name = Names.Of(protocol);
			if (!concerned.Contains(protocol))
			{
				_problems.Add(ProblemCategory.Field, path, id, $"The requirement does not concern {Names.Display(protocol)}, so it has no {name} assessment.");
			}
			else if (concerned.Count is 1)
			{
				_problems.Add(ProblemCategory.Field, path, id, $"The requirement concerns {Names.Display(protocol)} alone, so its assessment goes in the main fields, not in {name}.");
			}
		}

		if (own.Count == Protocols.All.Count && concerned.Count == Protocols.All.Count)
		{
			_problems.Add(ProblemCategory.Field, path, id, "Both protocols have an assessment of their own, so no protocol takes the main fields; move one of them to the main fields.");
		}
	}

	/// <summary>
	/// Checks that a list of protocols is not empty and has no repeats.
	/// <paramref name="absence"/> says what no list means, for the message on an empty one.
	/// </summary>
	/// <returns>Whether the list has neither problem.</returns>
	private bool CheckProtocolList(string path, string where, List<Protocol> protocols, string absence)
	{
		if (protocols.Count is 0)
		{
			_problems.Add(ProblemCategory.Field, path, where, $"protocols is empty; remove it, and {absence}.");
			return false;
		}

		List<Protocol> repeated = [.. protocols.GroupBy(protocol => protocol).Where(group => group.Count() > 1).Select(group => group.Key)];
		foreach (Protocol protocol in repeated)
		{
			_problems.Add(ProblemCategory.Field, path, where, $"protocols lists {Names.Of(protocol)} more than once.");
		}

		return repeated.Count is 0;
	}

	/// <summary>
	/// The assessments of a requirement: the main fields and those of each protocol that has its own; each with where its problems go (the ID, or the ID and the protocol) and the status of a protocol that takes it, or null when none does.
	/// </summary>
	private static IEnumerable<(string Where, IAssessment Assessment, DerivedStatus? Status)> GetAssessments(LocatedRequirement located, List<(Protocol Protocol, DerivedStatus Status)> statuses)
	{
		Requirement requirement = located.Requirement;
		yield return (requirement.Id, requirement, statuses.Where(status => requirement.OwnAssessment(status.Protocol) is null).Select(status => status.Status).FirstOrDefault());
		foreach ((Protocol protocol, Assessment own) in requirement.OwnAssessments())
		{
			yield return ($"{requirement.Id} {Names.Of(protocol)}", own, statuses.Where(status => status.Protocol == protocol).Select(status => status.Status).FirstOrDefault());
		}
	}

	/// <summary>
	/// Checks that the untestable of an assessment says something, and only of a requirement that the untested list would have.
	/// <paramref name="id"/> is where the problems go: the ID, or the ID and the protocol of the assessment.
	/// <paramref name="status"/> is the status of a protocol that takes the assessment, or null when none does.
	/// </summary>
	/// <remarks>That no test covers it directly is checked with the test tags.</remarks>
	private void CheckUntestable(string path, string id, Requirement requirement, IAssessment assessment, DerivedStatus? status)
	{
		if (assessment.Untestable is not { } untestable)
		{
			return;
		}

		if (IsEmpty(untestable))
		{
			_problems.Add(ProblemCategory.Field, path, id, "untestable is empty; say why no test can verify the requirement, or remove it.");
		}

		if (requirement.Kind is RequirementKind.Rollup)
		{
			_problems.Add(ProblemCategory.Field, path, id, "A rollup is not untestable; its children are tested or untestable one by one.");
		}
		else if (status?.Status is RequirementStatus other and not (RequirementStatus.Conforming or RequirementStatus.Partial))
		{
			_problems.Add(ProblemCategory.Field, path, id, $"Only a conforming or partial requirement is untestable; a {Names.Of(other)} one needs no test, so remove untestable.");
		}
	}

	private static bool IsEmpty(List<string>? value)
	{
		return value is null || value.All(string.IsNullOrWhiteSpace);
	}

	/// <summary>The fields of a requirement written by hand, which may name members, sections and IDs; those of the assessment of a protocol are named tls.reason and so on.</summary>
	public static IEnumerable<(string Name, List<string>? Value)> GetTexts(Requirement requirement)
	{
		yield return ("summary", requirement.Summary);
		foreach ((string name, List<string>? value) in GetTexts((IAssessment)requirement))
		{
			yield return (name, value);
		}

		foreach ((Protocol protocol, Assessment own) in requirement.OwnAssessments())
		{
			foreach ((string name, List<string>? value) in GetTexts(own))
			{
				yield return ($"{Names.Of(protocol)}.{name}", value);
			}
		}
	}

	private static IEnumerable<(string Name, List<string>? Value)> GetTexts(IAssessment assessment)
	{
		yield return ("reason", assessment.Reason);
		yield return ("basis", assessment.Basis);
		yield return ("fix", assessment.Fix);
		yield return ("supersededBy", assessment.SupersededBy);
		yield return ("untestable", assessment.Untestable);
		yield return ("note", assessment.Note);
	}

	private void CheckProseText(string path, string where, List<string>? lines)
	{
		if (lines is null)
		{
			return;
		}

		foreach (string line in lines)
		{
			_text.CheckAll(path, where, line, null);
		}
	}

	private void CheckReportNames()
	{
		Dictionary<string, string> names = new(StringComparer.OrdinalIgnoreCase) { ["index"] = "the index" };
		foreach (LoadedFile file in _workspace.Files)
		{
			foreach (ReportDefinition report in ReportLayout.GetReports(file))
			{
				if (!names.TryAdd(report.Name, file.Path))
				{
					_problems.Add(ProblemCategory.Report, file.Path, report.Name, $"The report name is also used by {names[report.Name]}.");
				}
				else if (report.Name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || report.Name.Contains('/', StringComparison.Ordinal))
				{
					_problems.Add(ProblemCategory.Report, file.Path, report.Name, "The report name is not a file name.");
				}
			}
		}
	}

	private void CheckIndex()
	{
		if (_workspace.Index?.Prose is not { } prose)
		{
			return;
		}

		string path = $"{Workspace.DataDirectory}/{RfcJson.IndexFileName}";
		foreach (ProseSection section in prose)
		{
			string where = section.Heading is null ? "prose" : $"prose \"{section.Heading}\"";
			CheckProseText(path, where, section.Body);
			if (section.Section is not null || section.BeforeConventions is true)
			{
				_problems.Add(ProblemCategory.Report, path, where, "The prose of the index has no section or conventions to go before.");
			}
		}
	}

	private void CheckAnchors()
	{
		foreach ((SourceFile file, Anchor anchor) in _workspace.Code.Anchors)
		{
			string where = $"line {anchor.Line}";
			if (anchor.Error is not AnchorError.None)
			{
				_problems.Add(ProblemCategory.Anchor, file.Path, where, anchor.Message ?? anchor.Error.ToString());
				continue;
			}

			if (!CheckedIds)
			{
				continue;
			}

			foreach (string id in anchor.Ids.Where(id => !_workspace.Ids.Contains(id)))
			{
				_problems.Add(ProblemCategory.Anchor, file.Path, where, $"No requirement {id}.");
			}
		}
	}

	/// <summary>Checks coverage tags and the protocols inferred from test attributes and arguments.</summary>
	/// <remarks>
	/// A coverage tag must apply to a protocol shared by the test and requirement, and a direct tag conflicts with an untestable assessment for that protocol.
	/// TestProtocol arguments take precedence over protocol tags; check reports redundant tags, missing values and expressions whose protocol cannot be inferred.
	/// A test that the source names as another is reported (<see cref="TestIndex.Duplicates"/>), as a note that names it would stand for both.
	/// A tagged test that may be skipped or not is reported, as its tags count for no coverage (<see cref="TestMethod.Skip"/>), and so is a skip attribute on a type that declares no tests, whose tests the tool does not follow.
	/// A test that [Skip] skips wherever it runs is not reported: the reports list it with its reason, and the coverage check finds what it alone would have covered.
	/// </remarks>
	private void CheckTags()
	{
		foreach (TestTag tag in _workspace.Code.Tests.Tags)
		{
			string where = $"line {tag.Line}";
			string attribute = tag.Indirect ? "[CoversIndirectly]" : "[Covers]";
			if (tag.Id is null)
			{
				_problems.Add(ProblemCategory.TestTag, tag.File, where, $"The argument of {attribute} is not a string literal.");
			}

			if (tag.Test is null)
			{
				_problems.Add(ProblemCategory.TestTag, tag.File, where, $"{attribute} is on {tag.Target}; it goes on a [Test] method.");
				continue;
			}

			if (tag.Id is not string id)
			{
				continue;
			}

			if (_workspace.Requirements.GetValueOrDefault(id) is not LocatedRequirement located)
			{
				if (CheckedIds)
				{
					_problems.Add(ProblemCategory.TestTag, tag.File, where, $"{tag.Test.Name} names {id}, which no requirement file has.");
				}

				continue;
			}

			List<Protocol> counted = [.. located.Protocols.Where(tag.Test.Protocols.Contains)];
			if (counted.Count is 0)
			{
				_problems.Add(ProblemCategory.TestTag, tag.File, where, $"{tag.Test.Name} runs {Protocols.Display(tag.Test.Protocols)}, and {id} concerns {Protocols.Display(located.Protocols)} only, so {attribute} counts for no protocol; tag the test with the protocols it runs ([RunsTls], [RunsDtls]), or remove {attribute}.");
				continue;
			}

			List<Protocol> untestable = [.. counted.Where(protocol => located.Requirement.AssessmentFor(protocol).Untestable is not null)];
			if (!tag.Indirect && untestable.Count > 0)
			{
				bool everywhere = located.Protocols.All(protocol => located.Requirement.AssessmentFor(protocol).Untestable is not null);
				string forProtocols = everywhere ? "" : $" for {Protocols.Display(untestable)}";
				_problems.Add(ProblemCategory.TestTag, tag.File, where, $"{tag.Test.Name} covers {id} directly, which is declared untestable{forProtocols}; if the test verifies it, remove untestable from {id}, and otherwise tag the test [CoversIndirectly(\"{id}\")].");
			}
		}

		foreach (ProtocolTag tag in _workspace.Code.Tests.ProtocolTags)
		{
			string attribute = $"[Runs{(tag.Protocol is Protocol.Tls ? "Tls" : "Dtls")}]";
			if (tag.Type is string type && !tag.TypeHasTests)
			{
				_problems.Add(ProblemCategory.TestTag, tag.File, $"line {tag.Line}", $"{attribute} is on type {type}, which declares no [Test] method; the tag of a class counts only for the tests that it declares, not for those of derived or nested classes.");
			}
			else if (tag.Type is null && tag.Test is null)
			{
				_problems.Add(ProblemCategory.TestTag, tag.File, $"line {tag.Line}", $"{attribute} is on {tag.Target}; it goes on a [Test] method or on the class that declares the tests.");
			}
			else if (tag.Test is { Source: ProtocolSource.Arguments } test)
			{
				_problems.Add(ProblemCategory.TestTag, tag.File, $"line {tag.Line}", $"{attribute} is on {test.Name}, whose TestProtocol arguments give the protocols it runs; remove the tag.");
			}
		}

		foreach (ProtocolArgument argument in _workspace.Code.Tests.ProtocolArguments.Where(argument => argument.Protocol is null))
		{
			string message = argument.Member is { } member
				? $"{TestIndex.ProtocolArgumentType}.{member} starts with neither Tls nor Dtls, so it gives no protocol for the test to count for."
				: $"The argument {argument.Expression} of {argument.Owner} names {TestIndex.ProtocolArgumentType} without being a value of it, so the protocol it gives cannot be read and counts for none; write each value as {TestIndex.ProtocolArgumentType}.Name, alone or in an array.";
			_problems.Add(ProblemCategory.TestTag, argument.File, $"line {argument.Line}", message);
		}

		foreach (TestMethod test in _workspace.Code.Tests.Tests.Values.Where(test => test.TakesProtocol && test.Source is not (ProtocolSource.Arguments or ProtocolSource.Tags)))
		{
			_problems.Add(ProblemCategory.TestTag, test.File, $"line {test.Line}", $"{test.Name} takes a {TestIndex.ProtocolArgumentType} that neither its [Arguments] nor the [Matrix] of its parameters give, so the protocols it runs are unknown; give the values there, or tag the test [RunsTls] or [RunsDtls].");
		}

		HashSet<string> tagged = [.. _workspace.Code.Tests.Tags.Select(tag => tag.Test?.Key).OfType<string>()];
		foreach (TestMethod test in _workspace.Code.Tests.Tests.Values.OrderBy(test => test.File, StringComparer.Ordinal).ThenBy(test => test.Line))
		{
			if (test.Skip is { Always: false } skip && tagged.Contains(test.Key))
			{
				_problems.Add(ProblemCategory.TestTag, test.File, $"line {test.Line}", $"{test.Name} may be skipped by {skip.By} ({skip.File} line {skip.Line}) or not, which the source does not tell, so its tags count for no coverage; skip it with [Skip] wherever it runs, or not at all, or tag a test that always runs.");
			}
		}

		foreach (StraySkip skip in _workspace.Code.Tests.StraySkips)
		{
			_problems.Add(ProblemCategory.TestTag, skip.File, $"line {skip.Line}", $"{skip.By} is on type {skip.Type}, which declares no [Test] method; the tool reads a skip on a test, on a class that declares tests or on the assembly, and does not follow it to the tests of derived or nested classes, which would count although it may skip them.");
		}

		foreach (DuplicateTest duplicate in _workspace.Code.Tests.Duplicates)
		{
			_problems.Add(ProblemCategory.TestTag, duplicate.Test.File, $"line {duplicate.Test.Line}", $"The source names this test {duplicate.Key}, as it names the test at {duplicate.First.File} line {duplicate.First.Line}, whose parameter types are written alike but are other types, as through the imports of their files; write those of one so that they differ, as with their namespaces, or give it another name.");
		}
	}

	/// <summary>
	/// Checks that each conforming or partial requirement that is not a rollup has, for each protocol it concerns, a direct test that runs that protocol, unless it is declared untestable for it (<see cref="ReportEntry.GetTestStanding"/>); one problem for each protocol.
	/// </summary>
	/// <remarks>
	/// The core is shared, but a test over one protocol says little about what the other does with its own input, so a test over DTLS does not stand for one over TLS.
	/// The problem names the tests over the other protocol, which are those to run over this one too.
	/// </remarks>
	private void CheckCoverage()
	{
		foreach (ReportEntry entry in ReportData.Build(_workspace).Entries)
		{
			foreach (ProtocolEntry protocol in entry.Protocols)
			{
				TestStanding standing = entry.GetTestStanding(protocol);
				if (standing is not (TestStanding.Untested or TestStanding.TestedOverOtherProtocolOnly))
				{
					continue;
				}

				string name = Names.Display(protocol.Protocol);
				string remedy = $"tag a test that runs {name} with [Covers(\"{entry.Id}\")], or say in untestable why no test can verify it over {name}.";
				string message = standing is TestStanding.Untested ? $"No test covers it directly; {remedy}" : $"Only tests over {Protocols.Display(GetOtherProtocols(entry, protocol.Protocol))} cover it directly ({DescribeTests(entry.Tests)}); {remedy}";
				_problems.Add(ProblemCategory.Coverage, entry.Located.File.Path, $"{entry.Id} {Names.Of(protocol.Protocol)}", message);
			}
		}
	}

	/// <summary>The protocols other than <paramref name="protocol"/> that the direct tests of a requirement run, in the order of <see cref="Protocols.All"/>.</summary>
	private static List<Protocol> GetOtherProtocols(ReportEntry entry, Protocol protocol)
	{
		return [.. Protocols.All.Where(other => other != protocol && entry.TestsOver(other).Any())];
	}

	private static string DescribeTests(IReadOnlyList<CoveringTest> tests)
	{
		const int shown = 3;
		string names = string.Join(", ", tests.Take(shown).Select(test => test.Name));
		return tests.Count > shown ? $"{names} and {tests.Count - shown} more" : names;
	}

	/// <summary>Checks the section references and IDs of docs/*.md and README.md, line by line.</summary>
	private void CheckDocuments()
	{
		List<string> paths = [];
		string docs = Path.Combine(_workspace.Root, "docs");
		if (Directory.Exists(docs))
		{
			paths.AddRange(Directory.EnumerateFiles(docs, "*.md").Order(StringComparer.Ordinal));
		}

		string readme = Path.Combine(_workspace.Root, "README.md");
		if (File.Exists(readme))
		{
			paths.Add(readme);
		}

		foreach (string path in paths)
		{
			string relative = Path.GetRelativePath(_workspace.Root, path).Replace('\\', '/');
			string[] lines = File.ReadAllText(path).Split('\n');
			for (int i = 0; i < lines.Length; ++i)
			{
				_text.CheckSections(relative, $"line {i + 1}", lines[i], null);
				_text.CheckIds(relative, $"line {i + 1}", lines[i]);
			}
		}
	}

	/// <summary>
	/// Checks the texts of a configuration of the BoGo shim as those of a requirement: the reasons of DisabledTests and ExpectedFailures, and the notes on the settings; and that the requirement IDs that ExpectedFailures names exist and concern the protocol whose tests it configures.
	/// </summary>
	/// <remarks>A configuration that does not exist is not checked, as a repository may run the BoGo tests of one protocol only.</remarks>
	private void CheckBogoConfig(string configPath, Protocol protocol)
	{
		string path = Path.Combine(_workspace.Root, configPath);
		if (!File.Exists(path))
		{
			return;
		}

		JsonObject config;
		try
		{
			if (JsonNode.Parse(File.ReadAllText(path)) is not JsonObject root)
			{
				_problems.Add(ProblemCategory.Json, configPath, null, "The file is not a JSON object.");
				return;
			}

			config = root;
		}
		catch (JsonException exception)
		{
			_problems.Add(ProblemCategory.Json, configPath, null, exception.Message);
			return;
		}

		foreach ((string name, string value) in GetStrings(config["DisabledTests"]))
		{
			_text.CheckAll(configPath, $"DisabledTests {name}", value, null);
		}

		foreach ((string name, string value) in GetStrings(config["Notes"]))
		{
			_text.CheckAll(configPath, $"Notes.{name}", value, null);
		}

		if (config["ExpectedFailures"] is not JsonObject categories)
		{
			return;
		}

		foreach ((string name, JsonNode? node) in categories)
		{
			if (node is not JsonObject category)
			{
				continue;
			}

			string where = $"ExpectedFailures.{name}";
			if (GetString(category["Reason"]) is string reason)
			{
				_text.CheckAll(configPath, where, reason, null);
			}

			if (!CheckedIds || category["Requirements"] is not JsonArray requirements)
			{
				continue;
			}

			foreach (string id in requirements.Select(GetString).OfType<string>())
			{
				if (_workspace.Requirements.GetValueOrDefault(id) is not LocatedRequirement located)
				{
					_problems.Add(ProblemCategory.IdReference, configPath, where, $"No requirement {id}.");
				}
				else if (!located.Protocols.Contains(protocol))
				{
					_problems.Add(ProblemCategory.IdReference, configPath, where, $"{id} does not concern {Names.Display(protocol)}, whose tests the file configures.");
				}
			}
		}
	}

	private static IEnumerable<(string Name, string Value)> GetStrings(JsonNode? node)
	{
		if (node is not JsonObject values)
		{
			yield break;
		}

		foreach ((string name, JsonNode? value) in values)
		{
			if (GetString(value) is string content)
			{
				yield return (name, content);
			}
		}
	}

	private static string? GetString(JsonNode? node)
	{
		return node is JsonValue value && value.TryGetValue(out string? content) ? content : null;
	}

	/// <summary>Checks the section references in the comments of src and tests, line by line, and that anchors stay in src.</summary>
	private void CheckComments()
	{
		foreach (SourceFile source in _workspace.Code.Sources)
		{
			foreach (SyntaxTrivia trivia in source.Tree.GetRoot().DescendantTrivia())
			{
				if (!IsComment(trivia))
				{
					continue;
				}

				int first = trivia.GetLocation().GetLineSpan().StartLinePosition.Line;
				if (AnchorFinder.IsAnchor(trivia) && !CodeModel.IsSource(source.Path))
				{
					_problems.Add(ProblemCategory.Anchor, source.Path, $"line {first + 1}", "Anchors go in src only; tests name requirements with [Covers].");
				}

				string[] lines = trivia.ToFullString().Split('\n');
				for (int i = 0; i < lines.Length; ++i)
				{
					_text.CheckSections(source.Path, $"line {first + i + 1}", lines[i], null);
				}
			}
		}
	}

	private static bool IsComment(SyntaxTrivia trivia)
	{
		return trivia.Kind() is SyntaxKind.SingleLineCommentTrivia or SyntaxKind.MultiLineCommentTrivia or SyntaxKind.SingleLineDocumentationCommentTrivia or SyntaxKind.MultiLineDocumentationCommentTrivia;
	}
}
