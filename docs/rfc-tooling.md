# RFC and Internet-Draft conformance tooling (RfcTrace)

For each RFC or pinned Internet-Draft, `rfc/rfcNNNN.json` or `rfc/draft-name-NN.json` records sentence by sentence how the library implements it: which BCP 14 sentences apply, their status, where the code is and which tests cover them. `eng/RfcTrace` checks these files against the source texts, the `//=` anchors in `src/` and the `[Covers]` tags on tests, and writes a report.

`dotnet run --project eng/RfcTrace -- report` writes the report to `artifacts/rfc-reports/` (start at `index.md`); the rfc job of CI uploads it as the artifact `rfc-report`. `check`, the default command, fails on any problem and says what to change.

```csharp
//= 9147-5.5-5
public void MarkUnsent()

[Test]
[Covers("9147-5.5-5")]
public async Task RetransmittedFlights_RepeatTheirHandshakeBytes()
```

The rest has an authoritative source of its own, which this page does not repeat:

| Topic | Where |
| --- | --- |
| Commands and options | `dotnet run --project eng/RfcTrace -- --help` |
| Fields of the requirement files | `eng/RfcTrace/requirements.schema.json` and `index.schema.json`, referenced by `$schema` in each file |
| The statuses and how they are decided | The prose of `rfc/index.json`, which opens the report's `index.md` |
| `[Covers]`, `[CoversIndirectly]` and the protocols a test runs | `CoversAttribute.cs` and `RunsProtocolAttribute.cs` in `tests/Tls.Tests` |
| Where anchors go, and the other rules | The messages of `check` and of the analyzer (`eng/RfcTrace.Analyzers/AnalyzerReleases.Unshipped.md`) |
| CI | The rfc job of `.github/workflows/ci.yml`, and `.github/workflows/upstream.yml` |

## Who maintains what

- `extract` drafts the ID, sections, quote and level of each requirement; edit them by hand only to split a sentence. Applicability, status, reason, severity, fix, untestable, protocols and notes are judged by hand.
- Anchors move with the code, and tags with the tests.
- `extract` pins a document and its SHA-256 in `rfc/upstream.lock.json`. After review, `upstream --update` records RFC status, relationships and errata, draft stages and IANA registry entries. It never changes a pin or hash.
- Expected BoGo failures are in `tests/Tls.BogoShim/bogo_config.json` (DTLS) and `bogo_config_tls.json` (TLS), and those against OpenSSL and GnuTLS in `eng/Interop/interop_config.json`; the `--help` of `eng/Bogo` and `eng/Interop` describes them.

Source texts are cached in `artifacts/rfc/`. `check` downloads what the cache lacks; without the network or a cache it cannot check quotes, and says so.

## Pinned Internet-Drafts

Use `extract draft-ietf-tls-mlkem-11` to download an exact revision from the IETF archive and lock its SHA-256. The `rfc` field is an RFC number or a versioned draft name. The same name starts each draft requirement ID, e.g. `draft-ietf-tls-mlkem-11-4.2-1`. Never use an unversioned URL as the source of quotes.

The weekly `upstream` check uses the [Datatracker API](https://datatracker.ietf.org/api/) to find a newer revision, each direct **Replaced by** draft and publication as an RFC. A successor can have a different name or there can be several. The check links to a text comparison for each and leaves the entire lock untouched, even with `--update`. A replacement is not an RFC obsoletion, and a successor's RFC is not a publication of the original draft.

Review the differences, run `extract` on each document you choose to adopt, transfer only still-applicable assessments, and update anchors and test tags. Remove the old file and draft pin, then run `upstream --update`, `check` and `report`. Publication can change the text even if there was no intervening draft.

## Judgments that `check` leaves to you

- TLS and DTLS are judged separately, but anchors are not tied to a protocol, so an anchor in DTLS-only code makes a requirement conforming for TLS too. When TLS code implements it without an anchor, write `status: conforming` in the `tls` object and name the TLS members in its `note` until an anchor marks that code.
- `untestable` is for a requirement that cannot be triggered in practice (2^48 KeyUpdates to exhaust epochs, 9147-8-7), cannot be observed from outside (constant time, 7748-5-4), or cannot be broken by construction (9147-4-9). A test that is hard to write is not a reason. Write it as one sentence that says only why no test can verify the requirement.
- Requirement files are in English. Long texts (`note`, `reason`, `body`) may be arrays of strings, one sentence (or one Markdown line in prose) per element, so diffs stay readable.

## After changing code

- New code gets an anchor, and its tests `[Covers]`.
- A test of a requirement that concerns both protocols runs both through a `TestProtocol` argument: `ProtocolPeers` takes the place of `DtlsEngine` and `SessionPump`, and `ProtocolTransports` that of two `DtlsTransport`s. This is also how the gaps under "Tested over DTLS only" close.
- A test that runs TLS alone without a `TestProtocol` argument, such as one of `TlsStream`, needs `[RunsTls]`: an untagged test counts as DTLS.
- When behavior changes, run `impact` (or `impact --staged`) and review the `status`, `reason`, `untestable` or `note` of each requirement under "To review".
- Before committing, run `check`, and `diff` to see how the report changes. In a pull request, CI posts `diff` and `impact` to the job summary.
  Both commands compare requirements and code without reading the lock or cached texts. If either version has an unreadable requirement file, the comparison fails rather than reporting spurious additions or removals.

## Adding an RFC

1. Run `extract rfcNNNN`. To cover only some sections, create the file with a narrower `scope` first.
2. Run `upstream --update` to record its Current Status, Updates, Updated by, Obsoleted by and errata.
3. Judge each requirement: shorten quotes; add conventions by hand; set `applies` and `protocols`; add anchors, or a `status` and `reason`, or a `basis`; tag tests; put sentences that need no requirement in `scope.exclude` with a reason.
4. Write in `prose` only what the report header does not show: how the RFC applies, the effect of its errata and updates, and what it updates itself.
5. Run `format`, `check` and `report`.

For an RFC that is only referenced in `sections`, add `"NNNN": { "sha256": "…" }` to `rfcs` in the lock file (`check` reports the real hash), then run `upstream --update`.

## When upstream changes

When the weekly upstream workflow fails, or `upstream` reports differences:

- **Draft stage**: check the WG, IESG and RFC Editor states independently, even if the revision is unchanged. For drafts in the [publication queue](https://queue.rfc-editor.org/), the check also tracks assigned and pending activities, holds and their reasons, not people or votes. A preassigned RFC number is not publication.
- **Current Status**: review whether the RFC's new category affects its use. The [RFC index](https://www.rfc-editor.org/rfc-index.xml) distinguishes this from its category at publication and from obsoletion.
- **New Updated by or Obsoleted by**: read the new RFC. Mark affected requirements `superseded` with `supersededBy`, or update their notes, and decide whether it needs its own requirement file.
- **New or changed erratum**: adjust the listed requirements and the errata notes in the prose.
- **Registry change**, such as Recommended becoming D: decide whether the library should keep the algorithm.

The comparison uses snapshots, not an event history. An unset stage in a complete list appears as `(none)`. For a newly extracted draft, the first `upstream --update` after review records the stages alongside its SHA-256, even when no stage is set.

A failed download, an incomplete response or a missing required field fails the check (exit 2) without changing the lock. Resolve the error and rerun. For reported changes (exit 1), review them before running `upstream --update` and commit the lock with the related changes. Rerun `upstream` to confirm the new baseline (exit 0).
