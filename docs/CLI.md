# Command reference

Every command below takes `--help`, which prints its full option list. Each report compiles on
one of two paths: the stateless path reads the artifacts and compiles the report directly
([ADR 0007](decisions/0007-stateless-vdt-compiler-and-report-mappings.md)), and the persisted
path records the same inputs as history in an event store first, then rebuilds the report from
it with `--db` ([ADR 0008](decisions/0008-persisted-history-and-event-sourced-rebuild.md)).

This page names `--db`'s argument `STORE` and an instant `T`, such as `2026-10-01T00:00:00Z`;
`--help` prints the same two as `PATH` and `RFC3339`.

## At a glance

| Surface | What it does |
|---|---|
| CKLB, CKL, XCCDF, ARF, SARIF, HDF, CycloneDX, and Prowler OCSF files | Become immutable observations with the artifact digest, parser identity, and timestamps |
| `complyroll report vdt\|avi\|historical` | Compiles the Vulnerability Detail, Accepted Vulnerability Information, or Historical VER Activity report, with a Markdown twin rendered from the same records |
| `complyroll validate REPORT --schema KIND` | Validates a report offline against the pinned official schema, with a JSON Pointer for each failure |
| `--kev FILE` | Matches each record's CVE identifiers to a CISA KEV catalog the operator supplies and carries its due date as the `VDR-TFR-KEV` clock, without fetching anything |
| `--inventory FILE` | Shows when detection last reached each resource the operator declares |
| `--changes FILE`, `complyroll changes pending` | Shows whether detection reached each resource a declared change touched, and writes the resources still waiting as a document for the pipeline that owns the scanner |
| `--reporting FILE` | Measures the `VER-TFR-MHR` monthly report and `VER-TFR-MRH` historical data cadence from the deliveries the operator declares, publishes every reporting cycle that lapsed, and warns about one still open |
| `--record-failed-imports` | Records an artifact that cannot be parsed or holds no usable content, or a failed scanner invocation, as a vulnerability case of its own (`VDR-CSO-FAV`), and exits 3 |
| `--record-coverage-gaps`, `complyroll cases coverage` | Record coverage windows that closed with no verification as vulnerability cases (`VDR-CSO-FAV`), on a report run or into a store, and exit 3 |
| `--record-change-gaps`, `complyroll cases changes` | Record change windows that closed with no verification as vulnerability cases (`VDR-CSO-FAV`), one per change, on a report run or into a store, and exit 3 |
| `complyroll cases response-gaps` | Records a remediation a later scan contradicts and a planned reduction that passed unrecorded, which every report also warns about, a case whose detection time was not attested in time, and with `--reporting FILE` each reporting cycle that fell due with no delivery declared, as system observations (`VDR-CSO-FAV`) in a store; each reaches the next report from the store that compiles (one refuses while a record lacks a detection time) and becomes a case at the next `cases correlate`. Exits 3 when it records one, 0 when it records none, a rerun included |
| `complyroll ingest`, `cases`, and `report --db` | Record the same work as append-only history and rebuild each report from it, byte-identical to the stateless report |
| `complyroll changes record` | Records each declared change in a store as history, for `report --db`, `changes pending --db`, and `cases changes` to read back |
| `complyroll store verify --db STORE` | Audits an event store's bytes and its domain, and exits non-zero on any fault |
| `stigroll FILE...` | The predecessor STIG roll-up, rebuilt on the hardened adapters and locked to its original output |
| `complyroll.adapters`, `.policy`, `.schemas`, `.store` | Ingest an artifact, calculate a deadline with its rule provenance, validate a report, or open the event store from Python |

### What a result does not mean

- A coverage gap or a change gap records that no verification reached a resource in time, not that
  the resource is vulnerable.
- A SARIF log with no results ingests as a PASS observation of the scope it names. That is evidence
  that the tool ran, not that the scope is clean.
- A CycloneDX SBOM with no vulnerability records, or an empty list, ingests as a NOT_REVIEWED
  observation of its subject. An inventory is not a detection, and a standalone VEX document is
  refused.
- A Prowler PASS says one check found one cloud resource as the check wants it, at the run's
  start. It is not proof the resource is free of weaknesses, and a resource missing from a
  Prowler file was not shown to be clean.
- A current reporting clock measures the delivery the operator declares, not the report's content
  or who received it. A provider that passes no reporting log is not measured.
- A response gap is a record about the response process: a remediation a later scan contradicts,
  or a step that passed its time unrecorded. ComplyRoll never changes a case's disposition
  because of one.
- A scanner pass may support a Key Security Indicator (KSI). It does not prove the complete KSI.

## Commands

| Command | What it does |
|---|---|
| `complyroll report vdt ARTIFACT... --class C --package-uri URI --from T --to T [--evaluations FILE] [--kev FILE] [--inventory FILE] [--changes FILE] [--reporting FILE] [--detected-at T] [--record-failed-imports] [--record-coverage-gaps] [--record-change-gaps] [--as-of T] [--calendar-tz NAME] [-o FILE] [--markdown FILE]` | Compiles CKLB, CKL, XCCDF, ARF, SARIF, HDF, CycloneDX JSON, and Prowler OCSF files into an official-format Vulnerability Detail Report (`VER-RPT-VDT`): open findings grouped into vulnerabilities with stable tracking ids, class-aware deadlines with rule ids and force, overdue flags with explanations, and a Markdown twin rendered from the same records. With `--kev`, a CISA Known Exploited Vulnerabilities catalog the operator supplies, each record also carries the KEV clock `VDR-TFR-KEV` sets from that catalog's due dates. With `--inventory`, an information resource inventory the operator supplies, every report also carries the coverage evidence described under Coverage against an inventory below. With `--changes`, which needs `--inventory`, a change file the operator supplies, every report also carries the detection status of each declared change described under Declared changes below. With `--record-failed-imports`, an artifact that cannot be parsed or holds no usable content no longer stops the run: it, and any log that reports a failed scanner invocation, becomes a system observation and a vulnerability of its own (`VDR-CSO-FAV`, ADR 0014), and the command writes the report and exits 3. A file that cannot be read, an unsupported or rejected format, a duplicate observation identity, a partial reading, or an unclassified error code still stops the run (ADR 0014 Decision 2). With `--record-coverage-gaps`, which needs `--inventory`, each coverage window that closed with no verification becomes a system observation and a vulnerability too (`VDR-CSO-FAV`, ADR 0015), and the command writes the report and exits 3; Coverage against an inventory below has the details. With `--record-change-gaps`, which needs `--changes`, each change window that closed with no verification becomes a system observation too, and the windows of one change one vulnerability (`VDR-CSO-FAV`, ADR 0018), and the command writes the report and exits 3; Change gaps as cases below has the details. A SARIF run that reports no results under a successful invocation is not a failure: it imports as one PASS observation of the scope it names, with or without the flag, and is never proof that the scope is free of vulnerabilities (ADR 0015). CycloneDX documents below says what each kind of SBOM yields and which ones stop the run, and Prowler OCSF files below says what a Prowler file yields and which ones stop it. Validated against the bundled official schema before anything is written |
| `complyroll report avi ARTIFACT... --class C --package-uri URI --from T --to T [--evaluations FILE] [--kev FILE] [--inventory FILE] [--changes FILE] [--reporting FILE] [--detected-at T] [--record-failed-imports] [--record-coverage-gaps] [--record-change-gaps] [--as-of T] [--calendar-tz NAME] [-o FILE] [--markdown FILE]` | Compiles the same artifacts into an official-format Accepted Vulnerability Information report (`VER-RPT-AVI`): every accepted vulnerability with recorded activity in the report period, each with the acceptance rationale the official item requires, and a count of the records that are not accepted, which the detail report reports or excludes by the same period. The detail report's "Accepted, reported under VER-RPT-AVI" row counts exactly the records this report carries for the period. An accepted record whose evaluation carries no rationale stops the compile |
| `complyroll report historical ARTIFACT... --class C --package-uri URI [--evaluations FILE] [--kev FILE] [--inventory FILE] [--changes FILE] [--reporting FILE] [--detected-at T] [--record-failed-imports] [--record-coverage-gaps] [--record-change-gaps] [--as-of T] [--calendar-tz NAME] [-o FILE] [--markdown FILE]` | Compiles a Historical VER Activity snapshot (`VER-TFR-MRH`) as of `--as-of`, with no report period: every non-accepted vulnerability, disposed ones included, under `activeVulnerabilities` and every accepted one under `acceptedVulnerabilities`, each in its current state |
| `complyroll changes pending ARTIFACT... --changes FILE --inventory FILE --class C --as-of T [--calendar-tz NAME] [--kev FILE] [--record-failed-imports] [-o FILE]` | Writes a `complyroll.detection-request` JSON document: the resources a declared change still waits on, for the pipeline that owns the scanner. It exits 0 whether or not anything is waiting, and `summary.pending` is the count (ADR 0018); Declared changes below has the details |
| `complyroll changes pending --db STORE --inventory FILE --class C --as-of T [--calendar-tz NAME] [--kev FILE] [-o FILE]` | Writes the same request from the changes and the evidence a store holds. It refuses artifacts, `--changes`, and `--record-failed-imports`, and writes an empty request when the store recorded no change (ADR 0018) |
| `complyroll changes record --db STORE --changes FILE [--as-of T] [--actor NAME]` | Appends each change the store lacks as a `change.recorded` event on a stream of its own, in one transaction, marking the store schema 5. A change already recorded is left alone; the same id with a different value is refused as `change_conflict` and nothing is written (ADR 0018). Exits 0 or 1 |
| `complyroll ingest ARTIFACT... --db STORE [--as-of T] [--record-failed-imports] [--actor NAME]` | Records each artifact and its observations as typed events (`artifact.ingested`, `observation.recorded`) in an append-only SQLite store, validated against published contracts before they are written. Re-running over the same bytes appends nothing. With `--record-failed-imports`, each detection process failure is recorded on its own stream as a `failure.recorded` event and a system observation, and the run exits 3, while the readings ADR 0014 Decision 2 keeps fatal still stop it with exit 1 and nothing written, among them a standalone CycloneDX VEX document, a malformed CycloneDX inventory, a malformed empty BOM, a Prowler file refused as a format, and a Prowler file withheld for a bad record beside good ones, so one such file stops the whole glob; a failure another failure stream already holds is recorded as a hold on it, as a `failure.held` event; a failure whose bytes the store already holds an outranking reading of is refused with `failure_read_elsewhere`, and the run exits 1 with nothing appended (ADR 0014 Decision 13); a second identity under a tracking id the store or the run already holds is refused with `tracking_id_held`, with or without the flag, and the run exits 1 with nothing appended and, at a path with nothing behind it, no store published; an id the store already holds under two identities is closed, so a run bringing either side is refused the same way, a rerun included; a live pair, two current groups, is named by verify and refused by every report, and `cases correlate` says `store_conflict` when both groups meet in one correlate, and exits 0 and links the later side onto the first's case when the first was already correlated; every report and `cases correlate` name no collision in a latent pair, with at most one side current, and verify warns `tracking_id_latent_pair` and exits 0 on one when the store has no fault (ADR 0008 amendment 2026-11-04); and because that check reads the whole log, a log the read path refuses stops the run as `store_integrity` with nothing appended (ADR 0008 amendment 2026-11-03, second); a store that records a failure is marked schema 2, or 3 once it records a hold, which an earlier build's `ingest`, `cases`, and `report --db` refuse to open; a store that recorded a Prowler content failure under `check_id_missing` or `invalid_finding` fails `store verify` on a build from before the Prowler adapter, as a store holding the CycloneDX codes does on a build from before them, with no version marker (ADR 0021) |
| `complyroll cases correlate\|attest-detection\|evaluate\|coverage\|changes\|response-gaps\|list\|history --db STORE` | Opens one case per vulnerability, records attested detection times and operator evaluations as events, lists cases, and prints one case's full history. A changed evaluation appends a second `case.evaluated` event; the earlier one stays readable. `cases correlate` folds each existing case stream it may extend before it appends anything, and refuses a store where one does not fold with the error `report vdt --db` prints, appending nothing. `cases coverage` records each coverage window the store's evidence closed with no verification as a system observation on a stream of its own, marks the store schema 4, and exits 3 when it recorded one (ADR 0015). `cases changes` does the same for each change window the store's recorded changes and evidence closed with no verification, marks the store schema 6, and exits 3 when it recorded one (ADR 0018). `cases response-gaps` records each remediation a later open observation contradicts, each case whose detection time was not attested within its `VER-TFR-EVU` window, each planned reduction not recorded by its planned time, and with `--reporting FILE` each reporting cycle that fell due with no delivery declared, marks the store schema 7, 8 once it records a lapsed planned response, or 9 once it records a lapsed reporting cycle, and exits 3 when it recorded one (ADR 0019, ADR 0020). `cases list` and `cases history` read only `case/` streams, so they print a case whose observations `store verify` faults; `store verify` is the check of the observations behind a case |
| `complyroll report vdt --db STORE --class C --package-uri URI --from T --to T [--kev FILE] [--inventory FILE] [--reporting FILE] [--as-of T] [--calendar-tz NAME] [-o FILE] [--markdown FILE]` | Rebuilds the Vulnerability Detail Report from the event log through the same record compiler as the stateless path. The output is byte-identical to the stateless report for the same inputs, and that equality is a test; a store holding detection process failures matches the stateless run with `--record-failed-imports` when each failure was ingested at the report's `--as-of` or carries a scanner clock, no stream of its digest is superseded, no two input names share a digest, and no `ingest` reported `failure_held_by_another_stream` (ADR 0014). A store that recorded coverage gaps matches the stateless run with `--record-coverage-gaps` when `cases coverage` ran with the report's inventory, `--as-of`, class, and calendar zone and no evidence inside a recorded window arrived after it (ADR 0015). A store that recorded changes matches the stateless run with that change file but for the change block's `input` and its Markdown intro line (ADR 0008 amendment 2026-11-12). A store that recorded change gaps matches the stateless run with `--record-change-gaps` under the same carve-out when `cases changes` ran with the report's inventory, `--as-of`, and class and no evidence inside a recorded window arrived after it (ADR 0008 amendment 2026-11-14). A store that recorded a lapsed reporting cycle, given `--reporting`, adds `recorded` and `trackingId` to each reporting window and may add response gap notes, so its reporting block differs from the stateless run's (ADR 0020, section of 2026-11-28) |
| `complyroll report avi --db STORE --class C --package-uri URI --from T --to T [--kev FILE] [--inventory FILE] [--reporting FILE] [--as-of T] [--calendar-tz NAME] [-o FILE] [--markdown FILE]` | Rebuilds the Accepted Vulnerability Information report from the same event log through the same record set. The output is byte-identical to the stateless report for the same inputs, and that equality is a test, including one that records the evaluations at two different instants and proves the recording instant never reaches the report. Detection process failures, coverage gaps, and change gaps carry the same conditions as `report vdt --db` (ADR 0014, ADR 0015, ADR 0018), recorded changes the same carve-out (ADR 0008 amendment 2026-11-12), and a store that recorded a lapsed reporting cycle the same reporting carve-out (ADR 0020) |
| `complyroll report historical --db STORE --class C --package-uri URI [--kev FILE] [--inventory FILE] [--reporting FILE] [--as-of T] [--calendar-tz NAME] [-o FILE] [--markdown FILE]` | Rebuilds the Historical VER Activity snapshot from the same event log; it takes no `--from` or `--to`. The output is byte-identical to the stateless snapshot for the same inputs, and that equality is a test. Detection process failures, coverage gaps, and change gaps carry the same conditions as `report vdt --db` (ADR 0014, ADR 0015, ADR 0018), recorded changes the same carve-out (ADR 0008 amendment 2026-11-12), and a store that recorded a lapsed reporting cycle the same reporting carve-out (ADR 0020) |
| `complyroll store verify --db STORE` | Walks the whole log checking every event column for valid UTF-8 (`event_text_invalid`), and every schema object the store never created (`schema_text_invalid`), event names against the append grammar, positive integer version columns, payload digests, stored JSON and timestamps against the append rules and the exact text `append` writes, sequence and stream-version contiguity, the sequence counter, each projection checkpoint for a non-negative integer count and a readable time (`projection_checkpoint_invalid`), the schema definitions, every schema object, triggers included, for a definition SQLite can load, the header's schema marker and application id, and the migration records against the marker, then audits the domain (every payload against its published contract, every event against its stream kind and the artifact identity its stream names, every case stream id for its tracking id and every case stream for exactly one `case.created`, as its first event (`case_stream_mismatch`), every artifact stream for completeness in both directions and for repeated observation identifiers, every failure and coverage stream for its one head and one observation, every change stream for its one `change.recorded` and the change id its stream digests, every change gap stream for its one head and one observation, for the gap record its head restates, and for the recorded change its head names, every response gap stream for its one head and one observation and for the record its head restates, every case that records a disposition with no evaluation, the current evaluation of each case a report would print against its detection time, every pair of current groups a report would publish under one tracking id (`tracking_id_collision`), every clock a store holds that a report, `cases coverage`, `cases changes` or `cases correlate` cannot compute with: a source clock with no UTC instant, on an observation of any stream, and a detection time or evaluation `completedAt` whose deadline overflows, which only a report computes (`clock_out_of_range`), every metadata envelope), and exits non-zero on any fault, including on files the normal open refuses. On a store with no fault, each tracking id the log holds under two identities prints WARNING `tracking_id_latent_pair` on standard error and verify still exits 0 (ADR 0008 amendment 2026-11-04). A metadata envelope outside the rules, an event on a non-case stream it does not belong on (with the contract or count faults only that event causes) and a failure, coverage, change, change gap or response gap schema marker left low are reported here: no report and no case writer refuses them, `ingest --record-failed-imports` refuses only to resume a failure stream that holds such an event and `cases coverage` only a coverage stream, and none changes a report's bytes (ADR 0008). A misplaced event is the exception on change, coverage, and change gap streams: an event on a change stream that does not belong there, or a `change.recorded` on any other stream, is refused as `history_invalid` by `report --db --inventory` and by `changes pending --db`, the two readers of change streams (ADR 0018 Decision 10), and an event on a coverage, change gap or response gap stream that does not belong there is refused as `history_invalid` by every command that reads the store's observations back (ADR 0015 Decision 34, ADR 0018 Decision 13, ADR 0019 Decision 10) |
| `complyroll validate REPORT --schema vulnerability-detail\|accepted-vulnerability\|historical-activity` | Validates a report against the pinned official schema, offline. On success, standard output gets `valid:` with the report schema's id, version and digest; on a schema-invalid report, standard error gets one line per issue with its JSON Pointer, then `schema:` with the same three values. Either way a `definitions:` line follows on the same stream, with the id, version and digest of the Common Definitions document the report schema's references resolve into (proved by test for the pinned bundle, ADR 0017 amendment 2026-12-03), and the `FedRAMP/schemas` bundle commit. A report that cannot be read, is too large or is malformed gets one `error:` line and neither provenance line. The `definitions:` line is the one that tells two pins apart, because the report schemas have stayed at `0.1.1` while Common Definitions moved, and a verdict can change with it (a rating of 0 is refused on `0.3.0` and valid since `0.4.1`) |
| `stigroll <files> [--cci-list U_CCI_List.xml] [--format markdown\|csv\|json] [-o FILE]` | The predecessor STIG roll-up, rebuilt on the hardened adapters; its roll-up is locked to its original output byte-for-byte, and its warning and error lines escape control characters |

The rows show `--class C`; every report command also takes `--class B`. `complyroll version`
and `complyroll plan` take no options: one prints the version, the other the implementation
phases.

## Exit status

`ingest`, every `cases` subcommand, `changes record` and `store verify` require `--db`, so `report`
and `changes pending` are the two commands with a stateless and a persisted path. Code 2 is an
argparse usage error on every command, including a `report` whose artifacts are split around
options, because the artifacts are one run of positional arguments.

| Command | Path | 0 | 1 | 3 |
|---|---|---|---|---|
| `version`, `plan` | none | always | an uncaught exception only | never |
| `ingest` | store | stored, or nothing new; also an execution-class failure without `--record-failed-imports`, which stays WARNING `execution_unsuccessful` (ADR 0014 Decision 3) | a refusal; a fatal-class failure without the flag; with the flag, a failure ADR 0014 Decision 2 keeps fatal, and the one rerun that meets a superseded holder (ADR 0014 Decisions 11 and 13); a mapped domain exception | with the flag, a failure recorded or found already recorded, reruns included |
| `cases correlate`, `attest-detection`, `evaluate`, `list`, `history` | store | success; `attest-detection` and `evaluate` may print `warning:` lines | a refusal, a missing store, a mapped domain exception | never |
| `cases coverage` | store | this run recorded no gap, including a rerun that finds every gap already recorded | a missing or second inventory, a missing store, a parse failure | this run recorded at least one gap |
| `cases changes` | store | this run recorded no change gap, including a rerun that finds every gap already recorded and a store that holds no change | a missing or second inventory, a missing store, a parse failure, `change_rule_unavailable`, `history_invalid` | this run recorded at least one change gap |
| `cases response-gaps` | store | this run recorded no response gap, including a rerun that finds every one already recorded and a store with nothing to record | a missing store, a parse failure, an unknown calendar zone, `history_invalid` | this run recorded at least one response gap |
| `report vdt\|avi\|historical` | stateless | published with no flagged record; `--inventory`, `--changes` or `--reporting` alone; an execution-class failure without the flag (WARNING) | a pre-flight refusal; a `ReportCompileError`, which carries every ERROR; a publish failure; `error_diagnostic_unpublished` | published, and `--record-failed-imports` with a failure, `--record-coverage-gaps` with a gap, or `--record-change-gaps` with a change gap, once when several apply; a record outside the report period still counts (ADR 0015 Decision 31) |
| `changes pending` | stateless | the request was written, whether or not anything is waiting; also an execution-class failure without the flag, which stays WARNING `execution_unsuccessful`, and a failure noted by `--record-failed-imports` | a refusal; a missing or second input; a failed reading without the flag; a `ReportCompileError`; a publish failure | never |
| `changes record` | store | every change is recorded or already recorded, including a rerun with nothing new | a refusal, a missing or second change file, a missing store, `change_conflict`, a damaged change stream | never |
| `changes pending --db` | store | the request was written, including the empty request of a store that recorded no change | a refusal, a missing store, `history_invalid`, a `ReportCompileError` | never |
| `report ... --db` | store | published, even when the store holds failures and gaps | the same refusals, and any record flag beside `--db` | never |
| `store verify` | store | `ok: N event(s) verified`, failures and gaps included; may print `warning:` lines | an integrity or domain fault, a missing store | never |
| `validate` | file | `valid: ID VERSION SHA256`, then `definitions: ID VERSION SHA256 COMMIT` (ADR 0017 amendment 2026-12-03) | unreadable, too large, malformed, or schema-invalid; schema issue lines carry no `error:` prefix; `x-complyroll` is never read | never |
| `stigroll` | files | any input yielded findings, even when others failed to parse | no findings, a bad CCI list, an `-o` failure as a traceback | never |

Outside the table: exit 1 with a traceback for an uncaught `ValueError` or `TypeError`, 120 when
stdout is closed at interpreter flush, 130 on SIGINT, and a `BrokenPipeError` raised inside an
action, which reads as `store_unavailable`.

Every clock flag (`--as-of`, `--from`, `--to`, `--detected-at`) takes at most 64 characters, a
whole-minute UTC offset and an instant in the years 1970 through 9000 UTC; anything else is
`invalid_input`. The spec's `T24:00` reads as the next midnight on every interpreter.

<details>
<summary>How text output escapes control characters</summary>

Text output escapes control characters: every line the `complyroll` and `stigroll` commands print
that can carry input (diagnostics, status and summary lines, and argparse's usage error message),
on stdout or stderr, spells a newline, carriage return, U+2028, U+2029, DEL and every other C0 or
C1 control as an escape (`\n`, `\r`, `\u2028`, `\x1b`), so an argument, a file name or stored
text cannot forge a line. Help text and the usage block carry no input. A tab is kept, since
`cases history` separates its fields with tabs. JSON output is unchanged. A stream that cannot
encode a character writes it as a backslash escape, and a report written to such a stdout spells
it as a JSON `\u` escape, so the same document is written and the run does not end on it.
Documents are not lines and are not covered: a Markdown report file carries stored text as
written, and `stigroll`'s Markdown and CSV roll-ups carry checklist text as their Markdown cell
escapes and CSV formula neutralization leave it.

</details>

An event past one of the store's caps (1 MiB of JSON, 64 levels of nesting, or 100,000 values in
its payload or its metadata) is a refusal, `event_too_large` with exit 1, and the run appends
nothing. An evaluations file whose rationale runs past 1 MiB reaches it through `cases evaluate`,
which used to end in a `ValueError` traceback.

Four rules hold across the table:

- No written report, and no exit 0 or 3, carries an ERROR diagnostic. Every ERROR the compiler
  builds raises `ReportCompileError`, a recorded failure carries its ERRORs demoted to WARNING,
  replay refuses a stored ERROR, and a compiled report that carries one is refused with
  `error_diagnostic_unpublished` and never written; no current input reaches that refusal. So a
  job that fails on exit 1 fails on ERROR diagnostics. Exit 1 is not ERROR alone: it also covers
  refusals, publish failures and schema-invalid output.
- Exit 3 comes from five places only: a stateless `report` with a record flag, `ingest
  --record-failed-imports`, `cases coverage`, `cases changes`, and `cases response-gaps`.
- Overdue state, KEV clocks, WARNING and INFO diagnostics, and `--inventory` alone never change an
  exit code. A report with overdue records exits 0. `--reporting` and a lapsed reporting cycle
  never change a report's exit code either (ADR 0020); `cases response-gaps --reporting` exits 3
  when it records a lapse, as it does for every response gap.
- `report --db` answers 0 or 1 only. No exit code depends on scanner severity or CVSS.

A failed scanner invocation that is not flagged exits 0 with WARNING `execution_unsuccessful`, so
a CI job must pass `--record-failed-imports` for the failure to reach exit 3 (ADR 0017 Decision
5). [`examples/ci/`](../examples/ci/README.md) holds a reference GitHub Actions workflow and a gate
script that read these exit codes. A green job is not a FedRAMP determination.

## CycloneDX documents

A file named `*.cdx.json`, or a bare `.json` file whose `bomFormat` is `CycloneDX`, is read as a
CycloneDX 1.4 to 1.7 JSON document ([ADR 0016](decisions/0016-cyclonedx-sbom-adapter.md)). What
it yields depends on its `vulnerabilities` member:

| Document | What it yields |
|---|---|
| No `vulnerabilities` member (K1, an inventory such as Syft writes) | One NOT_REVIEWED observation of its subject and WARNING `vulnerabilities_absent`. It is not a detection and verifies no coverage clock |
| `"vulnerabilities": []` (K2) | One NOT_REVIEWED observation of its subject and WARNING `match_unverified`, whatever tool is named, because Trivy writes the same empty list with vulnerability scanning turned off. A clean Grype or Trivy run therefore never verifies a coverage clock |
| Vulnerability records and components besides the subject (K3) | One OPEN observation per vulnerability and `package` resource, plus one observation of the subject: PASS when at least one `affects` ref resolves to a component the document lists other than the subject, on a record whose `analysis` has the state `exploitable` or `in_triage`, or none of a `state`, a `justification`, and a `detail`, in an `affects` entry that does not mark the installed version `unaffected`, else NOT_REVIEWED with `match_unverified`. Only that observation of the subject is coverage evidence, and only as PASS: the vulnerability observations never examine or verify an image. A document that names no tool is ERROR `invalid_bom`, which `--record-failed-imports` records as a detection process failure |
| Vulnerability records and no component but the subject (K4, a standalone VEX document) | Refused: ComplyRoll does not join artifacts, so record its statements as evaluations |

A standalone VEX document, a K1 or K2 document that is structurally malformed or whose tool name,
tool, or scope id cannot be an identity (over 512 characters, or a control character), and a
`vulnerabilities` member that is not an array are refused as formats, with exit 1 and nothing
written, with or without `--record-failed-imports`, because none of them is a failed detection. One
such file in an `ingest` or `report` glob stops the whole run. An embedded `analysis` state such as
`not_affected` never changes a finding's disposition: it draws a warning naming the claim, and the
outcome is recorded with `--evaluations` or `cases evaluate`. A judged record, a `justification` or
a `detail` with no `state` included, never makes the observation of the subject PASS, and neither
does an `affects` entry that marks the installed version `unaffected`. Detection time is the
document's `metadata.timestamp`; `--detected-at` applies only to a document without one.

A case is one CVE from one tool, across every image and package it affects. Ingest one export
format per tool per target: a Grype SARIF log and a Grype CycloneDX document of the same image
carry different source types, so every CVE in them would count twice.

<details>
<summary>Reproducing the CycloneDX golden report on both paths, with the counts printed</summary>

The fixtures reproduce `tests/golden/vdt-cyclonedx.json` and its Markdown twin byte for byte on
both paths:

```bash
complyroll report vdt tests/fixtures/grype-image.cdx.json tests/fixtures/trivy-image.cdx.json \
  --class C --package-uri https://example.test/cpo --calendar-tz UTC \
  --as-of 2026-10-03T12:00:00Z --from 2026-10-01T00:00:00Z --to 2026-10-31T23:59:59Z \
  -o vdt-cyclonedx.json --markdown vdt-cyclonedx.md

complyroll ingest tests/fixtures/grype-image.cdx.json tests/fixtures/trivy-image.cdx.json \
  --db history.db --as-of 2026-10-02T12:00:00Z --actor golden
complyroll cases correlate --db history.db --actor golden
complyroll report vdt --db history.db --class C --package-uri https://example.test/cpo \
  --calendar-tz UTC --as-of 2026-10-03T12:00:00Z \
  --from 2026-10-01T00:00:00Z --to 2026-10-31T23:59:59Z -o vdt.json --markdown vdt.md
```

`ingest` prints `recorded 5 observation(s)` and `recorded 4 observation(s)`, each count including
the observation of the subject, and both report commands warn `package_identity_weak` because
one Grype component carries no purl. `cases correlate` creates six cases.

</details>

## Prowler OCSF files

A file named `*.ocsf.json`, in any letter case, is read as a Prowler Detection Finding file
([ADR 0021](decisions/0021-prowler-ocsf-adapter.md)): the JSON array Prowler 4.5.0 or later
writes for an AWS, Azure, or GCP run. The name alone decides. A bare `.json` file is never read as
one, and no other OCSF producer is read.

The records of one check on one resource become one observation, on a `cloud` resource whose id
is `acct:<provider>:<account>/<uid>`, for example `acct:aws:111122223333/arn:aws:s3:::logs`,
with the check id as its record id. The account has `%` written as `%25` and then `/` as `%2F`.
A blank, absent, or non-text uid falls back to
`acct-name:<provider>:<account>/<region>/<type>/<name>`, with the region from
`resources[0].region` there so that same-named resources in two regions stay apart; a resource
whose region is reported inconsistently across records or runs gets two ids.
`FAIL` is OPEN, `PASS` is PASS, `MANUAL` is NOT_REVIEWED, and any other `status_code` is
UNKNOWN; the code is read with its surrounding whitespace stripped, so ` FAIL ` is OPEN and
`fail` is UNKNOWN. Surrounding whitespace, here and for the account, uid, name, region, type, and
check id, is what Python's `str.strip()` removes: U+001C to U+001F, U+0085, U+00A0, U+2028, and
U+2029 at either end go with spaces, tabs, and line breaks. A muted finding keeps its own result, so
a muted FAIL stays open, and a folded observation's `suppressed` is `true` when any folded record
was muted. A case is one check on one provider, across every account. Detection time is the integer
`time`, read as seconds below 10^11 and as milliseconds from there up. `time_dt` never sets the
clock, because on the command line Prowler by default writes it in the host's local time with no
offset; with `--unix-timestamp` it carries one, and `time` already holds that instant. Metadata
keeps `time` re-encoded as JSON and `time_dt` as cleaned text, so either can differ from the file's
spelling. A present `time` that is a string, an integer, a finite float, or a boolean is written
again as JSON with every character outside printable ASCII escaped, so it always reads back as that
value (`1.765368e9` is kept as `1765368000.0`, and `true` as `true`), unless that JSON passes 512
characters, when it is not kept and `truncated` names it. A null, array, or object `time` is not
kept, nor is a number too large for a float, such as `1e309`. An integer of more digits than
Python's limit (4,300 by default), anywhere in the file, fails the parse (`artifact_parse_failed`).
`time_dt`, when it is text that is not empty once cleaned, is kept as that cleaned text, cut like
any text. The records of one check on one resource keep the worst result and the earliest time among
the records with that result; when none of them is timed the observation has no clock, even if a
record with another result is timed. `severity_id` is evidence and never PAIN. The product version
is recorded as `prowler_version` and takes no part in any check. A Prowler file carries no CVE, so
`--kev` matches nothing in it. An inventory entry matches a Prowler resource only by type `cloud`
and the observation's resource id, in either form, or through an alias that names them; a FAIL or
PASS with a usable `time` by the as-of verifies an entry marked machine-based, and one with no clock
verifies nothing and is listed as untimed evidence. There are two exceptions: evidence dated after a
resource's decommissioning is listed separately and sets no clock, and evidence for a resource with
no inventory entry, dated by the as-of or untimed, is only counted in the unregistered list.

In the affected-resources line, the coverage and change tables, and the evidence lists, the
Markdown twin escapes every character of a `cloud` id that could open a link, emphasis, a code
span, an entity, or HTML (the `:*` log group prints `:\*`). A recorded gap case's Description and
the diagnostic messages name the id in prose, without that escape, so a link in an id stays live
there; escaping prose is a queued item. A renderer with GFM's extended autolinks may still show a
`www.` or `https://` run or an email address inside an id as a link; the escape does not stop those.
The rule follows the type, whatever the source, so an operator inventory or change entry that
already used type `cloud` sees its ids escaped more than before in those places; its JSON is
unchanged, and no earlier golden moves.

| File | Result |
|---|---|
| First record is a Prowler Compliance Finding, from Prowler's `compliance/` folder | Refused as a format, with a message to pass the findings file |
| Root is not an array (a newline-delimited file of one record is one object, so it lands here), or the first record is not a Detection Finding from product `Prowler` (a sole non-object, such as `[false]`, among them) | Refused as a format |
| First record's `cloud.provider` is not exactly `aws`, `azure`, or `gcp` | Refused as a format, naming the provider, as an IaC, image, or LLM record is; a record with no provider, or a null or empty one, gets a fixed message that names none, and a Kubernetes record, which carries no `cloud.provider`, is one of these |
| First record has no integer `time`, the writer shape of Prowler before 4.5.0 (the version field takes no part in this check) | Refused as a format |
| A record that breaks the file's shape, beside records that pass | ERROR `invalid_finding`, `check_id_missing`, or `identity_input_invalid`, and every observation is withheld |
| Truncated or unterminated array, or two or more newline-delimited records | ERROR `artifact_parse_failed` |
| Empty array, or no record that passes, as when a file's only record has an over-cap id | ERROR `no_observations`, beside the codes of any broken records |
| More than 500,000 JSON values or 128 levels of nesting, whatever the file holds | ERROR `artifact_parse_failed`, before any record is read, so even a compliance file is not named |
| More than 50,000 records, counted right after the format rows above and before any record is checked | ERROR `artifact_parse_failed`; a valid first record and 49,999 bare numbers is instead a withheld reading of 49,999 broken records |
| More than 32 MiB, whatever the file holds | ERROR `artifact_read_failed`, refused unread |

The record rows (a record that breaks the file's shape, and an empty array or no record that
passes) apply only to a file that passed the format rows: the first record is checked as a record
only after the format gate, so a sole non-object is a format refusal, never `invalid_finding` or
`no_observations`. A format refusal and a withheld reading exit 1 with nothing written, with or
without `--record-failed-imports`, so one such file in an `ingest` or `report` glob stops the
whole run.
With the flag, the parse and content rows are recorded as detection process failures
(`VDR-CSO-FAV`, ADR 0014) and the command exits 3. A file over 32 MiB has no digest and is never
recorded. The byte and node bounds run before the format rows for every file, so a compliance
file is refused by name, and any other unread file as a format, only within them; past 500,000
values it is a recordable parse failure. The node bound is the working ceiling, and the figure to
plan by is about 2,750 findings: the records of one real Azure lab run average 181 values each. That
mean comes from one run, so another account's may differ. The fixtures' records are smaller, and
about 5,500 of that shape fit (5,555 records of 90 values read, 5,556 do not, at 20.0 MB). Prowler's
`unmapped.compliance` mappings count although they are never read. The 50,000-record bound is a
backstop. Reading larger files is left for a later pull request (ADR 0021 Decision 9).

The codes a Prowler file can raise beyond the table:

| Code | Level | When |
|---|---|---|
| `invalid_status_code` | WARNING | `status_code`, stripped and cleaned, is not `FAIL`, `PASS`, or `MANUAL`; the finding is UNKNOWN |
| `results_suppressed` | WARNING | the finding is muted in Prowler (`status_id` 3); its disposition is unchanged |
| `resource_identity_fallback` | WARNING | the resource uid is blank, absent, or not text; the id is `acct-name:<provider>:<account>/<region>/<type>/<name>`, the region (`resources[0].region`) and the type escaped as the account is and each empty when blank, absent, null, or not text |
| `folded_records_differ` | WARNING | records of one check on one resource name different regions, resource names, or resource types, compared after surrounding whitespace is stripped and before any other cleaning or cut |
| `results_collapsed` | INFO | a record folded into an observation with its identity; the fold keeps the worst result, the strongest severity and the earliest time among the records with that result (none timed, no clock), and counts the records in `occurrence_count` |
| `source_timestamp_invalid` | WARNING | a record's `time` is present but is not an integer in the years 1970 to 9000, a null included; the first record's must at least be an integer. An integer over Python's digit limit (4,300 by default) is never decoded, so it fails the parse as `artifact_parse_failed`, recordable, instead |
| `source_timestamp_missing` | WARNING | an observation has no clock, and the message says one or more observations have no usable time on a record with the kept result, never that the file declares no timestamp; a reportable case left with no source detection clock needs `--detected-at` or `cases attest-detection`, while an untimed PASS opens no case and a case with a timed OPEN member has that member's clock |
| `evidence_sanitized`, `evidence_truncated` | WARNING | a text was cleaned or cut at the shared caps; a `status_detail` that cleans to nothing is discarded for the check description and raises no warning |

`invalid_finding` covers a record that is not an object, breaks the first record's class,
product, or provider, has other than exactly one resource object, has no account, or has neither
resource uid nor name. `check_id_missing` covers a missing, blank, or non-text
`metadata.event_code`. `identity_input_invalid` covers a check id or resource id over 512
characters or holding a control, format, or line-separator code point, checked after surrounding
whitespace is stripped. A lone surrogate never gets that far: the shared reader refuses it at
parse, as `artifact_parse_failed`. Beside a record that passes, `identity_input_invalid` withholds
the reading; as a file's only record it comes with `no_observations`, a content failure that
`--record-failed-imports` records.

<details>
<summary>Reproducing the Prowler golden reports on both paths, with the counts printed</summary>

The fixtures reproduce `tests/golden/vdt-ocsf.json`, `historical-ocsf.json`,
`vdt-ocsf-coverage.json`, and their Markdown twins byte for byte on both paths:

```bash
complyroll report vdt tests/fixtures/prowler-aws.ocsf.json \
  tests/fixtures/prowler-azure.ocsf.json tests/fixtures/prowler-gcp.ocsf.json \
  --class C --package-uri https://example.test/cpo --calendar-tz UTC \
  --as-of 2025-12-11T12:00:00Z --from 2025-12-01T00:00:00Z --to 2025-12-31T23:59:59Z \
  -o vdt-ocsf.json --markdown vdt-ocsf.md

complyroll report historical tests/fixtures/prowler-aws.ocsf.json \
  tests/fixtures/prowler-azure.ocsf.json tests/fixtures/prowler-gcp.ocsf.json \
  --class C --package-uri https://example.test/cpo --calendar-tz UTC \
  --as-of 2025-12-11T12:00:00Z -o historical-ocsf.json --markdown historical-ocsf.md

complyroll report vdt tests/fixtures/prowler-aws.ocsf.json \
  tests/fixtures/prowler-azure.ocsf.json tests/fixtures/prowler-gcp.ocsf.json \
  --class C --package-uri https://example.test/cpo --calendar-tz UTC \
  --as-of 2025-12-11T12:00:00Z --from 2025-12-01T00:00:00Z --to 2025-12-31T23:59:59Z \
  --inventory tests/fixtures/inventory-ocsf.json \
  -o vdt-ocsf-coverage.json --markdown vdt-ocsf-coverage.md

complyroll ingest tests/fixtures/prowler-aws.ocsf.json \
  tests/fixtures/prowler-azure.ocsf.json tests/fixtures/prowler-gcp.ocsf.json \
  --db history.db --as-of 2025-12-11T06:00:00Z --actor golden
complyroll cases correlate --db history.db --actor golden
complyroll report vdt --db history.db --class C --package-uri https://example.test/cpo \
  --calendar-tz UTC --as-of 2025-12-11T12:00:00Z \
  --from 2025-12-01T00:00:00Z --to 2025-12-31T23:59:59Z -o vdt.json --markdown vdt.md
```

`report historical --db` and `report vdt --db --inventory tests/fixtures/inventory-ocsf.json`
with the same options reproduce the other two. `ingest` prints `recorded 5 observation(s)`,
`recorded 4 observation(s)`, and `recorded 3 observation(s)`, and `cases correlate` creates seven
cases from the eight OPEN observations. `ingest` and every `report` command above, stateless or
`--db`, warn `results_suppressed` for the muted AWS finding and `resource_identity_fallback` for
the GCP database with a blank uid, and print INFO `results_collapsed` for the GCP firewall's
second record. `cases correlate` prints none of them.

</details>

## Coverage against an inventory

`report vdt`, `report avi`, and `report historical` take `--inventory FILE` on both paths: a
`complyroll.inventory` JSON document listing the resources the provider expects its detection
processes to cover. It is read locally and never stored, so it sits beside `--db` rather than
conflicting with it, as `--kev` does, and the persisted report stays byte-identical to the
stateless one. Each report gains the `x-complyroll.coverage` block and a Markdown `## Coverage`
section, which say for each resource and coverage rule when detection last examined and last
verified it and whether a window closed with nothing verified. A run without the flag produces
exactly the bytes it produced before
([ADR 0015](decisions/0015-coverage-and-freshness.md)). The format and the block are described in
[`DATA_MODEL.md`](DATA_MODEL.md), and what each status means in
[`FEDRAMP_2026_MAPPING.md`](FEDRAMP_2026_MAPPING.md).

<details>
<summary>What stops a run with an inventory, its exit codes, and the drift warning</summary>

`--inventory` alone never changes the exit code of a run that compiles: a stale or missing
resource is evidence in the report, not a failure. These stop the run, each with one ERROR line
on standard error, exit 1, and nothing written:

- A second `--inventory` is `invalid_option`.
- A file the reader refuses is `invalid_input`, with a message that starts "inventory" and names
  the position, such as an unknown key, a field outside its rule, more than 20,000 resources, or
  a file over 8 MiB.
- A pinned rules dataset that lacks any of the five coverage rules is `coverage_rule_unavailable`,
  which names every missing rule. A run without `--inventory` never reads them.
- Naming the inventory as `-o` or `--markdown` is `invalid_option`, refused as an input overwrite.

The command contract is 0 for success, 1 for failure, 3 when the output holds a system-generated
`VDR-CSO-FAV` record, and 2 only for an argparse usage error. Each flag answers for its own kind:
a run exits 3 when `--record-failed-imports` recorded a failure, `--record-coverage-gaps`
recorded a coverage gap, or `--record-change-gaps` recorded a change gap, and once with several.
The output is written first, and a publish that fails still exits 1. Every command's codes are
under [Exit status](#exit-status).

An entry whose `driftLikely` is `"unknown"` carries `VDR-TFR-PDD`, the shorter drift window, and
raises WARNING `drift_likelihood_unknown` once per entry. The warning goes to standard error and
into the report's diagnostics, located at the inventory name and the entry's pair.

</details>

### Coverage gaps as cases

With `--record-coverage-gaps` as well, each window in the block, a coverage clock's due date that
passed with no verification, becomes a `VDR-CSO-FAV` system observation of its own and a
vulnerability case (ADR 0015). Its source type is `complyroll.coverage` and its record id
`coverage-gap`. It is detected at the window close, with `detectedAtSource` `system`, so
`--detected-at` never applies to it, and it gets PAIN only from an evaluation. Windows of one rule
share a case when their entries name the same `job`, the windows of one sample group share a case,
and every other window is a case of its own. The command writes its outputs and exits 3. A gap
detected after `--to` is left out of the official VDT with INFO `excluded_by_period` and still
counts for exit 3. A gap records that ComplyRoll found no verification inside the window. It is not
a finding that the resource has a vulnerability.

<details>
<summary>The two errors that refuse the coverage gap flag</summary>

The flag is refused, with exit 1 and nothing written, without `--inventory` and beside `--db`.
The `--db` conflict is checked first:

```text
error: invalid_option: report vdt --record-coverage-gaps needs --inventory: a coverage gap is a window of an inventory entry's clock
error: invalid_option: report vdt takes either --db or --record-coverage-gaps, never both
```

</details>

<details>
<summary>The keys, columns and sentence a gap-aware coverage run adds</summary>

A run that can record a gap is gap-aware. Its block adds two keys to every window: `recorded`,
true when a gap record carries the window, and `trackingId`, that record's tracking id or null.
The Markdown Windows table gains Recorded and Tracking ID columns and opens with this sentence:

```text
A recorded window is a VDR-CSO-FAV system record of this run and names its tracking ID here even when this report does not select the record, such as one detected after the report period.
```

A stateless run is gap-aware with the flag. A run from a store is gap-aware when the store holds
a coverage stream, which `cases coverage` records, and the run has `--inventory`. Every other run
writes the windows exactly as before. When no attestation was needed, the Markdown Detection time
attestation section ends its sentence with "or, for a coverage gap, from the instant its coverage
window closed. No attestation was needed."

</details>

<details>
<summary>How an evaluation closes a coverage gap and the errors it can meet</summary>

An evaluation closes a gap as it closes any record, matched on all three keys. The context key is
`<rule>:job:<job>` when the entry names a job, else `<rule>:resource:<type>:<id>`, which a sample
group spells `<rule>:resource:logical:sample-group/<name>`. No report document carries it, so build
it from the window's rule and context and the entry's `job`, or read it from the last column of
`cases list`, which a listing adds once the store holds a gap case:

```json
{"sourceRecordId": "coverage-gap", "sourceType": "complyroll.coverage", "contextKey": "VDR-TFR-MVX:resource:host:lab-rhel-01"}
```

An entry without `contextKey` is refused as `evaluation_ambiguous`, whose message gives each
matching case's context key (the first ten, in tracking id order), or as
`evaluation_context_key_required` when it matches a single gap. An entry without `sourceType` that
matches a single gap is refused as `evaluation_context_key_required` too, and the message ends by
naming each key to add. An evaluation completed before the window closed is refused as
`evaluation_before_detection`, with the remedy "a coverage gap is detected when its window closed,
so evaluate it at or after that instant, or correct completedAt".

</details>

### Coverage gaps in a store

On the persisted path `cases coverage` records the gaps, and `report --db --inventory` reports
them. A report from a store that recorded gaps can disagree with what its own run derives, and
says so with one of three INFO notes, in the report's diagnostics and on standard error (ADR
0008, amendment 2026-10-16). A recorded gap keeps its case in the report under every note:

| Code | When | Located at | What to do |
|---|---|---|---|
| `coverage_gap_unrecorded` | The run derives a window the store holds no gap for, so no case carries it | `<inventory name> <type>:<id>` | Run `cases coverage` with the report's inventory, `--as-of`, `--class`, and `--calendar-tz`, then `cases correlate` |
| `coverage_gap_contradicted` | The store holds a gap the run derives no window for, and a verification lies inside the gap's window, as a late upload leaves; the note names the earliest one | `coverage-gap` | Dispose the case as a false positive when the note advises it. While the note names other gaps of the case that still stand, answer each of those on its own merits first |
| `coverage_gap_unmatched` | The store holds a gap the run derives no window for, and no verification lies inside it, so the report's inputs may differ from the run that recorded the gap | `coverage-gap` | Check the report's inventory, `--as-of`, `--class`, and `--calendar-tz` against the `cases coverage` run; no disposition answers this note |

## Declared changes

`report vdt`, `report avi`, and `report historical` take `--changes FILE` on the stateless path: a
`complyroll.changes` JSON document naming what changed, when, and which resources it touched. It
needs `--inventory`, because a change is read against the inventory or not at all, and it is read
locally and never stored. Each report gains the `x-complyroll.changes` block and a Markdown
`## Changes` section, which give each change and resource a status from the evidence at or after
the change. A run without the flag produces exactly the bytes it produced before
([ADR 0018](decisions/0018-change-triggered-detection.md)). The format, the block, and each status
are described in [`DATA_MODEL.md`](DATA_MODEL.md).

`changes pending` writes the resources still waiting as a request document for the pipeline that
owns the scanner, read from the same artifacts as `report`, to standard output or `-o`/`--output`:

```bash
complyroll changes pending tests/fixtures/codeql-repo.sarif tests/fixtures/clean-run.sarif \
  --changes tests/fixtures/changes-timed.json --inventory tests/fixtures/inventory-timed.json \
  --class C --as-of 2026-09-03T12:00:00Z -o request.json
```

<details>
<summary>When changes pending exits and the errors that stop a change run</summary>

`--changes` alone never changes the exit code of a report that compiles, and `changes pending`
exits 0 whether or not anything is waiting, so read `summary.pending`. With
`--record-failed-imports` a mintable failure is noted on standard error and the run continues, and
`changes pending` still exits 0, because a request holds no system record. It takes no
`--evaluations`, `--detected-at`, or `--package-uri`. These stop a run, each with one ERROR line on
standard error, exit 1, and nothing written:

- A second `--changes` or `--inventory` is `invalid_option`, as is a second `--kev` on `changes
  pending`. `--changes` without `--inventory` is `invalid_option`, refused before anything is read,
  and so is `changes pending` without `--changes`.
- A change file the reader refuses is `invalid_input`, with a message that starts "changes" and
  names the position.
- `--changes` beside `--db` is `invalid_option` ("report vdt takes either --db or --changes, never
  both"), as are artifacts, `--changes`, or `--record-failed-imports` beside `changes pending --db`.
- A pinned rules dataset without `VDR-CSO-DAC` is `change_rule_unavailable`.
- Naming the change file as `-o` or `--markdown` is `invalid_option`, refused as an input overwrite,
  and a symbolic-link output is `output_is_symlink`.

</details>

<details>
<summary>How changes record keeps changes in a store and how reports read them back</summary>

`changes record --db STORE --changes FILE` appends each change the store lacks as its own stream,
in one transaction, so a refusal writes nothing. `--as-of` defaults to the current second and is
stored as `recordedAt`, which reaches no output. A change already recorded is left alone, so a file
that grows re-records cleanly, and the same id with a different value is `change_conflict`, naming
the first differing field. The first change it records marks the store schema 5, which 0.4.0a0
refuses to open; a store that never records a change stays at its version. A damaged change stream
is `history_invalid`.

`report vdt|avi|historical --db STORE --inventory FILE` then carries the block from what the store
recorded, when it holds at least one change stream and the run has an inventory, and
`changes pending --db STORE --inventory FILE --class C --as-of T` writes the request from the same
rows. Without `--inventory` there is no block. Compiled from a store, the block's `input` and its
Markdown intro line name the store and each file digest instead of the file; every other byte
equals the stateless run over the same file (ADR 0008 amendment 2026-11-12). A pinned rules dataset
without `VDR-CSO-DAC` refuses a store holding changes too, in a message that says the store holds
recorded changes. A store holding none reads no rule, so `changes pending --db` still writes its
empty request, with `force` null, and exits 0.

</details>

### Writing a change file from git

<details>
<summary>A worked example that writes a change file from git log</summary>

`--changes` reads ComplyRoll's own `complyroll.changes` document, described in
[`DATA_MODEL.md`](DATA_MODEL.md); there is no git adapter. This worked example, which needs `jq`,
writes that document from `git log --format` for a repository whose commits name their resources
in `Resource:` trailers, such as `Resource: image:registry.example.test/api:2.1`, and mark a
change that is not significant with `Significant: false`:

```bash
format='%H%x09%cI%x09%(trailers:key=Resource,valueonly,separator=%x1F)%x09'
format+='%(trailers:key=Significant,valueonly,separator=%x1F)%x09%s'
git log --no-merges --since=2026-09-01 --format="$format" |
jq -Rn '{
  schema: "complyroll.changes", schemaVersion: 1, name: "git-changes",
  changes: [inputs | split("\t") | select(.[2] != "") | {
    changeId: ("git-" + .[0][:12]),
    kind: "modified",
    occurredAt: .[1],
    source: {tool: "git", reference: ("commit " + .[0])},
    resources: [.[2] | split("\u001f") | unique[]
      | capture("^(?<resourceType>[^:]+):(?<resourceId>.+)$")],
    significant: (.[3] != "false"),
    rationale: (.[4:] | join("\t"))[:512]
  }]
}' > changes.json
```

It is an example to adapt, not a parser. It calls every commit a modification, sets no `detectBy`
window, and takes the subject line as the rationale, so a commit it should not count is yours to
filter. ComplyRoll refuses a file that breaks the contract; the only text it cleans is `rationale`.

</details>

### Change gaps as cases

With `--record-change-gaps` as well, each obligation row whose window closed, a `lapsed` row or a
`detected` row with `late: true`, becomes a `VDR-CSO-FAV` system observation of its own (ADR
0018). Its source type is `complyroll.change`, its record id `change-detection-gap`, and its
context key `VDR-CSO-DAC:change:<changeId>`, so every closed window of one change is one case that
lists every resource. It is detected at the window close, the change's `detectBy`, with
`detectedAtSource` `system`, so `--detected-at` never applies to it, and it gets PAIN only from an
evaluation. A later verification never closes it; only a disposition does. The command writes its
outputs and exits 3. A gap detected after `--to` is left out of the official VDT with INFO
`excluded_by_period` and still counts for exit 3. A gap records that ComplyRoll found no
verification between the change and the window close. It is not a finding that the resource has a
vulnerability.

<details>
<summary>The two errors that refuse the change gap flag</summary>

The flag is refused, with exit 1 and nothing written, without `--changes` and beside `--db`. The
`--db` conflict is checked first, and beside `--changes` as well it names both:

```text
error: invalid_option: report vdt --record-change-gaps needs --changes: a change gap is the closed window of a declared change
error: invalid_option: report vdt takes either --db or --record-change-gaps, never both
```

</details>

<details>
<summary>The keys, columns and sentences a change-gap-aware run adds</summary>

A run that can record a change gap is change-gap-aware. Its block adds two keys to every
obligation row: `recorded`, true when a gap record carries the window and null when no window
closed, and `trackingId`, that record's tracking id or null. The request document never carries
them. The Markdown Obligations table gains Recorded and Tracking ID columns and opens with this
sentence:

```text
A recorded row is a VDR-CSO-FAV system record of this run and names its tracking ID here even when this report does not select the record, such as one detected after the report period. A row whose window did not close records nothing and reads n/a.
```

A stateless run is aware with the flag. A run from a store is aware when the store holds a change
gap stream, which `cases changes` records, and the run has `--inventory`; there a closed window no
stored gap carries reads `recorded` false. Every other run writes the block exactly as before.
When no attestation was needed, the Markdown Detection time attestation sentence names "for a
change detection gap, from the instant its change window closed".

</details>

<details>
<summary>How an evaluation closes a change gap and the errors it can meet</summary>

An evaluation closes a change gap as it closes any record, matched on all three keys. Build the
context key from the change id, or read it from the last column of `cases list`:

```json
{"sourceRecordId": "change-detection-gap", "sourceType": "complyroll.change", "contextKey": "VDR-CSO-DAC:change:CHG-2001"}
```

An entry without `contextKey` that matches several gaps is refused as `evaluation_ambiguous`, whose
message gives each matching case's context key. An entry short of a key that matches a single gap
is refused as `evaluation_context_key_required` by a report, and as `evaluation_unmatched` by
`cases evaluate`, and the message ends "a change detection gap is matched by sourceRecordId,
sourceType and contextKey together, so add" and the keys it leaves out. An evaluation completed
before the window closed is refused as `evaluation_before_detection`, with the remedy "a change
detection gap is detected when its window closed, so evaluate it at or after that instant, or
correct completedAt". `cases attest-detection --case` on a change gap case warns
`attestation_not_applicable`, and `--all-missing` never selects one.

</details>

### Change gaps in a store

On the persisted path `cases changes` records the gaps, and `report --db --inventory` reports
them. A report from a store that recorded change gaps can disagree with what its own run derives,
and says so with one of three INFO notes, in the report's diagnostics and on standard error (ADR
0008, amendment 2026-11-14). Each note names the change id and is located at
`<changes name> <changeId> <type>:<id>`. A recorded gap keeps its case in the report under every
note:

| Code | When | What to do |
|---|---|---|
| `change_gap_unrecorded` | The run derives a closed window the store holds no gap for, so no case carries it | Run `cases changes` with the report's inventory, `--as-of`, and `--class`, then `cases correlate` |
| `change_gap_contradicted` | The store holds a gap the run derives no window for, and a verification lies inside the gap's window | Dispose the case as a false positive only when the note advises it, which it does when no other gap of the case still stands |
| `change_gap_unmatched` | The store holds a gap the run derives no window for, and no verification lies inside it, so the report's inputs may differ from the run that recorded the gap | Check the report's inventory, `--as-of`, and `--class` against the `cases changes` run; no disposition answers this note |

A store whose gaps were recorded with the report's inventory, `--as-of`, and class gives the
stateless run's bytes with `--record-change-gaps`, but for the block's `input` and its Markdown
intro line. One limit is open: a stored gap whose window closed after an earlier `--as-of` is not
filtered out of a report at that instant, so it reads `change_gap_unmatched` and its record stays,
as a stored coverage gap does today.

## Remediations that did not hold and lapsed attestations

A remediated record that a later scan finds again keeps the operator's disposition: ComplyRoll
never sets one. Every report, on both paths, adds one WARNING `recurrence_after_remediation` per
such record, naming the remediation instant and the earliest detection after it, and counting
any open member that declares no source timestamp, whose time cannot be ordered against the
remediation (ADR 0019). A detection at the remediation instant raises no warning. An untimed
member raises none when the record's detection time is an attestation at or before the
remediation, so a new untimed scan of such a record is not flagged. The instant is the
`completedAt` of the record's evaluation; from a store, of the evaluation in force when the
current remediated disposition was first recorded, so a re-evaluation that keeps the disposition
does not move it. Only a disposition that resolves to `remediated` counts, `closed` with
`closedDisposition` `remediated` among them. Re-evaluate the record: the warning goes when its
disposition changes to one that does not resolve to `remediated`.

<details>
<summary>When a lapsed planned reduction warns and what clears the warning</summary>

Every report also warns `planned_reduction_lapsed` once per record whose own planned reduction
passed unrecorded (ADR 0019, section of 2026-11-27): the record is ARTIFACT-origin (a system
record never warns), its evaluation states a `projectedNextReduction` whose `estimatedAt` is
strictly before the report's `--as-of`, its current rating is above the `targetRating`, no
completed reduction to the target or below is recorded from the evaluation's `completedAt`
through `estimatedAt`, and its disposition does not resolve to `remediated`, `fully_mitigated` or
`false_positive`. The warning names the planned time, the target, the current rating and the
evaluation, and the report publishes the projection unchanged. From a store, a reduction an
earlier evaluation stated and a later one dropped still counts, since history keeps it.
Re-evaluate the record: the warning goes when the evaluation lowers the rating to the target,
records the reduction inside the window, resolves the record to `remediated`, `fully_mitigated`
or `false_positive`, or states a new plan that is not itself overdue and unmet; a new plan is
read on its own terms. Closing the record as `partially_mitigated` or `accepted` keeps the
warning.

</details>

In a store, `cases response-gaps` records those failures, and one more, as `VDR-CSO-FAV` system
records: a remediation that did not hold, one record per resource that came back; a case whose
detection time was not attested within the `VER-TFR-EVU` window from the earliest ingest of its
linked evidence; and a lapsed planned response, one record per case and plan. With
`--reporting FILE` it also records each lapsed reporting cycle (Reporting clocks below). No
report flag records any of them. A report from a store that holds a response gap
reads it against its own run with one of four INFO notes, each located at
`<record id> <case tracking id>`:

| Code | When | What to do |
|---|---|---|
| `response_gap_unrecorded` | The run derives a response gap the store holds no record for, so no case carries it | Run `cases response-gaps` with the report's `--as-of`, `--class`, and calendar zone, then `cases correlate` |
| `response_gap_contradicted` | The store holds a response gap the run cannot rebuild from its own record, and the store holds evidence against it | Dispose the case as a false positive only when the note advises it, which it does when no other gap of the case still stands |
| `response_gap_unmatched` | The store holds a response gap the run cannot rebuild, with nothing against it, so the evidence or the report's class or calendar zone may differ from the run that recorded it | Check the report's `--class` and calendar zone against the `cases response-gaps` run; no disposition answers this note |
| `response_gap_earlier_detection` | The store holds a remediation recurrence the run finds detected earlier than its record says, from a scan ingested after it was recorded | Nothing to record: the first record stands, and the note names the earlier instant |

<details>
<summary>How a report reads a recorded response gap, and how an evaluation closes one</summary>

A recorded gap the run rebuilds from its own record writes no note, so attesting a case after its
lapse was recorded, or re-evaluating a case after its recurrence was recorded, leaves the report
quiet. A recorded lapsed planned response is read for a contradiction first: it is
`response_gap_contradicted` when the case's current evaluation still states the recorded plan and
records a reduction to the target or below inside its window. Otherwise it stands with no note,
whether or not the run still derives it, so a plan revised, met late or closed leaves the report
quiet, and neither `response_gap_unmatched` nor `response_gap_earlier_detection` arises for it.
An evaluation closes a response gap as it closes any record, matched on all three keys; read
the context key from the last column of `cases list`:

```json
{"sourceRecordId": "remediation-recurrence", "sourceType": "complyroll.recurrence",
 "contextKey": "case-748ec5056f5557ed:remediated:2026-09-05T15:00:00Z:1"}
{"sourceRecordId": "attestation-lapse", "sourceType": "complyroll.attestation",
 "contextKey": "case-a28eeaac0789b5e2"}
{"sourceRecordId": "planned-response-lapse", "sourceType": "complyroll.response-plan",
 "contextKey": "case-748ec5056f5557ed:planned:2026-09-11T16:00:00Z:2"}
```

A lapsed planned response's context key ends on the planned time and the target rating, so the
same plan restated by a later evaluation is the same case, and a new plan that also lapses is a
second case.

A recurrence's context key ends on the remediated episode, the 1-based position of that
remediated run in the case, so a second remediation that fails is a second case even at the same
instant.

An entry short of a key is refused, and the message ends "a remediation recurrence is matched by
sourceRecordId, sourceType and contextKey together, so add" or the same with "a lapsed
attestation" or "a lapsed planned response". An evaluation completed before the record's
detection time is refused as `evaluation_before_detection`, with the remedy "a remediation
recurrence is detected when its recurring observation was detected", "a lapsed attestation is
detected when its evaluation window closed" or "a lapsed planned response is detected when its
planned time passed", each ending "so evaluate it at or after that instant, or correct
completedAt".

</details>

## Reporting clocks

`report vdt`, `report avi`, and `report historical` take `--reporting FILE` on both paths: a
`complyroll.reporting` JSON document in which the operator states, for `VER-TFR-MHR` and
`VER-TFR-MRH`, when each obligation began and each delivery since. It is read locally and never
stored, so it sits beside `--db` as `--inventory` does. The same log gives the same reporting
block when the run's other inputs are the same too: the `--as-of`, the class, the calendar zone
and the pinned policy among them, on either path. The whole report is byte-identical across the
two paths wherever its other inputs already project identically on both; a store that recorded
changes keeps the carve-out the change block's input has (ADR 0018). Each report gains the
`x-complyroll.reporting` block and a Markdown `## Reporting` section: both clocks, every
reporting cycle that lapsed, and the deliveries after `--as-of`. A run without the flag produces
exactly the bytes it produced before ([ADR 0020](decisions/0020-reporting-recurrence-clocks.md)).
The log and the block are described in [`DATA_MODEL.md`](DATA_MODEL.md).

<details>
<summary>Example reporting warnings, what raises them, and the errors that stop a run</summary>

```text
warning: reporting_cycle_lapsed: the MUST VER-TFR-MHR reporting cycle that runs from the delivery at 2026-06-25T16:00:00Z fell due at 2026-07-25T16:00:00Z, and the log states no delivery of it by the run's as-of 2026-08-21T12:00:00Z [test-reporting-lapsed VER-TFR-MHR]
info: reporting_rule_undeclared: the reporting log does not list VER-TFR-MRH, so its SHOULD reporting clock is not measured; list the rule with the instant its obligation began to measure it [test-reporting-lapsed VER-TFR-MRH]
```

One WARNING `reporting_cycle_lapsed` names each rule whose open cycle is past due, and one INFO
`reporting_rule_undeclared` each rule the log leaves out, both located at the log's name and the
rule id. A cycle that lapsed and was then delivered is in the block and raises neither. Neither
changes the exit code. These stop the run, each with one ERROR line on standard error, exit 1,
and nothing written:

- A second `--reporting` is `invalid_option`.
- A file the reader refuses is `invalid_input`, with a message that starts "reporting log" and
  names the position, such as an unknown key, a rule id other than the two, a repeated rule, a
  rule with no `since`, a delivery before its rule's `since`, two deliveries at one instant, more
  than 10,000 deliveries of one rule, or a file over 1 MiB.
- A pinned rules dataset that lacks either reporting rule is `reporting_rule_unavailable`. The
  common policy selection reads and validates both rule entries on every run, as it did before
  this option existed; only a run given `--reporting` requires them and looks up their deadlines.
- Naming the log as `-o` or `--markdown` is `invalid_option`, refused as an input overwrite.

</details>

A clock measures the operator's declared delivery only. ComplyRoll does not see a delivery, its
content or its recipients. Only an open lapsed cycle raises the warning; a cycle that lapsed and
was then delivered is published in the block and the Markdown table and raises none. No report
records a lapse as a case; `cases response-gaps --reporting FILE` does, in a store (below).

A report from a store that holds a lapsed reporting cycle, given `--reporting`, is
reporting-gap aware: each window of the block gains `recorded` and `trackingId`, and the Lapsed
reporting cycles table gains Recorded and Tracking ID columns under one fixed sentence. A store
that never recorded one, and every stateless run, keeps the reporting block above. Three INFO notes
name
where the store and the run disagree, after the reporting notes and before the other response gap
notes:

| Code | When | Location |
|---|---|---|
| `response_gap_unrecorded` | The run derives a lapsed window no record carries | `<log name> <rule id>` |
| `response_gap_contradicted` | A recorded lapse the run derives no window for, while the log given to this run declares a delivery of that rule inside the record's own cycle; the note names the earliest and gives no advice, since the store holds no record of the log | `reporting-lapse <rule id> <anchor instant> <due instant>` |
| `response_gap_unmatched` | A recorded lapse the run derives no window for, with no such delivery, so the log, class or calendar zone may differ from the run that recorded it | `reporting-lapse <rule id> <anchor instant> <due instant>` |

<details>
<summary>How a report reads a recorded reporting lapse and the other response gap notes</summary>

A recorded lapse whose due instant is at or after the run's `--as-of` gets no divergence note;
the report still reads it as any other record. A report given no log has no block: it reads a
recorded lapse as it reads every observation, publishes it when its selection holds it, and writes
no reporting note, and the case exists once `cases correlate` runs. A recorded lapse is a response
gap stream, so in a store whose only response gap it is, every report, given a log or not, also
writes the other response gap notes above for any older kind the run derives and no record
carries, as Kyle ruled on 2026-11-28 (ADR 0020, section of 2026-11-28, Decision 14).

</details>

## The cases subcommands

The `cases` row above names eight subcommands. Each takes these options:

```text
complyroll cases correlate --db STORE [--actor NAME]
complyroll cases attest-detection --db STORE --detected-at T --rationale TEXT
    (--case ID | --all-missing) [--actor NAME]
complyroll cases evaluate --db STORE --evaluations FILE [--actor NAME]
complyroll cases coverage --db STORE --inventory FILE --class C --as-of T
    [--calendar-tz NAME] [--actor NAME]
complyroll cases changes --db STORE --inventory FILE --class C --as-of T
    [--calendar-tz NAME] [--actor NAME]
complyroll cases response-gaps --db STORE --class C --as-of T [--calendar-tz NAME]
    [--reporting FILE] [--actor NAME]
complyroll cases list --db STORE
complyroll cases history TRACKING_ID --db STORE
```

<details>
<summary>What cases list prints and what it does not check</summary>

`cases list` prints one row per case. Once the store holds a coverage gap, change detection gap,
remediation recurrence, lapsed attestation, lapsed planned response, or lapsed reporting cycle
case it adds a last column, `CONTEXT KEY`, with that
case's context key, and `-` for every other case; a listing with none of them is unchanged. A
change id may hold spaces, so the key cell runs to the end of its line. It folds only the case
streams, so it still lists the cases of a store that `store verify` rejects for damage elsewhere,
such as a damaged artifact stream or an orphaned hold. Run `store verify` to check the whole store.
`cases list` and `cases history` read only `case/` streams and rehydrate no observation, so each
exits 0 and prints a case whose artifact, failure, coverage, change gap or response gap stream
`store verify` faults; `store verify` is the check of the observations behind a case. `cases
attest-detection` reads an artifact stream only when a case it attests carries an evaluation, so
it can attest on a store whose artifact streams are damaged; `store verify` and every report from
the store still refuse it.

</details>

<details>
<summary>When cases evaluate refuses a file over a tracking id collision</summary>

`cases evaluate` refuses a file with exit 1 and appends nothing when the store it would leave holds
two records a report publishes under one tracking id. It prints one `evaluation_unmatched` line
that names each such pair, the pairs joined by `; `. It counts what a report would publish once
the run is written: a case the file evaluates under the entry's `trackingId`, else its recorded
override, else its correlation id; any other case under its override only while it has a current
evaluation, else under its correlation id; and a group `ingest` brought that no case holds yet,
before `cases correlate` runs, under its correlation id. A pair naming such a group gives its
source record id and context key, and the case whose new `trackingId` clears it. An override
naming a correlation id no current group has is accepted, and an `ingest` that later brings that
group leaves a collision `store verify` names. A pair located at `recorded history` names a
collision the store already holds: every run is then refused unless it moves a claimant off that
id, as an entry stating another `trackingId` for it does (ADR 0008 amendments 2026-11-03 and
2026-11-14, fourth).

</details>

<details>
<summary>How cases coverage records gaps, with sample output</summary>

`cases coverage` derives the coverage windows from the store's evidence exactly as `report --db
--inventory` does, and appends one `coverage/<fingerprint>` stream per window it has not
recorded: a `coverage.recorded` event and the gap's system observation. It prints one line per
gap, first those it recorded and then those already recorded, each in window order, and a count:

```text
obs-93163dadcffc2fa5e3efd858b439b2be6c792975a029a95596b26b92be6fd56c: recorded VDR-TFR-MVX window for host:lab-rhel-01 closed 2026-07-04T00:00:00Z
recorded 9 coverage gap(s), skipped 0 already-recorded coverage gap(s)
```

</details>

<details>
<summary>Exit code, schema mark and refusals of cases coverage</summary>

It exits 3 when it recorded a gap and 0 when every gap was already recorded, so a rerun appends
nothing. A gap recorded once keeps its first payload, even when the inventory has changed since.
`--as-of` is required, because a window closes against it, and `--calendar-tz` defaults to UTC.
Warnings such as `drift_likelihood_unknown` go to standard error, as a report prints them. The
first gap it records marks the store schema 4, which an earlier build refuses to open. A
recorded gap reaches a report from the store at once, but it is not a case until `cases
correlate` runs, so `cases list` and `cases evaluate` reach it only after that. These stop the
run with exit 1 and append nothing:

| Refusal | Code |
|---|---|
| No `--inventory` | `invalid_option`: `cases coverage needs --inventory: a coverage gap is a window of an inventory entry's clock` |
| A second `--inventory` | `invalid_option`: `cases coverage takes one --inventory file, not 2` |
| An inventory the reader refuses | `invalid_input` |
| An `--as-of` that does not parse, or names an instant outside the years 1970 through 9000 UTC | `invalid_input` |
| An unknown `--calendar-tz` | `invalid_option` |
| A rules dataset without all five coverage rules | `coverage_rule_unavailable` |
| A store that does not exist | `store_missing`; no store is created |
| A coverage stream that is not whole, or holds an event no coverage stream carries | `history_invalid` |

</details>

`--db`, `--class`, and `--as-of` are required, so leaving one out is a usage error with exit 2.

<details>
<summary>How cases changes records change gaps, with sample output</summary>

`cases changes` derives the change windows from the store's recorded changes and evidence exactly
as `report --db --inventory` does, and appends one `changegap/<fingerprint>` stream per closed
window it has not recorded, written whole in one batch: a `change.gap_recorded` event and the
gap's system observation. It prints one line per gap, first those it recorded and then those
already recorded, each in obligation order, and a count:

```text
obs-228b7afeb4f5bb07934d17ec6f1693fd88825b96c48ad71deea3fe38db99fee1: recorded VDR-CSO-DAC window for image:registry.example.test/synthetic/example-service:1.4.0 after change CHG-2001 closed 2026-08-20T00:00:00Z
obs-7293ce227cc7c7c514fe1d4af13ae7418b291b86e48ac3eb1d73c7ace04eac25: recorded VDR-CSO-DAC window for file:src/ui/render.js after change CHG-2003 closed 2026-09-01T01:00:00Z
recorded 2 change gap(s), skipped 0 already-recorded change gap(s)
```

</details>

<details>
<summary>Exit code, schema mark and refusals of cases changes</summary>

It exits 3 when it recorded a gap and 0 otherwise, so a rerun, which prints `already_recorded`
lines, appends nothing. A store that holds no change exits 0, appends nothing, and marks no
schema. A gap recorded once keeps its first payload. Warnings of the change block, such as
`change_precedes_expected_since`, go to standard error. `--as-of` is required, because a window
closes against it. `--calendar-tz` is accepted for parity with `cases coverage` and moves nothing,
because a change window closes at an instant. It takes no `--kev` and no `--changes`, so either is
a usage error with exit 2. The first gap it records marks the store schema 6, which an earlier
build refuses to open, and the repository accepts a gap only of a change the store recorded. A
recorded gap reaches a report from the store at once, but it is not a case until `cases
correlate` runs, so `cases list` and `cases evaluate` reach it only after that. These stop the run
with exit 1 and append nothing:

| Refusal | Code |
|---|---|
| No `--inventory` | `invalid_option`: `cases changes needs --inventory: a change names inventory resources, so its windows are read against an inventory` |
| A second `--inventory` | `invalid_option`: `cases changes takes one --inventory file, not 2` |
| A store that does not exist | `store_missing`; no store is created |
| An inventory the reader refuses, or an `--as-of` that does not parse or names an instant outside the years 1970 through 9000 UTC | `invalid_input` |
| An unknown `--calendar-tz` | `invalid_option` |
| A rules dataset without `VDR-CSO-DAC`, on a store that holds a change | `change_rule_unavailable` |
| A change or change gap stream that is not whole, or holds an event its kind does not carry | `history_invalid` |

</details>

<details>
<summary>How cases response-gaps derives each kind of gap, with sample output</summary>

`cases response-gaps` derives the response gaps from the store exactly as a report from the store
reads them, recurrences first, then lapsed attestations, then lapsed planned responses, and, with
`--reporting FILE`, then lapsed reporting cycles, and appends one `response-gap/<fingerprint>`
stream per record it has not recorded, written whole in one batch: a head event and the record's
system observation (ADR 0019). The head is `response_gap.recorded` for the first two kinds,
`response_gap.plan_lapsed` for the third and `response_gap.reporting_lapsed` for the fourth.
A remediation that did not hold is read from the report's own grouping of
every current open observation, linked or not, so it is recorded before `cases correlate` links
what came back. A failed remediation and resource is recorded once: a scan dated earlier than the
recorded detection and ingested after it appends nothing, and the stored record is listed as
already recorded. A lapse is recorded when a case with linked evidence has no source timestamp on
any link or on any current reading of it, linked or not, and no attestation, and `--as-of` is at
or past the `VER-TFR-EVU` deadline, under `--class` and `--calendar-tz`, from the case's first
sighting: the earliest ingest instant of that evidence, which is the ingest's `--as-of`, or its
run time at second precision when none was given. Stores built from the same scans give the same
bytes only when every ingest names `--as-of`. A run whose `--as-of` is before the first sighting
records no lapse. The first sighting stands in for the detection time, so the lapse is never early
only when the ingest instant is at or after the true detection; ComplyRoll cannot check that.
Once recorded a lapse is permanent, and an attestation made before any run sees the lapse
prevents it. A lapsed planned response is recorded when a run whose `--as-of` is strictly after
the planned time finds the plan unmet, as the `planned_reduction_lapsed` warning above reads it,
from the evaluation each case reports with: a case no current open observation matches is in no
report and records nothing. No class or calendar zone enters it. The run can record a plan lapse
for a record no report can compile yet: a case with no detection time has its plan lapse
recorded, and its lapsed attestation too once that case's own `VER-TFR-EVU` window has closed
(either can close first), while every report from the store refuses with
`detection_time_missing`; once the case is attested, the report warns and the record stands with
no note. The lapse depends only on the case, the planned time and the target, never on the
detection time (ADR 0019, Kyle's ruling B01). No record is made when, by the first run past the
planned time, the store holds a reduction to the target or below inside the window, the current
rating is at or below the target, or the record resolves to `remediated`, `fully_mitigated` or
`false_positive`. A revised plan is a
new plan read on its own terms, and may itself be overdue and unmet; closing as `accepted` or
`partially_mitigated` prevents nothing. So the record is only as frequent as the runs. A lapsed
reporting cycle is recorded only with `--reporting FILE`: the run derives both reporting clocks
from that log through the report's own derivation, under `--class` and `--calendar-tz`, and
records every window it lists, a cycle a late delivery resumed and the open lapsed one alike, of
either rule, each as a system observation; once `cases correlate` runs, one case is one cycle.
A new reporting lapse whose `VER-TFR-EVU` deadline does not fit under every class `store verify`
checks, which only a library caller's hand-built log reaches, is refused as `clock_out_of_range`
before the first append; the three older kinds are written as before. A cycle that falls due
exactly at `--as-of` has not lapsed. A late delivery added to the log afterwards keeps the same
record; a changed `since`, class or calendar zone, or a moved anchoring delivery, can record the
same miss again under its new cycle, and the old record then reads `unmatched` or
`contradicted`. The derivation's `reporting_*` notes go to standard error first, as a report
prints them. A second `--reporting` is `invalid_option`
and a log the reader refuses is `invalid_input`, both before the store is opened. It prints one
line per record, first those it recorded and then those already recorded, and a count. Each
record line is the record's id and its title less the rule. The record lines below are output
and cannot wrap. The first block is the golden store of `historical-response-gaps`, the second
that of `historical-planned-response`, the third that of `historical-reporting-lapse`:

```text
obs-96b8956b3a49f8026796a7ef9c68a42448ada45873af753313b60c3d910b2806: recorded remediation of case-748ec5056f5557ed recorded 2026-09-05T15:00:00Z did not hold: image:registry.example.test/recurrence/api:1.4.2/usr/lib/libexample-json.so.2 detected again 2026-09-12T08:40:00Z
obs-5e1b2b5cf665b208a471fb68c878627a207694012c555f4472872516db3ac823: recorded detection time of case-a28eeaac0789b5e2 was not attested within VER-TFR-EVU from 2026-09-01T00:00:00Z
recorded 2 response gap(s), skipped 0 already-recorded response gap(s)
```

```text
obs-4bcc9691dc01e41d9981f1bb5ae812e64c2972b276b4179608c0fb5eace781e6: recorded planned reduction of case-748ec5056f5557ed to N2 was not recorded by 2026-09-11T16:00:00Z
recorded 1 response gap(s), skipped 0 already-recorded response gap(s)
```

```text
obs-adbc8c60f6778d503baa4c926f1ded0482ba253563a9f7b62c7ef2bcfbbacdf0: recorded VER-TFR-MHR reporting cycle from 2026-08-01T00:00:00Z fell due 2026-09-01T00:00:00Z with no delivery declared by then
obs-c1e2ed57b0ce65013676d0bc99d2767444281e612cecff791d2ad00165d735f0: recorded VER-TFR-MRH reporting cycle from 2026-08-10T00:00:00Z fell due 2026-08-24T00:00:00Z with no delivery declared by then
recorded 2 response gap(s), skipped 0 already-recorded response gap(s)
```

</details>

<details>
<summary>Exit codes, schema marks and refusals of cases response-gaps</summary>

It exits 3 when it recorded one and 0 otherwise, so a rerun appends nothing. A store with nothing
to record exits 0 and marks no schema. Each head needs a least schema: `response_gap.recorded` 7,
`response_gap.plan_lapsed` 8 and `response_gap.reporting_lapsed` 9. An append raises the store's
marker only as far as its head needs, never lowers it, and writes every migration record in
between, so a first run that records only a reporting lapse takes a store from 1 straight to 9,
and one that records only a plan lapse takes it from 1 to 8. A build that knows only a lower
schema refuses the store at open.
A recorded gap reaches a report from the store at once, but it is not a case
until `cases correlate` runs. These stop the run with exit 1 and append nothing:

| Refusal | Code |
|---|---|
| A store that does not exist | `store_missing`; no store is created |
| An `--as-of` that does not parse or names an instant outside the years 1970 through 9000 UTC | `invalid_input` |
| An unknown `--calendar-tz` | `invalid_option` |
| A response gap stream that is not whole, or holds an event its kind does not carry | `history_invalid` |
| A case, stale or not, that records a disposition and no evaluation, which a report from the store also refuses; a build at `09193ab` ran past it | `disposition_without_evaluation` |
| A record this run would append that opens a group under an id another record already publishes, such as a provider override equal to its correlation id | `tracking_id_collision` |
| A second `--reporting` | `invalid_option`: `cases response-gaps takes one --reporting file, not 2` |
| A reporting log the reader refuses, or one that cannot be read | `invalid_input` |
| A rules dataset without either reporting rule, on a run given `--reporting` | `reporting_rule_unavailable` |

</details>

`--db`, `--class`, and `--as-of` are required, so leaving one out is a usage error with exit 2.

For the Python API (`complyroll.adapters`, `complyroll.policy`, `complyroll.schemas`, and
`complyroll.store`), see the Python API section of [`examples/README.md`](../examples/README.md).
