# Changelog

All notable project changes will be documented here.

## Unreleased

### Added

- Prowler OCSF adapter (ADR 0021). A file named `*.ocsf.json`, in any letter case, is read as
  the Detection Finding array Prowler 4.5.0 or later writes for an AWS, Azure, or GCP run, under
  parser `complyroll.ocsf.prowler` version 1, source type `ocsf`, and source tool `prowler`. It is
  never sniffed, so a bare `.json` Prowler file stays a CKLB refusal. The records of one check on
  one resource fold into one observation, on a new `cloud` resource whose id is
  `acct:<provider>:<account>/<uid>`, the account escaped (`%` to `%25`, then `/` to `%2F`), or
  `acct-name:<provider>:<account>/<region>/<type>/<name>`, the region and type escaped the same
  way, with WARNING `resource_identity_fallback` when the uid is absent, blank, or non-text. The
  region keeps same-named resources in two regions apart, at the cost that a resource whose region
  is reported inconsistently across records or runs gets two ids.
  The fold keeps the worst result, the strongest severity, and the earliest time among the
  records with that result, so a result is never dated by a record with another one (with none
  of them timed the observation has no clock), raises INFO `results_collapsed` per extra
  record, and WARNING `folded_records_differ` when the records name different regions, resource
  names, or resource types, compared after surrounding whitespace is stripped and before any
  other cleaning or cut. A case is one check on one provider, context key `prowler|<provider>`.
  `FAIL` is OPEN, `PASS` PASS, `MANUAL` NOT_REVIEWED, and any other `status_code` UNKNOWN
  with WARNING `invalid_status_code`; a muted finding (`status_id` 3) keeps its disposition
  with WARNING `results_suppressed`. Detection time is the integer `time`, read as seconds
  below 10^11 and as milliseconds from there, and `time_dt` never sets it.
  `severity_id` is evidence only. `unmapped`, `remediation`, and resource `data` are never read,
  so Prowler's control mappings are not carried, and `--kev` matches nothing in a Prowler file.
  Refused as formats, under every flag: a root that is not an array, a Prowler Compliance
  Finding file, a first record that is not a Prowler Detection Finding, a provider other than
  exactly `aws`, `azure`, or `gcp` (Kubernetes, IaC, image, and LLM among them), and a first
  record with no integer `time`. Two new ERROR codes join `CONTENT_CODES`: `invalid_finding`
  for a record that breaks the file's shape and `check_id_missing` for a record with no check
  id; any ERROR withholds the whole file (ADR 0014 amendment 2026-12-10). The house ingest limits
  are unchanged: the byte, depth, and node limits run before the format refusals, so a file over
  500,000 JSON values fails to parse, recordable, whatever it holds, and the 50,000-record limit
  runs after them, so a compliance file over that limit alone is still refused as a format. The
  node limit caps a readable file at about 2,750 findings, the figure to plan by, at the 181 values
  a record that one real Azure lab run averaged (a mean from one run), or at about 5,500 of the
  fixtures' smaller shape, and the record
  limit is a backstop. Coverage reads a Prowler observation under ADR 0015 Decision 7 unchanged
  (amendment 2026-12-10). `stigroll` names and skips a Prowler file. In the affected-resources
  line, the coverage and change tables, and the evidence lists, the Markdown twins escape every
  character of a `cloud` id that could open a link, emphasis, a code span, an entity, or HTML;
  other ids are escaped as before. A recorded gap case's Description and the diagnostic messages
  name the id in prose, without that escape, which stays with the queued Markdown-escaping item.
  GFM extended autolinks (a `www.` or `https://` run, or an email address) are not stopped by the
  escape. The rule follows the type, whatever the source, so an operator inventory or change
  entry that already used type `cloud` sees its ids escaped more in those places; its JSON is
  unchanged. New goldens `vdt-ocsf`, `historical-ocsf`, and `vdt-ocsf-coverage`; every earlier
  golden is byte-identical. The package description in `pyproject.toml` is shortened to one line
  that names Prowler OCSF beside the other formats.

### Changed

- The rules dataset now pins FedRAMP release `CR26.v33`, `FedRAMP/rules` commit `43e916b3`
  (dataset version `33`, baseline `CR26`, last updated 2026-12-03). For Class B and Class C
  the selected rules are the same 36 each, and no force, timeframe, or PAIN matrix entry moved;
  ten selected statements changed wording, which no report prints. Every report's provenance
  moves to the new commit, digest, version, and date.
  The manifest gains `dataset_baseline`, which the loader checks against the dataset's
  `info.meta.baseline`. The `rulesSource` block, and the change block's `provenance`, gain
  `datasetBaseline` (`CR26`) beside `datasetVersion`, which keeps its key and now holds `33`,
  as does the `provenance` of the detection request `complyroll changes pending` writes
  (`schemaVersion` still 1), and the Markdown provenance line now
  reads `(release CR26.v33, updated 2026-12-03)` where it read `(version ..., updated ...)`; a
  parser of that line must read the new form. A dataset that states no baseline is shown by
  its version as before.
  Refused, newly: a rule left with a timeframe range and no unit and no single number, once
  read as having no timeframe; and a dataset or manifest whose baseline is null, blank, or not
  text. What a coverage, change, or reporting clock does when its rule is not applicable to the
  class is deferred to Class A support, since every such marker in this release is for Class A
  (ADR 0005 amendment 2026-12-06).
- The policy selector reads a `varies_by_class` entry as an override of its rule, the shape
  `FedRAMP/rules` adopted at commit `43e916b3` (dataset version `33`), and still reads the
  older full copy per class. A class entry replaces only the fields it carries and inherits the
  rest, and a class with no entry inherits the whole rule. `applicable: false` leaves the rule
  out of the selected policy and names it in the new `SelectedPolicy.not_applicable`;
  `applicable: true` selects a rule for a class its subset does not list. Refused, each by
  field name: a non-boolean `applicable`, a class key other than `a` to `d`, and a dataset
  whose VDR or VER declares subsets of its own for the profile's certification type; and, for
  a rule that is selected, a null where its class entry carries force, statement, a timeframe
  field, or the PAIN matrix, no force, no statement, or half a timeframe after inheritance,
  and a timeframe given both as a single number and as a range, which is stricter than the
  upstream source schema at `43e916b3`. An explicit `"varies_by_class": null`, once read as
  absent, is refused too.
  That change did not move the pinned dataset, and on it no selected rule, deadline, or report
  moved (ADR
  0005 amendment 2026-12-05).
- `complyroll validate` prints a second provenance line, `definitions: <id> <version> <sha256>
  <commit>`, naming the Common Definitions document and the `FedRAMP/schemas` commit the verdict
  was reached under: on standard output after `valid:`, on standard error after `schema:`. The
  `valid:` and `schema:` lines are unchanged. They were the only provenance printed, and the
  values they carry are the same under every pin since the report schemas stayed at `0.1.1`,
  while a verdict can turn on Common Definitions alone. The definitions document is the one the report schema's
  references resolve into, found by following them, never by manifest name; a test proves it
  against what the validator fetches for the official examples and every report golden, for the
  pinned bundle only (ADR 0017 amendment 2026-12-03). A parser that took
  the last token of the whole output as the schema digest now reads the commit; read the
  `valid:` or `schema:` line instead.
- Earlier in this cycle, and since superseded by the `CR26.v33` pin above, the rules dataset
  moved to `FedRAMP/rules` commit `64fa7695`, dataset version `2026.11.02.01`
  (ADR 0005 amendment), and the report-schema bundle pins `FedRAMP/schemas` commit `8fe79fa5`,
  which carries Common Definitions `0.4.2` (ADR 0006 amendment); the three report schemas are
  byte-identical at `0.1.1`. In the VDR and VER scope ComplyRoll selects, no rule was added or
  removed and no timeframe, force, or PAIN matrix entry moved: fourteen rules gained NIST SP
  800-53 control mappings the selector does not read, and `VER-EVA-EPA` gained a rating N0 for a
  vulnerability "extremely unlikely to have any adverse effects". Every report golden moves in
  its rules and schema provenance values and in the overdue explanations that cite the dataset
  commit, and nowhere else. ComplyRoll does not accept N0 yet: a rating of 0 in an evaluation is
  refused as before. No `pain_timeframes` matrix has a key for it, what it does to an open
  response clock is undecided, and accepting it waits on its own decision record. One behavior
  changes: `complyroll validate` now reports a document whose
  rating is 0 as valid, because the official schema allows it since Common Definitions `0.4.1`.
- Documents only: `docs/FEDRAMP_2026_MAPPING.md` was rechecked against FedRAMP's Markdown corpus
  (`FedRAMP/2026-markdown` at `888be032`, built from the pinned rules commit) and its status date
  moves to 2026-11-29. It no longer cites `FRC-CSX-MOT` as a current rule, since FedRAMP removed
  it in `2026.10.08.01` as duplicative of `SDR-CSX-KMT`; it gives that rule's current force per
  class; it counts five KSIs that vary by class, where it said four; it names
  `VDR-TFR-RMN` as the rule that reaches a vulnerability with no row in the PAIN response table;
  it adds Class D to `VER-TFR-IRI`; and its program-context paragraph quotes FedRAMP's current
  statement on Class D in place of wording the corpus does not carry.
- Documents only: the README's "What it does" section is six lines, and its table of surfaces
  and its list of what a result does not mean move, unchanged, to the top of `docs/CLI.md` as "At
  a glance". The README gains a "Follow along" section with the project page and site links.
- Documents only: the README's quick start is regrouped. Install, checkout, and the report run
  are separate blocks with the flags grouped by purpose, and the note on the three warnings and
  the history walkthrough sit in two collapsed sections. Every command is the one it was.
- Documents only: the rest of the README follows the same layout. Status, Design rules, For
  independent assessors, Documentation, and Dependencies and data each keep a short lead in the
  open and fold the detail into a collapsed section. No sentence was removed.
- Documents only: the six pages under `docs/`, `examples/README.md` and `examples/ci/README.md`
  take the same layout, 100 collapsed sections in all. The change only adds `<details>` and
  `<summary>` lines; no existing line moved or changed. Headings, the tables a section is read
  for, and every security requirement stay in the open.

### Fixed

- `store verify` refuses a store holding a malformed trigger on SQLite 3.55.0 and newer, as it
  does on older versions and as every other command does (ADR 0004 amendment 2026-12-12). That
  SQLite no longer parses triggers on a read-only connection, so verify exited 0 on such a store.
- A damaged schema object name that SQLite quotes in its own error message is refused as
  `store_integrity`. It ended `store verify` and the other store commands in a traceback.
- `store verify` no longer ends in a traceback on an automatic index whose type is NULL or not
  UTF-8. The second is reported as `schema_text_invalid`.

## 0.6.0a0 - 2026-11-28

### Added

- `cases response-gaps` takes `--reporting FILE`, the same declared reporting log the reports
  read. With it the run also records each lapsed reporting cycle the report's own derivation finds
  at `--as-of`, of `VER-TFR-MHR` and of `VER-TFR-MRH`, as a `VDR-CSO-FAV` system observation in
  the store, after the lapsed plans: source type `complyroll.reporting-cycle`, record id
  `reporting-lapse`, resource `logical:reporting/<rule id>`, context key `<rule id>:cycle:<anchor
  instant>:<due instant>`, so once `cases correlate` runs one missed cycle is one case, detected
  when it fell due. Its six
  metadata keys record the rule, its force, the anchor and both instants, and the log's digest,
  which is also its one evidence id. The derivation's `reporting_*` notes go to standard error,
  and the run exits 3 when it records one. Without `--reporting` a recording run prints and
  records what it did before, byte for byte. The stream opens with a third head type,
  `response_gap.reporting_lapsed` v1, and the first one marks the store schema 9 (migration
  record 9, "reporting lapse heads, ADR 0020"); a build that knows only schema 8 refuses such a
  store at open. `store verify` holds the record and
  its head with the five `responsegap_*` codes and no new one. A report from a store that holds
  such a record, given a log, adds `recorded` and `trackingId` to each reporting window, two
  Markdown columns under one fixed sentence, and the INFO notes `response_gap_unrecorded`,
  `response_gap_contradicted` and `response_gap_unmatched` for the reporting kind (located
  `reporting-lapse <rule id> <anchor> <due>` for the last two). A recorded lapse is a response gap
  stream, so, as for every response gap kind, it also turns on the family's notes for the three
  older kinds in that store, with or without a log (ADR 0019 Decision 11). A report from a store
  that holds no reporting lapse keeps its bytes, and no existing golden moved; the command's
  `--help` and usage text name the new option. A library caller's hand-built log whose lapse has
  a `VER-TFR-EVU` deadline that does not fit under every class `store verify` checks is refused
  as `clock_out_of_range` before the first append; records of the three older kinds are written
  as before.
  One golden pair is new, `historical-reporting-lapse` (ADR 0020, section of 2026-11-28).
- `report vdt`, `report avi` and `report historical` take `--reporting FILE`, a declared
  reporting log (`complyroll.reporting` schema version 1), with and without `--db`. For
  `VER-TFR-MHR` and `VER-TFR-MRH` it states when each obligation began (`since`, required) and
  each delivery since (`deliveredAt`, optional `reference`). Every report of the run gains
  `x-complyroll.reporting`, which names the log by name, SHA-256 and size and carries both clocks
  in rule id order: status `current`, `lapsed`, `unanchored` or `undeclared`, the anchor
  (`declared` or `delivery`), `dueAt` from the pinned dataset in the run's class and calendar
  zone, every lapsed cycle as a window, and deliveries after `--as-of` as `later`. Each cycle
  anchors on the actual delivery, never on the missed due date (ADR 0007 Decision 6). The
  Markdown twin gains a Reporting section. WARNING `reporting_cycle_lapsed` names a rule whose
  open cycle is past due and INFO `reporting_rule_undeclared` a rule the log leaves out; neither
  changes an exit code. The log is read by a bounded reader (1 MiB, 10,000 deliveries per rule,
  unknown keys refused) and a malformed one is refused as `invalid_input`, exit 1, nothing
  written. The option writes nothing to a store, and a run given no log is byte-identical to
  before for any store that holds no recorded reporting lapse (see the entry above for one that
  does). Every lapse is published and an open one is warned about; no report records one
  (ADR 0020).
- Every report, stateless and from a store, adds one WARNING `recurrence_after_remediation` for a
  record whose disposition resolves to `remediated` and whose group holds an open artifact
  observation detected strictly after the remediation, or an open member that declares no source
  timestamp. A detection at the remediation instant raises none, and an untimed member raises
  none when the record's detection time is an attestation at or before the remediation, so a new
  untimed scan of such a record is not flagged. It names the remediation instant and the earliest
  detection after it. The record keeps its `finalDisposition`: ComplyRoll never sets a
  disposition. The instant is the evaluation's `completedAt`; from a store, that of the evaluation
  in force when the current remediated disposition was first recorded, so a re-evaluation that
  keeps it does not move it (ADR 0019). The warning changes the bytes of a report whose input
  carries such a record, with or without a response gap stream.
- `cases response-gaps --db STORE --class C --as-of T [--calendar-tz NAME]` records two failures
  of the response process as `VDR-CSO-FAV` system observations, in a store only: a remediation
  that did not hold, one record per resource that came back (source type
  `complyroll.recurrence`, record id `remediation-recurrence`, context key `<tracking
  id>:remediated:<instant>:<episode>`, the episode the remediated run's 1-based position in the
  case), so one failed remediation is one case and the first record of a resource stands; and a
  case with linked evidence, no source timestamp on any link or current reading, and no
  attestation, found by a run at or past the `VER-TFR-EVU` deadline from the earliest ingest
  instant of that evidence (source type `complyroll.attestation`, record id `attestation-lapse`,
  resource `logical:case/<tracking id>`). An ingest's instant is its `--as-of`, or its run time
  when none is given, so byte identity across stores needs `--as-of` on every ingest. It exits 3
  when it records one and 0 otherwise, so a rerun exits 0. Each record is a
  `response-gap/<fingerprint>` stream of a `response_gap.recorded` head and the record, written
  whole, and the first marks the store schema 7, which 0.5.0a0 refuses to open; a store that never
  records one stays at its version and reads unchanged in both builds (ADR 0019).
- `store verify` gains `responsegap_incomplete`, `responsegap_overfull`,
  `responsegap_stream_mismatch`, `responsegap_identity_breach`, and `responsegap_schema_unmarked`,
  and every command that reads a store's observations refuses the first four as `history_invalid`
  with the audit's text. A lapse's force must be the one the pinned rules give `VER-TFR-EVU`. In a
  store that holds a response gap stream, a first sighting whose deadline no timestamp holds is
  `clock_out_of_range`: `store verify` rejects it, and a report that must derive the window refuses
  it; the audit is the stricter, as it is for policy (ADR 0019).
- A report from a store that holds a response gap names each one the run derives that no record
  carries (`response_gap_unrecorded`), and each recorded one it cannot rebuild from its own record,
  as `response_gap_contradicted` when the store holds evidence against it and
  `response_gap_unmatched` when it holds none. A recorded recurrence the run finds detected
  earlier stands, with an INFO `response_gap_earlier_detection` note naming the earlier instant. A
  recorded gap it rebuilds writes no note, so an attestation after a lapse, or a re-evaluation
  after a recurrence, leaves the report quiet (ADR 0019).
- `tests/golden/vdt-recurrence-warning.{json,md}`: a stateless run over two scans of one image, the
  second after the remediation recorded in `examples/evaluations-recurrence.json`, carrying only the
  new warning. A store built from the same scans reports the same bytes before `cases correlate`.
- `tests/golden/historical-response-gaps.{json,md}`: a historical snapshot of a store in which
  `cases response-gaps` recorded a remediation recurrence and a lapsed attestation, and the untimed
  case was attested afterwards, so its lapse stands with no note.
- Every report, stateless and from a store, adds one WARNING `planned_reduction_lapsed` for an
  ARTIFACT-origin record whose evaluation states a `projectedNextReduction` whose `estimatedAt` is
  strictly before the as-of, while its rating is above the target, no reduction to the target or
  below is recorded from the evaluation's `completedAt` through `estimatedAt`, and its disposition
  does not resolve to `remediated`, `fully_mitigated` or `false_positive`. The projection is
  published unchanged (ADR 0019, section of 2026-11-27). The warning changes the bytes of a report
  whose input carries such a record.
- `cases response-gaps` records that lapse as a third kind of `VDR-CSO-FAV` system observation,
  one per case and plan (source type `complyroll.response-plan`, record id
  `planned-response-lapse`, resource `logical:case/<tracking id>`, context key `<tracking
  id>:planned:<planned time>:<target rating>`, observed at the planned time), with no new flag.
  Its stream opens with a second head type, `response_gap.plan_lapsed`, and the first such record
  marks the store schema 8, which 0.5.0a0 and a build at `09193ab` refuse to open; a store that
  records only the two earlier kinds stays at 7. A report reads a recorded plan lapse as
  `response_gap_contradicted` when the case's current evaluation still states the plan and records
  a reduction that met it in its window, and otherwise with no note. The run refuses, exit 1 and
  nothing appended, a store a report also refuses for a case with a disposition and no evaluation,
  and a run whose new record would publish an id another record already publishes
  (`tracking_id_collision`), for all three kinds. A plan lapse ingested at or before its planned
  time is `responsegap_identity_breach`.
- `docs/DATA_MODEL.md` reads a response action from the evaluation's planned and completed
  reductions; its kind, owner and evidence are not carried (ADR 0019, section of 2026-11-27).
- `tests/golden/vdt-planned-reduction-warning.{json,md}`: a stateless run of one partly mitigated
  finding in `examples/evaluations-planned.json` whose planned reduction passed, carrying only the
  new warning. A store built from the same scan reports the same bytes.
- `tests/golden/historical-planned-response.{json,md}`: a historical snapshot of a store in which
  `cases response-gaps` recorded that lapsed planned response and `cases correlate` opened its case.

### Changed

- `cases list` adds its `CONTEXT KEY` column for a remediation recurrence or lapsed attestation case
  too. ADR 0015 Decision 25's walk test finds five reserved source types, each with its kind name,
  order remedy, and attestation clause. Exit 3 comes from five places (ADR 0017 amendment
  2026-11-26).
- `cases list` adds its `CONTEXT KEY` column for a lapsed planned response case too, and the walk
  test finds six reserved source types. Exit 3 now covers six kinds of system record, from the
  same five places (ADR 0017 amendment 2026-11-27).
- No existing golden moved.
- Documents only: the README reads Phase 3 as in progress, its `cases response-gaps` row names
  the reporting lapse, and its opening sentence no longer lists validation runs as an input,
  which no build reads yet. `docs/BUILD_PLAN.md` gives Phase 3 a status line, and
  `docs/SECURITY.md` no longer places the planned full-envelope digest in "the next" schema
  version, and it states the `--reporting` log's bounds and what to redact from a report that
  read one. `docs/ARCHITECTURE.md` and `docs/DATA_MODEL.md` name the lapsed reporting cycle in
  the lists that stopped at three response gap kinds, and `docs/ARCHITECTURE.md` no longer says
  this build opens schema versions 1 to 6. `docs/FEDRAMP_2026_MAPPING.md` says how not to read
  a lapsed planned response or reporting cycle, and `examples/ci/README.md` no longer says no
  pre-release carries ADR 0017.

## 0.5.0a0 - 2026-11-14

### Added

- `report vdt|avi|historical` take `--changes FILE`, a provider-supplied `complyroll.changes`
  document read against `--inventory`, stateless only. Each report gains an
  `x-complyroll.changes` block and a Markdown `## Changes` section that give each change and
  resource a status from the evidence at or after the change: `unregistered`, `retired`, `logged`,
  `detected`, `lapsed`, `undetermined`, or `pending`. The window is the provider's own `detectBy`,
  because the pinned dataset states no timeframe for `VDR-CSO-DAC`. `VDR-CSO-AKE` is a diagnostic
  only, `kev_at_activation`. A run without the flag produces the bytes it produced before, and no
  existing golden moves (ADR 0018).
- `changes pending` writes a `complyroll.detection-request` document: the resources a declared
  change still waits on, for the pipeline that owns the scanner. ComplyRoll runs no scanner. It
  exits 0 whether or not anything is waiting, and `summary.pending` is the signal (ADR 0018).
- `changes record --db STORE --changes FILE [--as-of T] [--actor NAME]` appends each declared change
  the store lacks as a `change.recorded` event on a stream of its own, in one transaction. A change
  already recorded is left alone and the same id with a different value is `change_conflict`, naming
  the first differing field, with nothing written. `report --db` with `--inventory` and
  `changes pending --db` derive the same block and request from what the store recorded, equal to
  the stateless path but for the `input` object and its Markdown intro line (ADR 0008 amendment
  2026-11-12). `store verify` gains `change_incomplete`, `change_overfull`, `change_stream_mismatch`
  and `change_schema_unmarked`. The first recorded change marks the store schema 5, which 0.4.0a0
  refuses to open; a store that never records a change stays at its version and reads unchanged in
  both builds (ADR 0018).
- `report vdt|avi|historical --record-change-gaps`, which needs `--changes`, and `cases changes
  --db STORE --inventory FILE --class C --as-of T` record each change window that closed with no
  verification, a `lapsed` row or a late `detected` one, as a `VDR-CSO-FAV` system observation
  (source type `complyroll.change`, record id `change-detection-gap`, context key
  `VDR-CSO-DAC:change:<changeId>`), so the windows of one change are one case listing every
  resource, which a store persists once `cases correlate` runs, and the run exits 3. The case is
  detected at the change's `detectBy`, gets PAIN only from an evaluation matched on all three
  keys, and closes only by a disposition. A gap-aware block adds `recorded` and `trackingId` to
  each obligation row, and the Markdown Obligations table two columns. In a store each gap is a
  `changegap/<fingerprint>` stream of a `change.gap_recorded` head and the record, written whole,
  and the first marks the store schema 6, which 0.4.0a0 and the build before this one refuse to
  open; a store that never records a change gap stays at its version. A report from a store notes
  `change_gap_unrecorded`, `change_gap_contradicted`, or `change_gap_unmatched` where its gaps and
  its run disagree (ADR 0008 amendment 2026-11-14). `store verify` gains `changegap_incomplete`,
  `changegap_overfull`, `changegap_stream_mismatch`, `changegap_identity_breach`, and
  `changegap_schema_unmarked`, and `cases list` shows the `CONTEXT KEY` column for change gap
  cases too. A gap records an absence of verification, not a vulnerability. No existing golden
  moved (ADR 0018).

### Changed

- `docs/BUILD_PLAN.md` marks the exit criterion "A case can group equivalent observations while
  retaining every affected resource" Met, which has been true since ADR 0001. No code changed for
  it.
- `docs/BUILD_PLAN.md` marks the Phase 2 exit criterion "New or significantly changed resources
  can trigger a scoped detection request" Met, with the deliverable "Change-triggered detection
  jobs", and marks "Git/deployment change-event ingestion" Contract complete. No adapter for git,
  Terraform, Kubernetes, or a deployment record is built.
- `docs/BUILD_PLAN.md` marks Phase 2 complete on its exit criteria, 2026-11-14, and moves the
  three deliverables that were not built as a scope change rather than closing them as done.
  Response-process and attestation failures, the information resource and response action
  records, the reporting recurrence clocks, and an initial cloud, container, or CSPM adapter move
  to Phase 3. HTML report output moves to a new unscheduled backlog. No code changed for it.
- `README.md` is reorganized and shortened. The quick start leads, the status table follows what
  the tool does, and the worked example that writes a change file from `git log` moved to
  `docs/CLI.md` under Declared changes.
- A report from a store is coverage-gap-aware when the store holds a `coverage/` stream, not when it
  is marked schema 4, so a store marked 4 by hand with no coverage stream reads unaware, and
  recording a change turns on no window key or `coverage_gap_*` note (ADR 0015 amendment
  2026-11-12). No golden moved.
- `changes pending` with neither artifacts nor `--db` is `invalid_option` with exit 1, as `report`
  is, instead of an argparse usage error with exit 2. Not in a release.
- `cases evaluate` refuses two runs it accepted, each with exit 1, `evaluation_unmatched`, and
  nothing appended. An override naming the correlation id of a group `ingest` brought that no case
  holds yet, before `cases correlate`, is refused, and the refusal names that group's source
  record id and context key and the case whose new `trackingId` clears it. An override naming the
  correlation id of a case whose own override no report reads, because it has no current
  evaluation, is refused too. Each run left a store that `store verify` names as
  `tracking_id_collision` and no report compiled, and the stateless compiler already refused the
  same file. A store that already holds either collision now refuses every run until one moves a
  claimant off the id: at `recorded history` when the run touches neither claimant, and at the
  entry when it touches one without moving it. An override naming a correlation id no current
  group has is still accepted. No golden moved (ADR 0008 amendment 2026-11-14, fourth).

### Fixed

- The event contracts' anchored patterns now end at the end of the text. A JSON Schema `pattern`
  is a search, and Python's `$` also matches before a final newline, so a digest, a tracking id
  or an instant followed by `\n` passed its contract on 28 fields, and on 12 of them `store verify`
  said ok: every `ingestedAt` on an artifact or failure head, and `createdAt`, `observedAt`,
  `sourceArtifactSha256`, `detectedAt`, `attestedAt`, `completedAt`, `estimatedAt`, `reducedAt`
  and `recordedAt` on a case stream. Eleven are instants, which `parse_utc` strips, and no reader
  parses or compares `sourceArtifactSha256`. Every such pattern ends on `(?!\n)$`, the change
  contract's spelling. The repository refuses the value, and `store verify` names it as
  `payload_contract_invalid` at its sequence. The commands that fold cases, `changes pending --db`
  among them, refuse a case stream holding one as `event_contract_invalid`. The reports, `cases
  correlate`, `cases coverage`, `cases changes`, `changes pending --db`, `cases evaluate` with an
  entry that matches a case, and `ingest --record-failed-imports` of other bytes that fail to parse
  refuse an artifact or failure head holding one as `history_invalid`; that `ingest` exited 3 and
  recorded the failure. `ingest --record-failed-imports` of the bytes a `failure.recorded` head
  names exited 3 and now refuses that head as `event_contract_invalid`, for its `sha256` as for its
  `ingestedAt`. Where another fault named the value before, `sha256` on a head and the coverage and
  change gap heads' fields are now `payload_contract_invalid` alone, and a `case.created` tracking
  id is named by both. No released writer leaves such a value, so this stops nothing a store the
  writers produced could do, and no golden moved (ADR 0008 amendment 2026-11-14, second).
- An evaluation entry can now state a `match.contextKey` of only whitespace, and it matches the
  stored key exactly, on the stateless path and through `cases evaluate` alike. An XCCDF
  `TestResult id=" "` under a benchmark with no id stores such a key, and the entry was refused as
  `invalid_input`, so once a twin under a real name made the source record ambiguous no entry could
  name the claimant, and a `tracking_id_collision` on it could not be cleared. A new override on it
  now clears it, as on any claimant. An empty `contextKey` or one that is not a string is still
  refused, now as "must be non-empty text when present", and `sourceRecordId` and `sourceType`
  stay non-blank. Nothing changes at ingest, and no id or golden moved (ADR 0008 amendment
  2026-11-14, third).

## 0.4.0a0 - 2026-11-05

### Fixed

- A store two records would publish under one tracking id now fails `store verify`, as the audit
  fault `tracking_id_collision`, in the report's words, at the latest event recording an override
  among the two, else at the latest observation among their observations. Every report already
  refused such a store, and verify passed it. `cases evaluate` refuses to write one, but it accepts
  an override naming a correlation id no case holds yet, and a later `ingest` then brings a group
  with that id, with or without `cases correlate`. That route needs only the command line, on every
  build from 0.3.0a0. A store holding a collision verified clean before and now exits 1; on that
  route, `cases evaluate` with a new `trackingId` clears both the fault and the refusal. The message
  now cuts an override past 200 characters of its quoted form, as other stored values are cut (ADR
  0008 amendment 2026-11-03).
- `ingest` refuses a second identity under a tracking id already held, a new refusal. A tracking id
  is 64 bits of SHA-256, so a laptop can build one file holding two identities under one id, and
  that file would stop every report. A run bringing one, in one file, across two files
  or against what the store holds, now exits 1 with one ERROR `tracking_id_held` per refused
  identity and records nothing, with or without `--record-failed-imports`, and at a path with
  nothing behind it no store is published. A genuine accident would meet the same refusal, about
  3e-8 at a million records, and its only remedy today is a separate store. An earlier build or a
  library caller can have left a pair, and an id the store holds twice is closed: any run bringing
  either side is refused, a rerun of recorded bytes included. A live pair, two current groups, is
  named by `store verify`, which passed it before, and refused by every report; `cases correlate`
  says `store_conflict` when both groups meet in one correlate, and exits 0 and links the later side
  onto the first's case when the first was already correlated. A latent pair has at most one side
  current. Every report and `cases correlate` name no collision in it, and `report avi` can publish
  the current side with the rationale written for the other. No override can part either kind, and
  the remedy is a new store rebuilt from sources without that file. A run bringing neither side can
  still move which readings are current, so verify's answer on such a store can change. No golden or
  id moves. Each
  `ingest` reads the whole log once for this, about 0.6 s on 15000 observations. So a log the read
  path refuses now stops a plain `ingest` as `store_integrity` with nothing recorded, as every
  report does; it used to read only its own streams and pass such a store. A collision whose
  claimants hold a context key of only whitespace cannot be cleared by a new override either, once a
  twin under a real name makes each source record ambiguous, because no entry can then name them
  (ADR 0008 amendments 2026-11-03).
- `store verify` now warns on a latent pair, an id the log holds under two identities with at most
  one side current. It used to pass such a store with nothing said. On a store with no fault each
  such id prints one WARNING `tracking_id_latent_pair` on standard error, naming the id and its
  first two holders, and verify still exits 0 with its `ok:` line unchanged, so exit 0 with no
  warning now means the log holds no id under two identities. A store with a fault prints what it
  did and says so once the fault is gone. Reports and `cases correlate` are unchanged, and no golden
  or id moves (ADR 0008 amendment 2026-11-04).
- `cases evaluate` no longer refuses every file once one of two claimants of an id goes stale. It
  counted every folded case, so an override naming a detection failure's id, or that failure's own
  override, refused even an entry about an unrelated case at `recorded history` once the same bytes
  were read under their right name, while `store verify` passed and every report succeeded. It now
  counts what a report would publish, so a case with no current group claims nothing, and this adds
  no refusal. A refusal at `recorded history` now means two current records already claim one id,
  and verify rejects that store. A refusal naming an entry is located at that entry, where it could
  read `recorded history` before (the same amendment).
- A failure or coverage stream's observation whose `observed_at` has no UTC instant, such as
  `0001-01-01T00:30:00+01:00`, ended `store verify`, every report from the store, `cases correlate`,
  `cases coverage`, `cases evaluate`, `cases attest-detection --case` on an evaluated case, `ingest
  --record-failed-imports` of a failed file when the clock is on a failure stream, and
  `EventRepository.append` in an `OverflowError` traceback, because such an observation's identity
  converts that clock. An artifact stream's was already named. `Observation` now refuses it as
  `ObservationClockError`, a `ValueError`: `store verify` names it as the audit fault
  `clock_out_of_range` at its sequence, those readers refuse it as `history_invalid`, and the
  repository refuses it as `EventContractError`. No command writes such a record and 0.3.0a0 has no
  such stream, so only a store written around the repository holds one (ADR 0008 amendment
  2026-11-02).
- The event contracts now refuse a JSON number stored as `1.0` or `1e+22` where they say `integer`,
  even one equal to an integer: `pain`, `targetRating`, `rating`, `sizeBytes` and
  `observationCount`. JSON Schema's `integer` admits it, so it passed its contract and
  `EventRepository.append` stored it, and then every fold refused it. `store verify` stopped outside
  its audit with `history_invalid`, or beside `event_metadata_invalid` named that fault alone. It is
  now `payload_contract_invalid` at its sequence, alone and beside any other fault, and the
  repository refuses it. Stored text in another spelling, such as `1e0`, is not the store's
  canonical JSON and stays `payload_not_json`. A reader of the field still refuses it, in the
  contract's words. For `pain`, `targetRating` and `rating` the reader's code changes from
  `history_invalid` to `event_contract_invalid`; for `sizeBytes` and `observationCount` it stays
  `history_invalid`. No command writes such a value, and a store holding one already failed `store
  verify`, so this stops nothing that worked (the same amendment).
- A case stream whose first event is not `case.created`, or that carries a second
  `case.created`, is now the `store verify` audit fault `case_stream_mismatch`, at the first event
  or at each later `case.created`, in the words every reader that folds the case refuses it with
  ("case ... begins with ..., not 'case.created'", "case ... carries unexpected event
  'case.created' at sequence N"). Alone, either used to stop `store verify` as `history_invalid`
  outside the audit, and `audit_history` raised on it; beside a fault no reader refuses, such as
  `event_metadata_invalid`, verify named that fault alone and passed over this one; beside any
  other fault it was not looked for. `EventRepository.append` still accepts a second
  `case.created`. The readers refuse both as before, as `history_invalid`, and
  `AUDIT_FAULT_CODES` gains the code (ADR 0008 amendment 2026-10-26).
- argparse's own usage errors no longer forge a line: an unrecognized or ambiguous argument was
  echoed as typed, so a newline in one printed a line of its own. Both commands' parsers, and every
  subcommand's, now print the error through the escape every other line passes through. The exit
  code is still 2, and an error that carries no control character prints exactly as before.
- The `stigroll` command prints its warnings, errors and `wrote` line through the same escape, so
  a newline or ANSI escape in a file name no longer forges a line, and a stdout or stderr that
  cannot encode a character writes it as a backslash escape instead of ending the run, as under
  `PYTHONIOENCODING=ascii` with a non-ASCII file name in the CSV roll-up. The roll-up itself is
  written as rendered, to stdout as to `-o`; its JSON is ASCII, and its UTF-8 output and the
  `ubuntu-host.md`, `mixed.csv`, `mixed.json` and `mixed-mapped.json` goldens are unchanged.
- A stored instant whose offset puts it outside the years `datetime` holds, such as an
  `observedAt` of `0001-01-01T00:30:00+01:00` on a case link, matched the contract pattern and
  then ended `store verify`, every report from the store and most `cases` commands in an
  `OverflowError` traceback. `parse_utc` now refuses it as a malformed instant ("timestamp is out
  of range, got ..."), so `store verify` names it as the existing fault `payload_contract_invalid`
  at its sequence, the readers refuse it as `event_contract_invalid`, and `cases
  attest-detection` warns and attests as before. Only a store another build wrote or one edited
  by hand holds such an instant, and every instant that converted before reads as before.
- The SARIF warning `execution_unsuccessful` said a failed invocation's "results are still read",
  which was false for a run refused at its driver, its automation id or another identity check:
  its invocations are read before those checks, and its results never are. It now reads
  "invocation reports executionSuccessful false; its results are read unless the run is refused".
  The code, level, location, parser version and every observation are unchanged. The
  `vdt-failed` and `historical-failed` goldens, JSON and Markdown, and one transcript in
  `examples/README.md` move by that text alone. A store an earlier build wrote keeps the old text
  in the diagnostics it stored, so its `report --db` still prints it, and re-ingesting the same
  file says `already_recorded` (ADR 0011 and ADR 0014 amendments 2026-10-26).
- A CKLB or XCCDF clock outside the years 1970 through 9000 UTC no longer ingests. The two readers
  used `parse_timestamp`, which kept any year, so the file read cleanly; with year 1 and a positive
  offset, or year 9999, every report of it then ended in an `OverflowError` traceback, on the
  stateless path and from a store. They now read through `parse_clock`, as the SARIF, HDF and
  CycloneDX readers do: such a clock, an offset carrying seconds, or an hour 24 other than 24:00
  counts as absent, as an unparsable one always has, and each present clock refused this way is
  named by the WARNING `source_timestamp_invalid` at its key (`completed_at`,
  `TestResult[0]@end-time`), in the words those readers use. The next clock key is still read, and
  otherwise the reading says its source time is missing. The spec's 24:00 reads as the next midnight
  on every interpreter, where only 3.14 read it. An offset carrying seconds was refused at append as
  `event_contract_invalid` and now reads as absent, with the warning. A store an earlier build wrote
  that re-ingests such a file says `already_recorded` and keeps its old clock, so that store's
  `report --db` can differ from a fresh stateless report for that file. No fixture or golden moved.
- A store an earlier build wrote with a clock no report can compute with no longer ends a reader in
  an `OverflowError` traceback. Three uses overflow, and each is refused where it would: a source
  clock whose UTC instant falls outside the years 1 to 9999 (year 1 with a positive offset, year
  9999 with a negative one); a detection time, from a source clock or an attestation, whose
  VER-TFR-EVU deadline would; and an evaluation `completedAt` whose VDR-TFR-PVR or VER-TFR-MAV
  deadline would (on or after 9999-06-23, which the 0.3.0a0 `cases evaluate` accepted). A report
  refuses the record as the ERROR `clock_out_of_range`, naming the case or observation and the
  stored clock, for any of the three. Only the first reaches the other commands: `cases coverage`
  refuses the observation as `clock_out_of_range`, and `cases correlate` refuses a link as
  `history_invalid` with nothing appended. `store verify`, which passed such a store, reports each
  one as the audit fault `clock_out_of_range` through the same predicate, under either class, at the
  observation, attestation or evaluation event. Clocks that computed before, year 1 with no offset,
  1969, 9001 and 9990 as source clocks and a `completedAt` of 9999-06-22 among them, report byte for
  byte as they did (ADR 0008 amendment 2026-10-25).
- The CLI clock flags (`--as-of`, `--from`, `--to`, `--detected-at`) and the instants of an
  evaluations file are read with the adapters' clock guard. A value over 64 characters is refused
  without being echoed, where the whole value was quoted; an offset carrying seconds and an
  instant outside the years 1970 through 9000 UTC are refused as `invalid_input`, where a year 1
  `--as-of` or a year 9999 `--detected-at` overflowed in the compiler; and the spec's `T24:00`
  reads as the next midnight on every interpreter, where only 3.14 read it. The KEV and inventory
  readers, which already held their instants to the same window, now pass the shared refusal's
  text on: an impossible date reads "must be an RFC 3339 timestamp" where it read "must be a real
  RFC 3339 instant".
- A newline, carriage return, line separator or ANSI escape in a file name or in stored text no
  longer forges a line in the `complyroll` command's text output. Every line it prints, on stdout or
  stderr, passes through one function that spells C0 and C1 controls, DEL, U+2028 and U+2029 as
  escapes; a tab is kept. This covers the diagnostics, the `ingest` summary, `validate`'s issue
  lines, `store verify`, and the actor and evaluator `cases history` prints, which a forged `error:`
  line used to reach both on the stateless path and from a store. JSON output already escaped them
  and is unchanged, and no golden moved. Markdown report files are not covered: they carry stored
  text as written.
- A stdout or stderr that cannot encode a character, as under `PYTHONIOENCODING=ascii`, no longer
  ends a `complyroll` run. `report vdt` to stdout crashed on the registered sign (U+00AE), and
  `ingest` crashed printing a non-ASCII file name after its store write had committed, so a saved
  write exited 1. A strict stream now writes such a character as a backslash escape, and a report on
  stdout spells it as a JSON `\u` escape, so it is the same document. UTF-8 output is byte for byte
  what it was.
- A duplicate key in an evaluations file, in a report `validate` reads, in the rule source and in
  a schema document is now quoted as a repr cut at 200 characters, where it was echoed raw, so a
  newline in the key forged a stderr line and a long key flooded one.
- An integer longer than the interpreter's digit limit in an evaluations file is refused as
  `invalid_input`, where it was `invalid_option`, and in a report `validate` reads as
  `report_malformed`, where it ended in a traceback. The rule source and schema readers refuse it
  as their own errors too.
- An input that is a symbolic-link loop no longer ends `report` in a `RuntimeError` traceback on
  Python 3.11. The input-overwrite check follows links with `os.path.realpath`, as 3.13 and later
  did, so the loop reaches the read that refuses it (`artifact_read_failed` for an artifact).
- The GHSA pattern now matches GitHub's format exactly: three groups of four from
  `23456789cfghjmpqrvwx`. It took the first three groups of an over-long chain
  (`GHSA-cfgh-jmpq-rvwx-2345` named `GHSA-cfgh-jmpq-rvwx`) and accepted any letter or digit. This
  narrows the `source_identifiers` the SARIF, HDF and CycloneDX adapters read under the same parser
  versions, as the CVE and CWE boundary fix did; no observation, tracking or artifact identity
  moves. A store an earlier build wrote that re-ingests such a file says `already_recorded` and
  keeps its old `source_identifiers`, so that store's `report --db` can differ from a fresh
  stateless report for that file. No fixture or golden moved (ADR 0011, 0013 and 0016 amendments
  2026-10-25).
- Identity checks and evidence sanitizing no longer depend on the interpreter's Unicode database.
  They read a frozen Unicode 16.0.0 category table (`adapters/categories.py`), which every caller of
  `identity_problem` and `sanitize` shares: the SARIF, HDF and CycloneDX adapters, the KEV and
  inventory readers, and the detection-failure and duplicate-artifact diagnostics. The CKLB, CKL and
  XCCDF readers call neither. U+13439 to U+1343F, unassigned in 3.11's 14.0.0 database and format
  controls from 15.0.0, are now refused in an identity on 3.11 as on 3.14, on re-ingest and in a
  stateless report, and `sanitize` strips them from evidence text on 3.11, where earlier builds on
  3.11 accepted and kept them. A store holding one still reads and verifies, since neither path
  checks identities (ADR 0016 amendment 2026-10-25).
- `FailureClassification` now refuses an execution failure whose codes lack
  `execution_unsuccessful`, an empty code set, a `side_record` that is not a bool and a clock with
  no UTC offset. No adapter builds any of them.
- Stored text that is not valid UTF-8 no longer reads as `store_unavailable` quoting the bytes,
  in every command and in `store verify`, and text such as "database is locked" in that column no
  longer reads as a busy store. Reads refuse it as `store_integrity`, naming the column and never
  its text, and `store verify` reports the row as `event_text_invalid` and walks on past it. A
  schema object the store never created whose name or SQL is such text is refused by every open
  the same way, and `store verify` reports it as `schema_text_invalid` (ADR 0004 amendment
  2026-10-21, second).
- A refusal, fault or warning that quotes a stored value now cuts it at 200 characters and gives
  its full length, as the artifact and failure identity checks already did: a contract issue's
  value, unexpected keys and JSON pointer, a `case.created` tracking id on the wrong stream, the
  keys of a `metadata_breaches` message, a repeated observation id, a stream id a stream-id parse
  quotes, a provider tracking id in `identification_retained` and the effective-id refusal, and
  a stored name in a store message, which used to be quoted whole up to 500 characters. A
  5155-character tracking id made `store verify` print 10,667 bytes; it now prints 795. A
  contract error renders its first 10 issues and then "and K more", where it rendered every one:
  20,000 non-strings in one stored list made a 1,257,829-character message, now 677 bytes. A
  list of unexpected keys shows its first 10, in jsonschema's sorted order, the same way:
  30,000 short extra keys made a 300,173-character line. Four store messages still quote a name
  the caller passed, held to 500 characters by the name rule: the stream id in a concurrency
  error and in a stream page's version gap, the projection name in a checkpoint concurrency
  error, and the event id in a refused insert.
- A sequence counter lowered below the last stored row, or deleted, no longer reads "event history
  was truncated", the words for a counter ahead of it. It reads "the sequence counter is behind
  the event history", at open, at append and in `store verify`, under the same
  `sequence_counter_mismatch`.
- `SQLiteEventStore.get_projection_checkpoint` no longer runs `int()` on a stored count, which
  raised on text the column's `CHECK` lets through and truncated a real. The reader and the
  compare-and-swap refuse a count that is not a non-negative integer, and the reader a time that
  does not parse, as `EventIntegrityError`, and `store verify` reports such a row as
  `projection_checkpoint_invalid`. No command reads a checkpoint.
- An insert that a trigger the store never created aborts no longer reads "conflicts with
  committed history". The append names SQLite's reason, cut at 200 characters; only a UNIQUE key
  is still called a conflict. Such a trigger is still not refused at open or by `store verify`.
- Re-ingesting a recorded detection failure that this build classifies another way, such as a log
  an earlier build recorded as content, no longer prints a `detection_failure_recorded` notice
  naming the class this run would mint. The notice names the class the stored head records, on a
  hold's rerun too.
- An event past one of the store's caps (1 MiB, 64 levels of nesting, or 100,000 values) no longer
  ends a command in a `ValueError` traceback. An evaluations file whose rationale ran past 1 MiB
  reached it through `cases evaluate`. It is the refusal `event_too_large`, exit 1, and nothing is
  appended. The store raises `EventPayloadLimitError`, which is still a `ValueError`.
- A case stream whose id names no tracking id, such as `case/foo`, no longer ends
  `store verify`, `report ... --db`, `cases list`, `cases evaluate` or
  `cases attest-detection` in a `ValueError` traceback. The readers refuse it as
  `history_invalid` and `store verify` reports it as `case_tracking_id_mismatch`, once per
  stream (ADR 0008 amendment 2026-10-21).
- A detection failure's system record edited to disposition `pass`, to a severity, to a source
  identifier, or to an evidence id other than its digest's own no longer verifies clean and
  drops out of `detectionFailures`, and one edited to another title or a description no longer
  verifies clean and prints the edited title in the report. `store verify` reports each as
  `failure_stream_mismatch` and every report from the store refuses it, as a gap record's fixed
  fields already were.
- A store whose schema marker was lowered below a migration record no longer ends
  `ingest --record-failed-imports` in `store_unavailable` "UNIQUE constraint failed". The
  append that would mark the store refuses it, naming the record and the marker, and changes
  nothing (ADR 0004 amendment 2026-10-21).
- An HDF profile that failed to load no longer vanishes when another profile in the same
  document loads. InSpec writes such a profile with `status: "failed"` and `controls: []`, so it
  yielded no observation and raised `profile_not_loaded` alone: the document imported as
  successful, `--record-failed-imports` recorded nothing, and the coverage block read the target
  as verified. It now also raises WARNING `execution_unsuccessful`, as a failed SARIF invocation
  does, so with the flag it is an execution-class system record and case beside the loaded
  profile's observations and the run exits 3, and on its own it is the execution class where it
  was the content class. A skipped profile, which InSpec writes for an unsupported platform,
  stays a WARNING, and a failed profile that still lists controls is unchanged. The HDF parser
  version is `2`, so every HDF observation identifier moves; no release carried the adapter (ADR
  0013 amendment of 2026-10-19).

- A SARIF run with no results no longer becomes a clean-run PASS when the same log says the run
  did not complete: an invocation that declares `executionSuccessful: true` beside a nonzero
  `exitCode`, an exit signal, or an `error`-level tool execution or configuration notification
  (`execution_errors_reported`); a `conversion.invocation` that does not declare a clean
  execution (`conversion_unverified`); or results that may live in
  `externalPropertyFileReferences` or the log's `inlineExternalProperties` (`results_external`).
  Each used to mint a PASS that the coverage block read as a verification of the scope. Such a
  run now behaves as an unverified empty run does, so a log holding nothing else is
  `no_observations` plus `clean_run_unverified`, whose text now reads "SARIF log has a run with
  no results that cannot be verified as clean, which is not a clean run". The log-level
  `inlineExternalProperties` member, whose results were dropped with no diagnostic, is now
  WARNING `inline_external_properties_ignored`. Runs with results read exactly as before, and no
  golden moves (ADR 0015 amendment of 2026-10-17).
- Re-ingesting bytes whose artifact stream was opened by a parser that read them into another
  observation count, as a store written before the clean-run change can hold, is refused as
  `history_invalid`. The resume path, meant only to finish a stream a crash left short, used to
  append the difference, after which every `report --db` failed with `artifact_overfull`.
- A KEV catalog whose file name is not UTF-8, or carries a control character, is refused as
  `invalid_input` before the compile. It used to end the run in a `UnicodeEncodeError` traceback
  when the report was written. A lone surrogate escape such as `\ud800` in the evaluations file
  is refused the same way at parse, as it already was in every artifact, KEV catalog, and
  inventory.
- A report write that failed for any reason but an operating-system error, such as text that
  cannot be encoded, left its temporary files beside the destination. Every staged file is now
  removed whatever stops the write, as the ADR 0007 amendment promises.
- The bundled rules and schema files and the test fixtures are now marked `-text` in
  `.gitattributes`, so a checkout with `core.autocrlf` cannot rewrite their line endings and
  break the digests the loader verifies and the goldens record.
- A compiled Vulnerability Detail Report is now byte-identical across any argument order, on the
  stateless path and the persisted path alike. Four things echoed the order the operator named
  files in: the artifact manifest, the ingest diagnostics and the unresolved-observation
  diagnostics, the members of a vulnerability that spans several files, and the election of the
  surviving reading when two files carry identical bytes under different names. The last two
  reached the report's content rather than only the order of a list, since a group's `title` and
  `description` take the first non-empty value found while walking its members. Each list is now
  ordered by its own content: artifacts by `(name, sha256)`, diagnostics by
  `(code, location, message, level)`, and group members by
  `(resource_type, resource_id, source_artifact_name, observation_id)`. Verified by a randomized
  permutation audit over a deliberately hostile artifact set, across the stateless path, the
  persisted path, and the two compared against each other. The goldens moved by permutation only.
  The event log is deliberately not order-independent: two stores built by ingesting the same
  files in opposite orders differ in bytes and in sequence, both verify clean, and both rebuild
  the identical report.
- A store edited in place so a name, a version, or the sequence counter holds something `append`
  never writes, or so a JSON column breaks a rule `append` applies to JSON, is now refused with a
  coded error (`store_integrity` for those columns) instead of crashing or reading as valid. Every
  command but `store verify` checks `stream_version` and the sequence counter when it opens the
  store. `ingest` without `--record-failed-imports` and
  `cases history` read only the streams they append to or show, so that `ingest` can still
  append, and `cases history` can still show a case, while a name, `event_version`, or JSON value
  of this kind sits on another stream; `store verify` checks every row. A stream id carrying a
  parser version of 4301 digits or more, an integer in stored JSON past the
  interpreter's 4300-digit limit, JSON nested past the recursion limit, text in `stream_version`
  or `event_version` or a number there past the range of a double, and text in the sequence
  counter each ended `report --db`, `cases correlate`, and `ingest` whenever it read the row
  (every run for the counter and `stream_version`) in a Python traceback, and all but the parser
  version crashed `store verify` too. A lone surrogate escape in a stored payload ended
  `report --db` in a traceback while `store verify` reported nothing wrong. A stored name over 500
  characters that broke nothing else used to read as valid. So did an `event_version` below 1 in
  `cases list`, which decodes only case streams, on any other stream. On a case stream, and in
  `report --db` and `store verify` on any stream, such a version was caught only as an
  unpublished contract version; the table's `CHECK` refuses such a version unless the writer
  turned on `PRAGMA ignore_check_constraints`. A second `sqlite_sequence` row for `events`, added
  after SQLite's own, read as valid in every command and in `store verify` whatever it held,
  because each check read only the first row. `store verify` now reports
  `event_name_invalid` and `event_version_invalid`, and reports the JSON and counter cases as
  `payload_not_json` and `sequence_counter_mismatch`. A text column that is not valid UTF-8 is
  refused as `store_unavailable`, and that message can quote the stored text. Store integrity
  errors never repeat a name outside the append grammar: the refusal of the name gives the rule
  it breaks, and a message that identifies its event or stream for another fault, such as a
  version gap or a digest mismatch, gives its length or storage class. The artifact and failure
  identity checks cut a quoted payload value at 200 characters. Stored timestamps are still
  parsed rather than checked against the format `append` writes. A schema marker rewritten to a
  negative number ended `ingest`, `cases correlate`, `cases attest-detection`, and
  `cases evaluate` in a Python traceback (`KeyError`) when they had work to append, and read as
  valid in `report --db`, `cases list`, and `cases history`; each now refuses it with
  `store_unavailable`. `store verify` passed a store with a foreign application id. It passed a
  negative marker or a marker of 0 unless the store held a failure stream, which failed only as
  `failure_schema_unmarked`. It passed a marker above the supported range unless the store was
  still at schema 1, which failed only as `migration_missing`. It now reports a marker outside
  the schemas this build opens as `schema_version_unsupported` and a foreign application id as
  `application_id_mismatch`. It also passed a store holding a row numbered below 1, which every
  other command refused at open. It ended in a traceback on an `events` table rebuilt so
  `sequence` held text (`ValueError`) or without a column the walk reads (`IndexError`), and on a
  migration table rebuilt to hold a version such as `'1x'` at schema 2 (`ValueError`). Without its
  `version` column, the migration table ended it in a store error that dropped the schema faults
  already found. It now reports the row as `sequence_gap`, and reports a table rebuilt without a
  column `append` writes or with text in `sequence` as `schema_object_altered` without walking
  it. It reads the migration table only when it has its `version` column, and counts a record
  only when that version is an integer. Stored JSON is checked against the 1 MiB cap `append`
  applies as the text it stores, and against the other rules as the value it decodes to rather
  than as the text `append` writes, so whitespace under the cap and duplicate object members
  still read, the decoder keeping the last one.
- `.arf`, the suffix OpenSCAP gives its ARF output, was refused unread while the CLI help text on
  the same argument promised ARF support. It now dispatches by root element exactly as `.xml`
  does, so a valid ARF is accepted under either suffix and a misnamed CKL still reaches the CKL
  adapter. Observation identity hashes the artifact digest and not its name, so anyone who worked
  around this by renaming a file will not get duplicate cases when they stop.
- A lone surrogate code point in a JSON string or object key (`"\ud800"`) passed the bounded JSON
  parser and then crashed the report writer and the event store on `.encode("utf-8")`, for any
  JSON artifact. `parse_json_bounded` now refuses it during the walk it already does, and the
  dispatcher reports `artifact_parse_failed` with the code point named. Verified by parser tests
  in `tests/test_safeio.py`.
- A CVE or CWE id run straight into an ASCII letter or digit was cut out of its token rather than
  refused: `CVE-2024-1234evil` named `CVE-2024-1234`, and `CWE-79suffix` named `CWE-79`. The two
  patterns in `adapters/common.py` ended on a digit boundary while the comment above them promised
  a token boundary, which the GHSA pattern beside them already kept. Both now end as GHSA does, so
  a letter or digit after the number names no identifier, and punctuation, an underscore, or a
  character outside ASCII still ends the token. This changes the `source_identifiers` the SARIF
  adapter reads (ADR 0011 Decision 5, recorded in its 2026-09-29 amendment), and the HDF adapter
  shares the patterns. The KEV clock reads the same identifiers, so such a token no longer matches
  a catalog entry either. Verified by `tests/test_sarif.py`; no fixture carries such a token, and
  every golden is byte-identical.
- The `duplicate_artifact` WARNING embedded both file names exactly as supplied, so a control or
  format character in a name reached the report's diagnostics and its Markdown twin, and neither
  name was capped. Both names now pass through `diagnostic_text`, which the adapters' diagnostic
  paths and the failure diagnostics already use. A plain file name comes back unchanged, so every
  golden is byte-identical. Verified by `tests/test_reports.py` with a name holding a control
  character and a name past the 512-character cap.
- An `evaluation_ambiguous` refusal always ended "add contextKey or sourceType", even for an entry
  that already gave one of them. It now names only the keys the entry leaves out: "add
  contextKey" when it gives `sourceType`, "add sourceType" when it gives `contextKey`, and both
  when it gives neither. The stateless report and `cases evaluate` share the text
  (`EvaluationMatch.ambiguity_remedy`). Every golden is byte-identical. Verified by
  `tests/test_reports.py` and `tests/test_history.py`, each with all three shapes.
- A SARIF run with no usable driver, or with a driver name the identity rules refuse, returned
  before its invocations were read, so its failed invocation was never seen. Under
  `--record-failed-imports` a log whose only failed invocation sat in such a run was recorded as
  a `content` failure at the as-of instead of an `execution` failure at the invocation's own
  clock, and a log with a failed invocation in another run took that run's clock even when this
  one was earlier. The `external_properties_ignored` warning, the invocations and the failed
  invocation's clock are now read before the driver check (ADR 0014 amendment 2026-10-14,
  second), so a run refused at its driver also reports `execution_unsuccessful` when an
  invocation failed, any `source_timestamp_invalid` for its invocations, and
  `external_properties_ignored` when it carries external references. When no failed invocation
  declares a usable clock, the `execution` failure is at the as-of. A run with a usable driver
  reports the same diagnostics in the same order as before, and every golden is byte-identical.
  Verified by `tests/test_failures.py`, with eight driver shapes and a two-run log, and by
  `tests/test_cli.py` on the stateless and persisted paths.

### Added

- `complyroll.reports.REPORT_DIAGNOSTIC_CODES`, the closed set of 61 codes a diagnostic line
  carries, as `AUDIT_FAULT_CODES` is for `store verify`. `tests/test_report_codes.py` reads the
  source and holds every site its scan can read to the set and the set to what it finds. Its
  docstring lists the shapes found that it cannot see, which is not a closed list. There is no
  run-time check, so no new refusal (ADR 0015 amendment 2026-10-27).
- CycloneDX SBOM adapter (ADR 0016). `*.cdx.json` files, and bare `.json` files whose `bomFormat` is
  `CycloneDX`, are read as CycloneDX 1.4 to 1.7 JSON under parser `complyroll.cyclonedx` version 1
  and source type `cyclonedx`. A vulnerability becomes one OPEN observation per affected package, on
  a new `package` resource whose id joins the subject's lineage (its name without tag or digest) to
  a version-free package key built from the purl by a frozen qualifier strip set and per-type case
  table, so an upgrade or a retag keeps the row and the case. A case is one CVE from one tool. Each
  document adds one observation of its subject, `cyclonedx.bom`: NOT_REVIEWED for an inventory
  (`vulnerabilities_absent`) and for an empty vulnerability list whatever tool is named
  (`match_unverified`), PASS only when a vulnerability record with no supplier judgment resolves to
  a component the document lists other than its subject, so a clean scan never verifies a coverage
  clock yet. A `justification` or a `detail` with no state is a judgment, and an `affects` entry
  that marks the installed version `unaffected` never counts toward that PASS. Coverage reads only
  that observation of a CycloneDX document, and only a PASS one verifies. A vulnerability document
  that names no tool is ERROR `invalid_bom`; a standalone VEX document, a malformed inventory or
  empty BOM (an unusable tool name or scope id included), and a non-array `vulnerabilities` are
  refused as formats and stop the run under every flag. Memory does not grow with components sharing
  one bom-ref times the `affects` entries naming it, and each install's texts are cleaned once per
  document, so CPU does not grow with purl length times the vulnerabilities naming it. Embedded VEX
  analysis is recorded and draws a warning per claim, and never moves a disposition. Detection time
  is `metadata.timestamp`. The coverage reader skips `package` observations and the inventory
  refuses `resourceType` `package`. New goldens `vdt-cyclonedx`, `historical-cyclonedx`, and
  `vdt-cyclonedx-coverage`; every earlier golden is byte-identical. SPDX is not read.
- Coverage gaps become cases (ADR 0015, PR 3, Decisions 19 to 40). A coverage window that closed
  with no verification recorded can now be recorded as a system-generated observation, and so a
  vulnerability case, on both paths. The gap observation carries a reserved source type, the
  stream id `coverage/<fingerprint>` (one stream per gap), the window under `coverage.*` in its
  metadata, and the title `coverage-gap: <rule> window for <resource> closed <instant> with no
  verification recorded (VDR-CSO-FAV)`; a case per rule and job, or per sample group, holds
  every member window. Stateless: `report vdt`, `report avi`, and `report historical` take
  `--record-coverage-gaps` beside `--inventory`, the window rows gain `recorded` and
  `trackingId`, and the run exits 3 when it records a gap, as `--record-failed-imports` does for
  a failure, each flag answering for its own kind; a failed publish still exits 1. The flag is
  refused without `--inventory` (`invalid_option`) and beside `--db`. Persisted:
  `complyroll cases coverage --db STORE --inventory FILE --as-of T --class B|C [--calendar-tz Z]`
  derives the windows the report derives and appends each gap as a coverage stream
  (`coverage.recorded` version 1) at store schema 4, with migration record 4; it exits 3 when it
  records and 0 when a rerun appends nothing, the first recorded payload standing even when the
  inventory digest differs, and a recorded gap becomes a case after `cases correlate`. An
  evaluation closes a gap by the full triple with the context key `<rule>:job:<job>`, else
  `<rule>:resource:<type>:<id>`; a gap entry without it is refused
  (`evaluation_context_key_required`), as every reserved source type now is on both paths, and
  one dated before the window closed gets a gap remedy. A lone match on a detection process
  failure or a coverage gap that names `sourceRecordId` and `contextKey` without `sourceType` is
  now refused as `evaluation_context_key_required` too, and the refusal names each key the entry
  leaves out. Dispositions keep parity with failures,
  so an `accepted` gap is listed in the AVI. A report from a store at schema 4 with an inventory
  is gap-aware: a derived gap the store has not recorded is noted `coverage_gap_unrecorded`; a
  stored gap this run does not derive is noted `coverage_gap_contradicted` when a verification
  lies inside its window (a `false_positive` disposition is the remedy) or
  `coverage_gap_unmatched` otherwise, and the case stays in the report either way.
  `store verify` gains five audit codes for coverage streams (`coverage_incomplete`,
  `coverage_overfull`, `coverage_stream_mismatch`, `coverage_identity_breach`,
  `coverage_schema_unmarked`), and an older build refuses a schema 4 store with
  `database schema 4 is newer than supported schema 3`. A retired entry stays expected and keeps
  its status; `decommissionedAt` is the signal (Decision 19). New
  `examples/evaluations-coverage.json` and four goldens,
  `tests/golden/vdt-coverage-gaps.{json,md}` and `tests/golden/historical-coverage-gaps.{json,md}`;
  every existing golden is byte-identical.
- Coverage and freshness evidence against an information resource inventory (ADR 0015, PR 2).
  `complyroll report vdt`, `report avi`, and `report historical` take `--inventory FILE`, a
  `complyroll.inventory` JSON document listing the resources the provider expects its detection
  processes to reach. It is read locally through a bounded reader (8 MiB, 20,000 resources, JSON
  depth 16, every field checked, a JSON null read as absent), never stored, allowed beside
  `--db`, and named in the report by its raw-byte SHA-256, size, and entry count. Each entry's
  attributes select its clocks from the pinned dataset: `VDR-TFR-MVX` for a machine entry,
  `VDR-TFR-NMV` for a non-machine entry, which only operator attestations verify, `VDR-TFR-PDD`
  or `VDR-TFR-PCD` by `driftLikely`, and `VDR-TFR-PSD` per sample group. A clock anchors on the
  latest verification at or before `--as-of`, else on the entry's `expectedSince`, and a lapse
  is one window. Examined is not verified: NOT_REVIEWED, ERROR, and UNKNOWN never verify, and
  untimed evidence, which includes every CKL and STIG Viewer CKLB observation, never anchors a
  clock. Each clock reads `unanchored`, `missing`, `undetermined`, `stale`, or `current`, the
  first that applies, and observed resources the inventory omits are listed as unregistered.
  Every report gains the `x-complyroll.coverage` block and a Markdown `## Coverage` section after
  Inputs, with fixed text saying a current status is not a compliance finding, and the persisted
  report is byte-identical to the stateless one. An unknown drift likelihood takes
  `VDR-TFR-PDD` with WARNING `drift_likelihood_unknown`, once per entry. A second `--inventory`
  (`invalid_option`), a refused file (`invalid_input`), and a pinned dataset that lacks a
  coverage rule (`coverage_rule_unavailable`) each exit 1 and write nothing. A lapsed window
  opened no case and changed no exit code in this pull request; the entry above adds both. New
  `examples/inventory.json` and four goldens: `tests/golden/vdt-coverage.{json,md}` on the
  official fixture set, and `tests/golden/vdt-coverage-timed.{json,md}` on two clocked SARIF
  logs and `tests/fixtures/inventory-timed.json`. Every existing golden is byte-identical.
- A SARIF run that reports no results is now evidence instead of an error (ADR 0015 decision 1,
  backlog item 9). A run with `results: []` whose every invocation declares
  `executionSuccessful: true` yields one artifact-origin PASS observation of the scope it names
  (`image:<name>` when the run declares an image, `scan:<repository uri>` when it names a
  repository and no image, else `scan:<driver>`), with record id
  `sarif.run`, the driver's automation key as its context, the run clock as `observed_at` or the
  usual missing-timestamp warning, and a fixed description saying the tool ran and found nothing
  it was configured to report, which is not evidence that the scope is clean. The observation's
  identity is the ordinary artifact fingerprint, so the same bytes re-ingest as
  `already_recorded`, it rides the artifact stream with no contract or schema change, and
  correlation never turns it into a case. A clean log therefore ingests on both paths and exits
  0, with or without `--record-failed-imports`, instead of failing the whole run with
  `no_observations`; the `clean_scan` refusal of ADR 0014 Decision 2 is unreachable and retired.
  A run with no results whose invocation failed still mints nothing and stays the execution
  failure ADR 0014 records; one whose invocation never declares `executionSuccessful: true` is
  WARNING `execution_unverified`, mints nothing, and stays `no_observations`. A result whose rule
  id spells `sarif.run` takes its observation over the clean candidate (INFO
  `clean_run_superseded`). Every existing golden is byte-identical. New fixture
  `tests/fixtures/clean-run.sarif`; ADR 0011 Decision 13 and ADR 0014 Decision 2 carry dated
  amendments.
- An ARF fixture and adapter tests. ARF was advertised in the README, the help text, and the
  adapter docstring with no fixture and no parse-level test behind it. The fixture nests its
  `TestResult` five levels down behind a sibling OVAL report, splits the asset identity between
  the ARF assets block and the XCCDF target, and carries an unevaluated rule in an embedded
  benchmark, so a document-scoped identity or identifier sweep fails the tests rather than
  passing them quietly.
- The Accepted Vulnerability Information report and the Historical VER Activity report
  (ADR 0010). The record compiler now builds one period-agnostic `CompiledRecordSet` from
  either path, and three projections read it: `project_vdt`, `project_avi`, and
  `project_historical`. `complyroll report avi` and `complyroll report historical` compile
  each report from scanner artifacts and an evaluations file or, with `--db`, from a store;
  the historical command takes no `--from` or `--to`, and each writes the JSON document and an
  optional Markdown twin. The accepted-vulnerability report selects accepted records by their
  activity instants in the period, counts the rest in `excludedByPeriod` and the active
  records in `activeNotReported`, and takes the acceptance instant from the evaluation's
  `completedAt`. The historical report is a periodless snapshot of every record as of
  `--as-of`, split on acceptance, with `finalDisposition` distinguishing a disposed record from
  an open one. `examples/evaluations-accepted.json` adds one accepted entry to the shipped
  evaluations file, and four goldens, `tests/golden/avi-fixtures.{json,md}` and
  `tests/golden/historical-fixtures.{json,md}`, pin the bytes. Verified by schema validation
  against the bundled `0.1.1` documents, by the goldens on both the stateless and the rebuilt
  path, by agreement between the two paths across reversed ingest order and every ingest
  permutation of a shared fleet case, and by a test that records the same evaluations in two
  stores eleven days apart and proves the report bytes are identical, so the store's
  `recordedAt` never reaches a report.
- A SARIF 2.1.0 adapter (ADR 0011). `report vdt`, `report avi`, `report historical`, and `ingest`
  now accept `.sarif` files, and names ending `.sarif.json`, from Trivy, Grype, Semgrep, CodeQL,
  Checkov, or any conforming producer, beside the STIG checklists. Each result becomes one
  observation per located resource: the driver name is the source tool, the rule identifier
  resolved in the spec's order (an index, then `rule.guid`, then a lone exact id match, never a
  prefix) is the source record id, the located file, image path, or logical name is the
  resource, scoped by the image or repository the run declares, and the driver name plus the
  automation category is the context key, through the unchanged nine-input identity of ADR 0002.
  Results that share an identity inside one artifact fold into one observation with an
  occurrence count and capped region lists. The caps count characters, not bytes, so a log that
  fills them with four-byte text, or with quotes and backslashes that JSON escapes twice inside a
  list, reaches the 512 KiB ceiling on one folded observation's canonical JSON, and that artifact is
  refused on both paths, before the event store's own cap can. A suppressed result stays open with
  its suppression recorded in metadata and a warning on the artifact, `baselineState` never moves a
  disposition, `kind: open` is recorded as unknown so every report flags it, and scanner severity is
  recorded as evidence and never sets PAIN. An integer `security-severity` is range-checked before
  conversion, so an integer too large for a float is invalid rather than an overflow, and a string
  must be an ASCII decimal, so `0_9` or another script's digits never band as CRITICAL. A
  `ruleConfigurationOverrides` level applies from the result's own invocation when the entry's
  descriptor reference resolves, by the same rules as a result's, to the result's own descriptor,
  the first such entry winning; the reference's id counts only when it has no index and no guid that
  names a descriptor, and then only if one descriptor alone has it, so descriptors that share an
  id each keep their own level. Clocks are kept only from 1970 through 9000 UTC, the spec's hour 24
  is read as the next midnight on every interpreter, a leap second or a date alone is refused, and
  of two spellings of the earliest instant under different offsets the one whose text sorts first is
  kept, so no order of results, runs, or invocations changes an observation's `observed_at`. Message
  placeholders, location links, and CVE, GHSA, and CWE identifiers take ASCII letters and digits
  only, and link text reads the spec's escaped brackets and backslashes in one linear pass; a
  message substitutes at most 1,024 placeholders, an observation keeps at most 64 identifiers, and a
  region line or column above 2**31 - 1 is absent. Diagnostics are coalesced per code per artifact
  with occurrence counts and the first JSON paths, each path and detail sanitized and cut at 512
  characters and each detail read from a bounded part of the value without sorting it, so one
  artifact's diagnostics stay within about 56,000 characters whatever the input's size. A run's
  shared rule and component data is resolved once, each shared tags, `deprecatedIds`, or
  `repoDigests` list and each of a result's own lists and fingerprints is cut once to the items a
  fold can keep, each shared uri and each descriptor id a result takes as its rule identifier is
  checked once, and each override entry is resolved to its descriptor once, so a result's cost is
  bounded by the caps rather than by the size of a template, list, or value it shares, or by the
  size of its own lists once for each resource it names. An artifact's observations are capped
  together at 256 MiB of canonical JSON, the same way on both paths. Six synthetic fixtures
  (`trivy-image`, `grype-image`, `semgrep-code`, `codeql-repo`, `checkov-iac`, and
  `sarif-spec-corners`) and two goldens (`tests/golden/vdt-sarif.json` and `vdt-sarif.md`) hold the
  behavior. Verified by the 271 tests in `tests/test_sarif.py`, by the goldens on the stateless
  path, and by the persisted path and the replay reader rebuilding the same report from history byte
  for byte.

- CISA KEV enrichment (ADR 0012). `complyroll report vdt`, `report avi`, and `report
  historical` take `--kev FILE`, a CISA Known Exploited Vulnerabilities catalog JSON feed the
  operator downloads out of band; it is read locally, never fetched, never bundled, and never
  written to the store, so it applies to the stateless path and the `--db` path the same way and
  the two paths stay byte-identical. A record is a KEV when one of its `CVE-` source identifiers
  equals a catalog `cveID` exactly and that entry's `dateAdded` is on or before the UTC date of
  `--as-of`. The clock uses the catalog's `dueDate` literally, ends at the midnight that begins
  the following UTC day, ignores `--calendar-tz`, starts at `dateAdded` under the new `catalog`
  anchor, and stops only on a remediated or false-positive record, so a fully mitigated KEV keeps
  running, which is what `VDR-TFR-KEV` requires. One clock per record binds to the earliest due
  date and, on a tie, the lowest `cveID`, while every matched entry is listed. Each record's
  `x-complyroll` gains a `kev` block, null when nothing matched, with the bound CVE, the due date
  and instant, `satisfied`, `pastDue`, a status of `open`, `pastDue`, `accepted`, `remediated`, or
  `falsePositive`, and the matched entries; the report extension gains `kevSource`, naming the
  catalog's file name, raw-byte SHA-256, size, version, release instant, declared count, and the
  entries this run considered. The Markdown twin gains a Provenance row carrying the digest, the
  Summary rows `Known exploited, CISA KEV` and `Past a CISA KEV due date`, a `Known exploited`
  detail line per record, and the `VDR-TFR-KEV` deadline row. Seven diagnostics report what the
  catalog did: a catalog released after `--as-of` and a policy with no `VDR-TFR-KEV` stop the run,
  a catalog more than three days old and a record whose identifier list may have been truncated
  warn, and entries dated after `--as-of`, a run with no CVE identifiers at all, and a run where
  none matched are reported as information. The catalog is read through the bounded reader at 8
  MiB, 20,000 entries, and JSON depth 16, validated field by field with every date checked against
  an ASCII pattern before it is parsed and every year held between 1970 and 9000, and any failure
  refuses the run as `invalid_input` with a message that starts "KEV catalog". A second `--kev` is
  refused rather than silently applying the last one, and naming the catalog as an output is
  refused as an input overwrite. Six goldens, `tests/golden/vdt-kev.{json,md}`,
  `avi-kev.{json,md}`, and `historical-kev.{json,md}`, and two synthetic SARIF fixtures with a
  synthetic catalog whose every identifier is `CVE-2099-*` hold the behavior; the fourteen
  existing goldens are byte-identical, which is the proof that a run without `--kev` changed
  nothing.

- InSpec HDF adapter (ADR 0013). `complyroll ingest` and every `report` command read the Heimdall
  Data Format that InSpec's `json` reporter writes and that `saf convert` writes from Nessus, Trivy,
  and other scanners. A name ending `.hdf.json`, in any case, goes to the new adapter; a bare
  `.json` file parses as before and goes to it only when the parsed root has no `stigs` member, a
  `profiles` array, and a `platform` object, so every checklist keeps its dispatch and a bare
  `.json` that fails to parse is still attributed to CKLB. A checklist saved under a `.hdf.json`
  name is refused with a message that names its `stigs` member and says to read it under a `.cklb`
  or `.json` name, since the name alone decides the adapter. Each control that survives overlay
  shadowing is one observation of source type `hdf`, keyed by its id under the name of the root
  profile it hangs under, on `target` `platform.target_id`, or on `scan` and the root profile name
  when the document declares no target. A result reads OPEN when it failed, PASS when it passed,
  NOT_REVIEWED when it was skipped, and ERROR when it errored or carries a backtrace whatever its
  status, since InSpec writes a check that raised as its RSpec status plus a backtrace. A control
  takes its highest-ranked result, OPEN first and then ERROR, so an observed failure is never hidden
  by an errored sibling; a control with no results is ERROR, and a control with impact 0 is
  NOT_APPLICABLE with an INFO line naming what its results would have read. That line counts only
  copies that survive shadowing, so an overlay's empty wrapper copies add nothing to it, and each
  copy it names yields an observation unless the artifact fails closed. Impact 0 decides before
  the rule that reads a control under a profile that did not load as ERROR.
  A waiver and a `saf attest apply` attestation are recorded as metadata with a warning and never
  move a disposition by themselves; the attestation's appended result counts, but its clock and its
  author do not. Either member counts when it is present and non-empty, whether or not it is an
  object: a list, a string, `true`, or a number records `waived` or `attested` without the scalars
  only an object can carry, and the warning names the member as not an object rather than reading
  the attestation's marker result as an ordinary one. Severity comes from the `severityoverride`
  tag, the `severity` tag, or InSpec's impact bands, and an impact that is not a number from 0 to 1
  is warned about and ignored before any arithmetic, so a 400-digit integer cannot crash the run.
  `observed_at` is the earliest result `start_time`, and a converted document, which writes `""`,
  needs `--detected-at` or `cases attest-detection` like any clockless artifact. An overlay's empty
  wrapper copies are shadowed by the copy that carries results, found by walking `parent_profile`
  rather than `depends`; a dangling parent or a cycle refuses the artifact. A waiver or an
  attestation on a shadowed wrapper copy passes whole to the copies that carry results when none of
  them carries its own, the outermost wrapper first, so the warning that says it is recorded stays
  true; a leaf result that spells the attestation marker is still read as an ordinary result,
  because the marker rule reads only the leaf's own member. When copies fold into one observation,
  the waiver fields come whole from the first copy in content order that carries a waiver and the
  attestation fields whole from the first expired attestation, else the first attestation, so no
  observation mixes two copies' fields, and `truncated` names only a cut in a value the observation
  keeps. CCIs, CVEs, GHSA ids, and CWEs are identifiers, and NIST tags are metadata. A JSON object
  key that repeats, in this or any other JSON artifact, is now quoted and cut in the refusal
  message, so an untrusted key can no longer write a control character to the terminal. Four
  synthetic fixtures (`inspec-linux-host.hdf.json`, `saf-trivy-image.hdf.json`,
  `inspec-overlay.json`, and `hdf-spec-corners.hdf.json`) and two goldens
  (`tests/golden/vdt-hdf.json` and `vdt-hdf.md`) hold the behavior. Verified by the 215 tests in
  `tests/test_hdf.py`, by the goldens on the stateless path and from the store's history in all six
  ingest orders of the three golden fixtures, and by 1,581 tests on Python 3.11, 3.13, and 3.14; the
  twenty existing goldens are byte-identical.
- System-generated observations for detection process failures (ADR 0014, `VDR-CSO-FAV`).
  `--record-failed-imports` on `report vdt`, `report avi`, `report historical`, and `ingest` turns
  each failed reading into one system observation instead of stopping the run. The system
  observations of one failing digest correlate into one vulnerability case, which a report compiles
  directly and which `cases correlate` opens in a store, as for any other observation. The class is
  decided from a closed vocabulary of diagnostic
  codes and never from message text: `parse` for truncated or corrupt bytes or an input bound
  exceeded, `content` for a well-formed file with no usable content, such as a CKLB STIG with no
  rules array, and `execution` for a SARIF invocation with `executionSuccessful: false`, recorded
  beside the log's own observations when the log still imports. A file that could not be read,
  an unsupported or rejected format, a partial reading, a duplicate observation identity, an
  unclassified error code, and a clean scan stay fatal with the flag. The observation's id comes
  from the ADR 0002 SYSTEM recipe over the digest and the observed instant, which is the failed
  invocation's own clock or else the run's as-of, so a rename, a re-ingest, or another parser
  failing the same bytes at the same instant derives the same id. The record's detection-time
  source is `system`, `cases attest-detection` never attests it, and PAIN comes only from an
  evaluation that names it by source type, record id, and digest; an entry without the digest is
  refused, on the stateless report as `evaluation_ambiguous` when it matches several failures and
  as `evaluation_context_key_required` when it matches one, and by `cases evaluate` under
  `evaluation_unmatched` either way. A report gains
  `x-complyroll.detectionFailures`, a `complyroll.detection-failures` parser version, and a
  Markdown "Detection process failures" table only when its record set holds a failure. A run that
  records a failure writes its report or store and then exits 3 (`EXIT_DETECTION_FAILURES`), and so
  does an `ingest` rerun that finds it already recorded; `report --db` keeps 0 and 1 and refuses
  the flag. On the persisted path each failure is a `failure/<sha256>/<parser>/<version>` stream
  holding a `failure.recorded` v1 head and then its observation. The repository refuses a stream an
  observation opens and an observation whose metadata is not what the writer stores, and the fold
  and `store verify` also refuse a head and an observation that describe two failures. With the
  flag, `ingest` exits 1 with `failure_read_elsewhere` and records nothing when history holds a
  reading of the same bytes that would supersede the failure. A failure whose system observation
  another failure stream of its bytes already holds is recorded as a `failure.held` hold on its own
  stream, and the fold reports one record per observation, the earliest no reading supersedes (R6),
  so a later ingest that supersedes the holder hands the failure to the hold. A failure that a build
  of `main` before this change refused, or a held side record it lost, is recorded by ingesting the
  same file again with the flag at the same instant. A lost pure failure has no recording path once
  a current reading of its bytes is under another parser, or under the same parser at its version or
  later: `failure_read_elsewhere` refuses it before the writes. Rules R1 to R6 decide per digest
  which readings and failures are current, `store verify` gains six audit codes, and reports print
  INFO lines for a superseded reading, a superseded failure, and a stale case. The stored-diagnostic
  contract of `artifact.ingested`, `failure.recorded`, and `failure.held` admits INFO and WARNING
  alone, so `store verify` refuses a head edited to carry an ERROR. The first failure stream marks
  the store schema version 2 in the same transaction, the first hold marks it version 3, and a store
  that never records a failure stays at version 1. A store that recorded a failure cannot be opened
  by an earlier build: its `ingest`, `cases`, and `report --db` exit 1 with
  `store_unavailable: database schema 2 is newer than supported schema 1`, and its `store verify`
  reports each failure stream as faults. A store that recorded a hold is refused the same way by a
  build that knows only version 2, with `database schema 3 is newer than supported schema 2`, and
  its `store verify` reports the marker as `schema_version_unsupported`. Stateless and persisted
  reports stay byte-identical under
  the conditions ADR 0014 Decision 15 names, recorded as an amendment to ADR 0008. Response-process
  failures, missing attestations, stale coverage, missing resources, and the clean scan are not
  built; `docs/BUILD_PLAN.md` records the scope change. Three synthetic fixtures
  (`failed-truncated.sarif`, `failed-invalid-rules.cklb`, and `failed-invocation.sarif`),
  `examples/evaluations-failed.json`, and four goldens (`tests/golden/vdt-failed.json`,
  `vdt-failed.md`, `historical-failed.json`, and `historical-failed.md`) hold the behavior. Verified
  by 2,065 tests on Python 3.11, 3.13, and 3.14, by the four goldens on the stateless path and from
  the store's history, and by a test that recompiles the sixteen report goldens of runs without a
  failure with the flag on, byte for byte; none of the 22 existing goldens moved.

- A reference CI workflow and gate (`examples/ci/complyroll-reports.yml`,
  `examples/ci/complyroll-gate.sh`, and `examples/ci/README.md`) compile the three VER reports on
  the stateless path with `--record-failed-imports`, validate each against its pinned schema, and
  turn the exit codes into one verdict under a `fail` or `warn-gaps` policy. The gate reads exit
  codes only, and its verdict is not a FedRAMP determination. `docs/CLI.md` gains an Exit status
  section with the exit table for every command (ADR 0017).

### Changed

- `history.EvaluationOutcome.warnings` holds `ReportDiagnostic` objects rather than strings, so
  `identification_retained`, `disposition_retained` and `reduction_retained` are held to the code
  registry. What `cases evaluate` prints is unchanged, byte for byte.
- A diagnostic about a record whose evaluation overrides `trackingId` names it by both ids,
  `<override> (<correlation id>)`, for example `ACME-123 (case-1f3e011db93cc89e)`. Some named only
  the correlation id, which the report does not show, and others only the override, which history
  is not keyed by. The form reaches the report diagnostics (`detection_time_missing`,
  `detection_time_partial`, `evaluation_before_detection`, `evaluation_before_partial_detection`,
  `clock_out_of_range`, `closed_without_disposition`, `acceptance_rationale_missing`,
  `kev_match_incomplete`, `excluded_by_period`, `accepted_excluded`, `coverage_gap_contradicted`,
  `coverage_gap_unmatched`, `stale_case`), the same refusals from `cases evaluate` and `cases
  attest-detection`, the `store verify` faults `evaluation_before_detection` and
  `clock_out_of_range`, and the `attestation_not_applicable` warning. A record without an override
  keeps its text byte for byte, and no golden moved (ADR 0007 amendment 2026-10-26).
- `evaluation_ambiguous` gives, after the keys to add, each candidate's value of every one of them,
  in tracking id order: `add contextKey (case-... has contextKey='...', ...)`. The first ten are
  named and the rest counted, and each value is quoted and cut as stored text is. The report and
  `cases evaluate` end in the same text. Two transcripts in `examples/README.md` move by it (ADR
  0014 amendment 2026-10-26).
- `cases list` adds a last column, `CONTEXT KEY`, once the store holds a coverage gap case: the
  gap's context key, which an evaluation entry must state and no other output printed, and `-`
  for every other case. A listing with no gap case is byte for byte as before (ADR 0015 amendment
  2026-10-26).
- `store verify` rejects every shape below. The readers refuse the stored JSON and timestamp
  shapes as `store_integrity` and the record shapes as `history_invalid`, as a report already
  refused a disposition with no evaluation (ADR 0004 and ADR 0008 amendments 2026-10-21). No
  store a released build wrote holds any of them.
  - Stored JSON that is not the exact canonical text `append` writes: reindented, padded or
    reordered JSON and a duplicate object member (`payload_not_json`).
  - A stored `occurred_at` or `recorded_at` that is not the UTC text `append` writes, another
    offset included (new fault `event_timestamp_invalid`).
  - A migration record whose description is not its own (new fault `migration_altered`) and a
    record above the schema marker (new fault `migration_unexpected`); neither is refused on
    read.
  - A detection failure record whose class is not the one its codes name
    (`failure_stream_mismatch`).
  - A coverage gap record whose `coverage.anchorAt` does not precede its window close, whose
    `coverage.force` is not a rule force, whose `coverage.job` is not the job its context key
    names, whose `coverage.basis` is not a text its writer records, or whose title or
    description is not the one its builder writes (`coverage_identity_breach`).
  - A case that records a disposition and no evaluation, which every report already refused
    (new audit fault `disposition_without_evaluation`).
- The thirty files that were not `ruff format` clean are reformatted, once, with no other change:
  every module's syntax tree is unchanged but for docstring whitespace, and every golden is
  byte-identical. CI's `lint` job now also runs `ruff format --check src tests stigroll.py`
  (ADR 0017 amendment 2026-10-21).
- `ingest`'s `failure_read_elsewhere` refusal now ends "nothing was recorded by this run": an
  earlier run may have recorded the reading that outranks the failure.
- `referencing`, which the schema loader imports, is declared as a dependency instead of
  arriving only through `jsonschema`. The resolved dependency graph is unchanged.
- The reference CI workflow installs ComplyRoll from `c763eff`, which carries ADR 0017 Decision
  2's guard, instead of `d2c41e3`.
- The test suite's wall-clock bounds run only with `COMPLYROLL_TIMING_TESTS=1`, which CI's test
  job sets, so a heavily loaded machine no longer fails them. The work they time still runs.
- The detail report's "Accepted, reported under VER-RPT-AVI" row counts only the accepted
  records the AVI report of the same period carries, by ADR 0010 Decision 2's activity rule. An
  accepted record with no activity in the period is excluded by it in both reports, in the same
  words, and counted under "Excluded by report period" and `excludedByPeriod`, so every record
  still lands in exactly one Summary row. Before, a September detail report counted an
  accepted record evaluated in August as reported under VER-RPT-AVI while September's AVI
  report left it out. The historical snapshot's Summary now counts both of its arrays in every
  row but the two array sizes, so its KEV rows match the JSON it publishes: `historical-kev`
  reads 9 known exploited and 6 past due, counting its accepted past-due record, where it read
  8 and 5 (ADR 0010 amendment of 2026-10-19, ADR 0012 Decision 5). No JSON byte moved.
- The SARIF parser version is `2` (ADR 0011 amendment of 2026-10-19). Its readings of the same
  bytes had changed three times under `1`, and the parser version is an identity input (ADR
  0002), so every SARIF observation identifier and fingerprint moves; tracking identifiers do
  not, so a log already in a store re-ingests as a new artifact stream whose observations join
  the existing cases. No release carried the SARIF adapter. With the bump, a result with no
  usable location keeps its own resource instead of folding into `scan:<driver>`: a logical
  location that names `run.logicalLocations` by `index` reads that entry, with a fully qualified
  name outranking a short one; a result's `analysisTarget` names its resource as a physical
  location would (INFO `analysis_target_resource`); and with neither, the resource is the run's
  scope, `image:<image>`, else `scan:<repository uri>`, else `scan:<driver>`, as a clean run's is.
  One CVE reported without a location against two images used to be one observation that kept
  the first image's evidence alone; it is now two. The goldens moved only by observation
  identifiers and the parser version.
- A SARIF log that yields nothing and has a run with no results under an unverified invocation
  (an `executionSuccessful` that is absent, null or not a boolean, or an `invocations` member
  that is not an array) now raises ERROR `clean_run_unverified` beside `no_observations`. The
  content-class failure `--record-failed-imports` records lists both codes, so the record names
  its cause instead of reading like a log with no runs. A productive run beside such a run still
  imports, and a failed invocation never raises the code. ADR 0014 carries a second dated
  amendment of 2026-10-15 and ADR 0015 opens its PR 2 section with it.
- Repositioned the one-line description. "Evidence automation for continuous authorization" used
  Rev5 and continuous-monitoring vocabulary for a tool that implements the 2026 Vulnerability
  Detection and Response and Vulnerability Evaluation and Reporting rules. The package, the
  repository, and the project page now all read "Compiles STIG and SCAP output into schema-valid
  FedRAMP 20x vulnerability reports, with every response clock read from FedRAMP's published rules
  dataset." The PyPI summary is baked in at build time, so it carries the old line until the next
  release.
- The report-schema bundle now pins `FedRAMP/schemas` commit `5156719a` (ADR 0009), which
  carries Common Definitions `0.3.0`. FedRAMP merged it on 2026-09-01 as upstream pull request
  22, closing three issues: `finalDisposition` gains `Remediated` (issue 3),
  `vulnerabilityDetail` gains an optional `painReductionEvents` array (issue 7), and the
  `painReductionEvent` definition now cites `VER-RPT-VDT` instead of a rule that does not exist
  ([issue 16](https://github.com/FedRAMP/schemas/issues/16), which ComplyRoll raised). The
  three report schemas are byte-identical to the `0.1.1` copies already bundled, and the rules
  dataset pin is unchanged. Report provenance in the JSON and the Markdown cites the new commit,
  so the two VDT goldens moved: the commit in both, and in the JSON the relocated key and the
  empty extension lists that are no longer emitted. The schema-examples golden gained a
  `Remediated` example and a `painReductionEvents` example, and new tests prove that the
  `0.3.0` bundle refuses an unknown disposition and a malformed reduction event.
- A `remediated` case now emits `finalDisposition: "Remediated"` instead of `Fully Mitigated`.
  Every other disposition mapping is unchanged, and `x-complyroll.remediated` stays.
- Completed PAIN reductions moved from `x-complyroll.painReductionEvents` to the official
  `painReductionEvents` slot on the vulnerability record, emitted only when a case has at least
  one. A consumer that read the extension key must read the official key instead and treat it as
  optional; the extension no longer carries an empty list for cases with no reductions. This is
  a breaking change to the pre-1.0 extension.
- `ReportOptions` is keyword-only and its period is optional (ADR 0010). `period_from` and
  `period_to` default to `None`, must be given together, and keep the ordering check;
  `has_period` and the `period` property replace direct reads, and a projection that needs a
  period and gets none fails with the compile error `report_period_missing` named after the
  report. Positional construction of `ReportOptions` no longer works. `_period_exclusion_reason`
  takes a `state` argument so the accepted-vulnerability report's `excluded_by_period`
  diagnostic reads "is accepted and no recorded activity between" the bounds instead of
  "has disposition None". `_require_acceptance_rationales` fails the accepted-vulnerability and
  historical projections with `acceptance_rationale_missing` when an accepted record's
  evaluation has no rationale; the detail report keeps setting accepted records aside without
  one. The detail report's bytes are unchanged by this work.
- The rules dataset now pins `FedRAMP/rules` commit `58487bda`, dataset version `2026.09.13.02`
  (ADR 0005 amendment). It closes
  [FedRAMP/community discussion 164](https://github.com/FedRAMP/community/discussions/164),
  which ComplyRoll raised on 2026-08-24 because five rules stated a cadence in prose and carried
  no `timeframe_type` or `timeframe_num`. FedRAMP answered on 2026-09-13 that the timeframes had
  been entered mostly by hand, added the pair to those rules in `2026.09.13.01` (upstream pull
  request 28), and gave the schema optional `timeframe_num_min` and `timeframe_num_max` for the
  one rule that states a range; `2026.09.13.02` (pull request 29) changed only glossary terms and
  definitions. In the VDR and VER scope ComplyRoll selects, the only change is `VDR-TFR-NMV`,
  which now carries a three-month `MUST` timeframe, so `SelectedRule.timeframe` and
  `deadline_for_rule` return it for both classes. No report deadline is computed from it: the
  rule is a recurrence clock per non-machine-based information resource, which ComplyRoll did
  not record yet (the inventory input of ADR 0015, above, now reads it). Verified by loading and
  selecting both classes against the new bytes (36 rules
  each, every other timeframe and PAIN matrix unchanged), by the policy golden, which gained the
  `VDR-TFR-NMV` entry under both classes, and by the six report goldens, which moved only in the
  rules provenance block and in the overdue explanations that cite the dataset commit.
- The CLI help text for report and ingest artifacts now reads "CKLB, CKL, XCCDF, ARF, SARIF, or
  HDF file", and the package description reads "Compiles STIG, SCAP, SARIF, and InSpec HDF output
  into schema-valid FedRAMP 20x vulnerability reports, with every response clock read from
  FedRAMP's published rules dataset". The PyPI summary is baked in at build time, so it carries
  the previous line until the next release.
- The observation helpers the STIG adapters shared (`_text`, `_unique`, `_parse_timestamp`,
  `_make_observation`, and `_missing_time_diagnostic`) moved out of `adapters/stig.py` into
  `adapters/common.py` as `text_of`, `unique`, `parse_timestamp`, `make_observation`, and
  `missing_time_diagnostic`, and `make_observation` takes a `resource_type` that defaults to
  `host`. The move is the only edit on the STIG code paths in this work; every existing golden
  is byte-identical, which is the proof it changed nothing.
- The evidence hygiene helpers, constants, and diagnostic coalescer the SARIF adapter used moved
  from `adapters/sarif.py` into `adapters/common.py` under public names (ADR 0013), and the eight
  evidence methods moved into a new `EvidenceParse` base class that the SARIF and HDF parsers both
  subclass. The per-observation ceiling and per-artifact byte budget checks became
  `common.observation_bytes`, with the same messages. `sarif.py` still binds every old private
  name it and its tests read, five test spies were re-pointed at `common`, and with the move alone
  every golden stayed byte-identical and 1,333 tests passed on Python 3.11, 3.13, and 3.14.
- `IngestLimits` gained `max_results_per_run` and `max_observations_per_artifact`, both 50,000 by
  default, and `max_observation_bytes_per_artifact`, 256 MiB of canonical JSON summed over an
  artifact's observations, since a fold copies the capped lists it keeps into every observation that
  carries them; exceeding any of them refuses the artifact as `artifact_parse_failed`. Every
  existing limit keeps its value.
- The HDF adapter reuses those limits rather than adding one: `max_results_per_run` bounds the
  controls in one profile and the results of one control, `max_observations_per_artifact` bounds
  the distinct observations, and the ceiling and byte budget apply as they do for SARIF. The only
  new bound is a module constant of 64 profiles per document.
- `stigroll` skips a SARIF log with a warning on stderr (`warning: <name> is a SARIF log; stigroll
  rolls up STIG checklists only, skipping`) instead of rolling it up; a run whose only input is a
  SARIF log ends with `error: no findings parsed from any input` and exit status 1.
- `stigroll` skips an HDF document the same way (`warning: <name> is an HDF document; stigroll
  rolls up STIG checklists only, skipping`). A bare `.json` HDF document that used to be told it
  has no `stigs` key now draws this line instead, and an HDF artifact that fails to parse, such as
  a checklist saved under a `.hdf.json` name, prints `warning: could not parse <name>: <reason>`
  as a checklist does rather than being named an HDF document.
- `stigroll` prints `warning: could not parse <name>: <reason>` for a SARIF artifact that fails to
  parse, as it does for a checklist, instead of naming it a SARIF log and hiding the refusal. A
  log that parses still draws the skip line.
- A report's `description` no longer repeats a record id the title already leads with: a title
  equal to the id, or one that starts with the id and `": "`, is written as it stands, and every
  other title keeps the `<id>: <title>` form. The rule sits in the shared record compiler, so the
  Vulnerability Detail Report, the Accepted Vulnerability Information report, and the Historical
  VER Activity report all take it. The match is exact and case-sensitive, and the observation and
  case titles are unchanged, since they are source facts. It moves any SARIF row whose rule text
  leads with its own rule id as well as the converted HDF CVE rows, whose titles lead with the
  CVE id.
- The Vulnerability Detail Report keeps a record with an open KEV clock even when it had no
  other activity in the period, provided it is not accepted, was detected on or before the period
  end, and one of its matched catalog entries was listed on or before that date. Under
  `VDR-TFR-KEV` a mitigated KEV is unresolved, and an unresolved weakness was already activity in
  every period; without this a provider could mitigate a KEV and watch it drop out of the next
  quiet period's report. Adding `--kev` can therefore raise the overdue count on a run that
  previously reported none, because a fully mitigated KEV past its catalog due date is now
  officially overdue. An accepted record is never officially overdue on any rule, including this
  one: it keeps `{"isOverdue": false}` and publishes the missed date in `x-complyroll`, which is
  the `FRD-ACV` and `FRD-ODV` partition made visible in the accepted-vulnerability report's
  Summary, where "Overdue 0" can sit beside "Past a CISA KEV due date 1". AVI and historical
  selection are unchanged, and a run without `--kev` selects exactly what it selected before.
- `CompiledDeadline.timeframe` may now be null, and the `x-complyroll` deadline row publishes
  `"timeframe": null` for a rule that carries none. `VDR-TFR-KEV` is the first selected rule with
  no structured timeframe, since its deadline is a date in someone else's document rather than a
  duration from an anchor. Every existing deadline row is unchanged.
- An evaluation is now ordered against its record's detection time. The compiler refuses a record
  whose `completedAt` is strictly earlier than a `detectedAt` that is the record's own, whether it
  comes from an artifact timestamp, an attestation, or a recorded detection process failure, with
  the ERROR `evaluation_before_detection`. The message names the tracking id, both instants, the
  source, and a remedy that holds on the stateless path and from history. An evaluation completed
  at the detection instant is in order. A partly timestamped group is published with the WARNING
  `evaluation_before_partial_detection`, since an untimed observation may have detected the
  weakness earlier, and the partial rule is unchanged. One run names every refusal it reaches.
  `cases evaluate` refuses a file with an entry completed before its case's own detection time, and
  `cases attest-detection` refuses an attestation that would become the detection time of a case
  whose current evaluation completed before it. Each names every blocking case and appends
  nothing. `store verify` gains the audit fault `evaluation_before_detection`, reported at the
  current evaluation's sequence with the compiler's message, because `ingest` can move a detection
  time later when a newer parser reads a timestamp an older one did not; it runs only on a log with
  no other fault but `event_metadata_invalid` or `failure_schema_unmarked`, and beside those only
  when it can fold. It folds every case first, so a log whose case streams do not fold now fails
  `store verify` with `history_invalid`, as `report vdt --db` already did. The writers and
  `store verify` skip a case no report prints: one with no open group (`stale_case`) or no
  resolvable detection time. Only `completedAt` is ordered: a reduction or a projected reduction
  dated before detection still publishes. This adds a divergence between the paths, refuse versus
  publish (ADR 0014, Decision 15): a stateless run at an as-of later than the evaluation's
  `completedAt` refuses a failure that a store which ingested it by then publishes, and a store that
  ingested it later refuses an evaluation that a stateless run at an earlier as-of accepts. The
  documented recipes meet neither, and no golden moved. A store an earlier build wrote with a case
  evaluated before its own detection time, or attested at an instant after its evaluation, now
  fails `store verify` and `report vdt --db`, and `cases evaluate` refuses to apply the same file
  again. Applying that case's entry with a `completedAt` at or after the detection time repairs
  it, and an attested case can instead be attested earlier with `cases attest-detection --case`.
  Amends ADR 0007, ADR 0008, and ADR 0014. Verified by 2,090 tests on Python 3.11, 3.13, and 3.14.
- `cases correlate` now folds every existing case stream of an open group, each one it may
  extend, before its first append. A stream that does not fold refuses the run with the error
  `report vdt --db` prints for that stream, and nothing is appended, inside a caller's open
  transaction too. Before this, correlate read those streams only for their links, so on a store
  whose case stream records another tracking id it linked new observations onto that stream and
  exited 0 while every report from the store refused it. Every case writer now folds each case
  stream it appends to. Correlate still never reads a case no open group names, so damage there
  does not stop it, while `report vdt --db`, `cases list` and `store verify` still refuse it. On a
  store whose case streams fold, correlate appends exactly what it did before. Amends ADR 0008
  (amendment 2026-10-14, second). Verified by `tests/test_history.py` with four damaged-stream
  shapes, each alone and inside a caller's transaction.
- `store verify` is documented as the command that reports the content-neutral faults: a
  metadata envelope outside the rules (`event_metadata_invalid`), an event on a non-case stream
  it does not belong on (`event_stream_mismatch`, with the contract or count faults only that
  event causes), and a failure schema marker left low (`failure_schema_unmarked`). No reader and
  no case writer refuses them, none changes the bytes of any report, and refusing them on read
  would leave an append-only store unreportable for good. One writer refuses one shape: a
  failure stream is written whole, so `ingest --record-failed-imports` exits 1 with
  `history_invalid` rather than resume one that holds an event no failure stream carries. The
  evaluation order check now also runs when a log's only other faults are
  `event_metadata_invalid` or `failure_schema_unmarked`, so one tampered metadata envelope no
  longer hides an inversion from `store verify`; when the check cannot fold such a log, the
  faults found are reported alone, as before. Amends ADR 0008 (amendment 2026-10-14, second).
  Verified by `tests/test_cli.py`, where eight shapes fail `store verify` at their sequence while
  `report vdt --db` and every case writer behave as on a clean twin, and by
  `tests/test_evaluation_order.py`.
- The README is now a short overview: a phase status table, one line per surface, a quick start that
  rebuilds the same report from history, and the rules. Its reference material moved: the full
  command rows, verbatim, to a new `docs/CLI.md`, which also gives the `cases` subcommands their own
  synopses; report period selection, output writes, the `stigroll` demo, and the Python API snippets
  to `examples/README.md`; the `x-complyroll` extension to `docs/DATA_MODEL.md`; the ADR summaries
  to a new `docs/decisions/README.md` index; the FedRAMP source links to
  `docs/FEDRAMP_2026_MAPPING.md`; and the argument-order paragraph to `docs/ARCHITECTURE.md`. The
  stale CLI block in `docs/BUILD_PLAN.md` now points to `docs/CLI.md`, and `docs/SECURITY.md`
  carries the redaction note. The Phase 2 narrative, the longer persisted-path walkthrough, the
  failed-import walkthrough, and the target pipeline diagram were dropped: `docs/BUILD_PLAN.md`, the
  ADRs, `examples/README.md`, and `docs/ARCHITECTURE.md` hold them, and the few facts only the
  README carried were added to `examples/README.md`. Three passages were corrected on the way: the
  period rule now states the KEV clause ADR 0007 added on 2026-09-25, the Markdown parity test is
  described in the direction it checks, and the `CompiledVulnerability` docstring cites README
  non-negotiable rule 6, the same-records rule, instead of rule 5. README links are absolute,
  because the README is also the PyPI project description, which changes only with the next release.
- CI enforces the lint and type gates `CONTRIBUTING.md` names: a new `lint` job, a required check
  on `main`, runs `ruff check src tests stigroll.py` and `mypy` on Python 3.11, with both tools
  pinned in a new root `requirements-lint.txt`. `ruff format --check` is not part of it, because
  30 files are not `ruff format` clean and reformatting them is its own change. Both `ci.yml` jobs
  now check out with `persist-credentials: false`.
- A `report` command refuses to write a compiled report that carries an ERROR diagnostic: it
  exits 1 with `error_diagnostic_unpublished` and writes nothing. No current input reaches the
  refusal, because every ERROR already stops the compile, so no observable behavior changes (ADR
  0017 Decision 2).
- `complyroll.reports.vdt` is split into `reports.model`, `reports.checks`, `reports.records`,
  `reports.projection` and `reports.markdown`, so `avi` and `historical` stop importing private
  names and `history/` stops importing the VDT module directly (CL-72). No report, store or CLI
  behavior changes and no golden moves: every moved definition compares equal by AST with the module
  before the split, after a rename table, with every string other than a docstring byte for byte.
  `complyroll.reports` exports what it did, each name the same object. `reports.vdt.__all__` is now
  `CompiledVdtReport`, `compile_records`, `compile_vdt_report` and `project_vdt`. A direct
  `from complyroll.reports.vdt import X` of any other name breaks if `vdt.py` no longer reads `X`,
  and works only by accident if it does. 23 private helpers took public names; the package is
  pre-release, so there is no shim. ADR 0010 amendment 2026-11-04 maps old names to new homes.

### Removed

- `complyroll.Evaluation` and `complyroll.VulnerabilityCase` (`models.Evaluation` and
  `models.VulnerabilityCase`), with `VulnerabilityCase.with_evaluation`. No command or report
  used them: reports read evaluations through `complyroll.reports.evaluations` and case state
  through the fold in `complyroll.history`. Removed before 1.0 with no deprecation step.
- `correlation.VulnerabilityGroup.parser_versions`, which nothing read; a report builds its parser
  versions from its observations.

## 0.3.0a0 - 2026-08-23

### Added

- Persisted history (ADR 0008). Typed version-1 event contracts for `artifact.ingested`,
  `observation.recorded`, `case.created`, `case.observation_linked`, `detection.attested`,
  `case.evaluated`, `case.pain_reduced`, `case.disposition_recorded`, and `case.identified`,
  validated on every append by `complyroll.events.EventRepository`; event metadata records the
  actor, method, tool version, and a per-run identifier.
- `complyroll ingest`, `complyroll cases correlate`, `complyroll cases attest-detection`,
  `complyroll cases evaluate`, `complyroll cases list`, `complyroll cases history`,
  `complyroll report vdt --db`, and `complyroll store verify`. Every write is idempotent: a
  repeated command appends nothing and a changed evaluation appends a new `case.evaluated`
  event instead of overwriting the earlier one.
- An event-sourced rebuild of the Vulnerability Detail Report that rehydrates recorded
  observations, folds each case stream, and runs the same record compiler; its output is
  byte-identical to the stateless report for the same inputs and that equality is a test.
- `Observation.from_canonical_dict` (the inverse of the ADR 0002 canonical form) and
  `SQLiteEventStore.verify_history`, which walks the log checking digests, contiguity, the
  sequence counter, and schema definitions and returns a structured report.
- `SQLiteEventStore.open_for_verification`, a diagnostic open path that never creates or modifies
  the file, so `store verify` reports faults (a truncated tail, an altered or missing schema
  object) on stores the normal open refuses instead of raising. The normal open and every append
  now also refuse a hole anywhere in history (event count versus highest sequence, per stream
  and globally), not only a truncated tail, and `store verify` validates every payload against
  its published contract after the store-level walk.
- `cases evaluate` refuses an evaluations file that would give two cases the same effective
  tracking id, and warns (`disposition_retained`, `reduction_retained`,
  `identification_retained`) when an entry omits a disposition, PAIN reductions, or a tracking-id
  override the case already holds, because no retraction event exists. An evaluations file that
  states the same PAIN reduction twice is refused on both paths. `cases attest-detection`
  reports cases where any observation already carries a source timestamp as not applicable, and
  `--all-missing` skips cases that are already attested. Every command except `ingest` reports
  `store_missing` rather than creating an empty store, and a failed `ingest` creates no file.
- The `case.disposition_recorded` contract enforces the evaluations file's cross-field rules
  (closed needs a closed disposition; a rationale only with acceptance; acceptance needs a
  rationale) at append and in the fold; the `observation.recorded` contract accepts only the
  exact timestamp text the canonical writer produces, and the repository reads every observation
  payload back through the canonical reader before storing it. Completed PAIN reductions render in
  canonical order on both paths, and a disposition recorded without an evaluation makes the
  replay fail closed.
- `SQLiteEventStore.transaction()`: one write transaction that every append inside it joins. The
  case writers fold, check, and append inside one transaction, so concurrent `cases evaluate`
  runs cannot both record the same provider tracking id, an artifact is ingested atomically, and
  one `ingest` run is all-or-nothing across its artifacts on a new store and an existing one
  alike. The fold refuses an incomplete or overfull artifact stream and an event whose artifact
  identity differs from its stream or repeats an observation identifier within the stream, and
  `store verify` reports them (`artifact_incomplete`, `artifact_overfull`,
  `artifact_stream_mismatch`, `artifact_duplicate_observation`). A whitespace-only acceptance
  rationale is refused by the `case.disposition_recorded` contract itself, so the fold carries no
  cross-field rule the audit cannot see.
- The repository parses every timestamp field of every contract as a real instant (hour 24
  included, which Python would otherwise roll into the next day), refuses an event stored on
  the wrong kind of stream or a `case.created` on another case's stream, and enforces the
  metadata rules (`run-<uuid4>`, a published method, `tool` equal to `complyroll`, a non-blank
  version); `store verify` audits all of these at rest through
  `complyroll.history.audit_history`. The rules are public
  as `complyroll.events.metadata_breaches`, `timestamp_pointers_for`, and
  `event_belongs_on_stream`, and the parser-version split as `complyroll.history.artifact_history`.
- When one artifact has streams under several parser versions, replay uses the newest and
  reports older streams as `artifact_superseded`.
- Output files publish with rollback: a failure while replacing the destinations restores the
  previous files, a rollback that itself fails exits with `output_rollback_failed` naming every
  destination left in its new state and the kept copy of its previous content, and a symbolic
  link is refused as a destination (`output_is_symlink`). A new store is built at a temporary
  path beside the destination and published with a hard link only on success, which refuses to
  overwrite a store that appeared meanwhile (`store_conflict`); `ingest` never deletes the
  destination path, and refuses a dangling symbolic link as `--db` (`store_unavailable`).
- JSON deadline objects carry `satisfied`; the Markdown detail section lists every observation
  id of a partly timestamped group and marks the untimestamped ones; a parity test walks the
  records. Help text names ARF; `--all-missing` reports how many cases it selected; the
  `reduction_retained` warning points at a new evaluation entry.
- A `[tool.mypy]` configuration so the type gate is reproducible from the repository.
- A `release.yml` workflow that publishes to PyPI through trusted publishing (OIDC, no stored
  token) when a `v<version>` tag is pushed: the tag must equal the `pyproject` version, the suite
  runs on the exact tree being published, and the publish job is gated by a `pypi` environment.

### Changed

- Every command that folds observations (`cases correlate`, `cases attest-detection`,
  `cases evaluate`, `report vdt --db`) fails closed on a store carrying an artifact stream with
  fewer observations than its `artifact.ingested` event declares. Only an interrupted ingest
  from an earlier version leaves such a stream; re-running `ingest` for that artifact completes
  it, and `store verify` names it as `artifact_incomplete`.
- Repository and issue URLs point at the `ComplyRoll` GitHub organization
  (`github.com/ComplyRoll/ComplyRoll`); the previous path redirects.
- The Vulnerability Detail Report compiler is split into `compile_records`, shared by the
  stateless and persisted paths so neither can drift from the other; `compile_vdt_report` keeps
  its signature, behavior, and output. Detection-time attestations are per case on the persisted
  path: when every attested case shares one instant the report carries the same
  `detectionTimeAttestation` block as before; otherwise the block lists each instant with the
  tracking ids it covers and has no single `detectedAt`.

## 0.2.0a0 - 2026-08-21

Hardening release driven by an independent audit of the Phase 0 and Phase 1 primitives.

### Fixed

- XML DTD and ENTITY declarations are now rejected by the parser itself (expat declaration
  handlers) instead of a UTF-8 byte scan. The scan could be bypassed by UTF-16 encoded documents,
  which then expanded internal entities into evidence records, and it falsely rejected legitimate
  checklists that quoted `<!DOCTYPE` inside CDATA or comments.
- `read_bounded` requires a regular file and reads with a bounded loop, so FIFOs and devices fail
  fast instead of blocking or growing without limit.
- A failed `COMMIT` in the SQLite event store now rolls back and raises `EventStoreBusyError`
  instead of leaving the connection inside an open transaction with phantom, unrecorded events
  visible to later reads.
- Every event-store method now maps SQLite failures to ComplyRoll error types: lock contention
  raises the retryable `EventStoreBusyError`, a corrupt file raises `EventIntegrityError`, a
  non-database file raises `UnsupportedSchemaError`, and disk-full, read-only, or I/O failures
  raise `EventStoreError` with SQLite's message. No raw `sqlite3` exception crosses the public
  boundary.
- A rollback that fails after a failed commit or body error closes the connection and reports
  it, instead of leaving the store inside an open transaction.
- Opening a brand-new store from several processes at once no longer fails spuriously: the
  WAL switch is skipped on established files, retried within the busy timeout otherwise, and
  schema creation is re-checked under the write lock so a peer's initialization is accepted.
- Domain validators raise `TypeError` for wrong input types (non-string text, non-datetime
  timestamps, bytes digests, a missing `ResourceRef`, non-string display fields) instead of
  failing inside a helper; a system observation cannot smuggle a falsy non-string past the
  empty-artifact-field rule.
- Opening a store verifies the stored DDL of every expected table, index, and trigger against
  the source DDL, so a same-named trigger with a different body no longer passes as append-only.
- Deleting the most recent events is detected: the AUTOINCREMENT counter must match the last
  stored sequence on open and before every append, which also stops the next append from
  minting a permanent gap.
- A path that cannot be opened (directory, missing parent, read-only location) raises
  `EventStoreError` instead of a raw `sqlite3` exception from the constructor.
- Reopening a store whose append-only triggers, indexes, or tables were removed now fails with
  `UnsupportedSchemaError`; `read_all` and `read_stream` raise `EventIntegrityError` when a gap
  shows that history was deleted.
- Domain dataclasses validate enum and boolean fields (`PainRating`, `CaseStatus`,
  `ObservationDisposition`, `SourceSeverity`, IRV/LEV flags) and coerce sequence fields to tuples.
  Artifact digests are normalized to lowercase so letter case no longer changes identity.
- `VulnerabilityCase.with_evaluation` refuses to silently reactivate ACCEPTED or CLOSED cases and
  keeps prior evaluations in `evaluation_history`.

### Added

- `complyroll report vdt`: a stateless compiler that turns CKLB, CKL, XCCDF, and ARF artifacts
  plus an operator evaluations file into a schema-valid Vulnerability Detail Report
  (`VER-RPT-VDT`) with a Markdown twin rendered from the same records. Open findings group into
  vulnerabilities with stable `case-` tracking ids; every vulnerability carries class-aware
  evaluation, PAIN response, and acceptance-threshold deadlines with rule id and force; overdue
  flags name the rule, force, class, inputs, due instant, dataset commit, and the optional-adoption
  period; `x-complyroll` carries generator, parser, rules, and schema provenance, the attestation,
  grouped observation ids, affected resources, compile diagnostics, and the disclaimer. The report
  period selects contents (activity-in-period rule with `excluded_by_period` diagnostics and an
  excluded count); groups with only some timestamped observations are marked `artifact-partial`;
  effective tracking ids must be unique; a case may close as accepted and is then routed to the
  accepted-vulnerability path; output files are written all-or-nothing. The compiler fails closed
  on any ingest error, missing detection time, or unmatched evaluation and validates the document
  before writing it (ADR 0007 and its amendment).
- `complyroll validate REPORT --schema ...` for offline validation of any report against the
  pinned official schemas with JSON Pointers and provenance.
- Correlation v0 (`complyroll.correlation`) and the bounded evaluations-file loader
  (`complyroll.reports.evaluations`).
- A calendar timezone on `CertificationProfile`; month and year deadline arithmetic now runs in
  that zone (default UTC) instead of on the UTC instant.
- ADR 0007 recording the report mappings, `examples/evaluations.json`, and golden report outputs.
- `ObservationOrigin` and system-generated observations: detection and response process failures
  can now be represented without a source artifact, with their own deterministic identity recipe
  (ADR 0002 amendment).
- Per-adapter parser version constants so a fix to one adapter does not re-identify observations
  from the others.
- WAL journal mode with `synchronous=FULL`, a configurable busy timeout, and schema verification
  on open for the event store (ADR 0004 amendment).
- `NOTICE` and `src/complyroll/data/README.md` recording that the bundled FedRAMP dataset and
  schemas are U.S. Government works redistributed unmodified and are not covered by the project
  license.
- A root `SECURITY.md` with a private vulnerability reporting channel, issue and pull request
  templates that forbid attaching real assessment artifacts, and a Developer Certificate of Origin
  requirement in `CONTRIBUTING.md`.
- Python 3.14 in the CI matrix, commit-SHA-pinned GitHub Actions, a console-script smoke test,
  Dependabot configuration, `py.typed`, and PEP 639 license metadata.

### Changed

- License changed from MIT to the Apache License, Version 2.0, before any public release. The
  Apache license adds an explicit patent grant and withholds trademark rights to the ComplyRoll
  name (Section 6); `NOTICE` carries the copyright and the U.S. Government data statement.
- README restructured around what runs today, with a disclaimer section, an independent-assessor
  section, and FedRAMP trademark attribution.
- Documentation now says "official-format" or "schema-valid" reports rather than "official
  reports", records the VDR/VER effective dates, and notes that the PAIN response targets
  (`VDR-TFR-PVR`) and evaluation window (`VER-TFR-EVU`) are SHOULD while the 192-day acceptance
  boundary (`VER-TFR-MAV`) is MUST.
- `CONTRIBUTING.md` no longer claims the package has no runtime dependencies.

## 0.1.0a0 (unreleased history)

### Changed

- Renamed the project, Python package, CLI, and parser identifiers from TrustRoll to ComplyRoll.
- Adopted the positioning: "Evidence automation for continuous authorization."

### Added

- Started Phase 1 with a migration-managed, append-only SQLite event store.
- Added transactional batch appends, optimistic stream concurrency, canonical payload digests,
  bounded event JSON, ordered replay, and rebuildable projection checkpoints.
- Added ADR 0004 documenting the event-envelope and disposable-projection storage contract.
- Added an offline, digest-verified official FedRAMP rules snapshot and bounded loader.
- Added 20x Class B/Class C provider-policy selection and provenance-bearing deadline calculation.
- Added golden evaluation, recurrence, PAIN response, and acceptance-threshold policy matrices.
- Added ADR 0005 documenting verified policy selection and fail-closed timeframe behavior.
- Added a digest-verified offline registry for official FedRAMP Common Definitions and the three
  initial VER report schemas.
- Added Draft 2020-12 report validation with enforced formats, actionable JSON Pointers, bounded
  raw JSON parsing, schema provenance, and fail-closed reference resolution.
- Added ADR 0006 documenting immutable schema pinning and the `jsonschema` dependency boundary.
- Completed the Phase 0 CKLB, CKL, XCCDF/ARF, and CCI adapter layer.
- Added artifact provenance, structured diagnostics, canonical observation serialization, and
  artifact-bound deterministic observation IDs.
- Added bounded JSON/XML parsing, CSV formula neutralization, and Markdown field escaping.
- Added a pinned, digest-verified metadata manifest for the official FedRAMP 2026 rules source.
- Added the backward-compatible `stigroll` package entry point and source-checkout launcher.
- Added synthetic fixtures and golden compatibility, malformed-input, security, provenance, and
  idempotency tests.

## 0.1.0a0 - 2026-08-18

- Create the TrustRoll pre-alpha repository scaffold.
- Define the FedRAMP 20x VDR product direction and phased build plan.
- Add foundational observation, evaluation, evidence, and case domain types.
- Add a minimal dependency-free CLI and unit tests.
