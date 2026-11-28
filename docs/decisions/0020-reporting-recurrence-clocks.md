# ADR 0020: Reporting recurrence clocks

- Status: Accepted
- Date: 2026-11-28

## Context

Two official rules set a reporting cadence. `VER-TFR-MHR` (MUST in every class): "Providers MUST
report vulnerability detection and response activity to all necessary parties in a consistent
format that is human readable at least monthly." `VER-TFR-MRH` (SHOULD in Classes B and C): make
the historical activity available in JSON for automated retrieval, updated at least once a month
for Class B and every 14 days for Class C. Phase 1 listed "reporting" among its clocks; the
compiler never emitted one, and the clocks were carried to Phase 3 as the last open part of the
response-process item (`docs/BUILD_PLAN.md`).

Three earlier records point here:

- ADR 0007 Decision 6: "Recurring obligations (monthly report, detection cycles) anchor on the
  actual completion time of the previous cycle, not on the previous due date, so schedules do
  not ratchet toward the 28th. The compiler does not yet emit recurrence clocks; this records the
  rule for when it does." This record is the "when it does".
- ADR 0010 Decision 5: no Markdown twin is the monthly report, and the historical report's
  cadence "is the operator's to schedule; ComplyRoll ... schedules nothing". Both still hold. The
  cadence is still the operator's to keep; ComplyRoll now measures it from the operator's own
  declared log.
- ADR 0019, "Left for later" (2026-11-26 and 2026-11-27): "The `VER-TFR-MHR` and `VER-TFR-MRH`
  recurrence clocks: the third pull request." This record is that pull request.

A recurrence clock needs facts ComplyRoll does not hold: when the obligation began and when each
cycle completed. For a report, completion is delivery ("report ... to all necessary parties",
"make ... available ... for automated retrieval"). A compile is not a delivery, and ComplyRoll
delivers nothing. So the facts are the operator's to state, as an inventory's are (ADR 0015).

A missed cycle is a response process failure by the dataset's own words: "Vulnerability Response"
includes "reporting", and `VDR-CSO-FAV` treats a failure of the response process as a
vulnerability. This record publishes every lapsed cycle and warns about an open one; recording
it is left for a fourth pull request.

The plan is `Plans/recurrence-clocks-plan.md` (approved 2026-11-28; Kyle's rulings D1 1a, D2 2b,
D3 3a, D4 4a). Decision numbers below name the plan's.

## Decision 1: a declared reporting log, a per-run input on both paths (plan D1, ruling 1a)

`--reporting FILE` on `report vdt`, `report avi` and `report historical`, accepted with and
without `--db`, as `--inventory` is. No store holds a reporting log, so it is a per-run input on
both paths and never a second source of truth: `_report_source_conflict` does not list it. One
file per run; a second is refused as `invalid_option`.

No store change: schema stays 8, no event type, no stream kind, no command. A correction is an
edit to the file. A rerun with the same file gives the same bytes when the run's other inputs are
the same too: the artifacts or the store, the `--as-of`, the class, the calendar zone and the
pinned policy among them. A run that omits `--as-of` takes the run's wall clock as its as-of, as
every report does, so its clocks are measured against that instant. The store holds no delivery
history and no record of when a delivery was added to the log; the trail an assessor reads is
the chain of published reports, each naming by digest the log it was measured against.

## Decision 2: the log (plan D5)

```json
{
  "schema": "complyroll.reporting",
  "schemaVersion": 1,
  "name": "example-reporting-log",
  "rules": [
    {"ruleId": "VER-TFR-MHR", "since": "2026-07-01T00:00:00Z",
     "deliveries": [{"deliveredAt": "2026-07-28T15:00:00Z", "reference": "ticket 1234"}]}
  ]
}
```

Read by `complyroll.reports.reporting_input`, a bounded reader that applies the inventory's field
rules (as the change file does) and names each refusal as the log's: at most 1 MiB, nesting
depth 16, at most 10,000 deliveries per rule, unknown keys refused at every level. `name` follows
the inventory's name rule. `ruleId` is `VER-TFR-MHR` or `VER-TFR-MRH` and appears once. `since`
is required on every listed rule (ruling 3a) and is an RFC 3339 instant read in UTC. `deliveries`
is optional; absent, null and empty read alike. Each delivery's `deliveredAt` is required;
`reference` is optional text of at most 512 characters under the identity rule an inventory
reference follows.

Refused as `invalid_input`, exit 1, nothing written, each in one line that names the field's
location (`reporting log rules[0].deliveries[1]: ...`): any other rule id, a repeated rule, a
rule with no `since`, two deliveries of one rule at one instant (compared as instants, so two
offsets of one instant are one), a delivery before its rule's `since`, and an instant outside the
years 1970 through 9000 UTC.

A delivery before `since` is refused where coverage would carry a verification before
`expectedSince`. The obligation, and so its first cycle, begins at `since`; a report sent before
it existed is not a cycle of it, so the reader refuses the log rather than guess. The operator
has two corrections, and they are not equivalent: leaving the delivery out measures a first
cycle that runs from `since`, and moving `since` back to the delivery measures one that runs from
the delivery. The two can publish different first due dates, different statuses and different
windows, so the choice is the operator's statement of when the obligation began. A delivery
exactly at `since` is accepted and anchors the first cycle.

The log is identified by the SHA-256 of its raw bytes, taken before a byte order mark is
stripped, as the inventory is. An empty `rules` list is accepted; both rules are then
`undeclared`.

## Decision 3: one rule both walks follow (plan D5)

A small walk of its own in `complyroll.reports.reporting`. It follows the same rule as coverage's
walk, without calling or changing it, so no coverage golden can move. The rule both follow:

- The clock starts at the declared start (`since` here, `expectedSince` for coverage).
- Each completion at or before as-of, in time order, closes the cycle before it and starts the
  next. The next cycle anchors on the actual completion, never on the missed due date (ADR 0007
  Decision 6), so a long lapse is one window.
- A completion strictly after the due instant of the cycle it closes makes that cycle a lapsed
  window; one exactly at the due instant is on time.
- The open cycle is lapsed when as-of is strictly after its due instant.
- A completion after as-of is listed as `later` and never used; one exactly at as-of counts.

Due instants come from `SelectedPolicy.reporting_deadline(rule_id, anchor)`, the twin of
`coverage_deadline` over `REPORTING_RULE_IDS`, under the run's class and calendar zone. No
timeframe is written in code. Policy selection is shared with every report and unchanged by this
record: it still reads and validates the two rule entries on every run, as it did before, and
they are not added to the policy's required rules. What a log adds is conditional on the log:
only a run given one requires the selected policy to hold both rules and looks up their
deadlines, so a run with no log never needs them. A run with a log whose
policy lacks either rule stops with ERROR `reporting_rule_unavailable` at the log's name, the
twin of `coverage_rule_unavailable`; with the pinned dataset both rules select in Classes B and
C, so no published report can carry it.

The named risk of a second walk is drift from coverage's. This section is the one statement of
the rule both walks follow; a change to one is a change to this record.

## Decision 4: statuses (plan D5)

The statuses differ from coverage's on purpose:

- `current`: the open cycle is not yet past due.
- `lapsed`: the open cycle is past due, whether it runs from a delivery or from the declared
  start. Coverage calls a never-verified clock `missing` and a past-due verified one `stale`. A
  declared reporting obligation with nothing delivered by its due date is a missed report, not an
  unexamined resource.
- `unanchored`: `since` is after as-of. Every delivery is then listed as `later`.
- `undeclared`: the log does not list the rule.

## Decision 5: the block, `x-complyroll.reporting` (plan D5, D6)

Present only when the run was given a log, so no other report moves a byte, as `coverage` and
`changes` are. Every report of the run carries the same block, on both paths:

- `log`: `name`, `sha256`, `sizeBytes`.
- `asOf`.
- `clocks`: one per rule, `VER-TFR-MHR` then `VER-TFR-MRH`, whether or not the log lists it.
  Each carries `ruleId`, `force`, `since` (null when undeclared), `status`, `anchor` (`declared`,
  `delivery`, or null when the clock does not run), `anchorAt`, `dueAt`, `reference` (the
  anchoring delivery's, null for a declared start or a delivery without one), `windows` and
  `later`.
- Each window: `anchor`, `anchorAt`, `dueAt`, `reference` (its anchoring delivery's) and
  `resumedAt`, the delivery that closed it, null while it is still open. A `lapsed` clock's last
  window is its open cycle.
- Each later delivery: `deliveredAt` and `reference`.

Both rules carry their own force beside the clock: `VER-TFR-MHR` MUST, `VER-TFR-MRH` SHOULD, so a
missed SHOULD reads as one. A reference is published with its delivery wherever the delivery is:
as the anchor of a window or of the clock, or in `later`.

The Markdown twin gains a "Reporting" section under the same condition, rendered from the same
clocks: the log by name, size and digest, a clocks table, a lapsed cycles table and the later
deliveries.

## Decision 6: what a clock does not claim (plan D7)

ADR 0010 Decision 5 stands as written: no Markdown twin is the monthly report, and ComplyRoll
schedules nothing. The `VER-TFR-MHR` clock measures the provider's own declared delivery of
whatever its monthly report is. ComplyRoll does not produce that report, does not check its
content against `VER-RPT-VDT`, `VER-RPT-AVI` or `VER-RPT-HLO`, and does not check who received it.
The `VER-TFR-MRH` clock measures a declared update of the published historical data, not a
compile of `report historical`. A log is not tied to a package: it applies to whatever
`--package-uri` the run names, as an inventory does.

## Decision 7: two notes (plan D8, ruling 3a)

- WARNING `reporting_cycle_lapsed`, one per rule whose open cycle is lapsed, on every report and
  both paths. It names the rule, its force, what the cycle runs from (the delivery, or the
  obligation's declared start for a first cycle, each in its own words), the due instant, and
  that the log states no delivery of it by the run's as-of. A window that lapsed and was then
  delivered is in the block and raises nothing.
- INFO `reporting_rule_undeclared`, one per rule the log does not list.

A `current` clock raises no note because its open cycle is not yet past due. An `unanchored`
clock raises no note because its obligation begins after the run's as-of, so nothing is due
yet. Each note is located at the log's name and the rule id, as a coverage note is at the
inventory's name and the entry: `example-reporting-log VER-TFR-MRH`. They follow the change
block's notes.

## Exit status

Neither note changes an exit code, and a run given `--reporting` exits as it would without it.
ADR 0017 I3 names `--inventory` alone among the per-run inputs that never change an exit code;
`--reporting` joins it by this record. A malformed log is refused before anything is compiled,
exit 1, as every malformed input is. No exit code is added.

## Goldens (plan D9)

No existing golden moves, and a run given no `--reporting` produces the bytes it did before. Two
new pairs, one per class so both units are pinned:

- `historical-reporting`: the `historical-fixtures` run (Class C) plus `examples/reporting.json`.
  Both clocks are current (`VER-TFR-MRH` at 14 days, one of its deliveries exactly at its due
  instant; `VER-TFR-MHR` at a calendar month), `VER-TFR-MHR` has one past lapsed window, and one
  delivery after the as-of is listed as `later`.
- `vdt-reporting-lapsed`: the `vdt-fixtures` run under Class B plus
  `tests/fixtures/reporting-lapsed.json`, which leaves `VER-TFR-MRH` out. Its `VER-TFR-MHR` cycle
  is open and lapsed with its warning, and `VER-TFR-MRH` is `undeclared` with its INFO line.

## Compatibility

No store change and no schema change: a store any earlier build wrote reads identically, and
`--reporting` does not touch it. No parser version moves; the log is not an artifact and adds no
`parserVersions` entry. A 0.5.0a0 build has no `--reporting` option.

## Limits

- No log, no clock: a provider that declares nothing is not measured.
- The log is the operator's statement. ComplyRoll does not see a delivery, its content or its
  recipients, and does not know when a line was added to the log.
- The log has no end to an obligation: a rule whose obligation stopped lapses until the operator
  stops passing it.
- The run's class is applied to every past cycle, as coverage applies it.
- A published instant in a non-UTC calendar zone depends on the host's time zone data.
- Month arithmetic is the shared helper coverage uses: it moves the anchor's local wall time on by
  whole months and keeps the anchor's fold, the flag that tells the two readings of a repeated
  local time apart. When the target wall time is skipped or repeated by a daylight saving change,
  fold 0 reads it with the earlier offset (the offset before a skipped hour, the first occurrence
  of a repeated one) and fold 1 with the later. An anchor in the first or only occurrence of its
  hour has fold 0: in `America/New_York`, 02:30 EST on 8 February 2026 is due at 07:30Z on 8 March
  (the skipped 02:30 read at -05:00), and 01:30 EDT on 1 October 2026 at 05:30Z on 1 November (the
  first 01:30). An anchor in the second occurrence of a repeated hour carries fold 1: in
  `Africa/Casablanca`, 02:30Z on 20 July 2012 is the second 02:30 that night, and its month
  lands on the 02:30 that 20 August skips, read at +01:00, so it is due at 01:30Z, an hour earlier
  than the first 02:30 of 20 July (01:30Z) leads to (02:30Z). Tests pin all three. Reporting
  inherits this unchanged, so the two month clocks agree.
- Instants are read by the inventory's instant reader. It accepts up to nine fractional digits
  and refuses more; it keeps six and drops the rest. Instants that truncate to the same
  microsecond are one instant, so a repeat of one is refused, while two less than a microsecond
  apart need not be one (`...00.0000009Z` and `...00.0000011Z` read as two). A delivery less than
  a microsecond after a due instant reads as at it and is on time, and one less than a
  microsecond after the as-of reads as at it and counts. Tests pin both halves.
- The log is not tied to a package.

## Rejected alternatives

- Operator attestations into the store (plan D1, option 1b). The store would show when each claim
  was made, at the cost of a new stream kind at schema 9, three commands, a correction event, and
  a rerun at an old as-of that no longer reproduces. It could still be added later as a recorded
  log, as `changes record` was for the change file; on that precedent the store form would then
  refuse `--reporting` and word its input differently, a change to published bytes for stores
  that record a log.
- Per-run flags, one instant per rule (option 1c). It cannot carry an obligation start or more
  than one delivery, so it cannot show a cycle that lapsed in the past, and it names nothing by
  digest.
- A compile is the cycle. It would make a report command a writer, reset the clock on a rerun,
  and turn an as-of into evidence of a delivery nobody made.
- An optional `since` (ruling 3b). A rule with neither a start nor a delivery would have no
  clock, so a provider that never reports would look cleaner than one that reports late.
- Calling or refactoring coverage's walk. Its key type and deadline method refuse any rule id but
  coverage's, and a refactor would put every coverage golden at risk; the rule they share is
  stated once, in Decision 3.

## Left for later

- Recording a lapsed reporting cycle as the fourth response gap kind (ruling 2b): a fourth pull
  request. Because a log can be edited, it needs the three notes coverage needed (unrecorded,
  contradicted, unmatched), and once a store holds such a record its report's windows carry
  `recorded` and `trackingId`, so the two paths stop being byte-identical for that store.
- A recorded log in the store, which would show when each delivery was claimed.
- A digest of the delivered report and any check of the monthly report's content.
- Classes A and D.

## PR 4: the lapsed reporting cycle as a recorded response gap (2026-11-28)

The fourth pull request of the slice records a lapsed reporting cycle, which the sections above
publish and warn about, as the fourth response gap kind of ADR 0019. The approved plan is
`Plans/reporting-lapse-plan.md` (Kyle's rulings R1 1a, R2 2a, R3 3a, 2026-11-28, after a skeptic
pass and a delta read); decision letters below name the plan's. Where the build departs from the
plan, the decision says so. This section narrows Decision 5's "every report of the run carries the
same block, on both paths" (Decision 14) and closes the first line of "Left for later" above. The
earlier body is not edited.

### Decision 8: one record per lapsed cycle (plan D1, D2, ruling R1 1a)

| Recipe input | Value |
|---|---|
| `source_type` | `complyroll.reporting-cycle`, a reserved type no adapter can emit |
| `source_tool` | `complyroll` |
| `parser_name`, `parser_version` | `complyroll.reporting-cycle`, `1` |
| `source_record_id` | `reporting-lapse` |
| `resource_type`, `resource_id` | `logical`, `reporting/<rule id>` |
| `context_key` | `<rule id>:cycle:<anchor instant A>:<due instant D>` |
| `observed_at` | D, in UTC |

The record is OPEN with severity UNKNOWN, no source identifiers, and no artifact name or digest;
`evidence_ids` holds `sha256:<log digest>`, as a coverage gap holds its inventory's. Its metadata
always carries the same six keys: `reporting.rule`, `reporting.force`, `reporting.anchor`,
`reporting.anchorAt`, `reporting.dueAt` and `reporting.logSha256`. The anchoring delivery's
reference and the log's name are operator text and are not recorded. The title is `<rule>
reporting cycle from <A> fell due <D> with no delivery declared by then (VDR-CSO-FAV)`; "declared"
and "by then" keep it true when a late delivery is added. Instants are written by the response gap
module's own formatter, so two offsets of one instant are one record. The source type is not the
log's own schema id, `complyroll.reporting`.

The id moves with the rule, A and D only: never the as-of, the ingest time, the anchor's kind, the
force, the class or the log's digest. So a cycle recorded while open and later delivered late is
the same record, and the first recorded payload stands. A sits in the key because two anchors of
one rule can share a due instant across runs (month-end clamping, a daylight saving fold), and an
id of rule and D alone would hand an old record to a different cycle after an edited log. Each
missed cycle, once `cases correlate` runs, is its own case with its own `VER-TFR-EVU` clock. A
cycle falls due a month (`VER-TFR-MHR`, and `VER-TFR-MRH` in Class B) or 14 days (`VER-TFR-MRH`
in Class C) after the actual delivery that opened it, so a cycle left open for 90 days is one
lapse, and the next cycle starts at the late delivery that closes it. One case per rule was
rejected: a later lapse would join a case already disposed and be published under the earlier
disposition, with no note.

### Decision 9: both rules record, with the force recorded (plan D3, ruling R2 2a)

A missed cycle of `VER-TFR-MHR` (MUST) and of `VER-TFR-MRH` (SHOULD) both become records, and
`reporting.force` says which force the pinned dataset gives the rule, as coverage records a SHOULD
window with `coverage.force`.

### Decision 10: recorded in a store only, by one command (plan D4, ruling R3 3a)

`cases response-gaps --db STORE --as-of T --class B|C [--calendar-tz NAME] [--reporting FILE]`.
Without `--reporting` a recording run derives the three earlier kinds and prints and records what
it did before, byte for byte; the command's `--help` and usage text do change, since they name the
new option. With it, the command derives both reporting clocks from the log through
the report's own derivation (`derive_report_reporting`), with the same `reporting_rule_unavailable`
refusal, and records one stream per lapsed window the store lacks, after the lapsed plans: a
window a late delivery resumed and the open lapsed cycle alike. The derivation's `reporting_*`
notes go to standard error first, as `cases coverage` prints its own. A second `--reporting` is
refused as `invalid_option` ("cases response-gaps takes one --reporting file, not 2") and a log the
reader refuses as `invalid_input`, both before the store is opened. The run's two refusals before
the first append, `tracking_id_collision` and `disposition_without_evaluation` (ADR 0019 Decision
18), cover the new kind unchanged, and tests hold both. A third refusal before the first append
was added on audit finding C-01 and narrowed on the delta audit: a new reporting lapse whose
`VER-TFR-EVU` deadline from D does not fit, under every class `store verify` checks, in the years
`datetime` holds is refused as `clock_out_of_range`, with the text `store verify` would name the
same record by, so a run never writes a lapse its own audit refuses. Only a reporting log built
by hand reaches it, since the file reader bounds every instant to year 9000. Only reporting lapses
are checked: each is its own group, so its instant is the group's clock as the audit reads it,
while a record of an older kind can join a group the store already holds; those three kinds are
written as at `ccc3c6e`. No report flag records a reporting lapse.
A stateless opt-in could be added later without moving a byte of this one.

### Decision 11: detection time and clocks (plan D5)

The record carries `detectedAtSource` `system` and is detected at D; `--detected-at` never
applies. The one deadline of the unevaluated case is `VER-TFR-EVU` from D. ADR 0015 Decision 25's
three tables gain the type: the kind name "lapsed reporting cycle", the order remedy "a lapsed
reporting cycle is detected when its cycle fell due, so evaluate it at or after that instant, or
correct completedAt", and the attestation clause "for a lapsed reporting cycle, from the instant
its cycle fell due". The walk test finds seven reserved types; the test that pinned six now pins
seven. `cases list` shows the context key, which carries D, in its `CONTEXT KEY` column.

### Decision 12: a third head type on the same stream kind, schema 9 (plan D6)

The stream kind stays `response-gap/<fingerprint>`. The stream opens with
`response_gap.reporting_lapsed` v1 and then the one `observation.recorded` it mints. The head has
six fields, all required, each restating a field of the record: `rule` (one of the two reporting
rules), `contextKey`, `dueAt`, `anchor` (`declared` or `delivery`), `anchorAt` and `logSha256`
(64 lowercase hex), the shape of `coverage.recorded`. The append that writes the head marks the
store schema 9, migration record 9 ("reporting lapse heads, ADR 0020"), chosen by head type as 8
is. `SUPPORTED_SCHEMA_VERSION` is 9. The three earlier kinds keep their heads byte for byte, and a
store that never records a reporting lapse stays at its version. Every contract stays at version 1.

### Decision 13: store doctrine (plan D7)

The five `responsegap_*` audit codes cover the kind with no new code. An identity breach includes
a record its writer does not mint, among them one ingested at or before D (the run ingests at its
as-of, strictly after D), an `anchorAt` not before `dueAt`, metadata that is not exactly the six
keys with the values its head states, a `reporting.force` that is not a force the pinned rules give
that rule in a supported class, a head of another type, and a head that names another rule, key,
instant, anchor or digest. Each field its builder fixes is held too: the title is the one built
from the rule, `anchorAt` and `dueAt`; the resource is `logical:reporting/<rule>`; the context key
is its formula; `observed_at` is `reporting.dueAt`; the evidence ids are exactly
`sha256:<reporting.logSha256>`; `reporting.anchor` is one of its two values; and
`reporting.logSha256` is 64 lowercase hex in the metadata as on the head. The forces a rule may
carry are those of the supported classes whose rules select it; a stored record of a rule that no
class selects is an identity breach that says so, never an uncaught error (audit finding C-02).
The audit does not recompute D from A: the class and calendar zone that set it are not recorded,
so a record whose D is internally consistent but no cadence could produce, such as one a
microsecond after its anchor, passes `store verify`, as a coverage gap's window does (ADR 0015,
"Left for later"). Replaying the original calculation exactly would require recording its inputs,
the class and the calendar zone, which the record does not hold. Kyle ruled on 2026-11-28 (audit
finding D-03): name the limit and change nothing; it is in the limits below.
`responsegap_schema_unmarked` gains a third text: a `response_gap.reporting_lapsed` head in a store
below schema 9 names 9, checked before the plan and schema 7 texts. The incomplete, overfull, head
order and write-once texts now name all three head types for every response gap stream; the codes
do not change. Whatever a report from the store refuses as a fault of the event log, `store verify`
rejects; a malformed reporting log is the run's own `invalid_input`, and no audit sees it.

### Decision 14: what a report shows once a store holds one (plan D8; a stated departure)

A report from a store is reporting-gap aware when the run has a reporting log and the store holds
a lapsed reporting cycle. Then every window of the block gains `recorded` and `trackingId`, `true`
and the effective tracking id of the record that carries it, or `false` and null, and the Markdown
Lapsed reporting cycles table gains Recorded and Tracking ID columns under one fixed sentence: "A
recorded cycle is a VDR-CSO-FAV system record of this run and names its tracking ID here even when
this report does not select the record, such as one detected after the report period." Every other
run, the stateless path included, writes the block as before. A report from a store given no log
has no block; it reads the recorded lapse as it reads every observation, publishes it when its
selection holds it, and writes no reporting note. The case exists once `cases correlate` runs.

A recorded lapse is a response gap stream, so it also opens the family gate of ADR 0019 Decisions
11 and 21, with or without a log: a store whose only response gap is a reporting lapse now writes
the family's `response_gap_unrecorded` for a recurrence, lapsed attestation or lapsed plan the run
derives and no record carries, which it did not write before that store's first `cases
response-gaps` record. The note is true and names the command that clears it; this follows the
family's own gate ("once the store holds a response gap of any kind"). Kyle ruled on 2026-11-28
(audit finding E-01): keep and document it; a store that holds any response gap, a reporting
lapse included, reads as response gap aware. So a report from such a store is not byte for byte
the report from the same store before the lapse was recorded: it reads the new observation,
publishes it when its selection holds it, and can carry those family notes.

The departure: ADR 0019 Decisions 11 and 21 gate the family's notes on the store holding a response
gap stream of any kind. This kind is gated on its own head type, as ADR 0015's amendment of
2026-11-12 makes a coverage stream decide and not the marker. A family gate would turn on reporting
notes in every schema 7 or 8 store given a log, moving what the third pull request shipped; a gate
on the schema marker would turn them on in every store the next schema bump touches. The gate needs
no new store read: the observations the report already rehydrates hold every response gap record,
and the reader refuses a head that disagrees with its record, so a SYSTEM record of source type
`complyroll.reporting-cycle` among them is a stream of this head.

`--reporting` still never changes a report's exit code, and the `reporting_cycle_lapsed` warning is
unchanged: an open lapse warns on both paths whether or not it is recorded.

### Decision 15: three notes where a store and its run disagree (plan D9)

On a reporting-gap-aware run, with the family's codes and no new one:

- `response_gap_unrecorded`: a lapsed window the run derives that no record carries; `cases
  response-gaps` with this run's reporting log, as-of, class and calendar zone records it. Located
  `<log name> <rule id>`.
- `response_gap_contradicted`: a recorded lapse the run derives no window for, while the log given
  to this run declares a delivery of that rule inside the record's own `(anchorAt, dueAt]`; the
  note names the earliest. The window comes from the record, never from the run (ADR 0015 Decision
  40). The note says the store holds no record of that log or of when the delivery was added to
  it, and gives no false-positive advice: whether the delivery was made in time is the operator's
  to state in an evaluation.
- `response_gap_unmatched`: a recorded lapse the run derives no window for, with no such delivery,
  so the log, class or calendar zone of this run may differ from the run that recorded it.

The last two are located `reporting-lapse <rule id> <A> <D>`, the three parts of the record's id,
so two lapses of one rule never share a location, even when two anchors fall due at one instant
(audit finding B-01 showed that a location of rule and D alone could). A recorded lapse whose D is
at or after the run's as-of gets no divergence note, since no run at that as-of could derive it;
the report still reads and publishes the record as any other. The new
notes print after the `reporting_*` notes and before the family's `response_gap_*` notes:
unrecorded windows first, by rule and due instant, then underived records by rule, due instant and
anchor, so two records due at one instant are ordered by their anchors and never by a hash. One
case holds one cycle, so no note is read against another.
`response_gap_earlier_detection` cannot arise for this kind.

The kind never joins the family's divergence pass. `reports/records.py` keeps two sets: the record
to tracking id map reads all four kinds, and the family pass reads its three. The repository's
metadata dispatch names each kind, and the family's per-kind functions now name the lapsed
attestation explicitly; any other type there is an `AssertionError` under `# pragma: no cover`, so
a fifth kind cannot fall through to the attestation's text.

### Decision 16: exit status (plan D10)

Exit 3 keeps its ADR 0017 meaning, now of any of seven kinds. `cases response-gaps` exits 3 when it
recorded a record of any kind and 0 otherwise. `report --db` still answers 0 or 1. No exit code and
no diagnostic or audit code is added.

### Decision 17: goldens (plan D11)

No existing golden moved; the first step proved it with `cmp` of all 60 before anything else was
built, and every later step again. One pair is new:
`tests/golden/historical-reporting-lapse.{json,md}`, cut from a store that ingested the
recurrence fixture's first scan, recorded the two lapsed cycles of
`tests/fixtures/reporting-recorded.json` at 15 September 2026 under Class C, and correlated them,
compiled with the same log. It carries the window keys, both records and their
cases, and the two `reporting_cycle_lapsed` warnings. It compiles to the same bytes twice.

### Limits (2026-11-28)

- No log, no record: a provider that declares nothing is not measured, and a run of the command
  without `--reporting` records no reporting lapse.
- The record is only as frequent as the runs, and it is the operator's statement: a delivery added
  to the log before the first run past its due instant prevents the record.
- The first recorded payload stands: an edited log does not rewrite a record; the notes say where
  the two disagree.
- The run's class and calendar zone set every due instant. A record made under one class matches
  under another only where the two give the same due instant, as the monthly rule does in Classes
  B and C; where they do not, as for `VER-TFR-MRH`, the record is `unmatched` under the other, or
  `contradicted` when the log declares a delivery inside its window.
- The audit holds a record to itself and not to the cadence: a hand-built record with a due
  instant no class or zone could produce from its anchor passes `store verify` (Decision 13).
- A store that holds a reporting lapse opens the family's notes for the three older kinds, with or
  without a log (Decision 14), as Kyle ruled on 2026-11-28.
- A changed `since`, class or calendar zone, or an anchoring delivery moved or removed, after a
  record was made, matters only when the run no longer derives the same rule, anchor and due
  instant. Then it leaves that record `unmatched` (or `contradicted`, when a delivery the log now
  declares sits inside its window) and can record the same real miss again under its new cycle:
  two cases, and no note advises a disposition for the first. The operator disposes it by
  evaluation.
- A run at an as-of at or before a record's due instant says nothing about that record, so a
  contradiction already visible in the log shows only on a run past it.
- A contradiction rests on a file the store never holds. A delivery back-filled into the log after
  a lapse was recorded contradicts the record, and nothing in the store shows the edit.
- A record detected after a past as-of still lists in a report at that as-of, as every system
  record does; only its note is suppressed.
- The recorded force is held to the pinned dataset. If a later dataset changes either rule's force,
  stored records fail the audit until the check is versioned; the lapsed attestation carries the
  same risk today.
- Instants are read to the microsecond, as everywhere.

### Compatibility (2026-11-28)

A store a build at `ccc3c6e` wrote reads identically. The trial built a schema 8 store with
`ccc3c6e` holding a scan, its case, a lapsed planned response and that lapse's case; `store verify`,
`cases list`, and `report vdt`, `avi` and `historical` each plain, with `--reporting` and with
`--inventory` gave the same bytes under both builds, 29 files, with the store's bytes unchanged by
the reads. `cases response-gaps` without `--reporting` printed the same lines and exit code under
both builds on copies of that store, and on copies of a fresh store wrote the same response gap
events (stream, version, type, instant and payload) and the same migration records, leaving it at
schema 8. The new build with `--reporting` marked that store 9 (migration records 1 to 9), and
`ccc3c6e` and 0.5.0a0 each refuse it at open ("database schema 9 is newer than supported schema 8"
and "... schema 6"), while their `store verify` reports `schema_version_unsupported`. No parser
version moves.

### Rejected alternatives (2026-11-28)

- One case per rule (plan D2, 1b). A later lapse would join a case already disposed and be
  published under the earlier disposition with no note, and the anchor could not sit in the key.
- The MUST rule only (plan D3, 2b). A lapsed `VER-TFR-MRH` window would read `recorded: false`
  forever, which looks the same as "not yet recorded".
- A stateless `--record-reporting-gaps` (plan D4, 3b). Nothing asks for it yet; it adds a flag, its
  refusals, a second exit 3 source and stateless goldens.
- Awareness by the family gate or by the schema marker (plan D8). See Decision 14.
- An identity of rule and due instant alone. See Decision 8.

### Left for later (2026-11-28)

- A stateless record flag for this kind.
- A recorded log in the store, an end to an obligation, and a tie to a package.
