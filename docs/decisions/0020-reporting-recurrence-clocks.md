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
