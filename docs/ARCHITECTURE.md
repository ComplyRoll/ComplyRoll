# Architecture

## Design center

ComplyRoll is an evidence compiler, not the source of security truth. It consumes source facts,
preserves them, records human or automated evaluations, applies a versioned policy, and produces
projections for specific consumers.

## Logical components

```mermaid
flowchart TD
    A[Source adapters] --> B[Observation ledger]
    B --> C[Case correlation]
    C --> D[Evaluation and response]
    P[Pinned FedRAMP policy] --> D
    D --> E[Report projections]
    E --> F[Schema validation]
    E --> G[CLI and API]
```

### Source adapters

Adapters parse a source artifact or event and return normalized observations plus diagnostics.
They do not assign PAIN, accept risk, calculate compliance, or mutate cases. A SARIF result
becomes one observation per located resource, and the producer's own fingerprints and guids are
recorded as metadata, never trusted as identity (ADR 0011). A CycloneDX vulnerability becomes
one observation per affected package, on a `package` resource whose id joins the subject's
lineage to a version-free package key, and each document adds one observation of its subject
that says whether it shows a match ran (ADR 0016). A Prowler OCSF Detection Finding becomes one
observation per check per resource, on a `cloud` resource whose id is scoped by the cloud
account, and a case is one check on one provider (ADR 0021).

Initial adapters:

- CKLB
- CKL
- XCCDF/ARF
- SARIF 2.1.0 (Trivy, Grype, Semgrep, CodeQL, Checkov, any conforming producer)
- InSpec HDF (exec-json), native and `saf convert` output
- CycloneDX 1.4 to 1.7 JSON (Syft, Grype, Trivy, any conforming producer)
- Prowler OCSF Detection Finding JSON, 4.5.0 and later, AWS, Azure, and GCP runs only
- CCI mapping

Planned adapters:

- SPDX
- Other cloud, container, and CSPM sources, Kubernetes among them
- KSI validation runs

<details>
<summary>The four per-run report inputs: KEV catalog, inventory, changes and reporting log</summary>

Report inputs, which are not adapters and produce no observations:

- The CISA Known Exploited Vulnerabilities catalog, supplied per run with `--kev`. It is read
  locally, never fetched or bundled, and never written to the store: it reaches the compiler
  only as a report option, so the stateless path and the persisted path apply it identically.
  The report names the catalog it used by the SHA-256 of the bytes that were read (ADR 0012).
- The provider's information resource inventory, supplied per run with `--inventory`. It is read
  locally through a bounded reader, never written to the store, and reaches the compiler only as
  a report option, so both paths measure coverage against it identically. The report names it by
  the SHA-256 of the bytes that were read (ADR 0015). `cases coverage` reads it the same way to
  record coverage gaps, and the store keeps those gap records, never the inventory.
- The provider's declared changes, supplied per run with `--changes` as a native
  `complyroll.changes` document. It is read locally through a bounded reader and needs an
  inventory, because a change is read against one. The report names it by the SHA-256 of the bytes
  that were read, and `changes pending` writes the resources still waiting as a document for the
  pipeline that owns the scanner (ADR 0018). `changes record` appends each change as history, and
  a report or request from the store derives the same projection from what it recorded. `cases
  changes` reads the inventory the same way to record change gaps, and the store keeps those gap
  records, never the inventory. No adapter for git, Terraform, Kubernetes, or a deployment record
  is built.
- The provider's declared reporting log, supplied per run with `--reporting` as a native
  `complyroll.reporting` document. It states when each `VER-TFR-MHR` and `VER-TFR-MRH` obligation
  began and each delivery since, because ComplyRoll delivers neither report and cannot see a
  delivery. It is read locally through a bounded reader, never written to the store, and reaches
  the compiler only as a report option, so both paths derive the same clocks. The report names it
  by the SHA-256 of the bytes that were read (ADR 0020).

</details>

### Observation ledger

Observations are immutable. The ledger stores the normalized record, original source identifier,
artifact digest, ingest diagnostics, parser version, and timestamps. Reingestion must be
idempotent.

Phase 0 implements this contract before persistence: an `IngestResult` contains immutable
`ArtifactProvenance`, `Observation`, and `IngestDiagnostic` records. SQLite persistence begins in
Phase 1.

### Case correlation

Correlation groups observations that represent one logical weakness. Grouping is reversible and
must retain all observation-to-resource links. Initial grouping should be deterministic and
explainable; manual split and merge events are preserved.

### Evaluation and response

This layer records contextual decisions rather than hiding them inside a numeric score:

- Internet reachable or not
- Likely exploitable or not
- PAIN N1 to N5
- False-positive analysis
- Evaluation rationale
- Mitigation/remediation plan and actions
- Rating reductions
- Acceptance rationale

It uses policy records selected from a pinned FedRAMP rules dataset to calculate clocks.

### Policy source

The official `FedRAMP/rules` structured JSON is canonical. A policy snapshot records:

- Upstream repository URL
- Git commit or immutable release identifier
- Content digest
- Retrieval time
- FedRAMP effective dates
- Referenced schema URLs and digests
- Selected certification type, class, and path

Policy code translates the canonical source into evaluated constraints; it does not maintain a
second hand-written deadline table.

<details>
<summary>How the bundled rules dataset is verified and its rules selected</summary>

The Phase 1 policy loader bundles the manifest-pinned official dataset for offline use, verifies
its exact digest before parsing and its version, last-updated value, and release baseline before
any rule is read,
and then selects provider-facing VDR and VER rules using the source subset's type, path, class,
and affected-party applicability. A class's force, statement, timeframe, and PAIN matrix are the
rule's own fields with that class's `varies_by_class` entry replacing the ones it carries. A rule
its entry marks `applicable: false` is left out and named as not applicable to the class, and
one marked `applicable: true` is selected for a class the subset does not list (ADR 0005
amendment 2026-12-05). Calculated deadlines retain the rule ID, profile, source commit, dataset
version, last-updated value, and SHA-256.

</details>

Missing structured timeframes remain unknown. Policy code does not extract numbers from prose or
calculate business days without an explicit calendar, and it invents no KEV deadline: a KEV due
date comes only from a catalog the operator supplies, used literally, and a run with no catalog
reports no KEV deadline at all.

### Report projections

Reports are disposable projections over durable events and normalized records. Human-readable
and machine-readable reports are rendered from the same projection to prevent drift. The record
compiler builds one period-agnostic record set from either entry path, and three projections
read it: the detail report, the accepted-vulnerability report, and the historical snapshot
(ADR 0010). Period selection happens in a projection, never in the set, so a diagnostic raised
at ingest or rebuild sits at the same position in every report.

<details>
<summary>How coverage evidence is derived and how coverage gaps are recorded</summary>

Coverage evidence (ADR 0015) is a pure derivation in the reports layer, not a fourth projection.
`reports/inventory.py` reads and validates the inventory, and `reports/coverage.py` derives every
clock, window, and status from the observations, the inventory, the selected policy, and as-of,
with no I/O. The record compiler derives it once, right after the KEV rule check and before the
record loop, from the same observations both entry paths hand it, so the persisted report equals
the stateless one byte for byte and all three projections publish the same block. Due dates come
from `SelectedPolicy.coverage_deadline`, month clocks run in the policy profile's calendar zone,
which `--calendar-tz` sets, and the five coverage rules are resolved only on a run given an
inventory. With `--record-coverage-gaps`, each window of that one projection also becomes a
`VDR-CSO-FAV` system observation, built in `reports/gaps.py` and added before grouping, so the
block and the gap records cannot disagree within a run. `cases coverage` derives through the same
function the report uses and stores those observations instead (ADR 0015).

</details>

<details>
<summary>How declared changes are projected and how change gaps are recorded</summary>

Declared changes (ADR 0018) take the same shape. `reports/changes.py` derives one change
projection, after the coverage derivation, and with `--record-change-gaps` each obligation row
whose window closed also becomes a `VDR-CSO-FAV` system observation, built in
`reports/change_gaps.py` and added before grouping. `cases changes` derives through the same
function from the store's recorded changes and stores those observations instead. The projection
reads only artifact observations, so no gap of either kind satisfies an obligation.

</details>

<details>
<summary>How response gaps are derived and recorded in a store</summary>

Response gaps (ADR 0019) are recorded in a store only. A report warns about a remediated record
whose group holds an open artifact observation detected after the remediation, on both paths, and
never changes its disposition. `cases response-gaps` derives, in `reports/response_gaps.py`, one
`VDR-CSO-FAV` system observation per resource that came back after a remediation, from the
report's own grouping of the store's observations, and one per case whose detection time was not
attested within `VER-TFR-EVU` of the store's first record of its evidence, from the folded cases.
The remediation instant comes from the fold: the `completedAt` of the evaluation in force when the
current remediated disposition was first recorded. A lapsed planned response (ADR 0019, section
of 2026-11-27) is derived by one pure function over a record, the evaluation the report reads for
it, and the as-of: the report's WARNING `planned_reduction_lapsed` on both paths, and in a store
one `VDR-CSO-FAV` system observation per case and plan, from the report's own groups and each
case's reported evaluation, so a case no current open observation matches lapses nowhere.

</details>

<details>
<summary>How the reporting clocks are derived and how reporting lapses are recorded</summary>

Reporting clocks (ADR 0020) are a pure derivation too, and read no observation.
`reports/reporting_input.py` reads and validates the log, and `reports/reporting.py` walks each of
the two rules from its declared start through its deliveries to as-of, with no I/O. It follows
the same rule as coverage's walk, without calling it: each cycle anchors on the delivery that
closed the one before, never on the missed due date. The record compiler derives it once, after
the change projection, so all three projections publish the same block, and both entry paths do
too unless the store holds a recorded reporting lapse, when the store path adds each window's
`recorded` and `trackingId` (below). Due
dates come from `SelectedPolicy.reporting_deadline`, month clocks run in the policy profile's
calendar zone. The common policy selection reads and validates both rule entries on every run,
as it did before; only a run given a log requires them and looks up their deadlines. Only an
open lapsed cycle raises the warning; a cycle that lapsed and was then delivered is published in
the block and the Markdown table and raises none. No report records a lapse. In a store, `cases
response-gaps --reporting FILE` records each lapsed window as a `VDR-CSO-FAV` system observation,
built by `reports/response_gaps.py` from the same derivation (ADR 0020, section of 2026-11-28),
and a report from that store given a log maps each window to the record that carries it.

</details>

Shipped projections:

- Vulnerability Detail Report
- Accepted Vulnerability Information
- Historical VER Activity

Next projections:

- Operational deadline view
- Human-readable monthly activity report

Later projections:

- Security Decision Record
- Ongoing Certification Report
- Trust-center API resources

### Schema validation

The initial Phase 1 validator bundles the official FedRAMP Common Definitions, Vulnerability
Detail, Accepted Vulnerability, and Historical VER Activity schemas from one immutable
`FedRAMP/schemas` commit. A manifest pins every `$id`, `$schemaVersion`, and SHA-256. Loading
rejects digest or metadata drift before building a Draft 2020-12 registry.

Only verified bundled resources are registered. Every `$ref` is resolved during bundle loading,
and the registry has no remote retrieval callback. Report validation therefore works offline and
fails closed if a required document or fragment is absent. Validation results contain exact source
provenance and sorted issues with instance and schema JSON Pointers.

The official schemas intentionally allow provider extensions. ComplyRoll preserves that behavior;
additional semantic checks such as report-period ordering and projection reconciliation belong to
the report compiler rather than an altered copy of the official schema.

## Storage direction

The MVP uses SQLite because it provides transactions, constraints, portability, and standard
local tooling without forcing hosted infrastructure. The domain layer must not import SQLite
types directly.

Use an append-only event table for material changes and rebuildable projection tables for common
queries. Evidence bodies should use content-addressed storage rather than being duplicated in
case rows.

Schema version 1 implements this boundary in `complyroll.store`. Each event has a global sequence,
unique event ID, stream ID and version, event type and payload-schema version, occurrence and
recording timestamps, canonical JSON payload and metadata, and a payload SHA-256. Appends use an
expected stream version and one `BEGIN IMMEDIATE` transaction. SQLite constraints reject duplicate
event IDs and stream versions, while triggers reject event updates and deletions.

<details>
<summary>Schema versions 2 to 9: what each marker means and how older builds refuse it</summary>

Schema version 2 (ADR 0014) changes no schema object. It marks a store that holds a failure
stream. New stores are still created at version 1 (`SCHEMA_VERSION`), and the first append that
needs version 2 (`SQLiteEventStore.append` with `requires_schema=2`) inserts migration record 2
into `complyroll_schema_migrations` and sets `user_version` to 2 inside its own transaction, so a
rollback leaves both untouched. An earlier build's `ingest`, `cases`, and `report --db` refuse a
version 2 store as newer than they support, and its `store verify` reports each failure stream as
domain faults and exits 1. A store that never records a failure stays at version 1 and readable by
an earlier build.

Schema version 3 (the ADR 0014 amendment of 2026-10-13) changes no schema object either. It marks
a store that holds a hold, a failure stream that opens with `failure.held`. The first append that
needs version 3 (`requires_schema=3`) inserts migration record 3 and sets `user_version` to 3
inside its own transaction, as version 2 does. A store with failure streams and no hold stays at
version 2. An earlier build refuses a version 3 store at open as newer than it supports.

Schema version 4 (ADR 0015) changes no schema object either. It marks a store that holds a
coverage stream. The first append that needs version 4 (`requires_schema=4`) inserts every
missing migration record up to 4 and sets `user_version` to 4 inside its own transaction, so a
store that never held a failure carries records 2 and 3 as well. A store that never records a
coverage gap stays at its version. An earlier build refuses a version 4 store at open with
`database schema 4 is newer than supported schema 3`, and its `store verify` reports the marker as
`schema_version_unsupported`.

Schema version 5 (ADR 0018) changes no schema object either. It marks a store that holds a change
stream. The first `changes record` append (`requires_schema=5`) inserts every missing migration
record up to 5 and sets `user_version` to 5 inside its own transaction, so such a store carries
record 4 even if it never held a coverage stream. A store that never records a change stays at
its version. Gap awareness follows a coverage stream, not the marker (ADR 0015, amendment
2026-11-12), so a read never marks a schema and recording a change turns on no coverage window key.
0.4.0a0 refuses a version 5 store at open with `database schema 5 is newer than supported schema
4`, and its `store verify` reports the marker as `schema_version_unsupported`.

Schema version 6 (ADR 0018) changes no schema object either. It marks a store that holds a change
gap stream. The first `cases changes` append that records a gap (`requires_schema=6`) inserts
migration record 6 ("change gap streams, ADR 0018") and sets `user_version` to 6 inside its own
transaction. A gap is recorded only of a change the store holds, so such a store is already
version 5. A store that never records a change gap stays at its version, and change gap awareness
follows a change gap stream, not the marker. 0.5.0a0 opens versions 1 to 6; this build opens 1
to 9 (`SUPPORTED_SCHEMA_VERSION`), below. A build that stops at version 5 refuses a version 6
store at open with `database schema 6 is newer than supported schema 5`, and its `store verify`
reports `schema_version_unsupported` ("database is marked schema 6; this build opens schemas 1
to 5"). 0.4.0a0 already refuses such a store as newer than schema 4.

Schema version 7 (ADR 0019) changes no schema object either. It marks a store that holds a
response gap stream. The first `cases response-gaps` append that records one (`requires_schema=7`)
inserts migration record 7 ("response gap streams, ADR 0019"), and every lower record the store
lacks, and sets `user_version` to 7 inside its own transaction. A store that never records a
response gap stays at its version, and response gap awareness follows a response gap stream, not
the marker. A build at `09193ab` opens versions 1 to 7; this one opens 1 to 9, below. 0.5.0a0
refuses a version 7 store at open with `database schema 7 is newer than supported schema 6`, and
its `store verify` reports `schema_version_unsupported` ("database is marked schema 7; this build
opens schemas 1 to 6").

Schema version 8 (ADR 0019, section of 2026-11-27) changes no schema object either. It marks a
store that holds a `response_gap.plan_lapsed` head. The append that writes one
(`requires_schema=8`, chosen by the head type, as a hold's is) inserts migration record 8
("planned response gap heads, ADR 0019"), and every lower record the store lacks, and sets
`user_version` to 8 inside its own transaction. A store that records only the two earlier response
gap kinds stays at 7. A build at `ccc3c6e` opens versions 1 to 8. A build at `09193ab` refuses a
version 8 store at open with `database schema 8 is newer than supported schema 7`, and 0.5.0a0
with `database schema 8 is newer than supported schema 6`.

Schema version 9 (ADR 0020, section of 2026-11-28) changes no schema object either. It marks a
store that holds a `response_gap.reporting_lapsed` head. The append that writes one
(`requires_schema=9`, chosen by the head type) inserts migration record 9 ("reporting lapse heads,
ADR 0020"), and every lower record the store lacks, and sets `user_version` to 9 inside its own
transaction. A store that records only the three earlier response gap kinds stays at its version.
This build opens versions 1 to 9 (`SUPPORTED_SCHEMA_VERSION`). A build at `ccc3c6e` refuses a
version 9 store at open with `database schema 9 is newer than supported schema 8`, and 0.5.0a0
with `database schema 9 is newer than supported schema 6`.

</details>

Projection checkpoints are mutable compare-and-swap cursors over the global sequence. Projection
rows remain disposable and must be rebuildable from sequence zero. Concrete projection handlers
will own their query tables and must update those rows and their checkpoint in one transaction.

<details>
<summary>Event types with published contracts and the stream kinds each ADR added</summary>

Event types with published version-1 contracts (ADR 0008): `artifact.ingested`,
`observation.recorded`, `case.created`, `case.observation_linked`, `detection.attested`,
`case.evaluated`, `case.pain_reduced`, `case.disposition_recorded`, `case.identified`.
ADR 0014 adds `failure.recorded` v1, `failure.held` v1, and a third stream kind beside artifact
and case streams: `failure/<sha256>/<parser_name>/<parser_version>`, which holds one
`failure.recorded` or `failure.held` head and the one `observation.recorded` carrying its system
observation. ADR 0015 adds `coverage.recorded` v1 and a fourth stream kind,
`coverage/<fingerprint>`, named for its gap record's SYSTEM identity hash, which holds one
`coverage.recorded` head and the one `observation.recorded` carrying that gap record. ADR 0018 adds
`change.recorded` v1 and a fifth stream kind, `change/<sha256(changeId)>`, which holds exactly one
`change.recorded` and nothing else, then `change.gap_recorded` v1 and a sixth stream kind,
`changegap/<fingerprint>`, named for its gap record's SYSTEM identity hash, which holds one
`change.gap_recorded` head and the one `observation.recorded` carrying that gap record, written
together and never extended. ADR 0019 adds `response_gap.recorded` v1 and a seventh stream kind,
`response-gap/<fingerprint>`, named for its record's SYSTEM identity hash, which holds one
`response_gap.recorded` head and the one `observation.recorded` carrying a remediation recurrence
or a lapsed attestation, written together and never extended. Its section of 2026-11-27 adds
`response_gap.plan_lapsed` v1, a second head type on the same stream kind, which opens the stream
of a lapsed planned response, and ADR 0020's section of 2026-11-28 adds
`response_gap.reporting_lapsed` v1, a third, which opens the stream of a lapsed reporting cycle.
Candidates for later slices: `validation.completed`,
`evidence.attached`. `case.action_planned` and `case.action_completed` were candidates until ADR
0019's section of 2026-11-27 read a response action from the evaluation's planned and completed
reductions instead.

</details>

## Package layout

```text
src/complyroll/
  adapters/       # Phase 0 adapter contracts, safe parsing, STIG/XCCDF/CCI implementations, sarif.py (ADR 0011), common.py and hdf.py (ADR 0013), and failures.py (ADR 0014)
  compat/         # predecessor-compatible stigroll CLI and renderers
  correlation/    # correlation v0: open observations grouped into vulnerabilities (ADR 0007)
  data/           # bundled immutable source manifests, rules, and official schemas
  events/         # typed event contracts (JSON Schemas), stream ids, and the validating repository (ADR 0008)
  history/        # the fold: rehydrated observations, case state, history listings, idempotent writers
  policy/         # verified rule source, class-aware selection, and deadlines
  reports/        # the record compiler, the stateless and replayed report paths, the evaluations file
  schemas/        # verified offline schema registry and report validation results
  store/          # SQLite event history, migrations, integrity, and projection checkpoints
  cli.py          # ComplyRoll project CLI (ingest, cases, changes, report vdt|avi|historical, store verify, validate, version, plan)
  models.py       # framework-independent domain records
```

<details>
<summary>The two report entry paths and where their output is byte-identical</summary>

The report compiler has two entry paths that share one record compiler (ADR 0007, ADR 0008,
ADR 0010).
The stateless path is a pure function of artifacts, an evaluations file, and explicit package
options. The same artifacts, evaluations, options, and `--as-of` instant produce the same bytes
in any argument order, which is the property an independent assessor is asked to test. Argument
order is not a fact about the system under assessment, so nothing derived from it reaches the
report: the artifact manifest, the diagnostics, and the members of a vulnerability that spans
several files are all ordered by their own content (the ADR 0007 amendment of 2026-08-23). The
claim is about the compiled report and about the same set of files. The persisted path records
the same inputs as typed events, so changing an evaluation creates history instead of overwriting
it. Its event log is deliberately not order-independent, because an append-only log records what
happened when. To rebuild, it reads `observation.recorded` payloads back into observations,
folds each case stream into its current state (attestation, every evaluation in order, reductions,
disposition, identifier override), and hands the result to the same compiler, so the rebuilt
report is byte-identical to the stateless one for the same inputs; that equality is the
slice's acceptance test and stays a regression test. ADR 0010 splits that compiler into a
period-agnostic record set and three projections, so the same equality holds for the
accepted-vulnerability and historical reports, each golden-tested on both paths. A system
observation takes its instant from the ingest on one path and the report on the other, so with
detection process failures the equality holds under the conditions ADR 0014 Decision 15 names,
recorded as a dated amendment to ADR 0008. A coverage gap is observed at its window close on both
paths, but a store's recorded gaps can disagree with the windows a run derives, and the report
names each disagreement in an INFO note (the ADR 0008 amendment of 2026-10-16). A store that
recorded changes gives the stateless run's bytes but for the change block's `input` and its
Markdown intro line (the ADR 0008 amendment of 2026-11-12), and one that recorded change gaps
gives them too when they were recorded with the report's inventory, as-of, and class, or names
each disagreement in an INFO note (the ADR 0008 amendment of 2026-11-14). Event payloads
are validated against the contracts in `events/` on every append; the store itself stays a generic
envelope log. The fold runs in memory at Phase 1 volumes; projection tables and checkpoints remain
available for when that stops being enough. The domain model remains independent from all of it.

</details>

## Failure semantics

- Parse failure: diagnostic plus failed ingest, or, with `--record-failed-imports`, a system
  observation and case (ADR 0014); never a clean result.
- Missing expected resource: status `missing` in the coverage block of a run given an inventory
  (ADR 0015), and a closed window once its declared window lapses.
- Stale scanner or validation: status `stale` and a closed window in the same block. With
  `--record-coverage-gaps`, or `cases coverage` into a store, each closed window becomes a
  `VDR-CSO-FAV` system observation and case (ADR 0015). Validation runs are a Phase 3 slice.
- No detection after a declared change: status `lapsed` in the changes block once the change's
  `detectBy` passes. With `--record-change-gaps`, or `cases changes` into a store, each closed
  window becomes a `VDR-CSO-FAV` system observation, and each change one case (ADR 0018).
- A remediation that did not hold: WARNING `recurrence_after_remediation` on every report, the
  disposition unchanged; with `cases response-gaps` a `VDR-CSO-FAV` system observation per resource
  that came back, and each failed remediation one case (ADR 0019).
- A detection time never attested: with `cases response-gaps`, a lapsed attestation once
  `VER-TFR-EVU` from the store's first record of the evidence has passed (ADR 0019).
- A planned reduction that passed unrecorded: WARNING `planned_reduction_lapsed` on every report,
  the projection unchanged; with `cases response-gaps` a `VDR-CSO-FAV` system observation and
  case per case and plan (ADR 0019, section of 2026-11-27).
- A reporting cycle that fell due with no delivery declared: on a run given `--reporting FILE`,
  every lapsed cycle published as a window and WARNING `reporting_cycle_lapsed` while one is
  still open; with `cases response-gaps --reporting FILE` a `VDR-CSO-FAV` system observation and
  case per cycle (ADR 0020).
- Policy unavailable or unverified: block deadline/report certification claims.
- Schema mismatch: report generation failure with actionable paths.
- Unknown evaluation factor: preserve unknown; do not invent a default.

An absent source observation timestamp is represented as `None` plus a warning diagnostic. File
modification or ingestion time is not silently substituted for a scanner-declared timestamp.
A system observation for a detection process failure (ADR 0014) is not a substitution: ComplyRoll
is the detector of that failure, so its `observed_at` is the failed invocation's own clock when
the log declares one and otherwise the instant ComplyRoll saw the failure, and `failure.clock`
records which (`invocation` or `as-of`). It never lends that instant to an artifact observation.
A coverage gap (ADR 0015) is not one either: its `observed_at` is the close of its window, a due
date the pinned rules dataset computes from the window's anchor, never as-of or ingest time. A
change detection gap (ADR 0018) is observed at its change's `detectBy`, the window close the
provider stated, because the dataset states no timeframe for `VDR-CSO-DAC`. A remediation
recurrence (ADR 0019) is observed at the source timestamp of the observation that came back, and
a lapsed attestation at its window close, the `VER-TFR-EVU` deadline from the earliest ingest
instant of the case's evidence: the ingest's `--as-of`, or its run time when none was given, the
instant ComplyRoll saw the reading as ADR 0014 reads a failure, never the store's own `recorded_at`.
A lapsed planned response is observed at its plan's `estimatedAt`, the instant the provider's own
evaluation stated, never the run's as-of. A lapsed reporting cycle (ADR 0020) is observed at the
instant its cycle fell due, which the pinned rules dataset computes from the cycle's anchor,
never the run's as-of.
