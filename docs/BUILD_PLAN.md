# ComplyRoll build plan

Status date: **2026-11-28**

## Outcome

ComplyRoll will compile heterogeneous security and validation evidence into traceable FedRAMP 20x
VDR cases, class-aware response timelines, and consistent official-format reports.

The initial target is a provider security engineer or assessor working locally or in CI. A hosted
trust center is a later integration boundary, not the MVP.

## Primary users

| User | Primary job |
|---|---|
| CSP security engineer | Ingest detections, evaluate context, track mitigation, and detect coverage failures |
| CSP GRC owner | Produce correct, current, repeatable FedRAMP reports without spreadsheet reconciliation |
| Independent assessor | Recompute and validate cold from provider-supplied artifacts; review validation code, failure criteria, evidence, history, and provider rationale. Assessors do not operate ComplyRoll on the provider's behalf (advisory work bars assessing that offering for two years under `REC-IAS-SEP`) |
| Agency reviewer | Consume filtered, current, machine-readable certification information |

## Product boundaries

ComplyRoll is:

- A normalized evidence and case engine.
- A rule-version-aware deadline calculator.
- A report compiler and validator.
- A foundation for persistent KSI validation.

ComplyRoll is not initially:

- A replacement ticketing platform.
- A complete trust center.
- A vulnerability scanner.
- An automatic risk acceptance authority.
- An AI system that independently assigns PAIN or declares KSI compliance.

## Phase 0: Harden the existing ingestion kernel

Target: 1 to 2 weeks

**Status: Complete, 2026-08-18**

### Deliverables

- Port `stigroll` CKL, CKLB, XCCDF, and CCI functionality behind adapter interfaces.
- Preserve the existing `stigroll` command behavior as a compatibility entry point.
- Add fixture, unit, malformed-input, and golden-output tests.
- Record source file digest, parser version, ingest time, and diagnostics.
- Replace permissive XML handling where needed with bounded, secure parsing.
- Define stable observation fingerprints.
- Add a rule-source manifest with repository, commit, retrieval time, and schema version.

### Exit criteria

- Existing `stigroll` examples produce equivalent results.
- Parser failures cannot silently become clean assessments.
- Reimporting the same artifact is idempotent.
- Each observation can be traced to a source artifact and resource.

### Completion record

<details>
<summary>What the ingestion kernel shipped, from adapters to the pinned rules source</summary>

- The CKLB, CKL, XCCDF/ARF, and CCI implementations now conform to explicit adapter and mapping
  protocols.
- The installed `stigroll` entry point and repository-root `stigroll.py` launcher preserve the
  predecessor's Markdown, CSV, JSON, CCI, mixed-input, and output-file workflows.
- Every artifact is SHA-256 identified before parsing. Every produced observation records the
  artifact digest/name, parser/version, resource, source record, ingest time, and diagnostics.
- Observation identity includes the parser version, exact artifact digest, source record, resource,
  and benchmark context. Reimporting identical bytes with the same parser produces the same IDs;
  changed artifacts or parser versions remain new normalized facts.
- JSON/XML size, structure, nesting, and element limits are enforced. XML DTD and entity
  declarations are rejected, malformed shapes fail explicitly, CSV formulas are neutralized, and
  Markdown table fields are escaped.
- `src/complyroll/data/fedramp-rules-source.json` pins the official dataset and schema by full Git
  commit, SHA-256 digests, dataset version, schema draft, and retrieval time.
- Synthetic CKLB, CKL, XCCDF, and CCI fixtures plus predecessor-generated golden files verify
  compatibility without customer data.

</details>

## Phase 1: VDR case engine and official VER exports

Target: 3 to 4 weeks

**Status: Complete, 2026-09-05** (started 2026-08-20; closed by ADR 0010 with the
accepted-vulnerability and historical-activity reports)

### Current progress

<details>
<summary>Progress notes: event log, rules snapshot, policy clocks and report schemas</summary>

- Schema version 1 establishes an append-only SQLite event log, ordered global replay, unique
  event and stream-version constraints, canonical payload digests, and projection checkpoints.
- Event appends are transactional and use expected stream versions to reject lost updates.
- Projection checkpoints use compare-and-swap semantics and can reset to sequence zero for a
  deterministic rebuild.
- ADR 0004 records the event-envelope, migration, integrity, and disposable-projection contract.
- The official rules snapshot is bundled offline and verified against the pinned commit, version,
  last-updated value, and SHA-256 before policy selection.
- Provider-facing 20x Class B and Class C VDR/VER rules are selected from official type, path,
  class, affected-party, and class-variant structures.
- Evaluation, PAIN response, and acceptance-threshold calculations carry the exact rule ID and
  dataset provenance; golden tests cover both classes. Reporting recurrence was not calculated
  in this phase (see the exceptions under Deliverables); ADR 0020 adds it in Phase 3.
- Official Common Definitions and the three initial VER report schemas are pinned to one immutable
  `FedRAMP/schemas` commit, digest verified, resolved offline, and checked as Draft 2020-12 schemas.
- Report validation returns deterministic, actionable JSON Pointers and complete schema
  provenance; golden examples cover Vulnerability Detail, Accepted Vulnerability, and Historical
  Activity documents.

</details>

### Deliverables

- SQLite-backed append-only event history and rebuildable projections.
- Information resource, observation, case, evaluation, rating change, response action, accepted
  vulnerability, and evidence records.
- Explicit IRV, LEV, PAIN, false-positive, and rationale workflow.
- Class B and Class C policy selection from pinned `FedRAMP/rules` data.
- Evaluation, mitigation, KEV, reporting, and 192-day acceptance clocks.
- Official-format JSON projections for:
  - VER-RPT-VDT Vulnerability Detail Report
  - VER-RPT-AVI Accepted Vulnerability Information
  - VER-TFR-MRH Historical VER Activity
- Markdown or HTML reports generated from the same projection records.
- JSON Schema validation with offline schema caching and digest verification.

Shipped as listed, with five exceptions carried into Phase 2 as a scope change rather than
closed as done: information resource records and response action records (the
`InformationResource` and `ResponseAction` entities in `docs/DATA_MODEL.md` were still planned
then), the KEV clock, the reporting recurrence clocks (the compiler emitted no clock for
`VER-TFR-MHR` or `VER-TFR-MRH`; ADR 0007 Decision 6 and ADR 0010 Decision 5 record that the
cadence is the operator's), and HTML output (each report ships a Markdown twin only). The KEV
clock has since landed with Phase 2's CISA KEV enrichment (ADR 0012), information resource
records with ADR 0015, response action records, read from the evaluation, with ADR 0019's
section of 2026-11-27, and the reporting recurrence clocks, measured from the operator's declared
reporting log, with ADR 0020. The cadence is still the operator's to keep. So of the five only
HTML output (the unscheduled backlog) remains.
Rating changes ship as the PAIN reduction events on each vulnerability detail rather than as a
record of their own.

### CLI

Implemented: [`docs/CLI.md`](CLI.md) is the command reference, with every command's synopsis,
and every command takes `--help`.

Proposed:

```text
complyroll rules sync --ref <commit-or-tag>
complyroll observations list --db <store>
complyroll deadlines --db <store>
```

### Exit criteria

- A CKLB/XCCDF assessment becomes a schema-valid VER report without spreadsheet manipulation.
  **Met 2026-08-21 for the stateless path and 2026-08-22 for the persisted path**
  (`complyroll report vdt` from files and from `--db`, golden-tested).
- Every due date can identify the rule version and inputs used in its calculation. **Met** (every
  deadline in the report carries rule id, force, anchor, inputs, and the dataset commit and digest).
- Changing an evaluation creates history rather than overwriting the prior evaluation. **Met
  2026-08-22** (ADR 0008: `cases evaluate` appends a second `case.evaluated` event for a changed
  evaluation, `cases history` lists both, `report vdt --db` carries the latest, and the rebuilt
  report is byte-identical to the stateless goldens, asserted in tests).
- JSON and human-readable totals reconcile exactly. **Met** (both renderers read one record list;
  a reconciliation test asserts the totals).

## Phase 2: Automation, detection coverage, and change integration

Target: 3 to 4 weeks

**Status: Complete, 2026-11-14.** Every exit criterion below is met. Three deliverables were not
built and moved as a scope change rather than closed as done: two to Phase 3 and, of the third,
the records and the recurrence clocks to Phase 3 and HTML report output to the unscheduled
backlog. Each says so below.

### Deliverables

<details>
<summary>The Phase 2 deliverables with completion dates, ADRs and the three that moved on</summary>

- SARIF adapter. **Complete, 2026-09-20** (ADR 0011).
- CycloneDX adapter. **Complete, 2026-10-19** (ADR 0016). SPDX is not read yet.
- CISA KEV enrichment. **Complete, 2026-09-25** (ADR 0012).
- HDF adapter (InSpec exec-json, native and `saf convert`). **Complete, 2026-09-29** (ADR 0013).
- Initial cloud, container, or CSPM JSON adapter selected from design-partner demand. **Moved to
  Phase 3, 2026-11-14**, as a scope change: no design partner has asked for one, so nothing
  selected the format then. Phase 3 now carries it (ADR 0021).
- Git/deployment change-event ingestion. **Contract shipped, 2026-11-09** (ADR 0018): a
  provider-supplied change file is read per run with `--changes`, beside `--inventory`. Source
  adapters are not built. **Recorded in the store, 2026-11-12** (ADR 0018): `changes record` appends
  each change as history, and `report --db` and `changes pending --db` read it back. **Contract
  complete, 2026-11-14** (ADR 0018): the change file is the ingestion contract on both paths, and a
  window that closes with no verification can be recorded as a case (`--record-change-gaps`, `cases
  changes`). Adapters for git, Terraform, Kubernetes, or a deployment record are not built; a
  provider's pipeline writes the change file.
- Expected-resource versus observed-resource coverage checks. **Complete, 2026-10-16** (ADR 0015).
- Scanner and validation freshness checks. **Complete, 2026-10-16** (ADR 0015).
- Change-triggered detection jobs. **Request document shipped, 2026-11-09** (ADR 0018): ComplyRoll
  runs no scanner, so `changes pending` writes the resources a declared change still waits on for
  the pipeline that does. **Met, 2026-11-14** (ADR 0018): with `--record-change-gaps` on a report,
  or `cases changes` into a store, each change window that closed with no verification becomes a
  system observation, and the windows of one change one case listing every resource.
- CI-friendly exit criteria and a reference GitHub Actions workflow. **Complete, 2026-10-20**
  (ADR 0017). Overdue and KEV clocks do not fail a job yet.
- Response-process and attestation failures: a broken remediation or response workflow, and a
  vulnerability whose detection time is never attested, each recorded as a reviewable case. Added
  2026-09-30 as a scope change from the deliverable below, because neither is an import failure
  and each needs inputs of its own (ADR 0014 Decision 17). **Moved to Phase 3, 2026-11-14**, as a
  scope change, and first there: a response-process failure needs the response action records
  carried below.
- System-generated observations for failed imports, stale coverage, missing resources, or broken
  response workflows. **Complete, 2026-10-16** (ADR 0014, ADR 0015): detection process
  failures shipped on 2026-09-30, so with `--record-failed-imports` an artifact that cannot be
  parsed, holds no usable content, or reports a failed scanner invocation becomes a system
  observation and a case on both paths, and the run exits 3. Stale coverage and missing
  resources shipped with the coverage and freshness checks above on 2026-10-16 (ADR 0015), and
  broken response workflows belong to the deliverable above.
- Carried from Phase 1 as a scope change: information resource and response action records, the
  reporting recurrence clocks, and HTML report output. The KEV clock shipped with the KEV
  enrichment above. **Moved, 2026-11-14**, as a scope change: the records and the recurrence
  clocks to Phase 3, and HTML report output to the unscheduled backlog below, because each report
  already ships a Markdown twin rendered from the same records.

</details>

### Exit criteria

- A failed detection process creates a reviewable vulnerability case. **Met, 2026-09-30** (ADR
  0014: with `--record-failed-imports`, a failed import or a failed invocation becomes a system
  observation and its own case, evaluated like any other, and the stateless and persisted reports
  carry it; an unreadable, rejected-format, partial, or unclassified reading stays fatal, ADR 0014
  Decision 2).
- A stale detection process creates a reviewable vulnerability case. **Met, 2026-10-16** (ADR
  0015: with `--record-coverage-gaps` on a report, or `cases coverage` into a store, each window
  of an inventory entry's coverage clock that closed with no verification becomes a system
  observation and a case per rule and job, else per rule and resource, evaluated like any other,
  and the stateless and persisted reports carry it; a gap records an absence of verification, not
  a vulnerability).
- New or significantly changed resources can trigger a scoped detection request. **Met,
  2026-11-14** (ADR 0018: a provider's change file names what changed, and the provider states
  which changes are significant and the window for each; `changes pending` writes the resources a
  change still waits on as a request document for the pipeline that owns the scanner, on both
  paths; with `--record-change-gaps` on a report, or `cases changes` into a store, a window that
  closed with no verification becomes a system observation and one case per change listing every
  resource, evaluated like any other, and the stateless and persisted reports carry it; a gap
  records an absence of verification, not a vulnerability).
- A case can group equivalent observations while retaining every affected resource. **Met,
  2026-11-09** (shipped since ADR 0001: correlation keeps every distinct affected resource of a
  group, `correlation/__init__.py`, pinned by `tests/test_correlation.py`).

## Phase 3: KSI validation and Security Decision Record evidence

Target: 4 to 6 weeks

**Status: In progress, 2026-12-10** (started 2026-11-26). The first two deliverables below, the
carried response-process item and its reporting lapse line, read Delivered or Met (ADR 0019 and
ADR 0020). The third, the cloud adapter, reads Delivered, with limits named (ADR 0021). The
other eight are not started, and no exit criterion below is met.

### Deliverables

- Carried from Phase 2 as a scope change, 2026-11-14, and first in order: response-process and
  attestation failures recorded as reviewable cases (a broken remediation or response workflow,
  and a vulnerability whose detection time is never attested; ADR 0014 Decision 17), with the
  information resource and response action records they need (the `InformationResource` and
  `ResponseAction` entities in `docs/DATA_MODEL.md` were still planned when this item was
  written), and the reporting
  recurrence clocks. **Partly delivered, 2026-11-26** (ADR 0019), as a scope note and not a close:
  both failures are Met in a store, with no new operator input. `cases response-gaps` records a
  remediation that a later open observation contradicts, one case per failed remediation listing
  every resource that came back, which every report also warns about while the case keeps its
  disposition; and a case whose detection time was not attested within `VER-TFR-EVU` of the
  store's first record of its evidence. `ResponseAction` records and a lapsed planned response
  are carried to the second pull request of the slice, and the `VER-TFR-MHR` and `VER-TFR-MRH`
  recurrence clocks to the third. **Second pull request, 2026-11-27** (ADR 0019, section of
  2026-11-27; Kyle's rulings D1 1a, D2 2a, D3 3a, D12 12a): a lapsed planned response is Met.
  `cases response-gaps` records a record whose own planned reduction passed with its rating above
  the target and no reduction to it recorded, and every report warns about it. Response action
  records are delivered with named limits: carried as the evaluation's planned and completed
  reductions (`projectedNextReduction`, `painReductionEvents`), with the action's kind, owner and
  evidence not carried. Information resource records shipped with ADR 0015, with
  `service_id`, `boundary_status` and `reachability_context` not carried because nothing reads
  them yet. **Third pull request, 2026-11-28** (ADR 0020; Kyle's rulings D1 1a, D2 2b, D3 3a,
  D4 4a): the `VER-TFR-MHR` and `VER-TFR-MRH` recurrence clocks are Delivered, with limits named.
  Every report given `--reporting FILE` publishes both clocks, each lapsed cycle and the
  deliveries after its as-of, and warns about an open lapse. The facts are the operator's
  declared reporting log, a per-run input on both paths; a run with no log has no clock; and a
  lapse is published, warned about only while open, and not recorded. That was the state after
  the third pull request: this carried item read **Delivered, with limits named**, and the lapse
  record was the open line below, which the fourth pull request now reads Met.
- Carried from the third pull request of the slice as its own line (ruling 2b): a lapsed
  reporting cycle recorded as the fourth response gap kind, in a store, by a fourth pull
  request. **Met, 2026-11-28** (ADR 0020, section of 2026-11-28; Kyle's rulings R1 1a, R2 2a,
  R3 3a): `cases response-gaps --reporting FILE` records each lapsed cycle of either rule as a
  system observation, with its force recorded, `cases correlate` opens one case per cycle, and a
  report from that store given a log says which
  windows are recorded. A run with no log records no reporting lapse, and no report flag records
  one.
- Carried from Phase 2 as a scope change, 2026-11-14: an initial cloud, container, or CSPM JSON
  adapter selected from design-partner demand. **Delivered, with limits named** (ADR 0021): no
  design partner asked for a format, so Kyle chose OCSF JSON on 2026-12-06, and the reader takes
  Prowler's Detection Finding file from an AWS, Azure, or GCP run. Other OCSF producers,
  Kubernetes and the other Prowler providers, Prowler's compliance files, and files past the
  ingest limits are not read; a reader for large files is left for a later pull request.
- Versioned validation definitions with objectives, scope, schedule, code reference, and explicit
  pass/fail/unknown criteria.
- Validation runs with coverage, result, evidence, freshness, and execution provenance.
- Provider comments and independent assessor comments stored side by side.
- Historical status and coverage trends.
- Multiple validation-method tracking for each KSI.
- Evidence links and summaries for Security Decision Record generation.
- SDR JSON generation and validation.
- Supporting, non-assertive links from observations and controls to KSIs.

### Exit criteria

- The system can demonstrate a KSI over time rather than attach a static artifact.
- An assessor can review the validation code version, criteria, result, evidence, and provider
  response together.
- Missing or stale validation is visible and eligible for VDR tracking.

## Phase 4: Trust-center and ongoing certification integration

Target: after the local engine is stable

### Deliverables

- Authenticated, documented, read-only API.
- Human/JSON presentation consistency checks.
- Public, agency, assessor, and restricted evidence views.
- Just-in-time agency access integration.
- Agency user/system access inventory and history.
- Versioned certification-package snapshots.
- Quarterly Ongoing Certification Report projection.
- Feedback and assessor-review workflow integration.

### Exit criteria

- Authorized consumers can retrieve current and historical reports programmatically.
- Sensitive evidence can be withheld or abstracted without hiding material risk information.
- Every externally visible representation identifies its source snapshot and generation time.

## Cross-cutting acceptance requirements

| Area | Requirement |
|---|---|
| Correctness | Golden tests for deadline matrices, schemas, grouping, and report reconciliation |
| Provenance | Every derived value identifies source records, code/rule version, and generation time |
| Reproducibility | Historical reports can be regenerated from preserved events and pinned policies |
| Security | Inputs are untrusted; evidence is classified, minimized, redacted, and access controlled |
| Compatibility | Existing `stigroll` workflows remain available during migration |
| Explainability | No unexplained risk score or compliance conclusion |
| Portability | Local CLI remains a first-class supported deployment mode |

## Immediate backlog

<details>
<summary>The nine early backlog items, each marked complete with its ADR</summary>

1. Define the SQLite event and projection schema. **Complete, 2026-08-20.**
2. Implement class-aware policy selection from the pinned rules source. **Complete, 2026-08-20.**
3. Write golden tests for Class B and Class C evaluation and response clocks.
   **Complete, 2026-08-20.**
4. Implement official common-definition and VER schema resolution. **Complete, 2026-08-20.**
5. Produce the first end-to-end CKLB to case to VER JSON demonstration. **Complete (stateless
   path), 2026-08-21.** `complyroll report vdt` compiles the fixtures into a schema-valid
   Vulnerability Detail Report with a Markdown twin (ADR 0007); the event-sourced rebuild of the
   same report landed with item 6.
6. Persist `observation.recorded`, `detection.attested`, and `case.*` events from the compiler's
   inputs; rebuild the Vulnerability Detail Report from the event log and reconcile it against the
   stateless output byte for byte. **Complete, 2026-08-22** (ADR 0008: typed event contracts,
   `ingest`, `cases correlate|attest-detection|evaluate|list|history`, `report vdt --db`,
   `store verify`; the reconciliation is a test against the stateless goldens).
7. Accepted-vulnerability (`VER-RPT-AVI`) and historical-activity (`VER-TFR-MRH`) reports from the
   same record compiler. **Complete, 2026-09-05** (ADR 0010: one period-agnostic record set with
   three projections, `report avi` and `report historical` on both paths, four goldens, and the
   rebuilt reports reconciled against the stateless ones byte for byte). Phase 1 is closed; the
   Phase 2 deliverables above start with the SARIF adapter.
8. SARIF 2.1.0 adapter for Trivy, Grype, Semgrep, CodeQL, Checkov, and any conforming producer.
   **Complete, 2026-09-20** (ADR 0011: `.sarif` dispatch, the located resource as the observation's
   resource under four permanent resource types, the driver name in the group key, folding by
   identity under per-observation caps, six fixtures, two goldens, and the rebuilt report
   reconciled against the stateless one byte for byte).
9. A system-origin coverage observation for a clean scan, so that a SARIF log with no results
   stops failing ingest (ADR 0011 Decision 13) and a failed invocation becomes evidence of a
   detection gap instead of an error. **Split, 2026-09-30.** The failed invocation is complete
   (ADR 0014: with `--record-failed-imports` it becomes a system observation and a case of class
   `execution`, beside the `parse` and `content` classes, and the run exits 3). The clean scan is
   not started and belongs to the coverage and freshness slice; it is the first gap the adapter's
   users will meet, because a clean log still fails the whole `ingest` run that includes it, with
   or without the flag. **Complete, 2026-10-15** (ADR 0015 decision 1: a run with `results: []`
   under a successful invocation is one artifact-origin PASS observation of the scope it names,
   not the system-origin observation this item asked for, because it is bound to the log's
   bytes, ADR 0002; the log ingests on both paths and the `clean_scan` refusal is retired).

</details>

## Unscheduled backlog

Work no phase holds. An item here was planned once and is recorded so that it is not read as done.

- HTML report output, carried from Phase 1 through Phase 2 and moved here on 2026-11-14 as a scope
  change. Each report ships a Markdown twin rendered from the same records, so HTML is a second
  presentation of them and adds no evidence.
