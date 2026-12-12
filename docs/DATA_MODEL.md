# Data model

## Observation versus case

An observation is an immutable statement from a source at a particular time. A vulnerability
case is the provider's stateful response to one logical weakness.

One case can contain many observations across resources and time. One observation belongs to no
more than one active case unless an explicit, reviewable exception model is later introduced.

## Durable event envelope

Material changes are stored as ordered event envelopes. Domain entities remain independent from
SQLite and are serialized into versioned event payloads at the persistence boundary.

| Field | Purpose |
|---|---|
| `sequence` | Monotonic global replay position assigned by SQLite |
| `event_id` | Globally unique idempotency and conflict identifier |
| `stream_id` | Aggregate history, such as one vulnerability case |
| `stream_version` | Monotonic optimistic-concurrency version within the stream |
| `event_type` | Stable event name such as `case.evaluated` |
| `event_version` | Payload-schema version for that event type |
| `occurred_at` | When the represented domain action occurred |
| `recorded_at` | When ComplyRoll durably appended the envelope |
| `payload` | Canonical JSON object containing versioned domain data |
| `metadata` | Canonical JSON object containing actor and method provenance |
| `payload_sha256` | Integrity digest over the exact canonical payload bytes only; metadata, type, stream, and timestamps are outside it until the planned full-envelope digest and hash chain |

A named projection checkpoint records the last global sequence applied. Projection tables are
query accelerators, not source history, and must be rebuildable from sequence zero. Committed
history is gap-free: global sequences and stream versions are contiguous, and reads raise an
integrity error when a gap shows that an event was removed.

## Policy deadline

A calculated deadline is a derived value with explicit inputs and policy provenance:

| Field | Purpose |
|---|---|
| `rule_id` / `rule_name` | Official rule that supplied the timeframe |
| `force` | Selected MUST, SHOULD, MAY, or negative force for the profile |
| `start_at` | Detection, completed evaluation, catalog listing, or recurrence anchor |
| `due_at` | UTC result of applying the structured source timeframe, or an external due date |
| `timeframe` | Exact source amount and unit, or null when the rule carries none |
| `profile` | Certification type, path, class, and affected party |
| `provenance` | Repository, commit, dataset version/date, SHA-256, and the release baseline when the dataset states one |
| `description` | Source context for PAIN response matrix entries when applicable |

An absent structured timeframe is represented as unavailable, not inferred from rule prose. A
192-day acceptance deadline is an escalation threshold and never an automatic acceptance event.

<details>
<summary>How the KEV deadline is anchored and why it ignores the calendar timezone</summary>

`VDR-TFR-KEV` is the one selected rule whose deadline is not a duration at all, so its row
publishes `"timeframe": null` and the anchor `catalog`: `start_at` is the date the CISA catalog
added the entry, at 00:00:00Z, and `due_at` is the end of the catalog's published due date in
UTC, which is the midnight that begins the following day. Neither instant reads the configured
calendar timezone, because one global catalog has to mean the same instant in every report that
cites it.

</details>

## CISA KEV enrichment

A KEV clock is a report-time enrichment, not a stored record. It exists only on a run given a
catalog with `--kev`, and it reaches the compiler as a report option rather than as an event, so
the stateless and persisted paths produce identical bytes (ADR 0012).

Each compiled vulnerability's `x-complyroll` gains a `kev` key, null when the record matched no
catalog entry dated on or before the UTC date of `--as-of`:

| Field | Purpose |
|---|---|
| `cveId` | The identifier the clock is bound to: earliest due date, lowest `cveID` on a tie |
| `dueDate` | The catalog's published `dueDate` for that entry, used literally |
| `dueAt` | The end of that date in UTC, the midnight beginning the following day |
| `satisfied` | Whether the record is remediated or a false positive, as recorded at run time |
| `pastDue` | Not satisfied and `--as-of` is strictly after `dueAt` |
| `status` | `remediated`, `falsePositive`, `accepted`, `pastDue`, or `open` |
| `entries` | Every matched entry, with `cveId`, `dateAdded`, `dueDate`, and the two optional catalog flags |

<details>
<summary>How KEV status is picked and which field the past-due counts read</summary>

`status` is the first of those that applies, in that order, so a satisfied record reports how it
was satisfied and an accepted record reports `accepted` even when `pastDue` is true. Counts of
records past a KEV due date read `pastDue` and never `status`, so an accepted record that missed
its date is counted.

</details>

The report-level `x-complyroll` gains `kevSource`, which identifies the catalog the run read:

| Field | Purpose |
|---|---|
| `name` | The catalog file's base name |
| `sha256` | SHA-256 of the raw bytes as read, before any BOM is stripped |
| `sizeBytes` | Size of those bytes |
| `catalogVersion` | The catalog's own version string, descriptive only |
| `dateReleased` | The catalog's release instant, normalized to UTC |
| `count` | The entry count the catalog declares |
| `entriesConsidered` | How many entries this run applied after the `dateAdded` filter |

`catalogVersion` is not unique within a day and entries change after publication, so the digest
and not the version is the catalog's identity. Neither key exists in a run given no catalog.

## Detection process failures

A detection process failure is a stored record, unlike a KEV clock. With
`--record-failed-imports`, an artifact that cannot be parsed (class `parse`), holds no usable
content (class `content`), or reports a failed scanner invocation (class `execution`) becomes one
system observation, built by `system_observation_for` in `adapters/failures.py` (ADR 0014). A
failed invocation in a log that still imports adds the system observation beside the log's own
observations; a reading that fails adds it in place of them. Without the flag nothing is minted.

The observation uses the SYSTEM identity recipe of the ADR 0002 amendment, with these inputs:

| Recipe input | Value |
|---|---|
| `source_type` | `complyroll.detection-process`, which no adapter can emit for an artifact observation |
| `source_tool` | `complyroll` |
| `parser_name`, `parser_version` | `complyroll.detection-failures`, `1` |
| `source_record_id` | `detection-process-failure` |
| `resource_type`, `resource_id` | `artifact`, `sha256:<digest>` of the failed artifact |
| `context_key` | `sha256:<digest>` of the failed artifact |
| `observed_at` | The failed invocation's declared clock, else the instant ComplyRoll saw the failure |

<details>
<summary>The fixed fields and metadata keys of a detection failure observation</summary>

The other fields are fixed: disposition open, source severity unknown, no source identifiers,
`evidence_ids` holding `sha256:<digest>`, `ingested_at` from the failed reading, and the title
`source artifact sha256:<digest> did not yield complete detection results (VDR-CSO-FAV)`. The
name, the parser that failed, and the class are metadata, never identity, so one digest observed
at one instant has one id however it was named or read:

| Metadata key | Purpose |
|---|---|
| `artifact.name` | The failed file's name, passed through `diagnostic_text` |
| `artifact.sha256`, `artifact.sizeBytes`, `artifact.mediaType` | The failed bytes |
| `artifact.parser`, `artifact.parserVersion` | The parser whose reading failed |
| `failure.class` | `execution`, `parse`, or `content` |
| `failure.codes` | The sorted diagnostic codes that decided the class, from a closed vocabulary |
| `failure.clock` | `invocation` when the scanner declared the failed run's clock, else `as-of` |
| `failure.rule` | `VDR-CSO-FAV` |

</details>

<details>
<summary>What failures add to a report, including the detectionFailures fields</summary>

Correlation groups by source type, record id, and context key, as it does every observation, so
each failing digest is one case. Each report built from a record set that holds a system observation
gains three things, and a record set without one renders exactly as before:

- the record's `x-complyroll.detectedAtSource` is `system`, and its detection time is the
  earliest `observed_at` in its group;
- the report-level `x-complyroll.parserVersions` gains `complyroll.detection-failures`;
- the report-level `x-complyroll.detectionFailures` lists every system observation in the record
  set, reported or excluded by the period, sorted by name, digest, parser, parser version, and
  observation time.

| `detectionFailures` field | Purpose |
|---|---|
| `name`, `sha256`, `sizeBytes` | The failed artifact |
| `parser`, `parserVersion` | The parser whose reading failed |
| `failureClass`, `failureCodes`, `clock` | The metadata values above |
| `observedAt` | The system observation's `observed_at` |
| `trackingId` | The effective tracking id of the record that holds the observation |

</details>

<details>
<summary>How a failure is stored in the event log, and how a hold works</summary>

On the persisted path a failure is recorded on its own stream,
`failure/<sha256>/<parser_name>/<parser_version>`, named for the failed reading. The stream holds
exactly two events: a `failure.recorded` v1 head (a `failure.held` v1 head for a hold, below)
and one `observation.recorded` carrying the system observation. A failed invocation in a log
that imported records its failure stream beside the artifact stream, never on it.

| `failure.recorded` field | Purpose |
|---|---|
| `name` | The failed file's name, passed through `diagnostic_text` |
| `sha256`, `sizeBytes`, `mediaType` | The failed bytes; `sha256` must match the stream id |
| `parserName`, `parserVersion` | The failed reading's parser; both must match the stream id |
| `ingestedAt` | When ComplyRoll read the bytes |
| `failureClass` | `execution`, `parse`, or `content` |
| `failureCodes` | At least one, unique, each from `FAILURE_CODE_VALUES` |
| `clock` | `invocation` or `as-of` |
| `diagnostics` | What the failed reading contributes to a report, at most 64 entries |

The head carries no tracking id, because the tracking id is derived from the stored observation
at replay, identically on both paths.

A system observation id is the digest and the instant, so two readings of one digest can mint
the same id. A failure another failure stream of the digest already holds is stored as a hold:
the reading's own stream opens with a `failure.held` v1 head, which has the fields above, and
holds the reading's own system record under the shared id. The hold names no holder. The holder
is the first failure stream of the digest holding the id, and it must open with
`failure.recorded`. The replay reads each id once, from the stream whose observation was recorded
first among those no reading supersedes, and names each of the other streams no reading
supersedes with INFO `failure_held`. A store that holds a failure stream is schema version 2,
and version 3 once it holds a hold (see ARCHITECTURE.md, Storage direction); a store that never
records one stays at version 1.

</details>

## Information resource inventory and coverage

An information resource inventory is a per-run report input, like a KEV catalog, and never a
stored record. A run given `--inventory FILE` measures detection coverage against it. The
inventory reaches the compiler as a report option rather than as an event, so the stateless and
persisted paths produce identical bytes. Measuring coverage adds and changes no observation:
observations stay immutable source facts, and coverage is derived from them at report time (ADR
0015). Recording a coverage gap, described below, adds a system observation and changes none.

The document is ComplyRoll-native JSON, `examples/inventory.json` is a worked example, and
`InformationResource` under Core entities is its parsed entry.

| Root field | Rule |
|---|---|
| `schema` | `complyroll.inventory`; checked first, so a KEV catalog is refused at once |
| `schemaVersion` | The JSON integer 1 |
| `name` | 1 to 128 printable ASCII characters with no leading or trailing space |
| `resources` | An array of at most `MAX_INVENTORY_RESOURCES` (20,000) entries |

| Entry field | Rule |
|---|---|
| `resourceType` | Required identity text with no colon, matched exactly and case-sensitively |
| `resourceId` | Required identity text, matched exactly |
| `machineBased` | Required JSON boolean |
| `expectedSince` | Required instant from which detection is expected to reach the resource |
| `driftLikely` | `true`, `false`, or `"unknown"`; required on a machine entry, refused on others |
| `sampleGroup` | Optional, under the name rule; adds a `VDR-TFR-PSD` clock for the group |
| `job` | Optional, under the name rule; names the detection process meant to reach the resource |
| `decommissionedAt` | Optional instant, not before `expectedSince`; the entry's clocks stop there |
| `aliases` | Optional array of `resourceType` and `resourceId` pairs that also name the entry |
| `verifications` | Optional, non-machine only: attestations, each an `at` and a `reference` |

<details>
<summary>What the inventory reader refuses, and how entries are sorted and identified</summary>

The reader refuses and never repairs:

- Unknown keys are refused at every level, and every field is type-checked before any pattern.
- Identity text (`resourceType`, `resourceId`, and both alias fields) follows the adapters'
  rule: at most `MAX_IDENTITY_CHARS` (512) characters, no control, format, surrogate, or
  line-separator code point, and not blank. It is never trimmed, so an identifier with a stray
  space is accepted and never matches. `reference` takes the same rule at 512 characters.
- `resourceType` is an open vocabulary, so `Host` never matches `host`. A colon is refused in an
  entry's type and an alias's type, so a `type:id` context key splits one way.
- `name`, `sampleGroup`, and `job` follow the name rule (`MAX_NAME_CHARS`, 128).
- An instant is an RFC 3339 subset with an uppercase `T` and either an uppercase `Z` or a numeric
  offset, at most 64 characters, matched against an ASCII pattern before it is parsed, normalized
  to UTC, and held between the years 1970 and 9000 UTC, which is the KEV `dateReleased` rule.
  Fractional seconds are truncated to microseconds, so two instants that differ only beyond the
  sixth fractional digit compare equal, `--as-of` included.
- A JSON null reads as absent on every optional field, where the KEV reader refuses it.
- `verifications` is refused on a machine entry, even as an empty array.
- A repeated pair, an alias that names another entry, and an alias that repeats another alias or
  its own entry's pair are refused, and the message names both positions.
- The file is read through the bounded reader at `MAX_INVENTORY_BYTES` (8 MiB) and JSON depth
  16 with the standard 500,000-value bound, and no per-entry cap on aliases or verifications
  applies beyond it.

Entries sort by pair, aliases by pair, and verifications by instant, then reference, so file
order never reaches a report. The inventory's identity is the SHA-256 of its raw bytes, taken
before a BOM is stripped.

</details>

### The coverage block

The report-level `x-complyroll` gains `coverage` on a run given an inventory, built from one
`CoverageResult` in `complyroll.reports.coverage`. All three reports carry the same block, and no
period selects from it, because coverage is measured at as-of:

| Key | Content |
|---|---|
| `inventory` | `name`, `sha256`, `sizeBytes`, and `entries`: the file's identity, never its bytes |
| `asOf` | The run's as-of instant in UTC; evidence observed later is never used |
| `basis` | Fixed text saying what a status can and cannot claim |
| `summary` | One row per rule, all five in rule-id order, with `expected` and a count per status |
| `resources` | One row per entry, sorted by type, then id |
| `windows` | Every window that closed with no verification, by rule, subject, and close |
| `unregistered` | Observed resources no entry names, each with its `observations` count |
| `later` | Evidence observed after `asOf`, listed and never used |

<details>
<summary>Row fields for summary, resource, clock, and window entries in the coverage block</summary>

A summary row also carries `ruleId` and `force`, and counts distinct clocks, so a sample group's
clock counts once. A resource row:

| Field | Purpose |
|---|---|
| `resourceType`, `resourceId` | The entry's own pair, never an alias |
| `machineBased`, `attested` | `attested` is true when only attestations can verify the entry |
| `driftLikely`, `sampleGroup`, `job` | As declared, null when absent |
| `expectedSince`, `decommissionedAt`, `aliases` | As declared |
| `lastExamined`, `lastVerified` | The latest examination and verification within the cutoff |
| `examined` | How many timed artifact observations examined the entry within the cutoff |
| `untimed`, `untimedEvidence` | How many matching observations carry no source time, and which |
| `afterDecommission` | Evidence observed after `decommissionedAt`, listed and never used |
| `clocks` | The entry's clocks in rule-id order |

A clock and a window share most fields:

| Field | Purpose |
|---|---|
| `ruleId`, `force` | The coverage rule and its selected force, MUST or SHOULD |
| `contextKey` | `<resourceType>:<resourceId>`, or `logical:sample-group/<name>` for a group clock |
| `status` | Clocks only: `current`, `stale`, `missing`, `unanchored`, or `undetermined` |
| `anchor` | `verification`, or `declared` when the clock runs from `expectedSince`; else null |
| `anchorAt` | The instant the clock or window runs from |
| `dueAt` | Clocks only: when the current window falls due |
| `closedAt`, `resumedAt` | Windows only: the due date that passed, and the resuming verification |
| `evidence` | The evidence a verification anchor stands on, else null |
| `standIn` | The member whose verification anchors a group clock, else null |

An unanchored clock has null `anchorAt` and `dueAt`, and a window not yet resumed has a null
`resumedAt`. Evidence carries `kind` (`observation` or `attestation`), `at` (null when untimed),
and the `resourceType` and `resourceId` it named, so a match through an alias shows; then
`observationId` and `disposition` for an observation, or `reference` for an attestation. What
each status means is in `docs/FEDRAMP_2026_MAPPING.md`, under Coverage and freshness.

</details>

<details>
<summary>The Markdown Coverage section and the parity test that checks it</summary>

The Markdown twin gains a `## Coverage` section after Inputs. It names the inventory, its digest,
as-of, and the rules dataset commit, prints the basis, and then has eight subsections: Coverage
by rule, Resources, Clocks, Windows, Unregistered resources, Untimed evidence, Evidence after
decommissioning, and Evidence after as-of. A missing clock with untimed evidence prints the count
beside the status, so a checklist-only host never reads as unexamined. The parity test checks
that the twin states every summary row, resource, clock, window, unregistered resource, and
listed piece of evidence the JSON block carries.

</details>

### Coverage gaps

A coverage gap is a stored record, unlike the coverage block. With `--record-coverage-gaps` on a
report, or `cases coverage` into a store, each window in the block becomes one system
observation, built by `coverage_gap_observation` in `reports/gaps.py` (ADR 0015). Without either,
nothing is minted. The observation uses the SYSTEM identity recipe of the ADR 0002 amendment,
with these inputs:

| Recipe input | Value |
|---|---|
| `source_type` | `complyroll.coverage`, which no adapter can emit for an artifact observation |
| `source_tool` | `complyroll` |
| `parser_name`, `parser_version` | `complyroll.coverage`, `1` |
| `source_record_id` | `coverage-gap` |
| `resource_type`, `resource_id` | The clock's subject: the entry's own pair, or `logical` and `sample-group/<name>` for a group clock |
| `context_key` | `<rule>:job:<job>` when the entry names a job, else `<rule>:resource:<type>:<id>` of the subject |
| `observed_at` | The window's close, never as-of or ingest time |

The other fields are fixed: disposition open, source severity unknown, no source identifiers,
`evidence_ids` holding `sha256:<inventory digest>`, `ingested_at` from the report's as-of or from
the `--as-of` of `cases coverage`, which reaches neither the id nor a report, and the title
`<rule> window for <type>:<id> closed <instant> with no verification recorded (VDR-CSO-FAV)`. The
description says ComplyRoll recorded no verification inside the window, and that this records
the absence of a verification, not a vulnerability. The metadata always carries the same eight
keys, and none of them moves the id:

| Metadata key | Purpose |
|---|---|
| `coverage.rule`, `coverage.force` | The coverage rule and its selected force |
| `coverage.anchor`, `coverage.anchorAt` | What the window ran from, `declared` or `verification`, and when |
| `coverage.windowClosedAt` | The window's close, the same instant as `observed_at` |
| `coverage.inventorySha256` | The inventory whose entry carried the clock |
| `coverage.job` | The entry's `job`, or empty text when it names none or the clock is a group's |
| `coverage.basis` | The block's fixed basis text |

<details>
<summary>How coverage gap cases correlate and render, and the two window keys</summary>

Correlation groups by source type, record id, and context key, so a gap case is one rule and one
job, or one rule and one resource. The window's `contextKey` in the block names the clock, while
the gap's context key names the case, and no report prints the latter. A gap record renders as a
failure record does: `detectedAtSource` `system`, detection at the earliest window close of its
case, one `VER-TFR-EVU` deadline from that close, and PAIN only from an evaluation matched on the
full triple. `parserVersions` gains `complyroll.coverage`. A gap-aware run, one with the flag or a
report from a store holding a coverage stream given an inventory, adds two keys to every window of
the block, and the Markdown Windows table gains a column for each:

| Window key | Purpose |
|---|---|
| `recorded` | True when a gap record of the run carries the window |
| `trackingId` | That record's effective tracking id, else null |

</details>

<details>
<summary>How a coverage gap is stored in the event log</summary>

On the persisted path each gap is recorded on its own stream, `coverage/<fingerprint>`, named for
the gap record's SYSTEM identity hash. The stream holds exactly two events: a `coverage.recorded`
v1 head and one `observation.recorded` carrying the gap record.

| `coverage.recorded` field | Purpose |
|---|---|
| `rule` | The coverage rule, one of the five |
| `contextKey` | The record's context key |
| `windowClosedAt` | The window's close |
| `anchor`, `anchorAt` | What the window ran from, and when |
| `inventorySha256` | The inventory whose entry carried the clock |

Every field is required, no other is allowed, and `store verify` holds each to the record it
heads. The head carries no tracking id and no stream id, because both are derived from the stored
record at replay. A recorded stream is never rewritten, so after an edited inventory the stored
`inventorySha256` stays the first run's. A store that holds a coverage stream is schema version
4, and one that never records a gap stays at its version.

</details>

## Declared changes and detection requests

A change file is the provider's statement of what changed: a `complyroll.changes` JSON document
supplied per run with `--changes`, read against the inventory (ADR 0018). A report given one reads
it locally and never stores it. `changes record` is the one command that writes a change to a
store, as [Recorded changes](#recorded-changes) describes. Its fields:

| Top level | Rule |
|---|---|
| `schema` | `complyroll.changes`; checked first |
| `schemaVersion` | The JSON integer 1 |
| `name` | 1 to 128 printable ASCII characters with no leading or trailing space |
| `changes` | An array of at most `MAX_CHANGES` (20,000) entries |

| Change field | Rule |
|---|---|
| `changeId` | Required, the name rule, unique in the file |
| `kind` | Required, `created` or `modified` |
| `occurredAt` | Required instant |
| `source` | Required object: `tool` (name rule) and `reference` (identity text, at most 512 characters) |
| `resources` | Required array of 1 to `MAX_CHANGE_RESOURCES` (1,000) `resourceType` and `resourceId` pairs |
| `significant` | Required JSON boolean, on a `created` change too |
| `rationale` | Required, 1 to 512 characters, cleaned through `diagnostic_text`; why the provider calls the change significant or not |
| `detectBy` | Optional instant, not before `occurredAt`; the provider's window for detection after this change |
| `job` | Optional, the name rule; the detection process expected to reach the resources |

<details>
<summary>How the change reader refuses input and orders what it reads</summary>

The reader refuses and never repairs, under the inventory's rules for identity text, names, and
instants, with one exception: `rationale` passes through `diagnostic_text`, which removes control
and invisible format characters other than tab and newline.
Unknown keys are refused at every level. A JSON null reads as absent on every optional
field. A resource pair follows the identity text rule, with no colon in the type and no repeated
pair in a change, and `resourceType` `package` is refused, as the inventory refuses it. The file is
read through the bounded reader at `MAX_CHANGES_BYTES` (8 MiB) and JSON depth 16. Changes sort by
`occurredAt`, then `changeId`, and each change's resources by pair, so file order never reaches an
output. The file's identity is the SHA-256 of its raw bytes, taken before a BOM is stripped.

</details>

ComplyRoll derives no significance and no window. Only a change that is `created`, or `modified`
with `significant: true`, opens an obligation on each resource it names, and `detectBy` is the only
due date, because the pinned dataset states no timeframe for `VDR-CSO-DAC`.

### The changes block

The report-level `x-complyroll` gains `changes` on a run given a change file, built from one
`ChangeProjection` in `complyroll.reports.changes`. All three reports carry the same block, and no
period selects from it, because it is measured at as-of:

| Key | Content |
|---|---|
| `rule`, `force` | `VDR-CSO-DAC` and the force read from the pinned dataset |
| `provenance` | The pinned rules source, version, and digest the force was read from, with `datasetBaseline` when the dataset states its release baseline |
| `asOf` | The run's as-of instant in UTC; evidence and changes after it are never measured |
| `input` | Stateless: `name`, `sizeBytes`, `sha256`, and `changeCount`, the file's identity, never its bytes. From a store: `source` set to `store` and `changesSha256`, each distinct file digest with its `changes` count, sorted by digest |
| `inventorySha256` | The inventory every change was read against |
| `summary` | A count of obligations per status, all seven present |
| `changes` | One row per change at or before as-of, as declared, with its force |
| `obligations` | One row per (change, resource), in change order |
| `unregistered` | Each pair no entry names, with the `changeIds` that named it |
| `later` | Each change after as-of, with its `changeId`, `occurredAt`, and resource pairs |
| `basis` | Fixed text saying what a status can and cannot claim |

An obligation row carries `changeId`, `resourceType`, `resourceId`, `entry`, `sampleGroup`,
`matchedAs`, `status`, `force`, `evidence`, `standIn`, `lagSeconds`, `ageSeconds`, `late`,
`windowClosedAt`, `resumedAt`, `untimed`, `kevAtActivation`, and `kevTrackingIds`. Each row takes
the first status that applies:

| Status | Meaning |
|---|---|
| `unregistered` | No inventory entry or sample group carries the pair; no obligation opens |
| `retired` | The entry was decommissioned at or before as-of, before the change or inside its window |
| `logged` | A `modified` change with `significant: false`; recorded and never an obligation |
| `detected` | A verification at or after the change and at or before as-of; `late` when it came after `detectBy` |
| `lapsed` | `detectBy` passed with nothing verified since the change |
| `undetermined` | Examined since the change with nothing verified, and the window open or absent |
| `pending` | Nothing examined since the change, and the window open or absent |

A waiting obligation without `detectBy` never lapses and prints its age. A `detected` status
is not a compliance finding, and an obligation's row is evidence toward `KSI-CMT-LMC` and
`KSI-CMT-VTD`, never proof of either. WARNING codes on a run with a change file:
`change_resource_unregistered`, `change_after_decommission`, `change_precedes_expected_since`, and
`kev_at_activation`, each located at `<changes name> <changeId> <type>:<id>`. A dataset that lacks
`VDR-CSO-DAC` refuses the run with ERROR `change_rule_unavailable`. On the store path its message
says the store holds recorded changes, and a store holding none is not refused: `changes pending
--db` writes its empty request with `force` null.

<details>
<summary>How kevAtActivation is answered, and what its false value does not claim</summary>

`kevAtActivation` answers only with `--kev`, on a `created` change of a machine-based entry whose
row is `detected`. Every other row prints `null`. The answer comes from every artifact with a
verification at the first satisfying instant, and a finding counts when it sits on the entry or,
where the verification is a CycloneDX scope observation, on a `package` in that same BOM:

| Value | Meaning |
|---|---|
| `true` | Any of those artifacts carries a finding the catalog listed on or before `occurredAt`'s UTC date, which a stale catalog can still show. `kevTrackingIds` is the sorted union, each id as its record publishes it; the block is not selected by a period, so that record can fall outside one report |
| `false` | None of those findings was listed, at least one is an OPEN CVE-bearing finding, no finding's identifier list may have lost a CVE, and the catalog's release date is on or after `occurredAt`'s UTC date |
| `null` | The question cannot be answered: a clean run has no CVE to check, a cut identifier list may hide one, and a catalog older than the change cannot show what was listed at the change |

`false` is no claim that the resource carries no KEV. It says only that the findings those artifacts
carried were not listed.

</details>

### The detection request

`changes pending` writes a `complyroll.detection-request` version 1 document from the same
obligation rows, so it cannot disagree with the block. It lists only the rows still waiting, which
are the `lapsed`, `undetermined`, and `pending` ones, less the rows of a resource decommissioned at
or before as-of. No scan can clear such a row, so it leaves the request and its counts and stays
in the block with its status:

| Key | Content |
|---|---|
| `schema`, `schemaVersion` | `complyroll.detection-request` and 1 |
| `rule`, `force`, `provenance` | As in the block |
| `asOf`, `input`, `inventorySha256` | As in the block |
| `summary` | `pending`, the count of every waiting row, and `byStatus`, the split across the three statuses |
| `requests` | One entry per change with a waiting resource, in change order |

A request entry carries `changeId`, `kind`, `occurredAt`, `detectBy`, `job`, `source`, and
`resources`, and each resource carries `resourceType`, `resourceId`, `aliases`, `sampleGroup`, and
`status`. A sample group row names the group by its `logical:sample-group/<name>` pair and carries
no aliases. From a store, `changes pending --db` derives the document from the same rows, and a
store that recorded no change writes an empty one.

### Recorded changes

`changes record` appends each change the store lacks as its own stream, `change/<sha256(changeId)>`,
which holds exactly one `change.recorded` v1 event and nothing else. Every field of the change
file's contract is stored as the reader read it, plus the three that record where it came from:

| `change.recorded` field | Purpose |
|---|---|
| `changeId` to `job` | The change as the reader read it: `kind`, `occurredAt`, `source`, `resources`, `significant`, `rationale`, `detectBy`, `job` |
| `changesName` | The file's `name`, so a replay's diagnostics are located as a stateless run's are |
| `changesSha256` | The SHA-256 of the file the change came from |
| `recordedAt` | The instant it was recorded |

<details>
<summary>How recording changes stays idempotent, and how a store replay compares</summary>

The change id is the idempotence key. Contract fields are compared as read, so a file spelling the
same instant with another offset is `already_recorded`, and `changesName`, `changesSha256`, and
`recordedAt` are provenance and never move idempotence, so a file that grows or is renamed
re-records cleanly. The same id with a differing contract field is refused as `change_conflict`,
naming the first differing field in contract order, because history is append-only and the first
recorded payload stands. Every change is judged before the first append, so a conflict, a contract
refusal or the size cap writes nothing. The run is one store transaction, so a later failure rolls
it back; a caller that supplies the transaction and catches the error owns that rollback.
A store that holds a change stream is schema version 5, and one that never records a
change stays at its version.

A report from a store carries the block when the store holds at least one change stream and the
run has `--inventory`. A replay of a store holding exactly the file a stateless run reads equals it
byte for byte but for the block's `input`, the Markdown intro line that is its twin, and the
request's `input` (ADR 0008 amendment 2026-11-12), and `recordedAt` reaches no output. Recording a
change turns on no coverage window key and no `coverage_gap_*` note: gap awareness follows a
coverage stream, not the schema marker.

</details>

### Change gaps

A change gap is a stored record, unlike the changes block. With `--record-change-gaps` on a
report, or `cases changes` into a store, each obligation row whose `windowClosedAt` is set becomes
one system observation, built by `change_gap_observations` in `reports/change_gaps.py` (ADR 0018).
That is a `lapsed` row, a `lapsed` row of a resource decommissioned after the close, and a
`detected` row with `late: true`; the builder keys on the field, never on the status. Without
either, nothing is minted. The observation uses the SYSTEM identity recipe of the ADR 0002
amendment, with these inputs:

| Recipe input | Value |
|---|---|
| `source_type` | `complyroll.change`, which no adapter can emit for an artifact observation |
| `source_tool` | `complyroll` |
| `parser_name`, `parser_version` | `complyroll.change`, `1` |
| `source_record_id` | `change-detection-gap` |
| `resource_type`, `resource_id` | The obligation's resource: the entry's own pair, or `logical` and `sample-group/<name>` for a group row |
| `context_key` | `VDR-CSO-DAC:change:<changeId>` |
| `observed_at` | The window's close, which is the change's `detectBy`, never as-of or ingest time |

The other fields are fixed: disposition open, source severity unknown, no source identifiers,
`evidence_ids` holding `sha256:<change file digest>`, `ingested_at` from the report's as-of or from
the `--as-of` of `cases changes`, which reaches neither the id nor a report, and the title
`VDR-CSO-DAC window for <type>:<id> after change <changeId> closed <instant> with no verification
recorded (VDR-CSO-FAV)`. The description reads "ComplyRoll recorded no verification of this
resource between the change and the window close; this records the absence of a verification, not
a vulnerability." On the store path the change file digest is that of the file that first recorded
the change. The metadata always carries the same ten keys, and none of them moves the id:

| Metadata key | Purpose |
|---|---|
| `change.rule`, `change.force` | `VDR-CSO-DAC` and the force the projection read from the pinned dataset |
| `change.id`, `change.kind` | The change and its kind |
| `change.occurredAt`, `change.detectBy` | When the change occurred and when its window closed, the same instant as `observed_at` |
| `change.job` | The change's `job`, or empty text when it names none |
| `change.changesSha256`, `change.inventorySha256` | The change file and the inventory the row was read from |
| `change.basis` | The block's fixed basis text |

<details>
<summary>How change gap cases correlate and render, and the two obligation row keys</summary>

Correlation groups by source type, record id, and context key, so every closed window of one change
is one case that lists every resource and observation id; a `job` does not move the key. A change
id may hold `:` and spaces, so a reader splits the key at its first two colons only. A gap record
renders as a coverage gap does: `detectedAtSource` `system`, detection at the window close, one
`VER-TFR-EVU` deadline from that close, and PAIN only from an evaluation matched on the full
triple. A later verification never closes it. `parserVersions` gains `complyroll.change`. A
change-gap-aware run, one with the flag or a report from a store holding a change gap stream given
an inventory, adds two keys to every obligation row of the block, and the Markdown Obligations
table gains a column for each. The request document never carries them:

| Row key | Purpose |
|---|---|
| `recorded` | True when a gap record carries the window; null when no window closed; on the store path only, false for a closed window no stored gap carries |
| `trackingId` | That record's effective tracking id, else null |

</details>

<details>
<summary>How a change gap is stored in the event log</summary>

On the persisted path each gap is recorded on its own stream, `changegap/<fingerprint>`, named for
the gap record's SYSTEM identity hash. The stream holds exactly two events, written in one batch at
version 0 and never extended: a `change.gap_recorded` v1 head and one `observation.recorded`
carrying the gap record.

| `change.gap_recorded` field | Purpose |
|---|---|
| `changeId` | The change, the record's `change.id` |
| `contextKey` | The record's context key |
| `windowClosedAt` | The window's close, the record's `change.detectBy` |
| `occurredAt` | The record's `change.occurredAt` |
| `changesSha256`, `inventorySha256` | The record's two digests |

Every field is required and no other is allowed. At append the repository holds each field to the
record it heads, and holds the head to the change it names: the store must hold that change's
`change/` stream, recording the same occurrence, a `detectBy` equal to `windowClosedAt`, and the
same change file digest. `store verify` checks the same. A store that holds a change gap stream is
schema version 6, and one that never records a change gap stays at its version.

</details>

## Response gaps

Four failures of the response process become `VDR-CSO-FAV` system observations in a store,
recorded by `cases response-gaps` (ADR 0019, and ADR 0020 for the fourth). None is a weakness
found on a resource; each records that the response process failed. The third, the lapsed planned
response, came with ADR 0019's section of 2026-11-27 and is described after the first two. The
fourth, the lapsed reporting cycle, is recorded only on a run given `--reporting FILE` (ADR 0020,
section of 2026-11-28) and is described last.

A remediation that did not hold is a case whose disposition resolves to `remediated` (`remediated`,
or `closed` as `remediated`) with an open artifact observation of its group detected strictly after
the remediation instant: the `completedAt` of the evaluation in force when that disposition was
first recorded. A detection at the instant itself is never recorded and raises no warning. A
member with no source timestamp is never recorded either; every report warns about it as
`recurrence_after_remediation`, unless the record's detection time is an attestation at or before
the remediation, and the case keeps its disposition. One record is built per resource that came
back, observed at that resource's earliest recurring detection, and the first record of a failed
remediation and resource stands: a scan dated earlier and ingested later appends none.

| Recipe input | Value |
|---|---|
| `source_type` | `complyroll.recurrence` |
| `source_tool` | `complyroll` |
| `parser_name`, `parser_version` | `complyroll.recurrence`, `1` |
| `source_record_id` | `remediation-recurrence` |
| `resource_type`, `resource_id` | The recurring observation's resource |
| `context_key` | `<correlation tracking id>:remediated:<remediation instant>:<episode>` |
| `observed_at` | The earliest recurring detection on that resource, in UTC |

<details>
<summary>The episode counter in a recurrence context key, and its metadata</summary>

The episode is the 1-based position of that remediated run among the case's remediated runs, so a
second remediation that fails is a second case even at the same instant. Its metadata always
carries `recurrence.caseTrackingId`, `recurrence.remediatedAt`, `recurrence.observationId` (the
lowest id at a tie), and `recurrence.observationDetectedAt`, and its one evidence id is that
observation's id.

</details>

A lapsed attestation is a case with linked evidence, no source timestamp on any link or on any
current reading of it, and no attestation, found by a run whose `--as-of` is at or after the
case's first sighting and at or past the `VER-TFR-EVU` deadline from it. The first sighting is the
earliest `ingested_at` of its linked observations: the ingest's `--as-of`, or its run time when
none was given. It stands in for the detection time, so the lapse is never early only when that
instant is at or after the true detection. It is permanent once recorded.

| Recipe input | Value |
|---|---|
| `source_type` | `complyroll.attestation` |
| `source_tool` | `complyroll` |
| `parser_name`, `parser_version` | `complyroll.attestation`, `1` |
| `source_record_id` | `attestation-lapse` |
| `resource_type`, `resource_id` | `logical`, `case/<correlation tracking id>` |
| `context_key` | `<correlation tracking id>` |
| `observed_at` | The window close |

<details>
<summary>Metadata, stream, and head event of the recurrence and attestation records</summary>

Its metadata always carries `attestation.caseTrackingId`, `attestation.firstSeenAt`,
`attestation.windowClosedAt`, `attestation.rule` (`VER-TFR-EVU`), and `attestation.force`, and its
one evidence id is `case:<tracking id>`. Both kinds are OPEN with severity UNKNOWN and no source
identifiers, carry `detectedAtSource` `system`, and are detected at their observed instant.

Each record is on its own stream, `response-gap/<fingerprint>`, named for its SYSTEM identity hash
and written once in one batch at version 0: a `response_gap.recorded` v1 head and one
`observation.recorded` carrying the record.

| `response_gap.recorded` field | Purpose |
|---|---|
| `kind` | `recurrence` or `attestation`, the record's source type |
| `caseTrackingId` | The case the record names, by correlation tracking id |
| `contextKey` | The record's context key |
| `remediatedAt`, `observationId`, `observationDetectedAt` | A recurrence's metadata; null on a lapse |
| `firstSeenAt`, `windowClosedAt`, `rule` | A lapse's metadata; null on a recurrence |

Every field is required and no other is allowed. At append the repository holds the head to the
record it heads, and to nothing else: a case's current state moves, so a missing or changed case is
not a fault. A store that holds a response gap stream is schema version 7, 8 once it holds a
lapsed planned response, or 9 once it holds a lapsed reporting cycle (both below); one that never
records a response gap stays at its version.

</details>

A lapsed planned response is a record whose current evaluation states a `projectedNextReduction`
at planned time E to target R, found by a run whose `--as-of` is strictly after E, while its
current rating is above R, no completed reduction to R or below is recorded from that evaluation's
`completedAt` through E (both ends included), and its disposition does not resolve to
`remediated`, `fully_mitigated` or `false_positive`. Only an ARTIFACT-origin record lapses. The
clock is the provider's own `estimatedAt`, never the `VDR-TFR-PVR` target, which `overdueStatus`
already reports. Every report warns about the record as `planned_reduction_lapsed`, recorded or
not, and publishes the projection unchanged. The record is permanent once recorded: a plan revised,
met late or closed afterwards does not undo it.

| Recipe input | Value |
|---|---|
| `source_type` | `complyroll.response-plan` |
| `source_tool` | `complyroll` |
| `parser_name`, `parser_version` | `complyroll.response-plan`, `1` |
| `source_record_id` | `planned-response-lapse` |
| `resource_type`, `resource_id` | `logical`, `case/<correlation tracking id>` |
| `context_key` | `<correlation tracking id>:planned:<planned time>:<target rating>` |
| `observed_at` | The planned time E, in UTC |

<details>
<summary>Planned time format, metadata, and stream head of a lapsed plan record</summary>

The planned time is written as every response gap instant is, and the target as one digit from 1
to 5. Its metadata always carries `plan.caseTrackingId`, `plan.estimatedAt` and
`plan.targetRating`, never the current rating, and its one evidence id is `case:<tracking id>`.
It is ingested at the recording run's `--as-of`, so strictly after its planned time; a record
ingested at or before it is one its writer never mints.
Its stream is a `response-gap/<fingerprint>` stream like the other two, opened by a second head
type, `response_gap.plan_lapsed` v1, so `response_gap.recorded` keeps its bytes.

| `response_gap.plan_lapsed` field | Purpose |
|---|---|
| `caseTrackingId` | The case the record names, by correlation tracking id |
| `contextKey` | The record's context key |
| `estimatedAt` | The planned time, as the record's `plan.estimatedAt` writes it |
| `targetRating` | The target as an integer from 1 to 5, as `case.evaluated` holds a rating |

A `response_gap.plan_lapsed` head needs a store marked at least schema version 8: the append that
writes it raises a lower marker to 8 and leaves a higher one as it is, and a store that records
only the two earlier kinds needs no more than 7.

</details>

A lapsed reporting cycle is a window of the reporting block below: a cycle of `VER-TFR-MHR` or
`VER-TFR-MRH` that fell due with no delivery declared by then, whether a late delivery resumed it
or it is still open (ADR 0020, section of 2026-11-28). Only `cases response-gaps --reporting FILE`
records one, and only in a store. Each missed cycle is its own record and case, and a SHOULD
cycle records as a MUST one does, with its force in the metadata.

| Recipe input | Value |
|---|---|
| `source_type` | `complyroll.reporting-cycle` |
| `source_tool` | `complyroll` |
| `parser_name`, `parser_version` | `complyroll.reporting-cycle`, `1` |
| `source_record_id` | `reporting-lapse` |
| `resource_type`, `resource_id` | `logical`, `reporting/<rule id>` |
| `context_key` | `<rule id>:cycle:<anchor instant>:<due instant>` |
| `observed_at` | The due instant D, in UTC |

<details>
<summary>Metadata, stream head, and schema version 9 for a lapsed reporting cycle</summary>

Its metadata always carries `reporting.rule`, `reporting.force`, `reporting.anchor` (`declared` or
`delivery`), `reporting.anchorAt`, `reporting.dueAt` and `reporting.logSha256`, and its one
evidence id is `sha256:<log digest>`. The anchoring delivery's reference and the log's name are
not recorded. The id moves with the rule and the two instants only, so the same cycle after a late
delivery is the same record, and the first recorded payload stands after an edited log. It is
ingested at the recording run's `--as-of`, so strictly after D. Its stream opens with a third head
type, `response_gap.reporting_lapsed` v1.

| `response_gap.reporting_lapsed` field | Purpose |
|---|---|
| `rule` | `VER-TFR-MHR` or `VER-TFR-MRH` |
| `contextKey` | The record's context key |
| `dueAt` | The due instant, as the record's `reporting.dueAt` writes it |
| `anchor` | `declared` or `delivery` |
| `anchorAt` | The anchor instant, as the record's `reporting.anchorAt` writes it |
| `logSha256` | The digest of the log that recorded it, sixty-four lowercase hex digits |

A `response_gap.reporting_lapsed` head needs a store marked schema version 9: the append that
writes the first one raises the marker to 9 from whatever lower version it was at, writing every
migration record in between. An append of an earlier kind never raises the marker past what its
own head needs.

</details>

## Reporting log and reporting clocks

`VER-TFR-MHR` (a human-readable activity report at least monthly, MUST) and `VER-TFR-MRH`
(historical activity in JSON, updated at least monthly for Class B and every 14 days for Class C,
SHOULD) set a reporting cadence. ComplyRoll delivers neither report and cannot see a delivery, so
the operator states each one in a declared reporting log, `--reporting FILE`, a per-run input on
both paths that is never stored (ADR 0020):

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

| Field | Rule |
|---|---|
| `name` | The inventory's name rule: 1 to 128 printable ASCII characters, no leading or trailing space |
| `rules` | An array; each rule appears once, and an empty array leaves both rules undeclared |
| `ruleId` | `VER-TFR-MHR` or `VER-TFR-MRH` |
| `since` | Required. When the obligation began, an RFC 3339 instant read in UTC |
| `deliveries` | Optional; absent, null and empty read alike. At most 10,000 per rule |
| `deliveredAt` | Required. No two of one rule at one instant, and none before the rule's `since` |
| `reference` | Optional text of at most 512 characters pointing at the operator's own evidence |

The reader holds the file to 1 MiB and nesting depth 16, refuses unknown keys at every level, and
keeps every instant inside the years 1970 through 9000 UTC. The log is identified by the SHA-256
of its raw bytes.

### The reporting block

A report given a log carries `x-complyroll.reporting`; one given none carries no key, so its
bytes are unchanged. The block names the log (`log`: `name`, `sha256`, `sizeBytes`), the as-of
(`asOf`), and `clocks`, one per rule in rule id order whether or not the log lists it:

| Field | Meaning |
|---|---|
| `ruleId` / `force` | The rule and its force under the run's class: `VER-TFR-MHR` MUST, `VER-TFR-MRH` SHOULD |
| `since` | The declared start, or null when the log does not list the rule |
| `status` | `current`, `lapsed` (the open cycle is past due), `unanchored` (`since` is after as-of), or `undeclared` |
| `anchor` / `anchorAt` | What the open cycle runs from, `declared` or `delivery`, and when; null when the clock does not run |
| `dueAt` | When the open cycle falls due, from the pinned dataset in the run's class and calendar zone |
| `reference` | The anchoring delivery's reference, or null |
| `windows` | Every cycle that lapsed, in time order: `anchor`, `anchorAt`, `dueAt`, `reference`, and `resumedAt`, the delivery that closed it, null while it is still open |
| `later` | Each delivery after as-of, `deliveredAt` and `reference`, listed and never used |

<details>
<summary>How reporting cycles anchor, and how lapsed cycles are warned about and recorded</summary>

Each cycle anchors on the actual delivery that closed the one before, never on the missed due date
(ADR 0007 Decision 6), so a long lapse is one window. A delivery exactly at its cycle's due instant
is on time, and one exactly at as-of counts. A lapsed reporting cycle is a response process failure
(`VDR-CSO-FAV`); every report warns about an open one with `reporting_cycle_lapsed`, and `cases
response-gaps --reporting FILE` records each lapsed window as a system observation (above), whose
case the next `cases correlate` opens.

A report from a store that holds a lapsed reporting cycle, given a log, is reporting-gap aware:
each window also carries `recorded` and `trackingId`, `true` and the tracking id of the record
that carries it, or `false` and null. Every other run, the stateless path included, writes the
windows without them.

</details>

## Report extension (x-complyroll)

Everything ComplyRoll adds beyond the official minimum structure lives under one `x-complyroll`
key, at the report level and on each vulnerability, so a future official field cannot collide
with it (ADR 0007 Decision 8). The report level carries the generator name and version
(`generator`), the parser versions (`parserVersions`), the rules dataset and schema commits and
digests (`rulesSource`, `schemaSource`), and the compile diagnostics (`diagnostics`).
`rulesSource` names the dataset by `datasetVersion` and, when the dataset states its release
baseline, `datasetBaseline`: FedRAMP names a release by both, as in `CR26.v33` (ADR 0005
amendment 2026-12-06). Each
vulnerability carries every computed deadline with its rule and force (`deadlines`, each with
`ruleId`, `ruleName`, and `force`; a deadline's `satisfied` says that what stops its clock is
recorded, not that it was recorded by `dueAt`, and no field reports lateness, ADR 0007 amendment
2026-10-26), the grouped observation ids and affected resources
(`observationIds`, `resources`), the detection-time source (`detectedAtSource`: `artifact`,
`artifact-partial`, `attestation`, or `system` for a detection process failure, a coverage gap,
a change detection gap, or a response gap), and the evaluator and rationale (`evaluator`,
`rationale`). The KEV keys, `detectionFailures`, `coverage`, `changes`, and `reporting` described
above live under the same key.

The JSON is the complete machine record. The Markdown twin renders the same records for a reader,
with a detail section per vulnerability, and a parity test checks that the twin states every
observation id, deadline, and artifact the JSON carries. That makes the document the provider's and
assessor's working record, and `docs/SECURITY.md` requires redacting it before it is shared with an
agency.

## Schema validation result

Official report validation produces an immutable result rather than a boolean with discarded
context:

| Field | Purpose |
|---|---|
| `report_schema` | Vulnerability Detail, Accepted Vulnerability, or Historical Activity target |
| `provenance` | Official repository, commit, schema ID, schema version, and exact SHA-256 |
| `issues` | Deterministically sorted structural or format failures |
| `instance_pointer` | JSON Pointer to the invalid report value |
| `schema_pointer` | JSON Pointer to the official constraint that failed |
| `validator` | Draft 2020-12 keyword such as `required`, `enum`, or `format` |
| `message` | Human-readable validator explanation |

An empty issue tuple means the document satisfies the selected minimum official structure. It is
not a conclusion that the report is semantically complete, accurate, or compliant with every
narrative rule.

## Core entities

Implemented in `complyroll.models` today: `ResourceRef`, `EvidenceArtifact`, and `Observation`.
The vulnerability case and its evaluation have no class of their own: the event log records them,
the fold in `complyroll.history` reads a case as a `CaseState` with its `EvaluationRecord`s, and the
report compiler reads an evaluations file through `complyroll.reports.evaluations`. The
`VulnerabilityCase` and `Evaluation` sections below describe those records, not classes; the
in-memory `models.VulnerabilityCase` and `models.Evaluation`, which no production code used, were
removed before 1.0. `AcceptedVulnerability` predates
ADR 0010 in `complyroll.reports`; ADR 0010 made the accepted-vulnerability and historical
reports publish it, as described below. `InformationResource` shipped with ADR 0015 in
`complyroll.reports.inventory`, beside the KEV reader. `ResponseAction` has no class: the
evaluation carries it, as its section below says (ADR 0019, section of 2026-11-27).
`ValidationDefinition` and `ValidationRun` remain planned entities; their tables describe intent,
not shipped code.

### InformationResource

`complyroll.reports.inventory` parses the inventory described above into three frozen types, and
a directly built one holds the reader's rules:

- `Inventory`: `name`, `sha256`, `size_bytes`, and `entries` sorted by pair. `entry_for(type,
  id)` returns the entry an exact pair or an exact alias names; nothing is normalized.
- `InformationResource`: `resource_type`, `resource_id`, `machine_based`, `expected_since`,
  `drift_likely` (`True`, `False`, or `"unknown"` on a machine entry, `None` on any other),
  `sample_group`, `job`, `decommissioned_at`, `aliases`, and `verifications`. `identities` lists
  the entry's own pair, then its aliases.
- `Verification`: `at` in UTC and `reference`, one operator-attested verification of a
  non-machine resource.

<details>
<summary>Resource types by source, and the planned inventory fields</summary>

An alias is a `ResourceRef`, the type an observation's resource already uses, so an alias names
exactly what an observation can carry. Observations carry `host` for the STIG sources and
`image`, `file`, `logical`, or `scan` for SARIF (ADR 0011); `target` or `scan` for HDF (ADR
0013); `image`, `scan`, or `package` for CycloneDX (ADR 0016); `cloud`, with an
`acct:<provider>:<account>/<uid>` or `acct-name:<provider>:<account>/<region>/<type>/<name>` id,
for Prowler OCSF (ADR 0021);
`artifact`, with `sha256:<digest>` of the failed artifact as the id, for a detection process
failure (ADR 0014).
The vocabulary stays open, so an entry may name a type no adapter emits yet, and no observation
matches it until one does. The one exception is `package`: a package is a component of the image
or host that carries it, so the inventory refuses it on an entry and on an alias, and the coverage
reader never lists a package observation as unregistered.

Planned fields not carried yet: `service_id` (cloud service or component membership),
`boundary_status` (in, inherited, interconnected, customer-responsible, or unknown), and
`reachability_context` (paths by which data or actions can reach the resource). The planned
`drift_likelihood` shipped as `driftLikely`.

</details>

### Observation

| Field | Purpose |
|---|---|
| `observation_id` | ComplyRoll identifier |
| `fingerprint` | Stable deduplication key |
| `source_tool` | Scanner, activity, or validation source |
| `source_record_id` | Rule, CVE, check, ticket, or upstream identifier |
| `source_type` | STIG, XCCDF, SARIF, HDF, CycloneDX (`cyclonedx`), OCSF (`ocsf`), process health, etc. |
| `resource` | Affected information resource |
| `observed_at` | When the condition was observed |
| `ingested_at` | When ComplyRoll received it |
| `source_severity` | Original normalized severity without PAIN interpretation |
| `disposition` | Open, pass, not applicable, not reviewed, error, or unknown |
| `evidence_ids` | Content-addressed supporting evidence |
| `source_artifact_digest` | Integrity and idempotency anchor (lowercase hex; blank for system observations) |
| `origin` | `artifact` for observations parsed from a source file; `system` for observations ComplyRoll generates about its own detection and response process: detection process failures since ADR 0014, coverage gaps since ADR 0015, change detection gaps since ADR 0018, remediation recurrences, lapsed attestations and lapsed planned responses since ADR 0019, and lapsed reporting cycles since ADR 0020 |

`observed_at` may be unknown when a source format does not declare an assessment timestamp.
ComplyRoll records that absence and emits a diagnostic; it does not treat file modification or
ingestion time as equivalent evidence. The official Vulnerability Detail schema requires a
detection time, so a case built from such an observation needs an explicit, attributable
detection-time attestation before it can be reported (ADR 0007 Decision 2: `--detected-at` on
the stateless path, `cases attest-detection` on the persisted path).

<details>
<summary>How system observations take their identity, recipe by recipe</summary>

System observations carry no artifact name or digest; they require `observed_at` (the detection
window) and a non-blank `context_key` naming the producing validation or job. Their identity is
SHA-256 over a JSON-encoded list of origin, source type, tool, parser name and version, record
identifier, resource, context key, and the UTC observation time (ADR 0002 amendment). The first
production recipe, for detection process failures, uses the failed artifact's digest as the
context key, because ComplyRoll has no inventory of detection jobs yet; see Detection process
failures above and the ADR 0002 amendment of 2026-09-30. The second, for coverage gaps (ADR
0015), keys on the inventory entry's `job` when it names one; see Coverage gaps above. The third,
for change detection gaps (ADR 0018), keys on the change id; see Change gaps above. The fourth,
fifth and sixth, for response gaps (ADR 0019), key on the case they name, and the seventh, for a
lapsed reporting cycle (ADR 0020), on its rule and cycle; see Response gaps above.
Failure cases stay keyed on the digest.

</details>

<details>
<summary>How a SARIF observation takes its identity</summary>

A SARIF observation (ADR 0011) takes its identity from the literal source type `sarif`, the
driver name as `source_tool`, the rule identifier resolved in the spec's order as
`source_record_id`, the located resource (`image`, `file`, `logical`, or `scan`, with the scoped
uri or logical name as the id), the driver name plus the automation category as `context_key`,
and the artifact digest, through the same nine-input recipe as every other artifact
observation. The result's region, its message text, the producer's `fingerprints` and
`partialFingerprints`, and its `guid` and `correlationGuid` are recorded as metadata and are
never identity. A line move, a reworded message, or a producer's own hashing scheme changes the
log's bytes, so the observation id moves with the artifact digest, as it does for every
artifact, while the resource and the tracking id are kept.

</details>

<details>
<summary>How an HDF observation takes its identity</summary>

An HDF observation (ADR 0013) takes its identity from the literal source type `hdf`, the source
tool `inspec`, or `heimdall-tools` when `platform.name` is `Heimdall Tools`, the control `id` as
`source_record_id`, the declared target (`target` with `platform.target_id` as the id, or `scan`
with the root profile name when the document declares no target), the name of the root profile
the control hangs under as `context_key`, and the artifact digest, through the same nine-input
recipe. The profile version and `sha256`, the result clocks, the waiver and attestation data, and
the layer of an overlay that carried the results are recorded as metadata and are never
identity. A profile patch or a renamed leaf under the same root changes the document's bytes, so
the observation id moves with the artifact digest, as it does for every artifact, while the
tracking id is kept: its context key is the root profile name, and the version, `sha256`, and
leaf name are not in it.

</details>

<details>
<summary>How a CycloneDX observation takes its identity and locates a package</summary>

A CycloneDX observation (ADR 0016) takes its identity from the literal source type `cyclonedx`, the
tool named in `metadata.tools` as `source_tool` and as `context_key`, the vulnerability `id` as
`source_record_id`, a resource, and the artifact digest, through the same nine-input recipe. A
vulnerability is located on a `package` resource whose id is `<scope type>:<lineage>|<package key>`,
for example `image:registry.example.test/web|pkg:npm/lodash`. The scope type is `image` for a
container subject and `scan` otherwise. The lineage is the subject name without its tag or digest,
so `web:1.4` and `web:1.5` share it; a name that is wholly a digest of `md5`, `sha1`, `sha224`,
`sha256`, `sha384`, `sha512` or `blake3`, at that digest's exact length, is its own lineage. The
package key is version-free: a purl reduced
by a frozen qualifier strip set and case table (`pkg:`; `oci` and `docker` keep `repository_url`),
or `component:<type>/<group>/<name>` when there is no usable purl, or `ref:<ref>` when an `affects`
ref resolves to no component. Each document also yields one observation of its subject under the
record id `cyclonedx.bom`, on the scope resource `image:<name>[:<tag>|@<digest>]` or
`scan:<group>/<name>`, which is the pair an inventory entry names: NOT_REVIEWED for an inventory or
an empty list, PASS only when a vulnerability record whose `analysis` has the state `exploitable` or
`in_triage`, or none of a `state`, a `justification`, and a `detail`, resolves to a component the
document lists other than its subject, in an `affects` entry that does not mark the installed
version `unaffected` (ADR 0016 Decision 9). Coverage reads only this observation of a CycloneDX
document, and only a PASS one verifies. Versions, purls as written, bom-refs, the subject's tag and
digest, and any embedded VEX analysis are recorded as metadata and are never identity, so an
upgraded package keeps its resource and its case.

</details>

<details>
<summary>How a Prowler OCSF observation takes its identity and locates a cloud resource</summary>

A Prowler OCSF observation (ADR 0021) takes its identity from the literal source type `ocsf`, the
source tool `prowler`, the check id from `metadata.event_code` as `source_record_id`, the context
key `prowler|<provider>` (`aws`, `azure`, or `gcp`), a resource, and the artifact digest, through
the same nine-input recipe. A finding is located on a `cloud` resource whose id is
`acct:<provider>:<account>/<uid>`, for example
`acct:aws:111122223333/arn:aws:s3:::logs.example.test`. The account is `cloud.account.uid` with
`%` written as `%25` and then `/` as `%2F`, so the account `sandbox/dev%test` reads
`acct:azure:sandbox%2Fdev%25test/AppInsights`; the uid follows with no escape, so an Azure id that
starts with `/` reads `acct:azure:<subscription>//subscriptions/...`. Surrounding whitespace is
stripped from the account, region, type, uid, and name before the id is built. A record whose uid
is blank, absent, or not text falls back to
`acct-name:<provider>:<account>/<region>/<type>/<name>`, the region (`resources[0].region`) and the
resource type each escaped as the account is (an empty
segment when blank, absent, or not text) and then the resource name. The region keeps same-named
resources in two regions apart; a resource whose region is reported inconsistently across records
or runs gets two ids. The records of one check on one resource fold into one observation, and record
order never reaches the folded content or the resource id; the artifact digest, and so the
observation id, is of the file's bytes, so a reordered file mints new observation ids on the same
resource. The provider, account, region, resource name and type, service, partition, Prowler's
own finding uid, the OCSF and Prowler versions, the status code, the muted flag, the time
re-encoded from the file, `time_dt`, the unit read, and the fold count are recorded as metadata,
and only the provider, account, uid, and under the fallback the region, type, and name reach the
resource id, so under the uid form a changed region, resource name, or type keeps the resource
id, and the resource stays one member of its case. Coverage reads these observations under ADR 0015
Decision 7; an inventory entry matches only by type `cloud` and the observation's resource id,
in either form, or through an alias that names them.

</details>

### Phase 0 observation identity

The deterministic observation fingerprint is SHA-256 over:

- Source type and source tool
- Parser name and parser version
- Source record identifier
- Resource type and stable resource identifier
- Benchmark/profile context key
- Exact source artifact SHA-256

The artifact digest makes importing identical bytes idempotent while ensuring a later, changed
assessment remains a separate immutable observation. Parser versioning prevents a changed
normalizer from silently reusing an earlier identifier. Display text and scanner severity are not
separate identity inputs, and any change to their source bytes is captured through the artifact
digest.

### VulnerabilityCase

A case is a `case/<tracking id>` stream in the event log, and the fold reads it as a
`complyroll.history.CaseState`. The stream opens with exactly one `case.created`; every later event
adds to it.

| Field | Purpose |
|---|---|
| `tracking_id` | Correlation tracking identifier, which names the stream (`case.created`) |
| `provider_tracking_id` | The operator's override, the id a report publishes (`case.identified`) |
| `source_type` / `source_record_id` / `context_key` | The group key the case correlates on |
| `title` / `description` | Logical weakness description |
| `created_at` | When the case was created |
| `links` | Every supporting observation, in the order linked (`case.observation_linked`) |
| `attestation` | The latest attested detection time and its rationale (`detection.attested`) |
| `evaluations` | Every evaluation, in order; the latest is current (`case.evaluated`) |
| `pain_reductions` | PAIN reductions and when they took effect (`case.pain_reduced`) |
| `disposition` | The latest recorded status, closed disposition and acceptance rationale (`case.disposition_recorded`) |
| `remediated_at` | While the disposition resolves to `remediated`, the `completedAt` of the evaluation in force when it was first recorded (ADR 0019); otherwise none |
| `remediation_episode` | While `remediated_at` is set, the 1-based position of that remediated run among the case's remediated runs, the last part of a recurrence's context key (ADR 0019); otherwise none |

A response action is carried by the current evaluation's planned reduction and the case's
completed ones; its kind, owner and evidence are not recorded. See `ResponseAction` below.

### Evaluation

| Field | Purpose |
|---|---|
| `completed_at` | Starts evaluation-relative response clocks |
| `is_internet_reachable` | IRV classification and rationale |
| `is_likely_exploitable` | LEV classification and rationale |
| `pain` | N1 to N5 potential agency impact |
| `potential_agency_impact` | Human explanation of customer effects |
| `is_false_positive` | False-positive conclusion |
| `rationale` | Explainable context and evidence references |
| `evaluator` | Human or automated actor, with method/version |

Evaluation revisions append history. They never rewrite the original completed time or rationale.
Each is a `case.evaluated` event, and the fold keeps every one in order: a case's current
evaluation is its latest. Durable history lives in the event log.

<details>
<summary>How completedAt is ordered against detection time, and the diagnostics</summary>

`completedAt` is ordered against `detectedAt`. A report refuses a record whose evaluation completed
strictly before a detection time that is the record's own (an artifact timestamp, an attestation,
a recorded detection process failure, the window close of a coverage or change detection gap or
of a lapsed attestation, the detection a remediation recurrence records, the planned time of a
lapsed planned response, or the due instant of a lapsed reporting cycle) with the ERROR
`evaluation_before_detection`. A group with only some timestamps keeps its record and gets the
WARNING `evaluation_before_partial_detection`, because an untimed observation may have detected the
weakness earlier. `cases evaluate` checks every entry it matches, refuses on the ERROR and prints
the WARNING. `cases attest-detection` checks only a detection time its own attestation decides, and
`store verify` reports only the ERROR, at the current evaluation. Reductions and projections are
not ordered against detection, and `reducedAt` starts no clock. An `estimatedAt` starts none on
its own record either, but once its plan lapses it is the detection time and the `VER-TFR-EVU`
anchor of the lapsed planned response case (ADR 0019, section of 2026-11-27).

</details>

### ResponseAction

A response action is a partial mitigation, full mitigation, remediation, validation, or other
response, with a planned time, a completed time, a target PAIN, an actual result, an owner, and
evidence. ComplyRoll has no record of its own for one (ADR 0019, section of 2026-11-27): the
evaluation already carries what the response process needs, in the official fields of the pinned
Common Definitions schema.

| Planned field | Where ComplyRoll carries it |
|---|---|
| Planned time, target PAIN | The current evaluation's `projectedNextReduction` (`estimatedAt`, `targetRating`) |
| Completed time, actual result | The case's `painReductionEvents` (`reducedAt`, `rating`), one event per instant and rating |
| A completed remediation or full mitigation | The disposition, at its evaluation's `completedAt` (ADR 0019 Decision 1) |
| Kind (mitigation, remediation, validation) | Not carried |
| Owner | Not carried |
| Evidence of its own | Not carried |

A plan to remediate cannot be stated: the field holds a target rating, and none sits below N1. A
planned reduction that passes unrecorded is a lapsed planned response; see Response gaps above.

Mitigation and remediation are not interchangeable. A fully mitigated weakness can still exist
until remediated.

### AcceptedVulnerability

Acceptance is a case state with an explicit rationale and continued monitoring. It is not a
silent age-based closure. ComplyRoll can flag the 192-day categorization requirement but cannot
make the acceptance decision.

<details>
<summary>How accepted vulnerabilities are published, and the refusal without a rationale</summary>

Implemented in `complyroll.reports`, and published by the accepted-vulnerability and historical
reports since ADR 0010. An evaluation with `disposition: "accepted"`
and a non-blank `acceptanceRationale` marks the case accepted, whether it arrives in an
evaluations file or as a `case.disposition_recorded` event. The detail report sets each
accepted record aside on `report.accepted` as `AcceptedVulnerability(record, rationale)` and
publishes neither. The accepted-vulnerability and historical reports publish each as an
`acceptedVulnerabilityInfo` item and refuse to compile, with the ERROR diagnostic
`acceptance_rationale_missing`, when an accepted record's evaluation carries no rationale. The
acceptance instant is the evaluation's `completedAt`; the store's `recordedAt` never reaches a
report.

</details>

### ValidationDefinition and ValidationRun (planned)

A definition states what is being demonstrated, scope, code or query version, schedule, and clear
pass/fail/unknown criteria. A run records execution provenance, result, coverage, evidence, and
provider/assessor comments.

### EvidenceArtifact

Evidence metadata is separate from its body:

- Evidence type
- URI or content-addressed location
- Description
- SHA-256 digest
- Collected and last-updated times
- Producer and method version
- Sensitivity classification (`restricted`, `internal`, or `public`; `restricted` by default)
- Redacted representation
- Retention status

Of the fields above, the implemented `EvidenceArtifact` carries identifier, digest, type,
description, collection time, location, and sensitivity. Producer, method version, last-updated
time, redacted representation, and retention status are planned.

## Explicitly separate vocabularies

| Vocabulary | Meaning |
|---|---|
| DISA CAT | STIG severity category |
| CVSS | Technical severity characteristics |
| Scanner severity | Source-specific prioritization |
| LEV | Likelihood of exploitation in service context |
| IRV | Ability of internet-originating data/actions to reach the weakness |
| PAIN | Potential adverse effect to federal agency customers |

ComplyRoll may display these together but must not silently convert one into another.
