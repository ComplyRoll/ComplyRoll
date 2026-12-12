# FedRAMP 2026 mapping

Status date: **2026-12-06**

This document is a design mapping, not a replacement for official rules. Runtime policy must use
a pinned copy of the canonical [`FedRAMP/rules`](https://github.com/FedRAMP/rules) dataset.

The current pin is recorded in `src/complyroll/data/fedramp-rules-source.json`: release
`CR26.v33` (baseline `CR26`, dataset version `33`) at commit
`43e916b3ad2c2a82b1bc682df894ec10de25f195`, with separate rules and schema SHA-256 digests.
The statements below were rechecked against that dataset on 2026-12-06 for the lines the
release changed; FedRAMP's own Markdown rendering was still built from the earlier commit on
that date. Phase 1 now bundles and verifies the exact official dataset bytes before
selecting provider-facing 20x Class B or Class C rules. Runtime deadlines come from the selected
structured rules rather than the planning tables below or application constants.

The report-schema bundle is independently pinned to official `FedRAMP/schemas` commit
`8fe79fa5bb1b3ac6d5d5f636f4032cc5c56ea59c`. It contains Common Definitions version `0.4.2` and
the Vulnerability Detail, Accepted Vulnerability, and Historical VER Activity schemas at version
`0.1.1`. Each document is digest verified and all cross-document references resolve from the
offline bundle before validation begins. Digests are of the bytes served by GitHub at that commit;
`https://fedramp.gov/schemas/` serves the same documents minified, so byte digests differ there
while the parsed JSON is identical.

<details>
<summary>How the NMV recurrence clock and the KEV due date are read</summary>

`VDR-TFR-NMV` carries a structured three-month `MUST` timeframe since rules `2026.09.13.01`, and
the policy layer exposes it through `SelectedRule.timeframe` and `deadline_for_rule`. The reports
do not turn it into a per-vulnerability deadline: the rule is a recurrence clock on each
non-machine-based information resource. Before ADR 0015 ComplyRoll held no information resource
records, so the clock was deferred. It now runs, with the four other coverage rules, on each
resource of an inventory supplied with `--inventory` (see Coverage and freshness, below).

`VDR-TFR-KEV` is implemented (ADR 0012). It is the one selected rule with no structured
timeframe, because its deadline is published in the CISA Known Exploited Vulnerabilities
catalog rather than in the rules dataset, so the catalog is supplied per run with `--kev` and
its `dueDate` is used literally. The rule applies "even if the vulnerability has been fully
mitigated", so the clock stops only on remediation or a false-positive finding, and never on
mitigation or on acceptance. The due instant is the end of the published date in UTC, the
midnight that begins the following day, and it does not read `--calendar-tz`.

</details>

<details>
<summary>Two upstream gaps ComplyRoll raised with FedRAMP and how each was resolved</summary>

ComplyRoll raised the missing pair on 2026-08-24 as
[FedRAMP/community discussion 164](https://github.com/FedRAMP/community/discussions/164):
`VDR-TFR-NMV` and four other flat rules stated a numeric cadence in prose while carrying no
`timeframe_type` or `timeframe_num`, against 17 flat rules that carried the pair at the top level.
FedRAMP answered on 2026-09-13 that the timeframes had been entered mostly by hand and these were
missed, added the pair to five rules in `2026.09.13.01`
([FedRAMP/rules pull request 28](https://github.com/FedRAMP/rules/pull/28)): `VDR-TFR-NMV`,
`CCM-OCR-AVL`, `IVV-CSF-MCA`, `MKT-CAS-RFR`, and `MKT-IIP-DLA`, and gave the schema optional
`timeframe_num_min` and `timeframe_num_max` for `CCM-QTR-SAR`, the one rule that states a range.
Only `VDR-TFR-NMV` is inside the VDR and VER scope ComplyRoll selects. The selector never reads
a range as a timeframe. It refuses a selected rule that gives a range beside a single number, or
a range with no unit and no number, and a selected rule that carried `timeframe_type` without
`timeframe_num` is still refused rather than read as a range (ADR 0005 amendments 2026-12-05
and 2026-12-06).

Common Definitions `0.2.1` cited `VER-RPT-PAE` for its `painReductionEvent` definition, a rule
identifier that does not exist in the pinned dataset, and no bundled report schema referenced the
definition, so "each completed PAIN reduction" had no official slot and shipped as a provider
extension. ComplyRoll raised this as
[FedRAMP/schemas issue 16](https://github.com/FedRAMP/schemas/issues/16). FedRAMP resolved it
upstream on 2026-09-01 in commit
[5156719a](https://github.com/FedRAMP/schemas/commit/5156719aa7d0def16cf66f6197db9d6c0024e0e7),
where Common Definitions `0.3.0` re-points the definition at `VER-RPT-VDT`. The same commit
closed two other upstream issues by adding an optional `painReductionEvents` array to
`vulnerabilityDetail` (issue 7) and `Remediated` to the `finalDisposition` enumeration
(issue 3). ComplyRoll adopted that pin on 2026-09-04 (ADR 0009), and completed reductions now
publish in the official slot.

</details>

## Current program context

FedRAMP 20x runs under the Consolidated Rules for 2026, and its Class A, B, and C pipelines are
open. For Class D, FedRAMP "anticipates piloting 20x Class D Certifications in late 2026 and
making them available as a formal option in early 2027". The Class A pipeline opened August 3,
2026 and the Class B and Class C pipelines opened August 31, 2026 per the official timeline
(<https://www.fedramp.gov/2026/timeline/>). Class C is the practical successor to the prior
Moderate route, but certification classes express assurance depth rather than replacing agency
impact categorization one for one.

### Effective dates

The dataset's `effective` block for VDR and VER reads "Mandated by CISA BOD 26-04": optional
adoption 2026-07-04, obtain and maintain by 2026-12-07, default grace until 2027-03-07. Both
rulesets apply to 20x and Rev5 certifications. The VER subsets list Classes B, C, and D. Since
`CR26.v33` the VDR subsets list Class A as well, with five VDR rules marked not applicable to
it (`VDR-CSO-DFR`, `-ADT`, `-DAC`, `VDR-TFR-NMV`, `-MVF`). The Consolidated Rules
become mandatory program-wide on 2027-01-01, no new Rev5 applications are accepted after
2027-06-11, and all grace periods expire 2028-02-01. Any "compliant as of" output must cite the
per-ruleset dates from the dataset, not the program-wide ones.

### Force

`VDR-TFR-PVR` (PAIN response targets) and `VER-TFR-EVU` (evaluation window) carry force SHOULD for
every class they reach. EVU reaches Classes B, C, and D. PVR reaches Class A too, where it asks for
mitigation "within appropriate timeframes" and sets no PAIN targets. `VER-TFR-MAV` (192-day
accepted-vulnerability categorization) and `VER-TFR-MHR` (monthly human-readable report) are MUST.
The official `overdueStatus` definition points at EVU and MAV. A missed PAIN target is overdue
against a SHOULD target and must be labeled as such, not as a MUST violation. The reporting clocks
publish their force beside each clock for the same reason: `VER-TFR-MHR` MUST, `VER-TFR-MRH` SHOULD
(ADR 0020).

### Reportable-incident thresholds

`VER-TFR-IRI`: Class C and Class D SHOULD (Class B MAY) treat internet-reachable, likely-exploitable
vulnerabilities rated above N3 as FedRAMP reportable incidents until partially mitigated to N3 or
below. `VER-TFR-NRI`: Class D SHOULD (B/C MAY) treat non-internet-reachable, likely-exploitable
vulnerabilities at N5 as reportable incidents until partially mitigated to N4 or below. Neither rule
has a Class A entry since `CR26.v33`, and the VER subsets list Classes B, C, and D only. ComplyRoll
should derive an incident-candidate flag from class, IRV, LEV, and current PAIN.

## VDR and VER must be implemented together

- VDR defines persistent vulnerability detection and response.
- VER defines contextual evaluation and reporting.
- CDS governs certification-data sharing and human/machine consistency.
- SDR records provider implementation, validation, assessment, and evidence.
- KSI rules define the measurable outcomes that persistent validation must demonstrate.
- CCM defines ongoing reports and review cycles.

## VDR scope

A VDR vulnerability is not limited to a CVE or scanner finding. Relevant sources include:

- Assessment and scanning
- Threat intelligence and KEV monitoring
- Vulnerability disclosure and bug bounty
- Penetration testing and incident response
- Automated control and KSI testing
- Supply-chain monitoring
- Resource drift
- Stale Security Decision Record statements
- Failures in the detection or response process

This scope is why ComplyRoll models an `Observation` separately from the vulnerability case. SARIF
observations (ADR 0011) enter that model the same way STIG ones do: they feed the same VDR
evaluation and response clocks from the same detection time, and a scanner's severity is
recorded as evidence and never sets PAIN. HDF observations (ADR 0013), from InSpec or from a
`saf convert` conversion, enter it the same way. An InSpec waiver never accepts risk in
ComplyRoll: it is recorded as metadata and never changes the control's disposition, which the
results decide unless impact 0 reads not applicable first, and acceptance remains an operator's
evaluation. An InSpec impact or severity tag is evidence too, and never sets PAIN. Prowler OCSF
observations (ADR 0021) enter it the same way, as cloud posture evidence (below).

Failures in the detection or response process are `VDR-CSO-FAV`, "Failures Are
Vulnerabilities": "Providers MUST treat problems or failures with their vulnerability detection
and response processes as vulnerabilities." ComplyRoll covers the detection half: the failures an
import can see (ADR 0014), coverage windows that closed with no verification (ADR 0015, under
Coverage and freshness below), and change windows that closed with no verification (ADR 0018,
under Change-triggered detection below). With `--record-failed-imports`, an artifact that cannot
be parsed, an artifact with no usable content, and a scanner log that reports its own failed
invocation each become a system observation and a vulnerability case, on the stateless and
persisted paths alike, with the detection-time source `system`. PAIN, reachability, and
exploitability come only from an operator evaluation that names the case by source type, record
id, and digest, never from the failure class or its codes, and the evaluation clock runs from the
detection time like any other record's. The command writes its report or store and then exits 3,
so automation that stops on a non-zero exit still stops while the failure is on the record.
Without the flag a failed import exits 1 and writes nothing, and a failed invocation stays a
warning, as before.

The response half is partly covered (ADR 0019), in a store only, by `cases response-gaps`. A
remediation that a later open artifact observation contradicts becomes a system record for each
resource that came back, and every report, on both paths, warns about it while the case keeps
the operator's `remediated` disposition: ComplyRoll never sets a disposition. A case whose
detection time no source, attestation, or system clock gave it by the close of the `VER-TFR-EVU`
window, read from the pinned dataset and measured from when the store first recorded its evidence,
becomes a system record too. The first record stands in for the detection time: when the ingest
instant is at or after the true detection, this window closes only after the true one, so the
record is never early, but ComplyRoll cannot check that condition. Because a run reads whether
the case is timed when it runs, an attestation made before any run prevents it, so the record is
only as frequent as the runs. A lapsed planned response is covered too (ADR 0019, section of
2026-11-27): a record whose current evaluation states a `projectedNextReduction` that passed with
the rating still above its target, no reduction to the target recorded from that evaluation through
the planned time, and a disposition that leaves a weakness to reduce, becomes a system record, and
every report, on both paths, warns about it while publishing the plan unchanged. The clock is the
provider's own `estimatedAt`, which carries no FedRAMP force of its own; the record's one rule is
`VDR-CSO-FAV`. A passed `VDR-TFR-PVR` target is not recorded again: `overdueStatus` already
publishes it. The response action it reads is the evaluation's planned and completed reductions,
the official Common Definitions fields; the action's kind, owner and evidence are not carried. The
`VER-TFR-MHR` and `VER-TFR-MRH` recurrence clocks are published from a declared reporting log
(ADR 0020): a lapsed reporting cycle is a response process failure by the dataset's definition of
"Vulnerability Response", and every report warns about an open one.
`cases response-gaps --reporting FILE` records each lapsed cycle of either rule as a system
record in a store, with the force the dataset gives the rule, and `cases correlate` then opens
its case (ADR 0020, section of 2026-11-28); it is the operator's log that states the deliveries,
so the record is only as true as the log. A recorded response gap is evidence that the provider's
process failed and was noticed, not a determination that the provider meets `VDR-CSO-FAV`. Stale
coverage and missing resources
are measured by the coverage and freshness checks below, and become cases when the operator asks
for them. A clean SARIF run is
evidence, as a PASS observation of its scope (ADR 0015 decision 1). Some detection failures still
stop the run with the flag, because no honest record can be built for them: a file that could not
be read, an unsupported or rejected format, a reading that repeats an observation identity, a
reading that found some usable results beside its errors (kept or withheld), and an error code
ComplyRoll has not classified. A recorded failure is evidence that the provider's process noticed
it. It is not a determination that the provider meets `VDR-CSO-FAV`.

## Coverage and freshness

Five rules ask a provider to run its detection on a cadence. The dataset names them Persistent
Machine Verification and Validation for 20x (`VDR-TFR-MVX`), Non-Machine Verification and
Validation (`VDR-TFR-NMV`), Persistently Complete Detection (`VDR-TFR-PCD`), Persistent Drift
Detection (`VDR-TFR-PDD`), and Persistent Sample Detection (`VDR-TFR-PSD`). Their clocks were
deferred while ComplyRoll held no information resource records, and they are now scheduled
(ADR 0015). A run given `--inventory` measures each resource the provider declares against the
clocks its attributes select, and every report carries the result in `x-complyroll.coverage` and
a Markdown Coverage section. The values below are what the pinned dataset returns today; the
code reads each one from it.

| Inventory entry | Rule | Class B | Class C |
|---|---|---|---|
| `machineBased` true | `VDR-TFR-MVX` | 7 days, MUST | 3 days, MUST |
| `machineBased` false | `VDR-TFR-NMV` | 3 months, MUST | 3 months, MUST |
| `driftLikely` true or `"unknown"` | `VDR-TFR-PDD` | 1 month, SHOULD | 14 days, SHOULD |
| `driftLikely` false | `VDR-TFR-PCD` | 6 months, SHOULD | 1 month, SHOULD |
| `sampleGroup` set | `VDR-TFR-PSD`, per group | 7 days, SHOULD | 3 days, SHOULD |

`VDR-TFR-MVX` is scoped to 20x. Its Rev5 counterpart, `VDR-TFR-MVF`, is never selected, because
only 20x Classes B and C are modeled. An unknown drift likelihood takes the shorter drift window
and raises WARNING `drift_likelihood_unknown`.

<details>
<summary>The rules for how a clock reads evidence, from matching to decommissioning</summary>

How a clock reads the evidence:

- **Matching is exact.** An observation counts for an entry when its resource type and id equal
  the entry's or one of its aliases. Nothing is normalized or guessed.
- **Examined is not verified.** A matching artifact observation with a source time examines the
  resource. It verifies a machine resource only when the tool determined a status: OPEN, PASS,
  or NOT_APPLICABLE. NOT_REVIEWED, ERROR, and UNKNOWN examine without verifying, so an HDF
  profile that never loaded, which yields ERROR observations, does not satisfy `VDR-TFR-MVX`.
- **Untimed evidence never anchors a clock.** Evidence with no source time is listed on the
  resource and never examines it, and ingest time is never substituted. CKL evidence is always
  untimed, because a CKL's `releaseinfo` date is the benchmark's release, not the assessment. A
  STIG Viewer 3.x CKLB export carries no clock at any level, so CKLB evidence is untimed too; the
  adapter's root clock keys serve only hand-built files. Neither checklist anchors a clock.
- **A non-machine resource is verified only by attestation.** Its operator-attested
  `verifications` verify it, labeled attested wherever they appear, and artifact evidence about
  it examines and never verifies. It carries `VDR-TFR-NMV` and, with a `sampleGroup`,
  `VDR-TFR-PSD`. `VDR-TFR-PDD` and `VDR-TFR-PCD` are detection cadence rules, so `driftLikely`
  is refused on a non-machine entry.
- **The anchor is a real verification.** A clock runs from the latest verification at or before
  as-of, else from the entry's `expectedSince`, labeled `declared`. A verification before
  `expectedSince` anchors the clock only when its window reaches `expectedSince`; otherwise the
  clock runs from `expectedSince` as if nothing had verified it. Days are exact elapsed time,
  months are calendar months in `--calendar-tz` with month-end clamping, and overdue is strict:
  as-of must be after the due date.
- **A lapse is one window.** A window closes when a due date passes with no verification, and the
  next window runs from the next actual verification, never from the missed due date (ADR 0007
  Decision 6).
- **As-of is a cutoff.** Evidence observed after as-of is listed and never used.
- **Sampling hides no member.** `VDR-CSO-SIR` lets a provider sample (MAY). A group's
  `VDR-TFR-PSD` clock is satisfied by any verified member and names the member that stood in,
  and every member keeps its own clocks.
- **Decommissioning stops the clocks.** Evidence after `decommissionedAt` is listed and never
  anchors.
- **Omissions show.** Observed resources the inventory does not name are listed as unregistered
  with their observation counts.

</details>

Each clock takes the first status that applies:

| Status | Meaning |
|---|---|
| `unanchored` | `expectedSince` is after as-of, so the clock has not started |
| `missing` | Never examined within the cutoff; untimed evidence alone is still `missing` |
| `undetermined` | Examined, but no verification anchors the clock |
| `stale` | Anchored on a verification, and the current window lapsed with no verification since |
| `current` | Anchored on a verification, and the current window has not lapsed |

No verification anchors a clock when the resource was never verified, or was verified only before
`expectedSince` by a verification whose window closed before it. That clock runs from
`expectedSince`, labeled `declared`, and reads `undetermined` before and after its window lapses.

A `missing` status with untimed evidence prints the untimed count beside it, so a checklist-only
host never reads as unexamined. A `current` status is not a compliance finding, and every block
says so in fixed text, together with the reading that `VDR-TFR-MVX` comes from detection results
until Phase 3 validation runs exist. Force is printed on every clock and window, so a lapsed
SHOULD window never reads as a MUST violation.

<details>
<summary>How a closed coverage window becomes a case and what the record means</summary>

A window that closed with no verification can also become a `VDR-CSO-FAV` system observation and
case (ADR 0015, third pull request). On the stateless path `--record-coverage-gaps` records each
window of the run, and in the store `cases coverage` records each one once, on a coverage stream
of its own, in a store marked schema 4. The record is detected at the window close, carries no
severity, and gets PAIN, reachability, and exploitability only from an operator evaluation matched
on its source type, record id, and context key, so its evaluation clock (`VER-TFR-EVU`) runs from
the close. A case is one rule and one detection job, or one rule and one resource, and it closes
only by a disposition: a later verification resumes the window and never erases the gap. The run
exits 3, as a recorded failure does. A gap records that ComplyRoll found no verification inside
the window, not that the resource has a vulnerability. Without the flag or the command the block
only lists the window. `VDR-TFR-MVF` and Class D stay out of scope.

</details>

## Change-triggered detection

`VDR-CSO-DAC` asks for detection after a change and names no timeframe. ComplyRoll reads a change
file the provider supplies with `--changes` against the inventory, and every report carries the
result in `x-complyroll.changes` and a Markdown Changes section (ADR 0018). The statements below
are the pinned dataset's own text.

| Rule | Force | Statement | ComplyRoll |
|---|---|---|---|
| `VDR-CSO-DAC`, Detect After Changes | SHOULD | Providers SHOULD automatically perform vulnerability detection on representative samples of new or significantly changed information resources. | Each declared change and resource gets a status from the evidence at or after the change, and `changes pending` writes the resources still waiting as a document for the provider's pipeline. The window is the provider's own `detectBy`; none is read from the dataset and none is invented. With `--record-change-gaps` or `cases changes`, a window that closed with no verification becomes a `VDR-CSO-FAV` record, and each change one case. |
| `VDR-CSO-AKE`, Avoid KEVs | SHOULD NOT | Providers SHOULD NOT deploy or otherwise activate new machine-based information resources with Known Exploited Vulnerabilities. | A diagnostic and a row flag only: `kevAtActivation` and WARNING `kev_at_activation`, on a `created` change of a machine-based resource whose verifying artifact carries an open KEV-listed finding. No separate case, because the finding already has its own `VDR-TFR-KEV` clock. |
| `KSI-CMT-LMC`, Logging Changes | Not stated | Modifications to the cloud service offering are logged and monitored. | The change file is the provider's log of what changed and why, and a non-significant change is still listed with status `logged`. Evidence toward the indicator, never proof of it. |
| `KSI-CMT-VTD`, Validating Throughout Deployment | Not stated | Persistent testing and validation of changes throughout deployment is automated. | A status per change shows whether detection reached a resource after it changed. Evidence toward the indicator, never proof of it. |

Significance and the representative sample are the provider's judgments under a SHOULD, so
ComplyRoll records `significant` and `rationale` and derives neither. A `detected` status says a
detection process reached a resource at or after the change, not that the resource is free of
vulnerabilities or that the rule is met. A change without `detectBy` is tracked but never lapses.

<details>
<summary>How a closed change window becomes a case and what the record means</summary>

A change window that closed with no verification can also become a `VDR-CSO-FAV` system
observation and case (ADR 0018, third pull request). On the stateless path `--record-change-gaps`
records each closed window of the run, and in the store `cases changes` records each one once, on
a change gap stream of its own, in a store marked schema 6. The record is detected at the
change's `detectBy`, carries no severity, and gets PAIN, reachability, and exploitability only
from an operator evaluation matched on its source type, record id, and context key, so its
evaluation clock (`VER-TFR-EVU`) runs from the close. A case is one change and lists every
resource whose window closed, so the case is the scoped detection request as a reviewable object.
It closes only by a disposition: a later verification marks the row late and never erases the
gap. The run exits 3, as a recorded failure does. A gap records that ComplyRoll found no
verification between the change and the window close, not that the resource has a vulnerability,
and a closed SHOULD window is not a MUST violation. Without the flag or the command the block only
lists the row.

</details>

## SBOM evidence

A CycloneDX document is read by what it shows (ADR 0016). An SBOM that lists components and carries
no `vulnerabilities` member is an inventory, not a detection: its one observation of the subject is
NOT_REVIEWED and examines the image without verifying it. An empty `vulnerabilities` list is read
the same way whatever tool is named, because Trivy writes it with vulnerability scanning turned off,
so an image whose only evidence is a clean Grype or Trivy run reads `undetermined`, never `current`.
A document with at least one vulnerability record that resolves to a component it lists other than
the subject, that carries no supplier judgment, and whose `affects` entry does not mark the
installed version `unaffected`, verifies the image's `VDR-TFR-MVX` and drift clocks at its
`metadata.timestamp`. Its findings are OPEN observations on `package` resources, never
on the image, and never verify a clock themselves.

Ingest one export format per tool per target. A case is one CVE from one tool, so a Grype SARIF
log and a Grype CycloneDX document of one image are two source types and every CVE in them counts
twice. Two different tools reporting one CVE are two cases too, until cross-source correlation
exists. One case spans every image the CVE was found in, so its IRV, LEV, and PAIN cannot differ
per image; an evaluator who finds the CVE false positive in one product and real in another must
not mark the whole case false positive.

<details>
<summary>Detection time, embedded VEX handling and the evaluator guidance table</summary>

The detection time is the document's `metadata.timestamp`. Grype and Trivy write the time the
match finished, so a re-match of an old SBOM carries the re-match time and starts the clocks then,
not at the old SBOM's creation. A supplier document that was created before it was matched starts
the clocks earlier than the match, which is early, never late.

An embedded VEX analysis never sets a disposition, and a standalone VEX document is refused. A
judged statement never verifies coverage either: a record whose `analysis.state` is `not_affected`,
`false_positive`, `resolved`, or `resolved_with_pedigree`, or a state outside that enum, does not
count toward the PASS of the observation of the subject, while `exploitable`, `in_triage`, and no
state do. A `justification` or a `detail` with no state is a judgment too, while a `response` alone
is not, and an `affects` entry that marks the installed version `unaffected` never counts. The table
below is guidance for the evaluator who records the outcome with `--evaluations` or `cases
evaluate`; none of it is stated by the dataset, and ComplyRoll applies none of it.

| Supplier statement | What an evaluator might record | Condition |
|---|---|---|
| `not_affected` with `code_not_present` | `finalDisposition` False Positive (`VER-EVA-EFP`) | the vulnerability was never present in the deployment |
| `not_affected` with `code_not_reachable` | False Positive, the nearest fit in `FRD-FPV`'s note on code not loaded or running | the provider confirms it for its own deployment |
| `requires_configuration`, `requires_dependency`, `requires_environment` | not False Positive; input to `isLikelyExploitable` (`VER-EVA-ELX`) | the provider confirms the condition holds in its deployment |
| `protected_by_compiler`, `protected_at_runtime`, `protected_by_mitigating_control` | Fully or Partially Mitigated, shown through `painReductionEvents` | evidence the control holds; still detected, so the clocks keep running |
| `protected_at_perimeter` | may change `isInternetReachable` (`VER-EVA-EIR`) | the filter stops the triggering payload before the vulnerable resource |
| `false_positive` | False Positive | a provider evaluation |
| `resolved`, `resolved_with_pedigree` | Remediated, only once no longer detected | a rescan of the deployed resource |
| `exploitable` | no disposition | sets no LEV, IRV, or PAIN |
| `in_triage` | no disposition | the `VER-TFR-EVU` clock keeps running from detection |
| `response` `will_not_fix` or `can_not_fix` | none | acceptance is the provider's decision with a rationale, never automatic |

</details>

## Cloud posture evidence

A Prowler OCSF findings file is read as cloud posture evidence (ADR 0021). The dataset's
definition of a vulnerability (`FRD-VUL`) "includes gaps in Rev5 Controls and 20x Key Security
Indicators, software vulnerabilities, misconfigurations, exposures, weak credentials, insecure
services", and `VDR-CSO-DET` names "automated control testing" among the detection techniques
and warns that detection "is NOT limited to traditional vulnerability scanning or testing". So a
Prowler FAIL is an OPEN observation of a weakness on one `cloud` resource, and its case runs the
same evaluation and response clocks from the run's `time` as any other. A muted FAIL stays OPEN:
a mute set in Prowler is the tool's state, and acceptance is the provider's evaluation. Prowler's
`severity_id` is evidence and never sets PAIN.

A PASS says one check found one resource in the state that check looks for, at the run's start.
It is not proof of a KSI, not proof of a Rev5 control, and not proof that the resource is free of
weaknesses, and Prowler's own control mappings are not read. A MANUAL result is NOT_REVIEWED.
Coverage reads a FAIL or a PASS with a usable time by the cutoff as verifying the clocks of a
machine-based entry, and a MANUAL or UNKNOWN one with such a time as examining the resource
without verifying it, under the same rule as SARIF and HDF evidence. Untimed evidence, whatever
its result, neither verifies nor examines and is listed separately. Two exceptions hold: evidence
dated after a resource's decommissioning is listed separately and sets no clock, and evidence for
a resource with no inventory entry, dated by the cutoff or untimed, is only counted in the
unregistered list. The absence of a record proves nothing: a Prowler file is a lower bound on what
ran, and a resource it does not name was not shown to be clean.

A case is one check on one provider across every account, so its evaluation cannot differ per
account or per resource, and a FAIL after a recorded remediation reads as a recurrence. Prowler
reports a service that is not set up on an id it composes, so the FAIL and the PASS after the
service is enabled can sit on different resources. Only AWS, Azure, and GCP runs are read;
Kubernetes, IaC, container image, and other providers are refused.

## Class C operational mapping

These values describe the current rules for planning and tests. Application code must select them
from the pinned canonical dataset.

| Rule concept | Current Class C expectation | ComplyRoll behavior |
|---|---:|---|
| Machine verification/validation | 3 days, MUST | `VDR-TFR-MVX` clock per machine entry |
| Representative machine detection | 3 days, SHOULD | `VDR-TFR-PSD` clock per sample group |
| Drift-prone resource detection | 14 days, SHOULD | `VDR-TFR-PDD` clock per inventory entry |
| Non-drift-prone resource detection | 1 month, SHOULD | `VDR-TFR-PCD` clock per inventory entry |
| Non-machine verification/validation | 3 months, MUST | `VDR-TFR-NMV` clock on attestations |
| Complete evaluation | 5 days from detection, SHOULD | Evaluation due date |
| Human-readable activity report | Monthly, MUST | `VER-TFR-MHR` clock from the declared reporting log (ADR 0020); the report itself is not mapped, and the Markdown twins are renderings of the JSON reports, not this report (ADR 0010) |
| Historical JSON activity | Every 14 days, SHOULD | `VER-TFR-MRH` clock from the declared reporting log (ADR 0020); `report historical` compiles the whole-population snapshot as of a given instant, and the cadence is the operator's to keep |
| Accepted-vulnerability categorization | 192 days from evaluation, MUST | Escalation; never automatic acceptance |

### Current Class C PAIN response targets

The clock begins from completed evaluation and targets a reduction in PAIN through partial
mitigation, full mitigation, or remediation.

| PAIN | LEV + IRV | LEV + not IRV | Not LEV |
|---|---:|---:|---:|
| N5 | 2 days | 4 days | 16 days |
| N4 | 4 days | 8 days | 64 days |
| N3 | 16 days | 32 days | 128 days |
| N2 | 48 days | 128 days | 192 days |

**PAIN N0 is not accepted yet.** Since rules `2026.10.05.01` `VER-EVA-EPA` lists a sixth
rating, N0: "Exploitation is extremely unlikely to have any adverse effects on agencies that use
the cloud service offering." Common Definitions `0.4.1` added `0` to the rating enumeration to
match. The response table above runs from N2 to N5, and every `pain_timeframes` matrix in the
pinned dataset carries the keys `1` to `5` only: in `VDR-TFR-PVR` the key `1` is present with
no target, and no matrix has a key `0`. ComplyRoll refuses a rating of 0 in an evaluation, a
completed reduction, and a planned target, as it did before the rating existed, and never writes
one; `complyroll validate` accepts a document that carries one, because the official schema now
does. What a zero rating does to an open response clock, to a reduction event, and to acceptance
is undecided, so accepting N0 is a decision of its own (ADR 0005 and ADR 0006, amendments of
2026-11-29).

N1 has no row in the table either. `VDR-TFR-RMN` is the rule that reaches a vulnerability
without one: "Providers SHOULD mitigate or remediate remaining vulnerabilities during routine
operations as determined necessary by the provider." KEVs also follow the due dates in the CISA
catalog the operator supplies, which are used literally and are never recomputed from BOD 26-04
Table 1: ComplyRoll holds none of that table's per-asset inputs, and `VDR-TFR-KEV` names the
catalog's dates.

## Required evaluation information

ComplyRoll must support:

- Provider tracking identifier
- Detection time and source
- Evaluation completion time
- Internet-reachable classification
- Likely-exploitable classification
- Current and historical PAIN
- Each completed PAIN reduction
- Planned next reduction and target PAIN
- Overdue status and explanation
- Supplementary risk information
- Final disposition
- Separate accepted-vulnerability rationale

## Official-format JSON projections

ComplyRoll output validated against these schemas is "official-format" or "schema-valid". It is
not an official FedRAMP document and schema validity is not a compliance determination.

Initial output targets:

- [Vulnerability Detail Report](https://fedramp.gov/schemas/fedramp-vulnerability-detail-report-schema-2026-06-24.json)
- [Accepted Vulnerability Information](https://fedramp.gov/schemas/fedramp-accepted-vulnerability-info-schema-2026-06-24.json)
- [Historical VER Activity](https://fedramp.gov/schemas/fedramp-historical-ver-activity-schema-2026-06-24.json)
- [Common schema definitions](https://fedramp.gov/schemas/fedramp-common-definitions-schema-2026-06-24.json)

Later output targets:

- [Security Decision Record](https://fedramp.gov/schemas/fedramp-security-decision-record-schema-2026-06-24.json)
- [Ongoing Certification Report](https://fedramp.gov/schemas/fedramp-ongoing-certification-report-schema-2026-06-24.json)

FedRAMP schemas are minimum structures. ComplyRoll should preserve provider extensions while
validating the required official structure and preventing key collisions.

## KSI implications

The current dataset contains 46 KSIs across 10 themes. `FRC-CSX-VVK` requires at least two
automated verification/validation methods per KSI for Class C (MUST), one for Class B (SHOULD),
and four for Class D (MUST); since `CR26.v33` it is marked not applicable to Class A.
`SDR-CSX-KMT` covers historical metrics: Class C providers MUST supply, per KSI, a 30-day
summary, an up-to-one-year summary, and all daily metric data, including the status of persistent
validation, up to the past year where available; Class B providers SHOULD supply the two
summaries; Class A MAY include historical metrics; and Class D "MUST significantly supersede the
minimum requirements for lower Classes". `FRC-CSX-MOT`, which set six and eighteen months of
history, was removed in `2026.10.08.01` as duplicative of this rule. Six KSIs (`KSI-CNA-EIS`,
`KSI-MLA-ALA`, `KSI-MLA-EVC`, `KSI-SVC-PRR`, `KSI-SVC-RUD`, `KSI-SVC-VCM`) are MAY for Class
A and Class B and MUST for Class C and Class D through `varies_by_class`; `KSI-MLA-EVC` joined
them in `CR26.v33`, which states the difference as a force where earlier datasets marked the
Class B statement "Optional".

ComplyRoll must record validation definitions and runs, not merely upload evidence files. A useful
record includes objective, scope, code version, cycle, criteria, result, coverage, evidence,
provider response, and independent assessor response.

## Certification data sharing implications

Trust centers that satisfy the CDS ruleset require documented programmatic access
(`CDS-TRC-PAC`), uninterrupted authorized access (`CDS-TRC-USH`), an agency access inventory and
history (`CDS-TRC-AAI`), and access logs with summaries retained at least six months
(`CDS-TRC-ACL`). Human-readable and machine-readable formats must remain consistent through
automation (`CDS-CSO-CBF`), and every report carries the FedRAMP identifier (`CDS-CSO-FID`).
Certification-data snapshots align to each Ongoing Certification Report period (`CDS-CSO-HAD`);
the report itself is due every three months (`CCM-OCR-AVL`).

ComplyRoll's local core should generate the normalized projections; a later trust-center adapter
can publish them with authorization, logging, redaction, and availability controls.

## Nuances to preserve

- Do not say PAIN is a replacement name for CVSS.
- Do not say a STIG result proves a KSI.
- Do not say POA&Ms universally disappeared; agencies may use provider vulnerability information
  in their own POA&M processes.
- Do not use "internet accessible" as a substitute for "internet reachable."
- Do not use mitigation and remediation interchangeably. Since version `0.3.0`, Common
  Definitions gives remediation its own `finalDisposition` value, `Remediated`, distinct from
  `Fully Mitigated`.
- Do not embed superseded pilot drafts when stable 2026 rules exist.
- Do not treat the acceptance instant as anything but the evaluation's `completedAt`. The
  accepted-vulnerability report selects by activity instants, so an acceptance recorded in a
  later period than the one its evaluation completed in, with no other activity since, is not
  placed in the later period's report (ADR 0010).
- Do not read the historical report as a window. `report historical` is a snapshot of the whole
  known population as of one instant, with `finalDisposition` distinguishing disposed records
  from open ones, and the retrieval cadence of `VER-TFR-MRH` (once a month for Class B, every
  14 days for Class C, both SHOULD) is the operator's to schedule. ComplyRoll measures the cadence
  from the declared reporting log (ADR 0020), and a compile of `report historical` is not a
  delivery.
- Do not call a Markdown twin the monthly human-readable report. The twins are renderings of the
  JSON reports under `CDS-CSO-CBF`; the content of the `VER-TFR-MHR` report is not mapped. Its
  clock measures the provider's declared delivery of whatever its monthly report is.
- Do not read a `current` reporting clock as proof a report was delivered, complete or received.
  The reporting log is the operator's statement, and a provider that declares no log is not
  measured at all.
- Do not read a `current` coverage status as compliance with a detection rule, a clean run as a
  clean scope, or an examined resource as a verified one. Coverage is only as complete as the
  inventory the provider supplied.
- Do not read a coverage gap case as a weakness found on the resource. It records that no
  verification reached the resource inside a window, and a lapsed SHOULD window is not a MUST
  violation. The same holds for a change detection gap case, whose window the provider stated.
- Do not read an SBOM as a detection, an empty vulnerability list as a clean scan, or a
  supplier's VEX statement as the provider's disposition.
- Do not read a Prowler PASS as proof of a KSI or as proof a resource is free of weaknesses, a
  Prowler mute as an accepted risk, or a resource missing from a Prowler file as a clean one.
- Do not read a remediation recurrence as ComplyRoll reopening the case, or a lapsed attestation
  as a weakness. The first records that a remediation the operator recorded did not hold, and the
  case keeps its disposition until the operator re-evaluates it; the second records that a case
  had no detection time when its evaluation window closed, measured from when ComplyRoll first
  recorded its evidence, not from when the weakness was found.
- Do not read a lapsed planned response or a lapsed reporting cycle as a weakness either. The
  first records that a reduction the operator's own evaluation planned was not recorded by its
  planned time; the second that the reporting log declares no delivery by the cycle's due
  instant, which measures the log and not the report's content or who received it.

## Sources

Authoritative sources ComplyRoll consumes and pins rather than copies into constants, beside the
`FedRAMP/rules` dataset linked at the top of this document:

- [FedRAMP Consolidated Rules for 2026](https://www.fedramp.gov/2026/)
- [FedRAMP JSON schemas](https://github.com/FedRAMP/schemas)
- [Vulnerability Detection and Response](https://www.fedramp.gov/2026/reference/vulnerability-detection-and-response/)
- [Vulnerability Evaluation and Reporting](https://www.fedramp.gov/2026/reference/vulnerability-evaluation-and-reporting/)
- [Key Security Indicators](https://www.fedramp.gov/2026/reference/key-security-indicators/)
