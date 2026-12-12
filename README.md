![ComplyRoll: FedRAMP 20x VDR evidence compiler](https://raw.githubusercontent.com/ComplyRoll/ComplyRoll/main/assets/complyroll-banner.png)

[![PyPI][pypi-badge]][pypi]
[![Python][python-badge]][pypi]
[![License][license-badge]][license]
[![CI][ci-badge]][ci]
[![Report a vulnerability][report-badge]][report]

**A local-first evidence compiler for FedRAMP® 20x Vulnerability Detection and Response (VDR).**

ComplyRoll turns scanner observations and the operational evidence a provider declares into
traceable vulnerability cases, class-aware response clocks, and official-format FedRAMP reports
that a provider can publish and an independent assessor can recompute.

ComplyRoll is pre-alpha. It does not produce a FedRAMP submission package and must not be
represented as FedRAMP approved.

## Quick start

ComplyRoll needs Python 3.11 or newer. Install the latest pre-release:

```bash
pip install --pre complyroll
```

The walkthrough below uses the synthetic sample files in this repository, so run it from a source
checkout:

```bash
git clone https://github.com/ComplyRoll/ComplyRoll.git && cd ComplyRoll
python3 -m venv .venv && . .venv/bin/activate
python3 -m pip install -e .
```

Compile a Vulnerability Detail report from three scanner exports, then validate it offline against
the pinned official schema:

```bash
complyroll report vdt \
  tests/fixtures/ubuntu-host.cklb tests/fixtures/windows-host.ckl \
  tests/fixtures/openscap-results.xml \
  --class C --package-uri https://example.test/cpo \
  --from 2026-08-01T00:00:00Z --to 2026-08-31T23:59:59Z \
  --as-of 2026-08-21T12:00:00Z --detected-at 2026-08-01T00:00:00Z \
  --evaluations examples/evaluations.json \
  -o report.json --markdown report.md

complyroll validate report.json --schema vulnerability-detail
```

The run writes `report.json` and its Markdown twin, `report.md`. The report includes internal
resource identifiers and provider rationale, so redact it before sharing with an agency.

<details>
<summary>Why the run prints three warnings</summary>

The fixtures declare no scan time, so `report vdt` warns `source_timestamp_missing` three times
and `--detected-at` attests one.

</details>

<details>
<summary>Record the same work as history and rebuild the report from it</summary>

Record the same work as append-only history and rebuild the report from it
([ADR 0008][adr-0008]). The two reports are byte-identical, so `cmp` prints nothing:

```bash
complyroll ingest \
  tests/fixtures/ubuntu-host.cklb tests/fixtures/windows-host.ckl \
  tests/fixtures/openscap-results.xml \
  --db complyroll.db --as-of 2026-08-21T12:00:00Z

complyroll cases correlate --db complyroll.db
complyroll cases attest-detection --db complyroll.db --all-missing \
  --detected-at 2026-08-01T00:00:00Z \
  --rationale "The fixtures declare no assessment timestamp."
complyroll cases evaluate --db complyroll.db --evaluations examples/evaluations.json

complyroll report vdt --db complyroll.db \
  --class C --package-uri https://example.test/cpo \
  --from 2026-08-01T00:00:00Z --to 2026-08-31T23:59:59Z \
  --as-of 2026-08-21T12:00:00Z \
  -o report-from-history.json --markdown report-from-history.md

cmp report.json report-from-history.json && cmp report.md report-from-history.md
```

</details>

[`examples/README.md`][examples] continues from here with the other two reports, SARIF, KEV,
coverage and coverage gaps, HDF, failed imports, remediations that did not hold, planned
reductions that passed, the reporting clocks, and the Python API.

## What it does

- Ingests CKLB, CKL, XCCDF, ARF, SARIF, HDF, CycloneDX, and Prowler OCSF files as immutable
  observations that keep the artifact digest, parser identity, and timestamps.
- Compiles the Vulnerability Detail, Accepted Vulnerability Information, and Historical VER
  Activity reports, each with a Markdown twin from the same records, and validates a report
  offline against the pinned official schema.
- Reads every clock from a source it names: response deadlines from the pinned FedRAMP rules
  dataset and the KEV due date from a CISA catalog the operator supplies. It measures the two
  reporting cadences against the deliveries the operator declares.
- Shows when detection last reached each resource the operator declares, and whether it reached
  each resource a declared change touched.
- Records a gap in detection or response as a case of its own when asked, such as a failed
  import, a coverage or change window that closed with no verification, a remediation a later
  scan contradicts, or a planned reduction or reporting cycle that passed unrecorded.
- Keeps the same work as append-only history, rebuilds each report from it byte-identical to the
  stateless one, and audits the store with `store verify`.

[`docs/CLI.md`][cli] has every surface in one table, what a result does not mean, and every
command, flag, and exit status.

## Status

| Phase | Scope | State |
|---|---|---|
| 0 | Harden stigroll ingestion and provenance | Complete |
| 1 | Build VDR cases, policy clocks, and VER exports | Complete |
| 2 | Add automation, coverage, and change integration | Complete |
| 3 | Add response-process cases, KSI validation, and SDR evidence | In progress |
| 4 | Integrate trust-center and ongoing certification workflows | Not started |

`main` can be ahead of the PyPI pre-release, and [`CHANGELOG.md`][changelog] says what is
unreleased.

<details>
<summary>What Phase 3 has so far, and what is not built yet</summary>

Phase 2 closed on its exit criteria, with three deliverables moved on as a recorded scope change.
Phase 3 has its first slice: failures in the response process recorded as cases
([ADR 0019][adr-0019]) and the two reporting clocks ([ADR 0020][adr-0020]). It also has a first
cloud posture reader, for Prowler's OCSF findings file from an AWS, Azure, or GCP run
([ADR 0021][adr-0021]); other producers, Kubernetes, and files past the ingest limits are not read.
Not yet built in it, among others: validation definitions and runs, and KSI and SDR evidence.
HTML report output and SPDX input are not built either.
[`docs/BUILD_PLAN.md`][build-plan] has the full list.

</details>

## Design rules

FedRAMP 20x is based on measured outcomes and persistent validation. A failed STIG rule or CVE is
only a source observation.

<details>
<summary>The six rules that follow from that</summary>

VDR also covers drift, failed validation pipelines, stale security decisions, supply-chain
exposures, and failures in the detection and response process itself. So:

- Observations are immutable source facts, kept apart from stateful vulnerability cases.
- A case's Potential Agency Impact (PAIN) rating comes from the operator's evaluation. It is never
  derived from scanner severity, DISA CAT, or CVSS.
- Every deadline names its rule in the official FedRAMP rules dataset, pinned to one commit, and
  takes its timeframe from that rule. The KEV clock is the one exception: its rule comes from the
  dataset, but its due date comes from the CISA catalog the operator supplies.
- Grouping observations must not destroy affected-resource or source-level details.
- Human-readable and machine-readable reports must come from the same normalized records.
- Historical evaluations and evidence must remain reproducible.

</details>

## For independent assessors

ComplyRoll is meant to be run cold on provider-supplied artifacts: ingest the raw scanner exports,
recompute the clocks and the report, and compare against what the provider published.

<details>
<summary>What makes a run recomputable, and the limit on advisory work</summary>

Every deadline names its rule identifier, force (MUST or SHOULD), certification class, dataset
commit, and digest. The same artifacts, evaluations, options, and `--as-of` instant produce the
same bytes in any argument order ([`docs/ARCHITECTURE.md`][architecture] has the details).
Assessors do not configure or operate ComplyRoll on a provider's behalf; under the 2026
recognition rules, advisory work on an offering bars assessing that offering for two years.

</details>

## Documentation

- [`examples/README.md`][examples]: worked runs on the synthetic fixtures, Python API included
- [`docs/CLI.md`][cli]: every surface at a glance, what a result does not mean, every command and
  flag, the exit status of each, and a worked example that writes a change file from `git log`
- [`examples/ci/`][examples-ci]: a reference GitHub Actions workflow and gate
- [`docs/README.md`][docs-index]: every page in the repository, in one index

<details>
<summary>Design, reference, and project records</summary>

- [`docs/BUILD_PLAN.md`][build-plan]: phased implementation plan and exit criteria
- [`docs/ARCHITECTURE.md`][architecture]: system boundaries and component design
- [`docs/DATA_MODEL.md`][data-model]: observation, case, evaluation, and evidence model
- [`docs/FEDRAMP_2026_MAPPING.md`][mapping]: current rule and schema mapping, and the FedRAMP
  sources ComplyRoll pins
- [`docs/SECURITY.md`][security-design]: threat model and evidence-handling requirements
- [`docs/decisions/README.md`][decisions]: index of the architecture decision records
- [`CHANGELOG.md`][changelog]: notable changes by release
- [`AGENTS.md`][agents]: repository rules and development commands

</details>

## Dependencies and data

<details>
<summary>One runtime dependency, and FedRAMP data pinned by commit and digest</summary>

ComplyRoll uses the Python standard library plus one declared runtime dependency, the
major-version-bounded `jsonschema` package with its non-GPL format extra, because the standard
library does not implement JSON Schema Draft 2020-12 (ADR 0006). The official FedRAMP rules
dataset and VER schemas are bundled unmodified and pinned to immutable upstream commits with
SHA-256 digests; see [`NOTICE`][notice] and [`src/complyroll/data/README.md`][data-readme] for
provenance and license.

</details>

## Contributing and security

[`CONTRIBUTING.md`][contributing] covers the development setup and the Developer Certificate of
Origin sign-off every commit carries. Report a vulnerability privately through the
[advisory form][report], as [`SECURITY.md`][security-policy] describes, rather than in a public
issue.

## Follow along

<img src="https://raw.githubusercontent.com/ComplyRoll/ComplyRoll/main/assets/complyroll-mark-64.png" width="20" align="top" alt=""> Project page: <https://ktalons.github.io/projects/complyroll/><br>
<img src="https://raw.githubusercontent.com/ComplyRoll/ComplyRoll/main/assets/complyroll-mark-64.png" width="20" align="top" alt=""> Blog posts as each phase ships: <https://ktalons.github.io/blog/><br>
<img src="https://raw.githubusercontent.com/ComplyRoll/ComplyRoll/main/assets/complyroll-mark-64.png" width="20" align="top" alt=""> Main site: <https://ktalons.github.io/><br>
<img src="https://raw.githubusercontent.com/ComplyRoll/ComplyRoll/main/assets/complyroll-mark-64.png" width="20" align="top" alt=""> LinkedIn: <https://www.linkedin.com/in/ta1ons/>

## License and disclaimer

ComplyRoll's code is licensed under the Apache License, Version 2.0 (see [`LICENSE`][license]
and [`NOTICE`][notice]). The bundled FedRAMP data files are works of the U.S. Government and are
not covered by that license. The ComplyRoll name is not licensed (Apache License, Section 6).

ComplyRoll is informational tooling, not legal or compliance advice. A report that validates
against an official schema satisfies that schema's minimum structure; it is not a FedRAMP
determination, and the provider remains responsible for meeting the Consolidated Rules. Verify
every clock against <https://www.fedramp.gov/2026/> before relying on it.

FedRAMP® is a registered trademark of the U.S. General Services Administration. ComplyRoll is an
independent project and is not affiliated with, endorsed by, or approved by GSA or the FedRAMP
Program Management Office.

[pypi-badge]: https://img.shields.io/pypi/v/complyroll?include_prereleases&label=pypi
[python-badge]: https://img.shields.io/pypi/pyversions/complyroll
[license-badge]: https://img.shields.io/badge/license-Apache--2.0-blue.svg
[ci-badge]: https://github.com/ComplyRoll/ComplyRoll/actions/workflows/ci.yml/badge.svg
[report-badge]: https://img.shields.io/badge/security-report_a_vulnerability-d73a49?logo=github
[pypi]: https://pypi.org/project/complyroll/
[ci]: https://github.com/ComplyRoll/ComplyRoll/actions/workflows/ci.yml
[adr-0008]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/decisions/0008-persisted-history-and-event-sourced-rebuild.md
[adr-0019]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/decisions/0019-response-process-failures.md
[adr-0020]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/decisions/0020-reporting-recurrence-clocks.md
[adr-0021]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/decisions/0021-prowler-ocsf-adapter.md
[agents]: https://github.com/ComplyRoll/ComplyRoll/blob/main/AGENTS.md
[architecture]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/ARCHITECTURE.md
[build-plan]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/BUILD_PLAN.md
[changelog]: https://github.com/ComplyRoll/ComplyRoll/blob/main/CHANGELOG.md
[cli]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/CLI.md
[contributing]: https://github.com/ComplyRoll/ComplyRoll/blob/main/CONTRIBUTING.md
[data-model]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/DATA_MODEL.md
[data-readme]: https://github.com/ComplyRoll/ComplyRoll/blob/main/src/complyroll/data/README.md
[decisions]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/decisions/README.md
[docs-index]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/README.md
[examples]: https://github.com/ComplyRoll/ComplyRoll/blob/main/examples/README.md
[examples-ci]: https://github.com/ComplyRoll/ComplyRoll/blob/main/examples/ci/README.md
[license]: https://github.com/ComplyRoll/ComplyRoll/blob/main/LICENSE
[mapping]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/FEDRAMP_2026_MAPPING.md
[notice]: https://github.com/ComplyRoll/ComplyRoll/blob/main/NOTICE
[report]: https://github.com/ComplyRoll/ComplyRoll/security/advisories/new
[security-design]: https://github.com/ComplyRoll/ComplyRoll/blob/main/docs/SECURITY.md
[security-policy]: https://github.com/ComplyRoll/ComplyRoll/blob/main/SECURITY.md
