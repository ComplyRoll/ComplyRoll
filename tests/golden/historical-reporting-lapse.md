# Historical VER Activity Report

- **Certification package:** https://example.test/cpo
- **Certification class:** C
- **Generated at:** 2026-09-15T12:00:00Z
- **Calendar timezone:** UTC

## Provenance

| Source | Reference | Digest |
|---|---|---|
| Rules dataset | https://github.com/FedRAMP/rules at 58487bda77d76d9ce334304ec2e779ece7cc7d54 (version 2026.09.13.02, updated 2026-09-13) | 64915d88e72353c95f321ea4a9014516ac9441972cbd7f3d1abef7d1514c8fc8 |
| Report schema | https://github.com/FedRAMP/schemas at 5156719aa7d0def16cf66f6197db9d6c0024e0e7 (https://fedramp.gov/schemas/fedramp-historical-ver-activity-schema-2026-06-24.json version 0.1.1) | dbbddb51ee25bfe9568c1dcfe1047ea206539dc91dad1fd2658f1a5accf2a6fb |
| Generator | complyroll 0.5.0a0 | n/a |

## Summary

| Measure | Count |
|---|---:|
| Active vulnerabilities | 3 |
| Accepted vulnerabilities | 0 |
| Evaluated | 0 |
| Not yet evaluated | 3 |
| Overdue | 3 |
| Current PAIN N1 | 0 |
| Current PAIN N2 | 0 |
| Current PAIN N3 | 0 |
| Current PAIN N4 | 0 |
| Current PAIN N5 | 0 |

## Active vulnerabilities

| Tracking ID | Source record | Resources | Detected | Evaluation completed | IRV | LEV | PAIN | Next due | Overdue | Disposition |
|---|---|---:|---|---|---|---|---|---|---|---|
| case-4b763048451b645c | reporting-lapse | 1 | 2026-09-01T00:00:00Z | n/a | n/a | n/a | n/a | 2026-09-06T00:00:00Z (VER-TFR-EVU) | yes | active |
| case-b3626b970bc997b0 | reporting-lapse | 1 | 2026-08-24T00:00:00Z | n/a | n/a | n/a | n/a | 2026-08-29T00:00:00Z (VER-TFR-EVU) | yes | active |
| case-748ec5056f5557ed | CVE-2099-0101 | 1 | 2026-09-02T10:15:00Z | n/a | n/a | n/a | n/a | 2026-09-07T10:15:00Z (VER-TFR-EVU) | yes | active |

## Active vulnerability details

### case-4b763048451b645c: reporting-lapse

- **Description:** reporting-lapse: VER-TFR-MHR reporting cycle from 2026-08-01T00:00:00Z fell due 2026-09-01T00:00:00Z with no delivery declared by then (VDR-CSO-FAV)
- **Detection source:** complyroll
- **Detected at:** 2026-09-01T00:00:00Z (source: system)
- **Observations:** obs-adbc8c60f6778d503baa4c926f1ded0482ba253563a9f7b62c7ef2bcfbbacdf0
- **Affected resources:** logical reporting/VER-TFR-MHR
- **Source identifiers:** n/a
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** VER-TFR-EVU (SHOULD, Class C): the evaluation window opened at detection 2026-09-01T00:00:00Z and closed 2026-09-06T00:00:00Z with no evaluation recorded. Rules dataset commit 58487bda77d76d9ce334304ec2e779ece7cc7d54. The VDR and VER rulesets are in their optional-adoption period until 2026-12-07.

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2026-09-01T00:00:00Z | 2026-09-06T00:00:00Z | no |

### case-b3626b970bc997b0: reporting-lapse

- **Description:** reporting-lapse: VER-TFR-MRH reporting cycle from 2026-08-10T00:00:00Z fell due 2026-08-24T00:00:00Z with no delivery declared by then (VDR-CSO-FAV)
- **Detection source:** complyroll
- **Detected at:** 2026-08-24T00:00:00Z (source: system)
- **Observations:** obs-c1e2ed57b0ce65013676d0bc99d2767444281e612cecff791d2ad00165d735f0
- **Affected resources:** logical reporting/VER-TFR-MRH
- **Source identifiers:** n/a
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** VER-TFR-EVU (SHOULD, Class C): the evaluation window opened at detection 2026-08-24T00:00:00Z and closed 2026-08-29T00:00:00Z with no evaluation recorded. Rules dataset commit 58487bda77d76d9ce334304ec2e779ece7cc7d54. The VDR and VER rulesets are in their optional-adoption period until 2026-12-07.

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2026-08-24T00:00:00Z | 2026-08-29T00:00:00Z | no |

### case-748ec5056f5557ed: CVE-2099-0101

- **Description:** CVE-2099-0101: example-json: synthetic flaw for recurrence tests
- **Detection source:** Trivy
- **Detected at:** 2026-09-02T10:15:00Z (source: artifact)
- **Observations:** obs-5d3d36f638f2f652f25ede282b6db91fa395458f6d5619a69a678387da78d28c
- **Affected resources:** image registry.example.test/recurrence/api:1.4.0/usr/lib/libexample-json.so.2
- **Source identifiers:** CVE-2099-0101
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** VER-TFR-EVU (SHOULD, Class C): the evaluation window opened at detection 2026-09-02T10:15:00Z and closed 2026-09-07T10:15:00Z with no evaluation recorded. Rules dataset commit 58487bda77d76d9ce334304ec2e779ece7cc7d54. The VDR and VER rulesets are in their optional-adoption period until 2026-12-07.

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2026-09-02T10:15:00Z | 2026-09-07T10:15:00Z | no |

## Accepted vulnerabilities

No accepted vulnerabilities are recorded.

## Detection time attestation

Every reported vulnerability carried a detection time from its source artifact or, for a lapsed reporting cycle, from the instant its cycle fell due. No attestation was needed.

## Inputs

| Artifact | SHA-256 | Parser | Observations |
|---|---|---|---:|
| recurrence-api-before.sarif | 064a704afcef | complyroll.sarif 2 | 1 |

## Reporting

Reporting clocks of the log recorded-reporting-log (397 bytes, SHA-256 7074d83bd0916b4e060c51ffbda80f077ef5cee35474bbe146a81e5270cfa776) as of 2026-09-15T12:00:00Z, with clocks from rules dataset commit 58487bda77d76d9ce334304ec2e779ece7cc7d54.

### Reporting clocks

| Rule | Force | Since | Status | Anchor | Anchored at | Due at | Reference |
|---|---|---|---|---|---|---|---|
| VER-TFR-MHR | MUST | 2026-08-01T00:00:00Z | lapsed | declared | 2026-08-01T00:00:00Z | 2026-09-01T00:00:00Z | n/a |
| VER-TFR-MRH | SHOULD | 2026-08-01T00:00:00Z | lapsed | delivery | 2026-08-10T00:00:00Z | 2026-08-24T00:00:00Z | SYNTHETIC feed update 1 |

### Lapsed reporting cycles

A recorded cycle is a VDR-CSO-FAV system record of this run and names its tracking ID here even when this report does not select the record, such as one detected after the report period.

| Rule | Anchor | Anchored at | Due at | Resumed at | Reference | Recorded | Tracking ID |
|---|---|---|---|---|---|---|---|
| VER-TFR-MHR | declared | 2026-08-01T00:00:00Z | 2026-09-01T00:00:00Z | n/a | n/a | yes | case-4b763048451b645c |
| VER-TFR-MRH | delivery | 2026-08-10T00:00:00Z | 2026-08-24T00:00:00Z | n/a | SYNTHETIC feed update 1 | yes | case-b3626b970bc997b0 |

### Deliveries after as-of

No delivery is stated after as-of.

## Diagnostics

- **warning** reporting_cycle_lapsed: the first MUST VER-TFR-MHR reporting cycle, which runs from the obligation's declared start at 2026-08-01T00:00:00Z, fell due at 2026-09-01T00:00:00Z, and the log states no delivery of it by the run's as-of 2026-09-15T12:00:00Z [recorded-reporting-log VER-TFR-MHR]
- **warning** reporting_cycle_lapsed: the SHOULD VER-TFR-MRH reporting cycle that runs from the delivery at 2026-08-10T00:00:00Z fell due at 2026-08-24T00:00:00Z, and the log states no delivery of it by the run's as-of 2026-09-15T12:00:00Z [recorded-reporting-log VER-TFR-MRH]

---

Generated by ComplyRoll; informational; not a FedRAMP® determination; the provider remains responsible for compliance with the FedRAMP Consolidated Rules for 2026.
