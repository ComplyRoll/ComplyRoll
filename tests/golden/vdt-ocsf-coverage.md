# Vulnerability Detail Report

- **Certification package:** https://example.test/cpo
- **Report period:** 2025-12-01T00:00:00Z to 2025-12-31T23:59:59Z
- **Certification class:** C
- **Generated at:** 2025-12-11T12:00:00Z
- **Calendar timezone:** UTC

## Provenance

| Source | Reference | Digest |
|---|---|---|
| Rules dataset | https://github.com/FedRAMP/rules at 43e916b3ad2c2a82b1bc682df894ec10de25f195 (release CR26.v33, updated 2026-12-03) | f3f4efc9a25ce2610e6a5469c43b7ee77afb8029601272f01a688b89f83e8de4 |
| Report schema | https://github.com/FedRAMP/schemas at 8fe79fa5bb1b3ac6d5d5f636f4032cc5c56ea59c (https://fedramp.gov/schemas/fedramp-vulnerability-detail-report-schema-2026-06-24.json version 0.1.1) | 5e9499e8cb9d0367c888ce41040175270fc9f007ae4f61d0ced34cca81cfe497 |
| Generator | complyroll 0.6.0a0 | n/a |

## Summary

| Measure | Count |
|---|---:|
| Vulnerabilities reported | 7 |
| Evaluated | 0 |
| Not yet evaluated | 7 |
| Overdue | 0 |
| Accepted, reported under VER-RPT-AVI | 0 |
| Excluded by report period | 0 |
| Current PAIN N1 | 0 |
| Current PAIN N2 | 0 |
| Current PAIN N3 | 0 |
| Current PAIN N4 | 0 |
| Current PAIN N5 | 0 |

## Vulnerabilities

| Tracking ID | Source record | Resources | Detected | Evaluation completed | IRV | LEV | PAIN | Next due | Overdue | Disposition |
|---|---|---:|---|---|---|---|---|---|---|---|
| case-46b483e05129dc6a | appinsights_ensure_is_configured | 2 | 2025-12-09T08:41:05Z | n/a | n/a | n/a | n/a | 2025-12-14T08:41:05Z (VER-TFR-EVU) | no | active |
| case-187e25cacdf745e3 | cloudsql_instance_automated_backups | 1 | 2025-12-10T22:03:51Z | n/a | n/a | n/a | n/a | 2025-12-15T22:03:51Z (VER-TFR-EVU) | no | active |
| case-ac415960a00446f7 | cloudwatch_log_group_retention_policy_specific_days_enabled | 1 | 2025-12-08T16:14:27Z | n/a | n/a | n/a | n/a | 2025-12-13T16:14:27Z (VER-TFR-EVU) | no | active |
| case-21aabe05a7abdbd8 | compute_firewall_ssh_access_from_the_internet_allowed | 1 | 2025-12-10T22:03:51Z | n/a | n/a | n/a | n/a | 2025-12-15T22:03:51Z (VER-TFR-EVU) | no | active |
| case-5615f451149786cc | iam_root_mfa_enabled | 1 | 2025-12-08T16:14:27Z | n/a | n/a | n/a | n/a | 2025-12-13T16:14:27Z (VER-TFR-EVU) | no | active |
| case-ef4865e03397606b | s3_bucket_level_public_access_block | 1 | 2025-12-08T16:14:27Z | n/a | n/a | n/a | n/a | 2025-12-13T16:14:27Z (VER-TFR-EVU) | no | active |
| case-9f3d71256d02f625 | storage_ensure_minimum_tls_version_12 | 1 | 2025-12-09T08:41:05Z | n/a | n/a | n/a | n/a | 2025-12-14T08:41:05Z (VER-TFR-EVU) | no | active |

## Vulnerability details

### case-46b483e05129dc6a: appinsights_ensure_is_configured

- **Description:** appinsights_ensure_is_configured: Ensure Application Insights are Configured.
- **Detection source:** prowler
- **Detected at:** 2025-12-09T08:41:05Z (source: artifact)
- **Observations:** obs-4b1fc68950f2e66697b3fee05c46555e5d15399ae5b36cab941cd483388fff20, obs-145ef1247062658938587dc3bfbc4f506f35293aaa0542585a1bedefe3c6f9fc
- **Affected resources:** cloud acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/AppInsights, cloud acct:azure:sandbox%2Fdev%25test/AppInsights
- **Source identifiers:** n/a
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** not overdue

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2025-12-09T08:41:05Z | 2025-12-14T08:41:05Z | no |

### case-187e25cacdf745e3: cloudsql_instance_automated_backups

- **Description:** cloudsql_instance_automated_backups: Ensure That Cloud SQL Database Instances Are Configured With Automated Backups
- **Detection source:** prowler
- **Detected at:** 2025-12-10T22:03:51Z (source: artifact)
- **Observations:** obs-68102d912b53184a4909195564c4f520fa40c768fece8880db3fcdcde7c321a6
- **Affected resources:** cloud acct-name:gcp:example-project-1/us-central1/DatabaseInstance/sql-example-test
- **Source identifiers:** n/a
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** not overdue

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2025-12-10T22:03:51Z | 2025-12-15T22:03:51Z | no |

### case-ac415960a00446f7: cloudwatch_log_group_retention_policy_specific_days_enabled

- **Description:** cloudwatch_log_group_retention_policy_specific_days_enabled: CloudWatch log group retention is set to at least the configured days
- **Detection source:** prowler
- **Detected at:** 2025-12-08T16:14:27Z (source: artifact)
- **Observations:** obs-59c6ab01963b45bb1f9aea3276eb5f916c8ca4456ce867285fa463acb267c576
- **Affected resources:** cloud acct:aws:111122223333/arn:aws:logs:us-east-1:111122223333:log-group:/app/orders.example.test:\*
- **Source identifiers:** n/a
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** not overdue

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2025-12-08T16:14:27Z | 2025-12-13T16:14:27Z | no |

### case-21aabe05a7abdbd8: compute_firewall_ssh_access_from_the_internet_allowed

- **Description:** compute_firewall_ssh_access_from_the_internet_allowed: Ensure That SSH Access Is Restricted From the Internet
- **Detection source:** prowler
- **Detected at:** 2025-12-10T22:03:51Z (source: artifact)
- **Observations:** obs-f22732584ef280ee620f7d323ac21a6351790708b0911598f6ec2b2330209a3e
- **Affected resources:** cloud acct:gcp:example-project-1/4100000000000000001
- **Source identifiers:** n/a
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** not overdue

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2025-12-10T22:03:51Z | 2025-12-15T22:03:51Z | no |

### case-5615f451149786cc: iam_root_mfa_enabled

- **Description:** iam_root_mfa_enabled: Root account has MFA enabled
- **Detection source:** prowler
- **Detected at:** 2025-12-08T16:14:27Z (source: artifact)
- **Observations:** obs-a74ff59faac80476a29e86596d78d6ec414b2f7caab83b91cad3dab5b9350a35
- **Affected resources:** cloud acct:aws:111122223333/arn:aws:iam::111122223333:root
- **Source identifiers:** n/a
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** not overdue

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2025-12-08T16:14:27Z | 2025-12-13T16:14:27Z | no |

### case-ef4865e03397606b: s3_bucket_level_public_access_block

- **Description:** s3_bucket_level_public_access_block: S3 bucket has Block Public Access enabled
- **Detection source:** prowler
- **Detected at:** 2025-12-08T16:14:27Z (source: artifact)
- **Observations:** obs-a59ff6629a22e38d13e2054160ec47ac5a2bbf8fd1054c4d941d45669fdb729e
- **Affected resources:** cloud acct:aws:111122223333/arn:aws:s3:::assets.example.test
- **Source identifiers:** n/a
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** not overdue

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2025-12-08T16:14:27Z | 2025-12-13T16:14:27Z | no |

### case-9f3d71256d02f625: storage_ensure_minimum_tls_version_12

- **Description:** storage_ensure_minimum_tls_version_12: Ensure the Minimum TLS version for storage accounts is set to Version 1.2
- **Detection source:** prowler
- **Detected at:** 2025-12-09T08:41:05Z (source: artifact)
- **Observations:** obs-27113eb9a0967552c8a6014ec919a83cfdd91a0f5385dbdb8ac6d8f7f596b537
- **Affected resources:** cloud acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85//subscriptions/3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/resourceGroups/rg-web-example-test/providers/Microsoft.Storage/storageAccounts/stexampletest01
- **Source identifiers:** n/a
- **Evaluation:** not yet completed
- **Disposition:** active; **remediated:** no
- **Overdue:** not overdue

| Rule | Name | Force | Anchor | Start | Due | Satisfied |
|---|---|---|---|---|---|---|
| VER-TFR-EVU | Evaluate Vulnerabilities Quickly | SHOULD | detection | 2025-12-09T08:41:05Z | 2025-12-14T08:41:05Z | no |

## Detection time attestation

Every reported vulnerability carried a detection time from its source artifact. No attestation was needed.

## Inputs

| Artifact | SHA-256 | Parser | Observations |
|---|---|---|---:|
| prowler-aws.ocsf.json | 53ba65e85f40 | complyroll.ocsf.prowler 1 | 5 |
| prowler-azure.ocsf.json | e2865269f69a | complyroll.ocsf.prowler 1 | 4 |
| prowler-gcp.ocsf.json | 63f36a7dbc7e | complyroll.ocsf.prowler 1 | 3 |

## Coverage

Coverage of the inventory ocsf-boundary (5 entries, 1724 bytes, SHA-256 42da11e70675cbc265c4d62b1fa895046ab6650b5ed71d706b431e46350621db) as of 2025-12-11T12:00:00Z, with clocks from rules dataset commit 43e916b3ad2c2a82b1bc682df894ec10de25f195.

VDR-TFR-MVX is read from detection results until Phase 3 validation runs exist. Coverage is measured against the provider-supplied inventory named by its SHA-256 digest, so an observed resource the inventory omits is listed as unregistered and is never expected. Evidence that determined no status (NOT_REVIEWED, ERROR or UNKNOWN) examines a resource without verifying it, untimed evidence never anchors a clock, and a non-machine resource is verified only by an operator attestation. A current status is not a compliance finding.

### Coverage by rule

| Rule | Force | Expected | Current | Stale | Missing | Unanchored | Undetermined |
|---|---|---:|---:|---:|---:|---:|---:|
| VDR-TFR-MVX | MUST | 5 | 4 | 0 | 1 | 0 | 0 |
| VDR-TFR-NMV | MUST | 0 | 0 | 0 | 0 | 0 | 0 |
| VDR-TFR-PCD | SHOULD | 1 | 1 | 0 | 0 | 0 | 0 |
| VDR-TFR-PDD | SHOULD | 4 | 3 | 0 | 1 | 0 | 0 |
| VDR-TFR-PSD | SHOULD | 0 | 0 | 0 | 0 | 0 | 0 |

### Resources

| Resource | Kind | Aliases | Drift likely | Sample group | Job | Expected since | Decommissioned | Last examined | Last verified | Examined | Untimed | Clocks |
|---|---|---|---|---|---|---|---|---|---|---:|---:|---|
| cloud:acct:aws:111122223333/arn:aws:logs:us-east-1:111122223333:log-group:/app/orders.example.test:\* | machine | n/a | yes | n/a | nightly-prowler-aws | 2025-12-01T00:00:00Z | n/a | 2025-12-08T16:14:27Z | 2025-12-08T16:14:27Z | 1 | 0 | VDR-TFR-MVX MUST current; VDR-TFR-PDD SHOULD current |
| cloud:acct:aws:111122223333/arn:aws:s3:::archive.example.test | machine | n/a | yes | n/a | nightly-prowler-aws | 2025-12-01T00:00:00Z | n/a | n/a | n/a | 0 | 0 | VDR-TFR-MVX MUST missing; VDR-TFR-PDD SHOULD missing |
| cloud:acct:aws:111122223333/arn:aws:s3:::logs.example.test | machine | n/a | yes | n/a | nightly-prowler-aws | 2025-12-01T00:00:00Z | n/a | 2025-12-08T16:14:27Z | 2025-12-08T16:14:27Z | 1 | 0 | VDR-TFR-MVX MUST current; VDR-TFR-PDD SHOULD current |
| cloud:acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85//subscriptions/3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/resourceGroups/rg-web-example-test/providers/Microsoft.Storage/storageAccounts/stexampletest01 | machine | n/a | yes | n/a | nightly-prowler-azure | 2025-12-01T00:00:00Z | n/a | 2025-12-09T08:41:05Z | 2025-12-09T08:41:05Z | 1 | 0 | VDR-TFR-MVX MUST current; VDR-TFR-PDD SHOULD current |
| cloud:arn:aws:iam::111122223333:root | machine | cloud:acct:aws:111122223333/arn:aws:iam::111122223333:root | no | n/a | nightly-prowler-aws | 2025-12-01T00:00:00Z | n/a | 2025-12-08T16:14:27Z | 2025-12-08T16:14:27Z | 2 | 0 | VDR-TFR-MVX MUST current; VDR-TFR-PCD SHOULD current |

### Clocks

| Resource | Rule | Force | Status | Anchor | Anchored at | Due at | Evidence | Stand-in |
|---|---|---|---|---|---|---|---|---|
| cloud:acct:aws:111122223333/arn:aws:logs:us-east-1:111122223333:log-group:/app/orders.example.test:\* | VDR-TFR-MVX | MUST | current | verification | 2025-12-08T16:14:27Z | 2025-12-11T16:14:27Z | observation obs-59c6ab01963b45bb1f9aea3276eb5f916c8ca4456ce867285fa463acb267c576 (open) on cloud:acct:aws:111122223333/arn:aws:logs:us-east-1:111122223333:log-group:/app/orders.example.test:\* at 2025-12-08T16:14:27Z | n/a |
| cloud:acct:aws:111122223333/arn:aws:logs:us-east-1:111122223333:log-group:/app/orders.example.test:\* | VDR-TFR-PDD | SHOULD | current | verification | 2025-12-08T16:14:27Z | 2025-12-22T16:14:27Z | observation obs-59c6ab01963b45bb1f9aea3276eb5f916c8ca4456ce867285fa463acb267c576 (open) on cloud:acct:aws:111122223333/arn:aws:logs:us-east-1:111122223333:log-group:/app/orders.example.test:\* at 2025-12-08T16:14:27Z | n/a |
| cloud:acct:aws:111122223333/arn:aws:s3:::archive.example.test | VDR-TFR-MVX | MUST | missing | declared | 2025-12-01T00:00:00Z | 2025-12-04T00:00:00Z | n/a | n/a |
| cloud:acct:aws:111122223333/arn:aws:s3:::archive.example.test | VDR-TFR-PDD | SHOULD | missing | declared | 2025-12-01T00:00:00Z | 2025-12-15T00:00:00Z | n/a | n/a |
| cloud:acct:aws:111122223333/arn:aws:s3:::logs.example.test | VDR-TFR-MVX | MUST | current | verification | 2025-12-08T16:14:27Z | 2025-12-11T16:14:27Z | observation obs-3cb2b9575598ece41a85f2c9438cd5cfa7f3dd50236bb29100f86d513e1cff34 (pass) on cloud:acct:aws:111122223333/arn:aws:s3:::logs.example.test at 2025-12-08T16:14:27Z | n/a |
| cloud:acct:aws:111122223333/arn:aws:s3:::logs.example.test | VDR-TFR-PDD | SHOULD | current | verification | 2025-12-08T16:14:27Z | 2025-12-22T16:14:27Z | observation obs-3cb2b9575598ece41a85f2c9438cd5cfa7f3dd50236bb29100f86d513e1cff34 (pass) on cloud:acct:aws:111122223333/arn:aws:s3:::logs.example.test at 2025-12-08T16:14:27Z | n/a |
| cloud:acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85//subscriptions/3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/resourceGroups/rg-web-example-test/providers/Microsoft.Storage/storageAccounts/stexampletest01 | VDR-TFR-MVX | MUST | current | verification | 2025-12-09T08:41:05Z | 2025-12-12T08:41:05Z | observation obs-27113eb9a0967552c8a6014ec919a83cfdd91a0f5385dbdb8ac6d8f7f596b537 (open) on cloud:acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85//subscriptions/3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/resourceGroups/rg-web-example-test/providers/Microsoft.Storage/storageAccounts/stexampletest01 at 2025-12-09T08:41:05Z | n/a |
| cloud:acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85//subscriptions/3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/resourceGroups/rg-web-example-test/providers/Microsoft.Storage/storageAccounts/stexampletest01 | VDR-TFR-PDD | SHOULD | current | verification | 2025-12-09T08:41:05Z | 2025-12-23T08:41:05Z | observation obs-27113eb9a0967552c8a6014ec919a83cfdd91a0f5385dbdb8ac6d8f7f596b537 (open) on cloud:acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85//subscriptions/3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/resourceGroups/rg-web-example-test/providers/Microsoft.Storage/storageAccounts/stexampletest01 at 2025-12-09T08:41:05Z | n/a |
| cloud:arn:aws:iam::111122223333:root | VDR-TFR-MVX | MUST | current | verification | 2025-12-08T16:14:27Z | 2025-12-11T16:14:27Z | observation obs-a74ff59faac80476a29e86596d78d6ec414b2f7caab83b91cad3dab5b9350a35 (open) on cloud:acct:aws:111122223333/arn:aws:iam::111122223333:root at 2025-12-08T16:14:27Z | n/a |
| cloud:arn:aws:iam::111122223333:root | VDR-TFR-PCD | SHOULD | current | verification | 2025-12-08T16:14:27Z | 2026-01-08T16:14:27Z | observation obs-a74ff59faac80476a29e86596d78d6ec414b2f7caab83b91cad3dab5b9350a35 (open) on cloud:acct:aws:111122223333/arn:aws:iam::111122223333:root at 2025-12-08T16:14:27Z | n/a |

### Windows

| Rule | Context | Force | Anchor | Anchored at | Closed at | Resumed at | Evidence | Stand-in |
|---|---|---|---|---|---|---|---|---|
| VDR-TFR-MVX | cloud:acct:aws:111122223333/arn:aws:logs:us-east-1:111122223333:log-group:/app/orders.example.test:\* | MUST | declared | 2025-12-01T00:00:00Z | 2025-12-04T00:00:00Z | 2025-12-08T16:14:27Z | n/a | n/a |
| VDR-TFR-MVX | cloud:acct:aws:111122223333/arn:aws:s3:::archive.example.test | MUST | declared | 2025-12-01T00:00:00Z | 2025-12-04T00:00:00Z | n/a | n/a | n/a |
| VDR-TFR-MVX | cloud:acct:aws:111122223333/arn:aws:s3:::logs.example.test | MUST | declared | 2025-12-01T00:00:00Z | 2025-12-04T00:00:00Z | 2025-12-08T16:14:27Z | n/a | n/a |
| VDR-TFR-MVX | cloud:acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85//subscriptions/3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/resourceGroups/rg-web-example-test/providers/Microsoft.Storage/storageAccounts/stexampletest01 | MUST | declared | 2025-12-01T00:00:00Z | 2025-12-04T00:00:00Z | 2025-12-09T08:41:05Z | n/a | n/a |
| VDR-TFR-MVX | cloud:arn:aws:iam::111122223333:root | MUST | declared | 2025-12-01T00:00:00Z | 2025-12-04T00:00:00Z | 2025-12-08T16:14:27Z | n/a | n/a |

### Unregistered resources

| Resource | Observations |
|---|---:|
| cloud:acct-name:gcp:example-project-1/us-central1/DatabaseInstance/sql-example-test | 1 |
| cloud:acct:aws:111122223333/arn:aws:s3:::assets.example.test | 1 |
| cloud:acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85//subscriptions/3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/resourceGroups/rg-web-example-test/providers/Microsoft.KeyVault/vaults/kv-example-test | 1 |
| cloud:acct:azure:3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85/AppInsights | 1 |
| cloud:acct:azure:sandbox%2Fdev%25test/AppInsights | 1 |
| cloud:acct:gcp:example-project-1/4100000000000000001 | 1 |
| cloud:acct:gcp:example-project-1/example-project-1 | 1 |

### Untimed evidence

No inventory resource has untimed evidence.

### Evidence after decommissioning

No evidence was observed after a resource was decommissioned.

### Evidence after as-of

No evidence was observed after as-of.

## Diagnostics

- **warning** resource_identity_fallback: resource uid is absent, blank, or not a string; the region, resource type, and name are its identity under acct-name: (1 occurrence: [2].resources[0].uid) [prowler-gcp.ocsf.json]
- **info** results_collapsed: result folded into an observation that shares its identity (1 occurrence: [3]) [prowler-gcp.ocsf.json]
- **warning** results_suppressed: finding is muted in Prowler (status_id 3); its disposition is unchanged (1 occurrence: [4].status_id) [prowler-aws.ocsf.json]

---

Generated by ComplyRoll; informational; not a FedRAMP® determination; the provider remains responsible for compliance with the FedRAMP Consolidated Rules for 2026.
