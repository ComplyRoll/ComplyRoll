# ******************************************************************************
# *Title: Prowler OCSF Adapter Tests*
# *Author: Kyle Versluis*
# *Description: Unit tests for the Prowler OCSF Detection Finding adapter.*
# ******************************************************************************
"""Unit tests for the Prowler OCSF adapter: identity, clock, disposition and refusals."""

# *--- Imports ---*

from __future__ import annotations

import ast
import copy
import dataclasses
import io
import json
import re
import tempfile
import tracemalloc
import unittest
from collections.abc import Sequence
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from itertools import permutations
from pathlib import Path
from typing import Any
from unittest import mock

from test_replay import StoreFixture

from complyroll import adapters
from complyroll.adapters import (
    FailureClass,
    IngestResult,
    UnmintableReason,
    classify_ingest,
    ingest_stig_artifact,
)
from complyroll.adapters import ocsf as ocsf_module
from complyroll.adapters.base import DiagnosticLevel, ParsedDocument
from complyroll.adapters.common import (
    MAX_IDENTITY_CHARS,
    MAX_TITLE_CHARS,
    missing_time_diagnostic,
    truncate,
)
from complyroll.adapters.failures import CONTENT_CODES, UNMINTABLE_CODES
from complyroll.adapters.ocsf import (
    CLOUD_RESOURCE_TYPE,
    COMPLIANCE_REFUSAL,
    NO_PROVIDER_REFUSAL,
    NOT_PROWLER_REFUSAL,
    OCSF_MEDIA_TYPE,
    OCSF_METADATA_KEYS,
    OCSF_PARSER_NAME,
    OCSF_PARSER_VERSION,
    OCSF_SOURCE_TYPE,
    PROWLER_SOURCE_TOOL,
    READ_PROVIDERS,
    ROOT_REFUSAL,
    SECONDS_CEILING,
    STATUS_CODES,
    TIME_REFUSAL,
    ProwlerOcsfAdapter,
    cloud_resource_id,
    cloud_resource_id_length,
    epoch_clock,
    escape_segment,
)
from complyroll.adapters.safeio import DEFAULT_LIMITS, IngestLimits
from complyroll.cli import main
from complyroll.compat import stigroll
from complyroll.events import EventRepository
from complyroll.history import (
    audit_history,
    correlate_cases,
    record_ingest,
    rehydrate_observations,
)
from complyroll.models import Observation, ObservationDisposition, SourceSeverity
from complyroll.policy import CertificationClass
from complyroll.reports import (
    CompiledHistoricalReport,
    CompiledVdtReport,
    ReportCompileError,
    ReportOptions,
    compile_avi_report,
    compile_avi_report_from_history,
    compile_historical_report,
    compile_historical_report_from_history,
    compile_vdt_report,
    compile_vdt_report_from_history,
    load_inventory,
)
from complyroll.reports import markdown as markdown_module
from complyroll.reports.changes_input import load_changes

# *--- Configuration ---*

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
NAME = "prowler.ocsf.json"
# AWS documentation-style account ids; never a real account.
ACCOUNT = "111122223333"
OTHER_ACCOUNT = "444455556666"
CHECK = "s3_bucket_default_encryption"
BUCKET_ARN = "arn:aws:s3:::logs.example.test"
# 2025-12-10T12:00:00Z as Prowler writes it: integer epoch seconds.
RUN_SECONDS = 1_765_368_000
RUN_INSTANT = datetime(2025, 12, 10, 12, 0, tzinfo=UTC)
ATTRIBUTION = (OCSF_PARSER_NAME, OCSF_PARSER_VERSION, OCSF_MEDIA_TYPE)
CKLB_ATTRIBUTION = ("complyroll.cklb", "1", "application/json")
CKLB_SHAPE = "CKLB root must be a JSON object"
REPORT_OPTIONS = (
    "--class",
    "C",
    "--package-uri",
    "https://example.test/cpo",
    "--calendar-tz",
    "UTC",
    "--as-of",
    "2026-01-31T12:00:00Z",
    "--from",
    "2025-12-01T00:00:00Z",
    "--to",
    "2025-12-31T23:59:59Z",
)
#: Marks a member a test removes, as distinct from one it sets to null.
ABSENT = object()

# *--- Helpers ---*


def finding(
    *,
    check: str = CHECK,
    uid: Any = BUCKET_ARN,
    name: Any = "logs.example.test",
    status_code: Any = "FAIL",
    status_id: Any = 1,
    severity_id: Any = 3,
    time: Any = RUN_SECONDS,
    provider: Any = "aws",
    account: Any = ACCOUNT,
    region: Any = "us-east-1",
) -> dict[str, Any]:
    """Build one record in Prowler's Detection Finding shape (writer at tag 5.54.0)."""
    return {
        "message": "synthetic status detail",
        "metadata": {
            "event_code": check,
            "product": {
                "name": "Prowler",
                "uid": "prowler",
                "vendor_name": "Prowler",
                "version": "5.54.0",
            },
            "profiles": ["cloud", "datetime"],
            "tenant_uid": "",
            "version": "1.5.0",
        },
        "severity_id": severity_id,
        "severity": "Medium",
        "status": "New",
        "status_code": status_code,
        "status_detail": f"synthetic detail for {check}",
        "status_id": status_id,
        "unmapped": {"compliance": {"CIS-3.0": ["2.1.1"]}},
        "activity_name": "Create",
        "activity_id": 1,
        "finding_info": {
            "created_time": time,
            "created_time_dt": "2025-12-10T05:00:00.000000",
            "desc": "synthetic check description",
            "product_uid": "prowler",
            "title": f"synthetic title for {check}",
            "types": ["Data Protection"],
            "uid": f"prowler-aws-{check}-{ACCOUNT}-us-east-1-logs",
        },
        "resources": [
            {
                "cloud_partition": "aws",
                "region": region,
                "data": {"details": "", "metadata": {}},
                "group": {"name": "s3"},
                "labels": [],
                "name": name,
                "type": "AwsS3Bucket",
                "uid": uid,
            }
        ],
        "category_name": "Findings",
        "category_uid": 2,
        "class_name": "Detection Finding",
        "class_uid": 2004,
        "cloud": {
            "account": {"name": "", "type": "AWS Account", "type_id": 10, "uid": account},
            "org": {"name": "", "uid": ""},
            "provider": provider,
            "region": region,
        },
        "remediation": {"desc": "synthetic remediation", "references": []},
        "risk_details": "synthetic risk",
        "time": time,
        "time_dt": "2025-12-10T05:00:00.000000",
        "type_uid": 200401,
        "type_name": "Detection Finding: Create",
    }


def without(record: dict[str, Any], *path: str | int) -> dict[str, Any]:
    """Return a copy of a record with one nested member removed."""
    copied = copy.deepcopy(record)
    holder: Any = copied
    for key in path[:-1]:
        holder = holder[key]
    del holder[path[-1]]
    return copied


def ingest_bytes(
    name: str, content: bytes, *, limits: IngestLimits = DEFAULT_LIMITS
) -> IngestResult:
    """Write bytes to a temporary file and run them through the dispatcher."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / name
        path.write_bytes(content)
        return ingest_stig_artifact(path, ingested_at=NOW, limits=limits)


def ingest(
    document: Any, name: str = NAME, *, limits: IngestLimits = DEFAULT_LIMITS
) -> IngestResult:
    return ingest_bytes(name, json.dumps(document).encode("utf-8"), limits=limits)


def attribution(result: IngestResult) -> tuple[str, str, str]:
    assert result.artifact is not None
    return (result.artifact.parser_name, result.artifact.parser_version, result.artifact.media_type)


def codes(result: IngestResult, level: str) -> list[str]:
    return [item.code for item in result.diagnostics if item.level.value == level]


def only(result: IngestResult) -> Observation:
    assert result.successful, result.diagnostics
    assert len(result.observations) == 1, result.observations
    return result.observations[0]


def md(observation: Observation) -> dict[str, str]:
    return dict(observation.source_metadata)


def content(observation: Observation) -> dict[str, Any]:
    """Return the canonical record less the fields the file digest derives."""
    value = observation.to_canonical_dict()
    for derived in ("observation_id", "fingerprint", "source_artifact_digest"):
        del value[derived]
    return value


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


# *--- Dispatch (ruling I) ---*


class DispatchTests(unittest.TestCase):
    """The .ocsf.json name in any case chooses the adapter; nothing else ever does."""

    def test_the_name_routes_to_the_adapter_in_any_letter_case(self) -> None:
        reference = only(ingest([finding()]))
        for name in ("prowler.ocsf.json", "PROWLER.OCSF.JSON", "scan.Ocsf.Json"):
            with self.subTest(name=name):
                result = ingest([finding()], name)
                self.assertEqual(attribution(result), ATTRIBUTION)
                self.assertEqual(only(result).observation_id, reference.observation_id)

    def test_a_bare_json_prowler_array_is_never_sniffed_as_ocsf(self) -> None:
        for name in ("prowler.json", "prowler.cklb"):
            with self.subTest(name=name):
                result = ingest([finding()], name)
                self.assertEqual(attribution(result), CKLB_ATTRIBUTION)
                self.assertEqual(
                    [(item.code, item.message) for item in result.errors],
                    [("artifact_parse_failed", CKLB_SHAPE)],
                )

    def test_a_name_without_the_leading_dot_is_never_read_as_ocsf(self) -> None:
        # Claude F4 (round 7): the suffix is `.ocsf.json`, dot included, on a file that parses
        # and on one that does not.
        content = json.dumps([finding()]).encode("utf-8")
        for name in ("scan_ocsf.json", "ocsf.json"):
            for label, data in (("whole", content), ("truncated", content[:-40])):
                with self.subTest(name=name, file=label):
                    result = ingest_bytes(name, data)
                    self.assertEqual(attribution(result), CKLB_ATTRIBUTION)
                    self.assertEqual(
                        [item.code for item in result.errors], ["artifact_parse_failed"]
                    )
                    self.assertEqual(result.observations, ())

    def test_an_ocsf_name_is_never_sniffed_as_another_format(self) -> None:
        others = {
            "checklist": {"stigs": [{"rules": []}]},
            "hdf": {"profiles": [], "platform": {}, "version": "1"},
            "cyclonedx": {"bomFormat": "CycloneDX", "specVersion": "1.6"},
            "sarif": {"version": "2.1.0", "runs": []},
        }
        for label, document in others.items():
            with self.subTest(document=label):
                result = ingest(document)
                self.assertEqual(attribution(result), ATTRIBUTION)
                self.assertEqual([item.message for item in result.errors], [ROOT_REFUSAL])
                self.assertTrue(result.format_rejected)

    def test_a_single_object_or_newline_delimited_input_is_not_read(self) -> None:
        line = json.dumps(finding()).encode("utf-8")
        single = ingest(finding())
        self.assertEqual([item.message for item in single.errors], [ROOT_REFUSAL])
        self.assertTrue(single.format_rejected)
        delimited = ingest_bytes(NAME, line + b"\n" + line + b"\n")
        self.assertEqual([item.code for item in delimited.errors], ["artifact_parse_failed"])
        self.assertFalse(delimited.format_rejected)

    def test_a_one_record_newline_delimited_file_is_a_single_object_refused_as_a_format(
        self,
    ) -> None:
        # Claude CF1 and Sol CR-11 (round 3): one record and a newline is one JSON object, so
        # it meets the root gate, and a sole non-object meets the first-record gate; neither
        # is the recordable parse failure two or more lines are, under any flag.
        line = json.dumps(finding()).encode("utf-8")
        cases = {
            "one delimited record": (line + b"\n", ROOT_REFUSAL),
            "a sole non-object": (b"[false]", NOT_PROWLER_REFUSAL),
        }
        for label, (content, message) in cases.items():
            with self.subTest(label):
                result = ingest_bytes(NAME, content)
                self.assertEqual(
                    [(item.code, item.message) for item in result.errors],
                    [("artifact_parse_failed", message)],
                )
                self.assertTrue(result.format_rejected)
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / NAME
                    path.write_bytes(content)
                    database = Path(directory) / "history.db"
                    argv = ["ingest", str(path), "--db", str(database), "--record-failed-imports"]
                    code, _, err = run_cli(argv)
                    self.assertEqual(code, 1)
                    self.assertIn(message, err)
                    self.assertNotIn("VDR-CSO-FAV", err)
                    self.assertFalse(database.exists())

    def test_a_truncated_or_unterminated_file_is_a_recordable_parse_failure(self) -> None:
        # Sol CR-04, Claude F4 (round 7): the failed-read ladder names the parser in any letter
        # case too, and a recorded failure's stream carries that name.
        record = json.dumps(finding()).encode("utf-8")
        for label, content in (
            ("truncated", record[:-40]),
            ("unterminated", b"[" + record + b","),
            ("unclosed", b"[" + record),
        ):
            for name in (NAME, "PROWLER.OCSF.JSON", "scan.Ocsf.Json"):
                with self.subTest(label, name=name):
                    result = ingest_bytes(name, content)
                    self.assertEqual(attribution(result), ATTRIBUTION)
                    self.assertEqual(
                        [item.code for item in result.errors], ["artifact_parse_failed"]
                    )
                    self.assertFalse(result.format_rejected)
                    classification = classify_ingest(result)
                    assert classification is not None
                    self.assertIs(classification.failure_class, FailureClass.PARSE)

    def test_the_package_exports_the_adapter_and_its_version(self) -> None:
        self.assertIn("ProwlerOcsfAdapter", adapters.__all__)
        self.assertIn("OCSF_PARSER_VERSION", adapters.__all__)
        self.assertIs(adapters.ProwlerOcsfAdapter, ProwlerOcsfAdapter)
        self.assertEqual(ProwlerOcsfAdapter.name, "complyroll.ocsf.prowler")
        self.assertEqual(OCSF_PARSER_VERSION, "1")


# *--- Field Map ---*


class FieldMapTests(unittest.TestCase):
    """Each observation field comes from the member the plan's field table names."""

    def test_one_aws_record_maps_every_field(self) -> None:
        # Claude F2 (round 4): `region` comes from the resource, not from `cloud.region`, so the
        # two members differ here.
        record = finding()
        record["cloud"]["region"] = "eu-central-1"
        observation = only(ingest([record]))

        self.assertEqual(observation.source_type, "ocsf")
        self.assertEqual(observation.source_tool, "prowler")
        self.assertEqual(observation.parser_name, "complyroll.ocsf.prowler")
        self.assertEqual(observation.parser_version, "1")
        self.assertEqual(observation.source_record_id, CHECK)
        self.assertEqual(observation.resource.resource_type, "cloud")
        self.assertEqual(observation.resource.resource_id, f"acct:aws:{ACCOUNT}/{BUCKET_ARN}")
        self.assertEqual(observation.context_key, "prowler|aws")
        self.assertEqual(observation.observed_at, RUN_INSTANT)
        self.assertIs(observation.disposition, ObservationDisposition.OPEN)
        self.assertIs(observation.source_severity, SourceSeverity.MEDIUM)
        self.assertEqual(observation.title, f"synthetic title for {CHECK}")
        self.assertEqual(observation.description, f"synthetic detail for {CHECK}")
        self.assertEqual(observation.source_identifiers, ())
        self.assertEqual(observation.source_artifact_name, NAME)
        self.assertEqual(
            md(observation),
            {
                "account": ACCOUNT,
                "finding_uid": f"prowler-aws-{CHECK}-{ACCOUNT}-us-east-1-logs",
                "occurrence_count": "1",
                "ocsf_version": "1.5.0",
                "partition": "aws",
                "provider": "aws",
                "prowler_version": "5.54.0",
                "region": "us-east-1",
                "resource_name": "logs.example.test",
                "resource_type": "AwsS3Bucket",
                "service": "s3",
                "status_code": "FAIL",
                "suppressed": "false",
                "time": str(RUN_SECONDS),
                "time_dt": "2025-12-10T05:00:00.000000",
                "time_unit": "seconds",
            },
        )

    def test_the_description_falls_back_to_the_check_description(self) -> None:
        # Claude CF5 (round 3): the choice is made on the cleaned text, so a detail of only
        # format and separator characters falls back as a blank one does, with no warning.
        cases = (
            ("missing", None),
            ("blank", "   "),
            ("not text", 7),
            ("cleans to nothing", "\u200b\u2028 \u202e"),
        )
        for label, detail in cases:
            with self.subTest(label):
                record = finding()
                if detail is None:
                    del record["status_detail"]
                else:
                    record["status_detail"] = detail
                result = ingest([record])
                self.assertEqual(only(result).description, "synthetic check description")
                self.assertEqual(codes(result, "warning"), [])
        record = finding()
        record["status_detail"] = "kept\u200b detail"
        result = ingest([record])
        self.assertEqual(only(result).description, "kept detail")
        self.assertEqual(codes(result, "warning"), ["evidence_sanitized"])

    def test_every_metadata_key_is_in_the_fixed_vocabulary(self) -> None:
        record = finding(uid="")
        record["finding_info"]["title"] = "x" * 600
        result = ingest([record, finding(check="other", status_id=3)])
        self.assertTrue(result.successful, result.errors)
        for observation in result.observations:
            with self.subTest(record=observation.source_record_id):
                self.assertLessEqual(set(md(observation)), OCSF_METADATA_KEYS)
        cut = [item for item in result.observations if item.source_record_id == CHECK][0]
        self.assertEqual(md(cut)["truncated"], '["title"]')

    def test_unread_members_never_reach_the_observation(self) -> None:
        record = finding()
        record["unmapped"]["compliance"] = {"CVE-2021-44228": ["CWE-79"]}
        record["resources"][0]["data"] = {"secret": "CVE-2024-0001"}
        observation = only(ingest([record]))
        self.assertEqual(observation.source_identifiers, ())
        self.assertNotIn("CVE", observation.to_canonical_json())


# *--- Identity (ruling C) ---*


class IdentityTests(unittest.TestCase):
    """The id is acct:<provider>:<account>/<uid>, with a tagged fallback on region, type, name."""

    def resource_id(self, **members: Any) -> str:
        return only(ingest([finding(**members)])).resource.resource_id

    def fallback_record(self, resource_type: Any, **members: Any) -> dict[str, Any]:
        """Return a record with no uid and the given type; ABSENT drops the type member."""
        record = finding(uid="", **members)
        if resource_type is ABSENT:
            del record["resources"][0]["type"]
        else:
            record["resources"][0]["type"] = resource_type
        return record

    def test_percent_and_slash_in_the_account_are_escaped(self) -> None:
        self.assertEqual(escape_segment("a/b%c"), "a%2Fb%25c")
        self.assertEqual(escape_segment("%2F"), "%252F")
        self.assertEqual(self.resource_id(account="org/a%b", uid="u"), "acct:aws:org%2Fa%25b/u")

    def test_an_account_slash_never_merges_with_a_uid_slash(self) -> None:
        split_account = self.resource_id(account="a/b", uid="c")
        split_uid = self.resource_id(account="a", uid="b/c")
        self.assertNotEqual(split_account, split_uid)
        self.assertEqual((split_account, split_uid), ("acct:aws:a%2Fb/c", "acct:aws:a/b/c"))

    def test_the_uid_is_kept_verbatim_after_the_account(self) -> None:
        uid = "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Web/sites/app%20x"
        self.assertEqual(self.resource_id(uid=uid), f"acct:aws:{ACCOUNT}/{uid}")

    def test_padding_around_a_nonblank_account_or_uid_is_stripped(self) -> None:
        # Sol CR-08 (round 3): a padded account or uid mints the unpadded id, and a padded
        # copy folds with an unpadded one through the dispatcher.
        plain = f"acct:aws:{ACCOUNT}/{BUCKET_ARN}"
        cases = {
            "account": {"account": f"  {ACCOUNT}\t"},
            "uid": {"uid": f"\t{BUCKET_ARN}  "},
            "both": {"account": f" {ACCOUNT} ", "uid": f" {BUCKET_ARN}\t"},
            # Sol F-04 (round 4): str.strip() padding outside ASCII, a no-break space and a
            # paragraph separator, is stripped from the uid too.
            "unicode uid": {"uid": f"\u00a0{BUCKET_ARN}\u2029"},
        }
        for label, members in cases.items():
            with self.subTest(label):
                self.assertEqual(self.resource_id(**members), plain)
                observation = only(ingest([finding(), finding(**members)]))
                self.assertEqual(observation.resource.resource_id, plain)
                self.assertEqual(md(observation)["account"], ACCOUNT)
                self.assertEqual(md(observation)["occurrence_count"], "2")

    def test_one_bare_uid_in_two_accounts_is_two_resources(self) -> None:
        records = [
            finding(provider="azure", account=ACCOUNT, uid="AppInsights"),
            finding(provider="azure", account=OTHER_ACCOUNT, uid="AppInsights"),
        ]
        result = ingest(records)
        self.assertTrue(result.successful, result.errors)
        self.assertEqual(
            sorted(item.resource.resource_id for item in result.observations),
            [f"acct:azure:{ACCOUNT}/AppInsights", f"acct:azure:{OTHER_ACCOUNT}/AppInsights"],
        )

    def test_one_account_and_uid_under_two_providers_are_two_resources(self) -> None:
        # Sol C2: the same account and uid under two providers once minted one `cloud` id.
        by_uid = {
            provider: self.resource_id(provider=provider, account="shared", uid="shared")
            for provider in ("aws", "azure", "gcp")
        }
        self.assertEqual(
            by_uid,
            {provider: f"acct:{provider}:shared/shared" for provider in ("aws", "azure", "gcp")},
        )
        by_name = {
            provider: only(
                ingest([self.fallback_record("T", provider=provider, account="a", name="n")])
            ).resource.resource_id
            for provider in ("aws", "azure", "gcp")
        }
        self.assertEqual(
            by_name,
            {
                provider: f"acct-name:{provider}:a/us-east-1/T/n"
                for provider in ("aws", "azure", "gcp")
            },
        )

    def test_a_blank_uid_falls_back_to_the_region_type_and_name_with_a_warning(self) -> None:
        for label, uid in (("empty", ""), ("blank", "  "), ("absent", None), ("number", 7)):
            with self.subTest(label):
                record = finding(uid=uid, name="fw-allow-ssh")
                if uid is None:
                    record = without(record, "resources", 0, "uid")
                result = ingest([record])
                self.assertEqual(
                    only(result).resource.resource_id,
                    f"acct-name:aws:{ACCOUNT}/us-east-1/AwsS3Bucket/fw-allow-ssh",
                )
                self.assertEqual(codes(result, "warning"), ["resource_identity_fallback"])

    def test_the_fallback_type_is_escaped_and_a_blank_one_is_an_empty_segment(self) -> None:
        cases: dict[str, tuple[Any, str]] = {
            "escaped": ("a/b%c", "a%2Fb%25c"),
            "escape order": ("%2F", "%252F"),
            "stripped": ("  AwsS3Bucket\t", "AwsS3Bucket"),
            "empty": ("", ""),
            "blank": ("   ", ""),
            "absent": (ABSENT, ""),
            "null": (None, ""),
            "not text": (7, ""),
        }
        for label, (resource_type, segment) in cases.items():
            with self.subTest(label):
                record = self.fallback_record(resource_type, name="fw")
                self.assertEqual(
                    only(ingest([record])).resource.resource_id,
                    f"acct-name:aws:{ACCOUNT}/us-east-1/{segment}/fw",
                )

    def test_the_fallback_region_is_escaped_and_a_blank_one_is_an_empty_segment(self) -> None:
        # Kyle's ruling (audit round 5, Sol C1): the region segment is the stripped text of
        # resources[0].region, the value metadata `region` and the fold comparison read, never
        # cloud.region, which stays `us-east-1` here in every case.
        cases: dict[str, tuple[Any, str]] = {
            "plain": ("eu-central-1", "eu-central-1"),
            "escaped": ("a/b%c", "a%2Fb%25c"),
            "escape order": ("%2F", "%252F"),
            "stripped": ("  global\t", "global"),
            "empty": ("", ""),
            "blank": ("   ", ""),
            "absent": (ABSENT, ""),
            "null": (None, ""),
            "not text": (7, ""),
        }
        for label, (region, segment) in cases.items():
            with self.subTest(label):
                record = self.fallback_record("AwsS3Bucket", name="fw")
                if region is ABSENT:
                    del record["resources"][0]["region"]
                else:
                    record["resources"][0]["region"] = region
                observation = only(ingest([record]))
                self.assertEqual(record["cloud"]["region"], "us-east-1")
                self.assertEqual(
                    observation.resource.resource_id,
                    f"acct-name:aws:{ACCOUNT}/{segment}/AwsS3Bucket/fw",
                )
                if isinstance(region, str) and region.strip():
                    self.assertEqual(md(observation)["region"], region.strip())
                else:
                    self.assertNotIn("region", md(observation))

    def test_two_fallback_resources_that_differ_only_in_region_are_two_resources(self) -> None:
        # Sol C1 (round 5): two blank-uid records of one name and type in two regions once
        # folded into one observation with `folded_records_differ`.
        east = self.fallback_record("SqlDb", name="db", region="us-east1")
        west = self.fallback_record("SqlDb", name="db", region="us-west1")
        west["status_code"] = "PASS"
        result = ingest([east, west])
        self.assertTrue(result.successful, result.errors)
        self.assertEqual(
            {item.resource.resource_id: item.disposition for item in result.observations},
            {
                f"acct-name:aws:{ACCOUNT}/us-east1/SqlDb/db": ObservationDisposition.OPEN,
                f"acct-name:aws:{ACCOUNT}/us-west1/SqlDb/db": ObservationDisposition.PASS,
            },
        )
        self.assertEqual({md(item)["occurrence_count"] for item in result.observations}, {"1"})
        self.assertEqual(codes(result, "info"), [])
        self.assertNotIn("folded_records_differ", codes(result, "warning"))
        # The uid form leaves the region out, so the same pair with one uid still folds, and
        # the fold names the region.
        east["resources"][0]["uid"] = west["resources"][0]["uid"] = "db"
        folded = ingest([east, west])
        self.assertEqual(only(folded).resource.resource_id, f"acct:aws:{ACCOUNT}/db")
        self.assertIn("folded_records_differ", codes(folded, "warning"))

    def test_two_fallback_resources_that_differ_only_in_type_are_two_resources(self) -> None:
        # Claude F3: a bucket and a key both named `logs`, with no uid, once folded silently.
        bucket = self.fallback_record("AwsS3Bucket", name="logs", status_code="FAIL")
        key = self.fallback_record("AwsKmsKey", name="logs", status_code="PASS")
        result = ingest([bucket, key])
        self.assertTrue(result.successful, result.errors)
        self.assertEqual(
            {item.resource.resource_id: item.disposition for item in result.observations},
            {
                f"acct-name:aws:{ACCOUNT}/us-east-1/AwsS3Bucket/logs": ObservationDisposition.OPEN,
                f"acct-name:aws:{ACCOUNT}/us-east-1/AwsKmsKey/logs": ObservationDisposition.PASS,
            },
        )
        self.assertEqual(codes(result, "info"), [])
        self.assertNotIn("folded_records_differ", codes(result, "warning"))

    def test_values_that_differ_only_in_letter_case_stay_apart(self) -> None:
        # Claude F3 (round 7): identity text keeps its letter case, so neither two resources
        # nor two checks ever fold over it.
        bucket = f"acct:aws:{ACCOUNT}/{BUCKET_ARN}"
        named = f"acct-name:aws:{ACCOUNT}/us-east-1/AwsS3Bucket"
        cases: dict[str, tuple[dict[str, Any], dict[str, Any], set[tuple[str, str]]]] = {
            "fallback name": (
                finding(uid="", name="Web"),
                finding(uid="", name="web"),
                {(CHECK, f"{named}/Web"), (CHECK, f"{named}/web")},
            ),
            "account": (
                finding(account="AbC", uid="u"),
                finding(account="abc", uid="u"),
                {(CHECK, "acct:aws:AbC/u"), (CHECK, "acct:aws:abc/u")},
            ),
            "check id": (
                finding(check="Chk"),
                finding(check="chk"),
                {("Chk", bucket), ("chk", bucket)},
            ),
        }
        for label, (upper, lower, expected) in cases.items():
            with self.subTest(label):
                result = ingest([upper, lower])
                self.assertTrue(result.successful, result.errors)
                self.assertEqual(len(result.observations), 2)
                self.assertEqual(
                    {
                        (item.source_record_id, item.resource.resource_id)
                        for item in result.observations
                    },
                    expected,
                )
                self.assertEqual(codes(result, "info"), [])

    def test_each_form_reads_back_to_exactly_its_parts(self) -> None:
        # A left inverse on every id proves the forms injective: two different part sets can
        # never mint one id, within a form or across the two.
        def read_back(resource_id: str) -> tuple[str, str, str, str, str, str]:
            name_form = resource_id.startswith("acct-name:")
            body = resource_id.removeprefix("acct-name:" if name_form else "acct:")
            provider, _, rest = body.partition(":")
            if name_form:
                account, region, resource_type, name = rest.split("/", 3)
                return (
                    provider,
                    unescape(account),
                    "",
                    name,
                    unescape(resource_type),
                    unescape(region),
                )
            account, _, uid = rest.partition("/")
            return provider, unescape(account), uid, "", "", ""

        def unescape(segment: str) -> str:
            self.assertNotIn("/", segment)
            return segment.replace("%2F", "/").replace("%25", "%")

        texts = ("a", "a/b", "a%b", "%2F", "%252F", "a:b", "acct:x", "acct-name:x", "/", "%")
        segments = (*texts, "")
        providers = sorted(READ_PROVIDERS)
        every_parts = [(p, a, u, "", "", "") for p in providers for a in texts for u in texts]
        every_parts += [
            (p, a, "", n, t, r)
            for p in providers
            for a in texts
            for n in texts
            for t in segments
            for r in segments
        ]
        minted: dict[str, tuple[str, str, str, str, str, str]] = {}
        for parts in every_parts:
            identity = cloud_resource_id(*parts)
            assert identity is not None
            resource_id, fell_back = identity
            assert resource_id is not None
            self.assertEqual(fell_back, parts[2] == "")
            self.assertEqual(read_back(resource_id), parts)
            self.assertEqual(cloud_resource_id_length(*parts), len(resource_id))
            minted[resource_id] = parts
        self.assertEqual(len(minted), len(every_parts))
        self.assertEqual(len(every_parts), 3 * 10 * 10 + 3 * 10 * 10 * 11 * 11)

    def test_the_uid_and_name_forms_never_collide(self) -> None:
        by_uid = self.resource_id(uid="logs", name="other")
        by_name = self.resource_id(uid="", name="logs")
        self.assertEqual(by_uid, f"acct:aws:{ACCOUNT}/logs")
        self.assertEqual(by_name, f"acct-name:aws:{ACCOUNT}/us-east-1/AwsS3Bucket/logs")
        self.assertEqual(cloud_resource_id("aws", "a", "", "", "T", "r"), None)

    def test_only_a_read_provider_can_mint_an_id(self) -> None:
        for provider in ("kubernetes", "AWS", "", "aws:x", "aws/x"):
            with self.subTest(provider=provider), self.assertRaises(ValueError):
                cloud_resource_id(provider, "a", "u", "", "", "")

    def test_a_resource_id_over_the_cap_withholds_the_reading(self) -> None:
        prefix = f"acct:aws:{ACCOUNT}/"
        fits = "a" * (MAX_IDENTITY_CHARS - len(prefix))
        self.assertEqual(len(self.resource_id(uid=fits)), MAX_IDENTITY_CHARS)
        result = ingest([finding(uid=fits + "a"), finding(check="other")])
        self.assertEqual([item.code for item in result.errors], ["identity_input_invalid"])
        self.assertIn("resource id is 513 characters; maximum is 512", result.errors[0].message)
        self.assertEqual(result.observations, ())
        self.assertTrue(result.withheld)
        classification = classify_ingest(result)
        assert classification is not None
        self.assertIs(classification.reason, UnmintableReason.PARTIAL_READING)

    def test_the_cap_counts_the_escapes_and_names_the_escaped_length(self) -> None:
        # Sol CR-06 (round 7): the length is counted before the id is built, so each form is
        # held to exactly 512 characters with its escapes, and the refusal reads word for word
        # as the shared check's does for a check id of the same length.
        over_check = ingest([finding(check="c" * (MAX_IDENTITY_CHARS + 1)), finding(check="ok")])
        shared = over_check.errors[0].message.replace("check id", "resource id")
        shared = shared.replace("[0].metadata.event_code", "[0].resources[0]")
        cases = {
            "uid form": (finding(account="a%b/c", uid=""), "uid", "acct:aws:a%25b%2Fc/"),
            "name form": (
                self.fallback_record("T/%", account="a%b/c", name="", region="r/%"),
                "name",
                "acct-name:aws:a%25b%2Fc/r%2F%25/T%2F%25/",
            ),
        }
        for label, (record, member, prefix) in cases.items():
            with self.subTest(label):
                room = MAX_IDENTITY_CHARS - len(prefix)
                # A `%` or `/` in the last part is kept as written and counts as one.
                record["resources"][0][member] = "%/" + "a" * (room - 2)
                kept = only(ingest([record])).resource.resource_id
                self.assertEqual(kept, f"{prefix}%/" + "a" * (room - 2))
                self.assertEqual(len(kept), MAX_IDENTITY_CHARS)
                record["resources"][0][member] += "a"
                result = ingest([record, finding(check="ok")])
                self.assertEqual([item.message for item in result.errors], [shared])
                self.assertTrue(result.withheld)
                self.assertEqual(
                    codes(result, "warning"),
                    ["resource_identity_fallback"] if member == "name" else [],
                )
        # One character turned into an escape, in each escaped segment alone, passes the cap.
        shells = {
            "account": ("acct:aws:/u", lambda text: finding(account=text, uid="u")),
            "region": (
                "acct-name:aws:a///n",
                lambda text: self.fallback_record("", account="a", name="n", region=text),
            ),
            "type": (
                "acct-name:aws:a///n",
                lambda text: self.fallback_record(text, account="a", name="n", region=""),
            ),
        }
        for label, (shell, build) in shells.items():
            with self.subTest(label):
                room = MAX_IDENTITY_CHARS - 1 - len(shell)
                fits = only(ingest([build("a" * room)])).resource.resource_id
                self.assertEqual(len(fits), MAX_IDENTITY_CHARS - 1)
                for escaped in "%/":
                    result = ingest([build(escaped + "a" * (room - 1)), finding(check="ok")])
                    self.assertEqual([item.message for item in result.errors], [shared])

    def test_an_over_cap_id_is_refused_without_escaping_or_joining_its_text(self) -> None:
        # Sol CR-06 (round 7): an account of percent signs was escaped to three times its
        # size, then copied into the id, before the cap refused it.
        size = 3 * 1024 * 1024
        huge = "%" * size
        cases = {
            "account": (finding(account=huge, uid="u"), len("acct:aws:/u") + 3 * size),
            "uid": (finding(account="a", uid=huge), len("acct:aws:a/") + size),
            "fallback region": (
                self.fallback_record("T", account="a", name="n", region=huge),
                len("acct-name:aws:a//T/n") + 3 * size,
            ),
        }
        for label, (record, length) in cases.items():
            with self.subTest(label):
                with mock.patch.object(ocsf_module, "escape_segment", wraps=escape_segment) as spy:
                    result = ingest([record])
                self.assertEqual(spy.call_args_list, [])
                self.assertEqual(
                    [item.message for item in result.errors if item.code != "no_observations"],
                    [
                        "an identity input cannot be used as written (1 occurrence: "
                        f"[0].resources[0]; first: resource id is {length} characters; "
                        "maximum is 512)"
                    ],
                )
        # The guard sits at the cap itself: one character more is never composed.
        fits = "u" * (MAX_IDENTITY_CHARS - len("acct:aws:a/"))
        self.assertEqual(
            cloud_resource_id("aws", "a", fits, "", "", ""), (f"acct:aws:a/{fits}", False)
        )
        self.assertEqual(cloud_resource_id("aws", "a", f"{fits}u", "", "", ""), (None, False))
        tracemalloc.start()
        try:
            self.assertEqual(cloud_resource_id("aws", huge, huge, "", "", ""), (None, False))
            self.assertEqual(cloud_resource_id("aws", huge, "", huge, huge, huge), (None, True))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 64 * 1024)

    def test_a_check_id_over_the_cap_withholds_the_reading(self) -> None:
        # Claude CF1: the check id is held to the same cap as the resource id, on its own.
        fits = "c" * MAX_IDENTITY_CHARS
        read = ingest([finding(check=fits), finding(check="other")])
        self.assertTrue(read.successful, read.errors)
        self.assertIn(fits, {item.source_record_id for item in read.observations})
        result = ingest([finding(check=fits + "c"), finding(check="other")])
        self.assertEqual([item.code for item in result.errors], ["identity_input_invalid"])
        self.assertIn("check id is 513 characters; maximum is 512", result.errors[0].message)
        self.assertEqual(result.observations, ())
        self.assertTrue(result.withheld)

    def test_a_sole_record_with_an_over_cap_id_is_a_recordable_content_failure(self) -> None:
        # Claude F11: with no record beside it there is nothing to withhold.
        prefix = f"acct:aws:{ACCOUNT}/"
        result = ingest([finding(uid="a" * (MAX_IDENTITY_CHARS - len(prefix) + 1))])
        self.assertEqual(
            sorted(item.code for item in result.errors),
            ["identity_input_invalid", "no_observations"],
        )
        self.assertFalse(result.withheld)
        classification = classify_ingest(result)
        assert classification is not None
        self.assertIs(classification.failure_class, FailureClass.CONTENT)

    def test_a_prohibited_code_point_in_any_identity_input_is_refused(self) -> None:
        cases = {
            "uid": finding(uid="arn:aws:s3:::lo\u202egs"),
            "account": finding(account="1111\u00002222"),
            "name fallback": finding(uid="", name="fw\u200b"),
            "type fallback": self.fallback_record("Aws\u202eBucket", name="fw"),
            "region fallback": self.fallback_record("AwsS3Bucket", name="fw", region="us\u202e1"),
            "check id": finding(check="s3_\u0007bell"),
        }
        for label, record in cases.items():
            with self.subTest(label):
                result = ingest([record, finding(check="good")])
                self.assertEqual([item.code for item in result.errors], ["identity_input_invalid"])
                self.assertTrue(result.withheld)
                self.assertEqual(result.observations, ())


# *--- Context Key (ruling D) ---*


class ContextKeyTests(unittest.TestCase):
    """A check id lives in its provider's space: one case per check per provider."""

    def test_each_provider_has_its_own_context_key(self) -> None:
        for provider in ("aws", "azure", "gcp"):
            with self.subTest(provider=provider):
                observation = only(ingest([finding(provider=provider)]))
                self.assertEqual(observation.context_key, f"prowler|{provider}")
                self.assertEqual(md(observation)["provider"], provider)

    def test_every_account_of_one_provider_shares_the_context_key(self) -> None:
        result = ingest([finding(account=ACCOUNT), finding(account=OTHER_ACCOUNT)])
        self.assertEqual({item.context_key for item in result.observations}, {"prowler|aws"})
        self.assertEqual(len(result.observations), 2)


# *--- Clock (ruling E) ---*


class ClockTests(unittest.TestCase):
    """The integer time sets the clock, unit by magnitude, in integer arithmetic."""

    def later(self, value: Any) -> tuple[IngestResult, Observation]:
        result = ingest([finding(check="first"), finding(time=value)])
        self.assertTrue(result.successful, result.errors)
        (observation,) = [item for item in result.observations if item.source_record_id == CHECK]
        return result, observation

    def test_seconds_below_the_ceiling(self) -> None:
        observation = only(ingest([finding(time=RUN_SECONDS)]))
        self.assertEqual(observation.observed_at, RUN_INSTANT)
        self.assertEqual(md(observation)["time_unit"], "seconds")
        self.assertEqual(md(observation)["time"], "1765368000")

    def test_milliseconds_from_the_ceiling_up(self) -> None:
        observation = only(ingest([finding(time=RUN_SECONDS * 1000 + 123)]))
        self.assertEqual(observation.observed_at, RUN_INSTANT + timedelta(milliseconds=123))
        self.assertEqual(md(observation)["time_unit"], "milliseconds")
        self.assertEqual(md(observation)["time"], "1765368000123")

    def test_the_magnitude_threshold_is_ten_to_the_eleventh(self) -> None:
        self.assertEqual(SECONDS_CEILING, 10**11)
        below = epoch_clock(10**11 - 1)
        at = epoch_clock(10**11)
        assert below is not None and at is not None
        self.assertEqual(below, (datetime(5138, 11, 16, 9, 46, 39, tzinfo=UTC), "seconds"))
        self.assertEqual(at, (datetime(1973, 3, 3, 9, 46, 40, tzinfo=UTC), "milliseconds"))

    def test_the_conversion_is_integer_arithmetic_to_the_last_millisecond(self) -> None:
        # Float division of this value lands on .998993; the year 9000 is the shared clock's end.
        self.assertEqual(
            epoch_clock(221_876_927_999_999),
            (datetime(9000, 12, 31, 23, 59, 59, 999000, tzinfo=UTC), "milliseconds"),
        )
        self.assertIsNone(epoch_clock(221_876_928_000_000))

    def test_a_file_keeps_the_last_millisecond_of_year_9000_and_refuses_the_next(self) -> None:
        # Sol CR-03 (round 7): the same boundary through ingestion, where the observation and
        # its warnings are made.
        last = 221_876_927_999_999
        result, observation = self.later(last)
        self.assertEqual(
            observation.observed_at, datetime(9000, 12, 31, 23, 59, 59, 999000, tzinfo=UTC)
        )
        self.assertEqual(md(observation)["time"], str(last))
        self.assertEqual(md(observation)["time_unit"], "milliseconds")
        self.assertEqual(codes(result, "warning"), [])
        result, observation = self.later(last + 1)
        self.assertIsNone(observation.observed_at)
        self.assertEqual(md(observation)["time"], str(last + 1))
        self.assertNotIn("time_unit", md(observation))
        self.assertEqual(
            sorted(codes(result, "warning")),
            ["source_timestamp_invalid", "source_timestamp_missing"],
        )

    def test_values_outside_the_clock_years_or_not_integers_are_unusable(self) -> None:
        for value in (-1, 10**30, int("9" * 4000), True, False, 1.5, 1765368000.0, "1765368000"):
            with self.subTest(value=repr(value)[:20]):
                self.assertIsNone(epoch_clock(value))
        self.assertEqual(epoch_clock(0), (datetime(1970, 1, 1, tzinfo=UTC), "seconds"))

    def test_a_first_record_at_epoch_zero_is_timed(self) -> None:
        # Sol F-01 (round 6): zero is a supported instant, never read as an absent time.
        result = ingest([finding(time=0)])
        observation = only(result)
        self.assertEqual(observation.observed_at, datetime(1970, 1, 1, tzinfo=UTC))
        self.assertEqual(md(observation)["time"], "0")
        self.assertEqual(md(observation)["time_unit"], "seconds")
        self.assertEqual(codes(result, "warning"), [])

    def test_time_dt_is_kept_as_cleaned_text_and_never_sets_the_clock(self) -> None:
        # Sol G2: time_dt is evidence text, so the house cleaning strips its surrounding space.
        for written, kept in (
            ("2001-01-01T00:00:00+00:00", "2001-01-01T00:00:00+00:00"),
            ("  2025-12-10T05:00:00.000000\t", "2025-12-10T05:00:00.000000"),
        ):
            with self.subTest(written=written):
                record = finding()
                record["time_dt"] = written
                observation = only(ingest([record]))
                self.assertEqual(observation.observed_at, RUN_INSTANT)
                self.assertEqual(md(observation)["time_dt"], kept)

    def test_an_aware_time_dt_never_stands_in_for_an_unusable_time(self) -> None:
        # Sol CR-07 (round 3): with time absent or unusable, an offset-bearing time_dt is still
        # only evidence text, so the observation stays untimed.
        aware = "2025-12-10T12:00:00+00:00"
        cases = {"absent": ABSENT, "null": None, "text": "x", "negative": -5}
        for label, value in cases.items():
            with self.subTest(label):
                record = finding() if value is ABSENT else finding(time=value)
                if value is ABSENT:
                    del record["time"]
                record["time_dt"] = aware
                result = ingest([finding(check="first"), record])
                self.assertTrue(result.successful, result.errors)
                (observation,) = [
                    item for item in result.observations if item.source_record_id == CHECK
                ]
                self.assertIsNone(observation.observed_at)
                self.assertEqual(md(observation)["time_dt"], aware)
                self.assertNotIn("time_unit", md(observation))
                self.assertIn("source_timestamp_missing", codes(result, "warning"))

    def test_the_stored_time_is_always_json_or_absent(self) -> None:
        # Sol CR-03 (round 3): the kept time is escaped to printable ASCII, so no character
        # needs sanitizing and json reads back exactly the parsed value; text over the
        # metadata cap is not kept, since a cut would not be JSON, and the cut list names it.
        fits = "s" * (512 - 2)
        kept_cases: dict[str, Any] = {
            "line separator": "x\u2028y",
            "paragraph separator and NEL": "x\u2029\x85y",
            "format and DEL": "a\u202eb\x7fc",
            "non-ASCII": "caf\u00e9",
            "quote and backslash": 'a"b\\c',
            "at the cap": fits,
        }
        for label, value in kept_cases.items():
            with self.subTest(label):
                result, observation = self.later(value)
                written = md(observation)["time"]
                self.assertEqual(json.loads(written), value)
                self.assertTrue(written.isascii() and written.isprintable(), written)
                self.assertLessEqual(len(written), 512)
                self.assertNotIn("truncated", md(observation))
                self.assertNotIn("evidence_sanitized", codes(result, "warning"))
                self.assertNotIn("evidence_truncated", codes(result, "warning"))
        dropped_cases: dict[str, Any] = {
            "past the cap": fits + "s",
            "long string": "t" * 5000,
            "long integer": int("9" * 600),
        }
        for label, value in dropped_cases.items():
            with self.subTest(label):
                result, observation = self.later(value)
                self.assertIsNone(observation.observed_at)
                self.assertNotIn("time", md(observation))
                self.assertEqual(json.loads(md(observation)["truncated"]), ["time"])
                self.assertEqual(
                    sorted(codes(result, "warning")),
                    ["evidence_truncated", "source_timestamp_invalid", "source_timestamp_missing"],
                )

    def test_a_string_time_past_the_cap_by_its_length_is_dropped_without_encoding(self) -> None:
        # Sol B-01 (round 6): a string whose length and two quotes pass the cap is dropped with
        # the same outcome and never encoded; a shorter one is encoded, since escapes may still
        # carry it past the cap.
        cases = {
            "at the cap": ("s" * 510, True, True),
            "just over": ("s" * 511, False, False),
            "well over": ("s" * 1_000_000, False, False),
            "over only once escaped": ("\u00e9" * 510, True, False),
        }
        for label, (value, encoded, kept) in cases.items():
            with self.subTest(label):
                with mock.patch.object(ocsf_module, "json", wraps=json) as spy:
                    result, observation = self.later(value)
                calls = [call.args[0] for call in spy.dumps.call_args_list]
                # The first record's integer is encoded whatever the second one holds.
                self.assertEqual(calls, [RUN_SECONDS, value] if encoded else [RUN_SECONDS])
                self.assertIsNone(observation.observed_at)
                self.assertEqual("time" in md(observation), kept)
                warnings = ["source_timestamp_invalid", "source_timestamp_missing"]
                if not kept:
                    self.assertEqual(json.loads(md(observation)["truncated"]), ["time"])
                    warnings.insert(0, "evidence_truncated")
                    (cut,) = [
                        item for item in result.diagnostics if item.code == "evidence_truncated"
                    ]
                    self.assertTrue(cut.message.endswith("(1 occurrence: [1])"), cut.message)
                self.assertEqual(sorted(codes(result, "warning")), warnings)

    def test_a_later_unusable_time_warns_and_leaves_no_clock(self) -> None:
        # The kept time is the parsed value encoded again, not the source spelling (Sol G2).
        cases = {
            "negative": (-5, "-5"),
            "past year 9000": (10**15, "1000000000000000"),
            "boolean": (True, "true"),
            "float": (1765368000.5, "1765368000.5"),
            "exponent": (1.765368e9, "1765368000.0"),
            "text": ("2025-12-10T12:00:00Z", '"2025-12-10T12:00:00Z"'),
        }
        for label, (value, written) in cases.items():
            with self.subTest(label):
                result, observation = self.later(value)
                self.assertIsNone(observation.observed_at)
                self.assertEqual(md(observation)["time"], written)
                self.assertNotIn("time_unit", md(observation))
                self.assertIn("source_timestamp_invalid", codes(result, "warning"))
                self.assertIn("source_timestamp_missing", codes(result, "warning"))

    def test_a_later_time_too_large_for_a_float_warns_and_is_never_stored(self) -> None:
        # Sol B1 (round 2): json reads an overflowing literal as an infinite float, which has
        # no JSON spelling, so it is not kept as metadata; the unusable-time warning stays.
        for literal in ("1e309", "-1e309"):
            with self.subTest(literal):
                text = json.dumps([finding(check="first"), finding(time="<time>")])
                result = ingest_bytes(NAME, text.replace('"<time>"', literal).encode("utf-8"))
                self.assertTrue(result.successful, result.errors)
                (observation,) = [
                    item for item in result.observations if item.source_record_id == CHECK
                ]
                self.assertIsNone(observation.observed_at)
                self.assertNotIn("time", md(observation))
                self.assertNotIn("time_unit", md(observation))
                self.assertNotIn("Infinity", observation.to_canonical_json())
                self.assertEqual(
                    sorted(codes(result, "warning")),
                    ["source_timestamp_invalid", "source_timestamp_missing"],
                )

    def test_a_later_missing_time_leaves_no_clock(self) -> None:
        result = ingest([finding(check="first"), without(finding(), "time")])
        self.assertTrue(result.successful, result.errors)
        (observation,) = [item for item in result.observations if item.source_record_id == CHECK]
        self.assertIsNone(observation.observed_at)
        self.assertNotIn("time", md(observation))
        self.assertEqual(codes(result, "warning"), ["source_timestamp_missing"])

    def test_the_missing_clock_warning_names_the_untimed_observations_not_the_file(self) -> None:
        # Sol G2 (round 5): in a file with one timed and one untimed observation the shared
        # message said the artifact declares no timestamp, though the first observation is
        # timed by the same file. OCSF keeps the shared code with its own message, once.
        result = ingest(
            [finding(check="first"), without(finding(), "time"), without(finding(), "time")]
        )
        self.assertTrue(result.successful, result.errors)
        clocks = {item.source_record_id: item.observed_at for item in result.observations}
        self.assertEqual(clocks, {"first": RUN_INSTANT, CHECK: None})
        missing = [item for item in result.diagnostics if item.code == "source_timestamp_missing"]
        self.assertEqual(
            [(item.level, item.message, item.location) for item in missing],
            [(DiagnosticLevel.WARNING, ocsf_module.MISSING_CLOCK_MESSAGE, NAME)],
        )
        self.assertEqual(
            ocsf_module.MISSING_CLOCK_MESSAGE,
            "one or more observations have no usable time on any record with the kept result; "
            "their observed_at is unknown",
        )
        self.assertNotIn("does not declare", missing[0].message)
        # Every other adapter keeps the shared message, so no earlier golden moves.
        assert result.artifact is not None
        shared = missing_time_diagnostic(result.artifact)
        self.assertEqual(
            shared.message,
            "source artifact does not declare an observation timestamp; observed_at is unknown",
        )

    def test_a_later_null_or_structured_time_is_invalid_not_missing(self) -> None:
        # Sol C5: a present null once read as missing, exactly as an absent time does.
        for label, value in (("null", None), ("array", [RUN_SECONDS]), ("object", {"s": 1})):
            with self.subTest(label):
                result = ingest([finding(check="first"), finding(time=value)])
                self.assertTrue(result.successful, result.errors)
                (observation,) = [
                    item for item in result.observations if item.source_record_id == CHECK
                ]
                self.assertIsNone(observation.observed_at)
                self.assertNotIn("time", md(observation))
                self.assertEqual(
                    sorted(codes(result, "warning")),
                    ["source_timestamp_invalid", "source_timestamp_missing"],
                )

    def test_a_first_record_without_an_integer_time_is_refused_by_release(self) -> None:
        for label, record in (
            ("absent", without(finding(), "time")),
            ("null", finding(time=None)),
            ("boolean", finding(time=True)),
            ("float", finding(time=1765368000.0)),
            ("text", finding(time="1765368000")),
        ):
            with self.subTest(label):
                result = ingest([record])
                self.assertEqual([item.message for item in result.errors], [TIME_REFUSAL])
                self.assertTrue(result.format_rejected)

    def test_a_first_record_integer_outside_the_years_passes_the_gate_and_warns(self) -> None:
        result = ingest([finding(time=-1)])
        observation = only(result)
        self.assertIsNone(observation.observed_at)
        self.assertIn("source_timestamp_invalid", codes(result, "warning"))

    def test_the_release_floor_reads_the_writer_shape_never_the_version(self) -> None:
        # Sol G3: the floor is an inference from an integer time, not a version check.
        old_label = finding()
        old_label["metadata"]["product"]["version"] = "4.2.1"
        self.assertEqual(md(only(ingest([old_label])))["prowler_version"], "4.2.1")
        new_label = without(finding(), "time")
        self.assertEqual([item.message for item in ingest([new_label]).errors], [TIME_REFUSAL])


# *--- Disposition (ruling J) and Muting (ruling F) ---*


class DispositionTests(unittest.TestCase):
    def test_status_code_sets_the_disposition(self) -> None:
        expected = {
            "FAIL": ObservationDisposition.OPEN,
            "PASS": ObservationDisposition.PASS,
            "MANUAL": ObservationDisposition.NOT_REVIEWED,
        }
        for status, disposition in expected.items():
            with self.subTest(status=status):
                result = ingest([finding(status_code=status)])
                self.assertIs(only(result).disposition, disposition)
                self.assertEqual(codes(result, "warning"), [])

    def test_any_other_status_code_is_unknown_with_a_warning(self) -> None:
        for status in ("fail", "Pass", "ERROR", "", None, 7, ["FAIL"]):
            with self.subTest(status=status):
                result = ingest([finding(status_code=status)])
                self.assertIs(only(result).disposition, ObservationDisposition.UNKNOWN)
                self.assertEqual(codes(result, "warning"), ["invalid_status_code"])

    def test_the_stored_status_code_is_the_text_that_decided(self) -> None:
        # Claude F6: the cleaned text decides and is stored, so a padded code never reads FAIL
        # in the metadata beside an unknown disposition.
        cases: dict[str, tuple[Any, ObservationDisposition, str | None, list[str]]] = {
            "padded": (" FAIL ", ObservationDisposition.OPEN, "FAIL", []),
            "tab and newline": ("\tPASS\n", ObservationDisposition.PASS, "PASS", []),
            "format character": (
                "MAN\u200bUAL",
                ObservationDisposition.NOT_REVIEWED,
                "MANUAL",
                ["evidence_sanitized"],
            ),
            "padded lower case": (
                " fail ",
                ObservationDisposition.UNKNOWN,
                "fail",
                ["invalid_status_code"],
            ),
            "blank": ("   ", ObservationDisposition.UNKNOWN, None, ["invalid_status_code"]),
            "not text": (7, ObservationDisposition.UNKNOWN, None, ["invalid_status_code"]),
        }
        for label, (status, disposition, kept, warnings) in cases.items():
            with self.subTest(label):
                result = ingest([finding(status_code=status)])
                observation = only(result)
                self.assertIs(observation.disposition, disposition)
                self.assertEqual(md(observation).get("status_code"), kept)
                self.assertEqual(codes(result, "warning"), warnings)
                if kept is not None:
                    self.assertIs(
                        STATUS_CODES.get(kept, ObservationDisposition.UNKNOWN), disposition
                    )

    def test_status_id_and_activity_id_never_move_the_disposition(self) -> None:
        for status in ("FAIL", "PASS", "MANUAL"):
            for status_id in (1, 2, 3, 4, 99):
                record = finding(status_code=status, status_id=status_id)
                record["activity_id"] = 3
                with self.subTest(status=status, status_id=status_id):
                    self.assertIs(
                        only(ingest([record])).disposition,
                        only(ingest([finding(status_code=status)])).disposition,
                    )

    def test_activity_id_varied_on_its_own_leaves_the_result_to_the_status_code(self) -> None:
        # Sol CR-02 (round 7): every activity the schema defines, Update (2) included, and
        # values it does not.
        expected = {
            "FAIL": ObservationDisposition.OPEN,
            "PASS": ObservationDisposition.PASS,
            "MANUAL": ObservationDisposition.NOT_REVIEWED,
            "other": ObservationDisposition.UNKNOWN,
        }
        for status, disposition in expected.items():
            for activity_id in (0, 1, 2, 3, 99, "2", None):
                with self.subTest(status=status, activity_id=activity_id):
                    record = finding(status_code=status)
                    record["activity_id"] = activity_id
                    self.assertIs(only(ingest([record])).disposition, disposition)


class MutedFindingTests(unittest.TestCase):
    def test_a_muted_fail_stays_open_flagged_with_a_warning(self) -> None:
        result = ingest([finding(status_id=3)])
        observation = only(result)
        self.assertIs(observation.disposition, ObservationDisposition.OPEN)
        self.assertEqual(md(observation)["suppressed"], "true")
        self.assertEqual(codes(result, "warning"), ["results_suppressed"])

    def test_a_muted_pass_stays_pass(self) -> None:
        observation = only(ingest([finding(status_code="PASS", status_id=3)]))
        self.assertIs(observation.disposition, ObservationDisposition.PASS)
        self.assertEqual(md(observation)["suppressed"], "true")

    def test_only_the_integer_three_is_muted(self) -> None:
        # Sol F-01 (round 4): 99, OCSF's "Other", is an integer that does not mute either.
        for status_id in (1, 2, 4, 99, "3", 3.0, True, None):
            with self.subTest(status_id=status_id):
                result = ingest([finding(status_id=status_id)])
                self.assertEqual(md(only(result))["suppressed"], "false")
                self.assertNotIn("results_suppressed", codes(result, "warning"))


# *--- Severity (ruling K) ---*


class SeverityTests(unittest.TestCase):
    def test_severity_id_maps_to_the_source_severity(self) -> None:
        expected = {
            1: SourceSeverity.INFORMATIONAL,
            2: SourceSeverity.LOW,
            3: SourceSeverity.MEDIUM,
            4: SourceSeverity.HIGH,
            5: SourceSeverity.CRITICAL,
            6: SourceSeverity.CRITICAL,
        }
        for severity_id, severity in expected.items():
            with self.subTest(severity_id=severity_id):
                self.assertIs(
                    only(ingest([finding(severity_id=severity_id)])).source_severity, severity
                )

    def test_anything_else_is_unknown(self) -> None:
        for severity_id in (0, 7, 99, -1, True, 3.0, "3", None):
            with self.subTest(severity_id=severity_id):
                self.assertIs(
                    only(ingest([finding(severity_id=severity_id)])).source_severity,
                    SourceSeverity.UNKNOWN,
                )


# *--- Repeats (ruling L) ---*


class FoldTests(unittest.TestCase):
    def test_two_records_of_one_check_on_one_resource_fold(self) -> None:
        records = [
            finding(status_code="PASS", time=RUN_SECONDS + 60, severity_id=2),
            finding(status_code="FAIL", time=RUN_SECONDS, severity_id=4),
        ]
        result = ingest(records)
        observation = only(result)
        self.assertIs(observation.disposition, ObservationDisposition.OPEN)
        self.assertEqual(observation.observed_at, RUN_INSTANT)
        self.assertIs(observation.source_severity, SourceSeverity.HIGH)
        self.assertEqual(md(observation)["occurrence_count"], "2")
        self.assertEqual(md(observation)["status_code"], "FAIL")
        self.assertEqual(md(observation)["time"], str(RUN_SECONDS))
        self.assertEqual(codes(result, "info"), ["results_collapsed"])
        self.assertEqual(codes(result, "warning"), [])

    def test_the_worst_disposition_wins(self) -> None:
        cases = (
            (("PASS", "MANUAL"), ObservationDisposition.NOT_REVIEWED),
            (("PASS", "other"), ObservationDisposition.UNKNOWN),
            (("MANUAL", "other"), ObservationDisposition.UNKNOWN),
            (("other", "FAIL"), ObservationDisposition.OPEN),
            (("PASS", "PASS"), ObservationDisposition.PASS),
        )
        for statuses, disposition in cases:
            with self.subTest(statuses=statuses):
                records = [finding(status_code=status) for status in statuses]
                self.assertIs(only(ingest(records)).disposition, disposition)

    def test_a_muted_copy_flags_the_fold(self) -> None:
        observation = only(ingest([finding(status_id=1), finding(status_id=3)]))
        self.assertEqual(md(observation)["suppressed"], "true")

    def test_differing_regions_names_or_types_warn(self) -> None:
        other_type = finding()
        other_type["resources"][0]["type"] = "AwsKmsKey"
        cases = {
            "region": ([finding(region="us-east-1"), finding(region="eu-west-1")], "region"),
            "name": ([finding(name="a"), finding(name="b")], "resource name"),
            "type": ([finding(), other_type], "resource type"),
            "both": (
                [finding(name="a", region="us-east-1"), finding(name="b", region="eu-west-1")],
                "region, resource name",
            ),
        }
        for label, (records, detail) in cases.items():
            with self.subTest(label):
                result = ingest(records)
                only(result)
                (warning,) = [i for i in result.diagnostics if i.code == "folded_records_differ"]
                self.assertTrue(warning.message.endswith(f"; first: {detail})"), warning.message)
        result = ingest([finding(), finding()])
        self.assertNotIn("folded_records_differ", codes(result, "warning"))

    def test_records_that_differ_only_past_the_cap_or_in_cleaned_text_still_warn(self) -> None:
        # Sol C4: the comparison reads each value before sanitizing and the 512-character cap,
        # so two values the cleaning makes equal are still two values.
        long = "r" * 600
        cases = {
            "region past the cap": ("region", long + "a", long + "b", "region"),
            "name past the cap": ("name", long + "a", long + "b", "resource name"),
            "type past the cap": ("type", long + "a", long + "b", "resource type"),
            "region by a format character": ("region", "us-east-1", "us-east\u200b-1", "region"),
            "name by a control character": ("name", "logs", "lo\u0007gs", "resource name"),
        }
        for label, (member, first, second, detail) in cases.items():
            with self.subTest(label):
                records = [finding(), finding()]
                records[0]["resources"][0][member] = first
                records[1]["resources"][0][member] = second
                result = ingest(records)
                observation = only(result)
                self.assertEqual(md(observation)["occurrence_count"], "2")
                (warning,) = [i for i in result.diagnostics if i.code == "folded_records_differ"]
                self.assertTrue(warning.message.endswith(f"; first: {detail})"), warning.message)
        padded = [finding(region="us-east-1"), finding(region="  us-east-1 ")]
        self.assertNotIn("folded_records_differ", codes(ingest(padded), "warning"))

    def test_each_kept_value_comes_from_the_record_the_ruling_names(self) -> None:
        # Sol F1, M15, M16 and CR-01, CR-09 (round 3), Claude F4 and F5: the first by content,
        # the earliest of all, the first and the earliest with the kept result, and the
        # strongest are four different records, so a value kept from the wrong one shows.
        def record(title: str, status: str, time: int, severity: int, region: str) -> Any:
            built = finding(status_code=status, time=time, severity_id=severity, region=region)
            built["finding_info"]["title"] = f"{title} title"
            built["status_detail"] = f"{title} detail"
            built["time_dt"] = f"{title} time_dt"
            return built

        records = [
            record("a first by content", "MANUAL", RUN_SECONDS + 50, 2, "eu-west-1"),
            record("b earliest of all", "PASS", RUN_SECONDS, 1, "us-east-2"),
            record("c first open", "FAIL", RUN_SECONDS + 600, 3, "ap-south-1"),
            record("d earliest open", "FAIL", RUN_SECONDS * 1000 + 300_250, 5, "ap-south-1"),
        ]
        for order in permutations(range(4)):
            with self.subTest(order=order):
                result = ingest([records[index] for index in order])
                observation = only(result)
                self.assertEqual(observation.title, "a first by content title")
                self.assertEqual(observation.description, "a first by content detail")
                self.assertIs(observation.disposition, ObservationDisposition.OPEN)
                self.assertIs(observation.source_severity, SourceSeverity.CRITICAL)
                self.assertEqual(
                    observation.observed_at, RUN_INSTANT + timedelta(seconds=300, milliseconds=250)
                )
                metadata = md(observation)
                self.assertEqual(metadata["region"], "eu-west-1")
                self.assertEqual(
                    (metadata["time"], metadata["time_dt"], metadata["time_unit"]),
                    (str(RUN_SECONDS * 1000 + 300_250), "d earliest open time_dt", "milliseconds"),
                )
                self.assertEqual(metadata["status_code"], "FAIL")
                self.assertEqual(metadata["occurrence_count"], "4")
                (warning,) = [i for i in result.diagnostics if i.code == "folded_records_differ"]
                self.assertIn(f"[{order.index(0)}]; first: region)", warning.message)

    def test_a_result_is_never_dated_by_a_record_with_another_result(self) -> None:
        # Sol CR-01 (round 3), Kyle's ruling of 2026-12-11: with no record of the kept result
        # timed there is no clock, however early another result's record is.
        for other in ("PASS", "MANUAL"):
            timed = finding(status_code=other, time=RUN_SECONDS)
            timed["time_dt"] = "time_dt of the timed record"
            timed["finding_info"]["title"] = "a title, first by content"
            for label, value in (("null", None), ("text", "x"), ("absent", ABSENT)):
                untimed = finding(status_code="FAIL", time=None if value is ABSENT else value)
                if value is ABSENT:
                    del untimed["time"]
                untimed["time_dt"] = "time_dt of the open record"
                for order in ((timed, untimed), (untimed, timed)):
                    with self.subTest(other=other, time=label, first=order[0]["status_code"]):
                        result = ingest(list(order))
                        if order[0] is untimed:
                            # A first record with no integer time is refused by release.
                            self.assertTrue(result.format_rejected)
                            continue
                        observation = only(result)
                        self.assertIs(observation.disposition, ObservationDisposition.OPEN)
                        self.assertIsNone(observation.observed_at)
                        metadata = md(observation)
                        self.assertEqual(metadata["status_code"], "FAIL")
                        self.assertEqual(metadata["time_dt"], "time_dt of the open record")
                        self.assertNotIn("time_unit", metadata)
                        self.assertEqual(metadata.get("time"), '"x"' if value == "x" else None)
                        self.assertNotIn(str(RUN_SECONDS), observation.to_canonical_json())
                        self.assertIn("source_timestamp_missing", codes(result, "warning"))

    def test_a_report_and_a_coverage_run_publish_no_borrowed_instant(self) -> None:
        # Sol CR-01 (round 3): the untimed open fold needs an attestation to report, and with
        # one it is dated by the attestation; it verifies no coverage clock either way.
        attested = datetime(2025, 12, 11, 1, 2, 3, tzinfo=UTC)
        borrowed = stamp(RUN_INSTANT + timedelta(seconds=7))
        resource_id = f"acct:aws:{ACCOUNT}/{BUCKET_ARN}"
        inventory_document = {
            "schema": "complyroll.inventory",
            "schemaVersion": 1,
            "name": "borrowed-clock",
            "resources": [
                {
                    "resourceType": "cloud",
                    "resourceId": resource_id,
                    "machineBased": True,
                    "driftLikely": True,
                    "expectedSince": "2025-12-01T00:00:00Z",
                }
            ],
        }
        for other in ("PASS", "MANUAL"):
            records = [
                finding(status_code=other, time=RUN_SECONDS + 7),
                finding(status_code="FAIL", time=None),
            ]
            with self.subTest(other=other), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / NAME
                path.write_text(json.dumps(records), encoding="utf-8")
                inventory_path = Path(directory) / "inventory.json"
                inventory_path.write_text(json.dumps(inventory_document), encoding="utf-8")
                inventory = load_inventory(inventory_path)
                options = dataclasses.replace(golden_options(), inventory=inventory)
                with self.assertRaisesRegex(ReportCompileError, "no source timestamp"):
                    compile_vdt_report([path], options=options)
                options = dataclasses.replace(options, detected_at_attestation=attested)
                report = compile_vdt_report([path], options=options)
                text, markdown = report.to_json(), report.to_markdown()
                self.assertNotIn(borrowed, text)
                self.assertNotIn(borrowed, markdown)
                document = json.loads(text)
                (vulnerability,) = document["vulnerabilities"]
                self.assertEqual(vulnerability["detection"]["detectedAt"], stamp(attested))
                (resource,) = document["x-complyroll"]["coverage"]["resources"]
                self.assertEqual(resource["resourceId"], resource_id)
                self.assertIsNone(resource["lastVerified"])
                self.assertIsNone(resource["lastExamined"])
                self.assertEqual(resource["untimed"], 1)
                self.assertEqual({clock["status"] for clock in resource["clocks"]}, {"missing"})

    def test_equal_clocks_keep_the_first_by_content(self) -> None:
        # Sol CR-10 (round 3): one instant written in seconds and in milliseconds, with two
        # time_dt values, keeps the clock keys of the first by content in either input order.
        first = finding(time=RUN_SECONDS)
        first["finding_info"]["title"] = "a title, first by content"
        first["time_dt"] = "time_dt of the first"
        second = finding(time=RUN_SECONDS * 1000)
        second["finding_info"]["title"] = "b title, second by content"
        second["time_dt"] = "time_dt of the second"
        for order in ((first, second), (second, first)):
            with self.subTest(first=order[0]["time_dt"]):
                observation = only(ingest(list(order)))
                self.assertEqual(observation.observed_at, RUN_INSTANT)
                metadata = md(observation)
                self.assertEqual(
                    (metadata["time"], metadata["time_dt"], metadata["time_unit"]),
                    (str(RUN_SECONDS), "time_dt of the first", "seconds"),
                )

    def test_the_status_code_and_its_cut_come_only_from_the_worst_record(self) -> None:
        # Claude CF2 (round 3, M25 and M68): the status code and its cut entry follow the
        # record whose disposition is kept, never the first by content.
        def record(title: str, status: Any) -> dict[str, Any]:
            built = finding(status_code=status)
            if status is ABSENT:
                del built["status_code"]
            built["finding_info"]["title"] = title
            return built

        long_code = "X" * 600
        cases: dict[str, tuple[Any, Any, str | None, list[str] | None]] = {
            "worst has no status code": ("PASS", ABSENT, None, None),
            "worst has a null status code": ("PASS", None, None, None),
            "first by content cut, worst not": (long_code, "FAIL", "FAIL", None),
            "worst cut, first by content not": (
                "PASS",
                long_code,
                truncate(long_code, 512),
                ["status_code"],
            ),
        }
        for label, (first_status, worst_status, kept, cut) in cases.items():
            first = record("a title, first by content", first_status)
            worst = record("b title, worst", worst_status)
            for order in ((first, worst), (worst, first)):
                with self.subTest(label, first=order[0]["finding_info"]["title"]):
                    observation = only(ingest(list(order)))
                    self.assertEqual(observation.title, "a title, first by content")
                    metadata = md(observation)
                    self.assertEqual(metadata.get("status_code"), kept)
                    listed = metadata.get("truncated")
                    self.assertEqual(None if listed is None else json.loads(listed), cut)

    def test_record_order_never_reaches_the_folded_content_or_the_resource_id(self) -> None:
        # Sol C2 (round 2): the digest is of the file's bytes, so each order is a new artifact
        # with new observation ids; what the fold keeps, the resource id among it, never moves.
        records = [
            finding(status_code="PASS", region="eu-west-1", time=RUN_SECONDS + 5),
            finding(status_code="FAIL", region="us-east-1", time=RUN_SECONDS + 9),
            finding(status_code="MANUAL", name="other", time=RUN_SECONDS + 1, status_id=3),
        ]
        reference = only(ingest(records))
        observation_ids = set()
        for order in permutations(records):
            with self.subTest(order=[record["status_code"] for record in order]):
                observation = only(ingest(list(order)))
                self.assertEqual(content(observation), content(reference))
                self.assertEqual(observation.resource, reference.resource)
                observation_ids.add(observation.observation_id)
        self.assertEqual(len(observation_ids), 6)

    def test_the_collapse_paths_follow_content_order_not_file_order(self) -> None:
        # Sol F-02 (round 4): titles that sort against file order put the records in content
        # order [1], [2], [0]; the first is kept and the other two are named in that order.
        records: list[dict[str, Any]] = []
        for title in ("title c", "title a", "title b"):
            record = finding()
            record["finding_info"]["title"] = title
            records.append(record)
        result = ingest(records)
        self.assertEqual(only(result).title, "title a")
        (collapsed,) = [item for item in result.diagnostics if item.code == "results_collapsed"]
        self.assertIn("(2 occurrences: [2], [0])", collapsed.message)

    def test_the_kept_cut_list_names_time_dt_only_from_the_clock_record(self) -> None:
        # Claude CF2: time_dt comes from the record whose clock is kept, and so does its cut,
        # whichever record is first by content.
        long_dt = "2" * 600
        cases = {
            "first by content cut": (long_dt, "short", False),
            "clock record cut": ("short", long_dt, True),
        }
        for label, (first_dt, clock_dt, named) in cases.items():
            first_by_content = finding(time=RUN_SECONDS + 60)
            first_by_content["finding_info"]["title"] = "a title, first by content"
            first_by_content["time_dt"] = first_dt
            clock = finding(time=RUN_SECONDS)
            clock["finding_info"]["title"] = "b title, earliest"
            clock["time_dt"] = clock_dt
            for order in ((first_by_content, clock), (clock, first_by_content)):
                with self.subTest(label, first=order[0]["finding_info"]["title"]):
                    observation = only(ingest(list(order)))
                    self.assertEqual(observation.title, "a title, first by content")
                    metadata = md(observation)
                    self.assertEqual(metadata["time"], str(RUN_SECONDS))
                    self.assertEqual(metadata["time_dt"] != "short", named)
                    kept = json.loads(metadata.get("truncated", "[]"))
                    self.assertEqual("time_dt" in kept, named, kept)

    def test_equal_titles_break_the_tie_on_the_description_then_the_metadata(self) -> None:
        # Sol F1 (round 5): with equal titles the content order falls to the description and
        # then to the retained metadata, so a reversed pair that differs only there keeps the
        # same values in both orders; dropping either from the sort key once kept file order.
        default = f"synthetic detail for {CHECK}"
        cases: dict[str, tuple[str, Any, Any, tuple[str, str, str]]] = {
            "description": ("description", "b detail", "a detail", ("a detail", "s3", "us-east-1")),
            "service": (
                "group",
                {"name": "s3"},
                {"name": "a-svc"},
                (default, "a-svc", "us-east-1"),
            ),
            "region": ("region", "us-east-1", "eu-west-1", (default, "s3", "eu-west-1")),
        }
        for label, (member, first, second, expected) in cases.items():
            records = [finding(), finding()]
            for record, value in zip(records, (first, second), strict=True):
                if member == "description":
                    record["status_detail"] = value
                else:
                    record["resources"][0][member] = value
            for order in (records, records[::-1]):
                with self.subTest(label, reversed=order is not records):
                    observation = only(ingest(order))
                    self.assertEqual(observation.title, f"synthetic title for {CHECK}")
                    metadata = md(observation)
                    self.assertEqual(
                        (observation.description, metadata["service"], metadata["region"]),
                        expected,
                    )

    def test_the_title_orders_before_the_description(self) -> None:
        # Claude N3 (round 7): ADR 0021 Decision 7 states the order, title first.
        records = [finding(), finding()]
        for record, title, detail in zip(records, "ba", ("a detail", "b detail"), strict=True):
            record["finding_info"]["title"] = title
            record["status_detail"] = detail
        for order in (records, records[::-1]):
            observation = only(ingest(order))
            self.assertEqual((observation.title, observation.description), ("a", "b detail"))

    def test_a_title_that_spells_the_cut_marker_never_ties_with_one_that_was_cut(self) -> None:
        # Sol F1 (round 2): two titles that read the same after the cap, one written with the
        # marker and one cut to it, still order by content, so neither order keeps a cut list.
        cut = "t" * 600
        spelled = truncate(cut, MAX_TITLE_CHARS)
        self.assertEqual(len(spelled), MAX_TITLE_CHARS)
        written, long = finding(), finding()
        written["finding_info"]["title"] = spelled
        long["finding_info"]["title"] = cut
        for order in ((written, long), (long, written)):
            with self.subTest(first="written" if order[0] is written else "cut"):
                observation = only(ingest(list(order)))
                self.assertEqual(observation.title, spelled)
                self.assertNotIn("truncated", md(observation))

    def test_other_checks_or_resources_do_not_fold(self) -> None:
        result = ingest([finding(), finding(check="other"), finding(uid="arn:aws:s3:::b")])
        self.assertEqual(len(result.observations), 3)
        self.assertEqual(codes(result, "info"), [])


# *--- Providers (ruling B) and Format Refusals ---*


class FormatRefusalTests(unittest.TestCase):
    """A file the first record says is not a Prowler cloud findings file is refused unread."""

    def assert_refused(self, document: Any, message: str) -> IngestResult:
        result = ingest(document)
        self.assertEqual(attribution(result), ATTRIBUTION)
        self.assertEqual(
            [(item.code, item.message) for item in result.errors],
            [("artifact_parse_failed", message)],
        )
        self.assertTrue(result.format_rejected)
        self.assertEqual(result.observations, ())
        classification = classify_ingest(result)
        assert classification is not None
        self.assertIs(classification.reason, UnmintableReason.FORMAT_REJECTED)
        return result

    def test_the_three_cloud_providers_are_read(self) -> None:
        for provider in ("aws", "azure", "gcp"):
            with self.subTest(provider=provider):
                self.assertTrue(ingest([finding(provider=provider)]).successful)

    def test_the_read_providers_are_exactly_the_three(self) -> None:
        # Sol F2 and M19: a sampled refusal list cannot show that nothing was added.
        self.assertEqual(READ_PROVIDERS, frozenset({"aws", "azure", "gcp"}))
        self.assertIs(ocsf_module.READ_PROVIDERS, READ_PROVIDERS)

    def test_every_other_provider_is_refused_by_name(self) -> None:
        for provider in ("kubernetes", "iac", "image", "llm", "m365", "github", "AWS", "Aws"):
            with self.subTest(provider=provider):
                self.assert_refused(
                    [finding(provider=provider)],
                    f"Prowler provider '{provider}' is not read; this build reads aws, azure "
                    "and gcp findings",
                )

    def test_a_record_without_a_cloud_provider_is_refused_as_kubernetes_is(self) -> None:
        kubernetes = without(finding(), "cloud")
        kubernetes["metadata"]["profiles"] = ["container", "datetime"]
        for label, record in (
            ("no cloud", kubernetes),
            ("no provider", without(finding(), "cloud", "provider")),
            ("null provider", finding(provider=None)),
            # Claude F8: an empty provider names none, so it takes the fixed message.
            ("empty provider", finding(provider="")),
        ):
            with self.subTest(label):
                self.assert_refused([record], NO_PROVIDER_REFUSAL)

    def test_the_provider_is_checked_before_the_release_floor(self) -> None:
        # Claude F5 (round 4): ADR 0021 Decision 1 orders the provider before the release
        # floor, so a record failing both is told about its provider.
        for label, time in (("absent", ABSENT), ("null", None), ("text", str(RUN_SECONDS))):
            unread = finding(provider="iac")
            no_provider = without(finding(), "cloud", "provider")
            for record in (unread, no_provider):
                if time is ABSENT:
                    del record["time"]
                else:
                    record["time"] = time
            with self.subTest(time=label):
                self.assert_refused(
                    [unread],
                    "Prowler provider 'iac' is not read; this build reads aws, azure and gcp "
                    "findings",
                )
                self.assert_refused([no_provider], NO_PROVIDER_REFUSAL)

    def test_any_other_falsy_provider_is_refused_by_its_value(self) -> None:
        for value, shown in ((0, "0"), (False, "False"), ([], "[]"), ({}, "{}"), (" ", "' '")):
            with self.subTest(value=value):
                self.assert_refused(
                    [finding(provider=value)],
                    f"Prowler provider {shown} is not read; this build reads aws, azure and gcp "
                    "findings",
                )

    def test_a_provider_name_is_quoted_and_cut_in_the_refusal(self) -> None:
        result = self.assert_refused(
            [finding(provider="ia\u202ec")],
            "Prowler provider 'ia\\u202ec' is not read; this build reads aws, azure and gcp "
            "findings",
        )
        self.assertNotIn("\u202e", result.errors[0].message)
        long = ingest([finding(provider="p" * 2000)])
        self.assertTrue(long.format_rejected)
        self.assertIn("'ppp", long.errors[0].message)
        self.assertIn("...[truncated] is not read", long.errors[0].message)
        self.assertLess(len(long.errors[0].message), 600)
        self.assert_refused(
            [finding(provider=7)],
            "Prowler provider 7 is not read; this build reads aws, azure and gcp findings",
        )

    def test_a_first_record_from_another_class_or_product_is_refused(self) -> None:
        cases: dict[str, Any] = {}
        for label, value in (("vulnerability", 2002), ("text", "2004"), ("float", 2004.0)):
            record = finding()
            record["class_uid"] = value
            cases[f"class {label}"] = record
        for label, value in (("security hub", "Security Hub"), ("lower", "prowler")):
            record = finding()
            record["metadata"]["product"]["name"] = value
            cases[f"product {label}"] = record
        cases["no product"] = without(finding(), "metadata", "product")
        foreign_compliance = finding()
        foreign_compliance["class_uid"] = 2003
        foreign_compliance["metadata"]["product"]["name"] = "Security Hub"
        cases["another product's compliance finding"] = foreign_compliance
        cases["not an object"] = "finding"
        cases["an array"] = [finding()]
        for label, record in cases.items():
            with self.subTest(label):
                self.assert_refused([record, finding()], NOT_PROWLER_REFUSAL)

    def test_a_prowler_compliance_file_is_refused_by_name(self) -> None:
        record = finding()
        record["class_uid"] = 2003
        record["class_name"] = "Compliance Finding"
        self.assert_refused([record], COMPLIANCE_REFUSAL)

    def test_the_format_gate_runs_before_the_record_bound(self) -> None:
        # A compliance file holds one record per finding per requirement, so it is the file
        # most likely to pass the record bound; it must still be refused by name (ruling R).
        record = finding()
        record["class_uid"] = 2003
        record["class_name"] = "Compliance Finding"
        result = ingest([record, record, record], limits=IngestLimits(max_results_per_run=2))
        self.assertTrue(result.format_rejected)
        self.assertEqual(
            [(item.code, item.message) for item in result.errors],
            [("artifact_parse_failed", COMPLIANCE_REFUSAL)],
        )

    def test_a_refusal_exits_one_and_records_nothing_under_the_flag(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "k8s.ocsf.json"
            path.write_text(json.dumps([without(finding(), "cloud")]), encoding="utf-8")
            database = Path(directory) / "history.db"
            for flag in ([], ["--record-failed-imports"]):
                with self.subTest(flag=flag):
                    code, _, err = run_cli(["ingest", str(path), "--db", str(database), *flag])
                    self.assertEqual(code, 1)
                    self.assertIn(NO_PROVIDER_REFUSAL, err)
                    self.assertNotIn("VDR-CSO-FAV", err)
            self.assertFalse(database.exists())


# *--- Later Records (ruling P) ---*


class LaterRecordTests(unittest.TestCase):
    """A later record that breaks the file's shape fails the whole reading, withheld."""

    def assert_withheld(self, bad: Any, code: str) -> IngestResult:
        result = ingest([finding(check="first"), bad])
        self.assertEqual([item.code for item in result.errors], [code])
        self.assertIn(code, CONTENT_CODES)
        self.assertNotIn(code, UNMINTABLE_CODES)
        self.assertEqual(result.observations, ())
        self.assertTrue(result.withheld)
        self.assertFalse(result.format_rejected)
        classification = classify_ingest(result)
        assert classification is not None
        self.assertIs(classification.reason, UnmintableReason.PARTIAL_READING)
        return result

    def test_each_broken_record_is_an_invalid_finding(self) -> None:
        compliance = finding()
        compliance["class_uid"] = 2003
        # Sol F-05 (round 4): a float class equal to 2004 is not the first record's integer
        # class, as it is not on the first record.
        float_class = finding()
        float_class["class_uid"] = 2004.0
        other_product = finding()
        other_product["metadata"]["product"]["name"] = "Security Hub"
        # Claude CF2 (round 3, M91): a later record's product is compared exactly, as the
        # first record's is.
        lower_product = finding()
        lower_product["metadata"]["product"]["name"] = "prowler"
        two = finding()
        two["resources"].append(copy.deepcopy(two["resources"][0]))
        cases: dict[str, Any] = {
            "not an object": ["x"],
            "another class": compliance,
            "the class as a float": float_class,
            "another product": other_product,
            "the product in lower case": lower_product,
            "another provider": finding(provider="azure"),
            "no provider": without(finding(), "cloud"),
            "no resources": without(finding(), "resources"),
            "empty resources": {**finding(), "resources": []},
            "two resources": two,
            "resource not an object": {**finding(), "resources": ["arn"]},
            "resources not an array": {**finding(), "resources": {"uid": "x"}},
            "blank account": finding(account="  "),
            "missing account": without(finding(), "cloud", "account", "uid"),
            "account not text": finding(account=111122223333),
            "neither uid nor name": finding(uid="", name=""),
        }
        for label, bad in cases.items():
            with self.subTest(label):
                self.assert_withheld(bad, "invalid_finding")

    def test_records_broken_in_different_ways_share_a_summary_true_of_each(self) -> None:
        # Sol CR-01 (round 7): the first record's reason once stood as the summary of every
        # path, so a file with two faults named one fault for both. The summary now holds for
        # each path, and the first one's reason is labelled as the first's.
        other_class = finding()
        other_class["class_uid"] = 2003
        no_resource = {**finding(), "resources": []}
        class_reason = "class_uid is not 2004, the first record's class"
        resource_reason = "resources is not an array of exactly one object"
        summary = "finding fails a check every record must pass"
        cases = {
            "class first": (
                [other_class, no_resource],
                f"2 occurrences: [1].class_uid, [2].resources; first: {class_reason}",
            ),
            "resources first": (
                [no_resource, other_class],
                f"2 occurrences: [1].resources, [2].class_uid; first: {resource_reason}",
            ),
            "class alone": ([other_class], f"1 occurrence: [1].class_uid; first: {class_reason}"),
            "resources alone": (
                [no_resource],
                f"1 occurrence: [1].resources; first: {resource_reason}",
            ),
        }
        for label, (bad, places) in cases.items():
            with self.subTest(label):
                result = ingest([finding(check="first"), *bad])
                self.assertEqual(
                    [(item.code, item.message) for item in result.errors],
                    [("invalid_finding", f"{summary} ({places})")],
                )
                self.assertTrue(result.withheld)

    def test_a_record_with_no_check_id_is_check_id_missing(self) -> None:
        values: tuple[tuple[str, Any], ...] = (("empty", ""), ("blank", " "), ("number", 7))
        for label, value in values:
            with self.subTest(label):
                self.assert_withheld(finding(check=value), "check_id_missing")
        with self.subTest("absent"):
            self.assert_withheld(without(finding(), "metadata", "event_code"), "check_id_missing")

    def test_a_first_record_is_held_to_the_same_record_checks(self) -> None:
        result = ingest([finding(check=""), finding(check="second")])
        self.assertEqual([item.code for item in result.errors], ["check_id_missing"])
        self.assertTrue(result.withheld)

    def test_a_sole_broken_record_is_a_recordable_content_failure(self) -> None:
        result = ingest([finding(check="")])
        self.assertEqual(
            sorted(item.code for item in result.errors), ["check_id_missing", "no_observations"]
        )
        self.assertFalse(result.withheld)
        classification = classify_ingest(result)
        assert classification is not None
        self.assertIs(classification.failure_class, FailureClass.CONTENT)

    def test_a_withheld_reading_exits_one_and_is_never_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / NAME
            path.write_text(json.dumps([finding(), finding(account="")]), encoding="utf-8")
            database = Path(directory) / "history.db"
            for flag in ([], ["--record-failed-imports"]):
                with self.subTest(flag=flag):
                    code, _, err = run_cli(["ingest", str(path), "--db", str(database), *flag])
                    self.assertEqual(code, 1)
                    self.assertIn("error: invalid_finding", err)
                    self.assertNotIn("VDR-CSO-FAV", err)
            self.assertFalse(database.exists())


# *--- Empty Array (ruling M) and Limits (ruling G) ---*


class EmptyAndLimitTests(unittest.TestCase):
    def test_an_empty_array_is_a_recordable_content_failure(self) -> None:
        result = ingest([])
        self.assertEqual(attribution(result), ATTRIBUTION)
        self.assertEqual([item.code for item in result.errors], ["no_observations"])
        self.assertFalse(result.format_rejected)
        self.assertFalse(result.withheld)
        classification = classify_ingest(result)
        assert classification is not None
        self.assertIs(classification.failure_class, FailureClass.CONTENT)

    def test_an_empty_array_is_recorded_under_the_flag_and_exits_three(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / NAME
            path.write_text("[]", encoding="utf-8")
            database = Path(directory) / "history.db"
            code, _, err = run_cli(["ingest", str(path), "--db", str(database)])
            self.assertEqual(code, 1)
            code, _, err = run_cli(
                ["ingest", str(path), "--db", str(database), "--record-failed-imports"]
            )
            self.assertEqual(code, 3, err)
            self.assertIn("class content", err)

    def test_a_file_over_the_byte_bound_is_refused_unread_and_never_recordable(self) -> None:
        content = json.dumps([finding()]).encode("utf-8")
        result = ingest_bytes(NAME, content, limits=IngestLimits(max_artifact_bytes=100))
        self.assertIsNone(result.artifact)
        self.assertEqual([item.code for item in result.errors], ["artifact_read_failed"])
        classification = classify_ingest(result)
        assert classification is not None
        self.assertIs(classification.reason, UnmintableReason.NO_DIGEST)

    def test_a_file_over_the_node_bound_takes_the_house_parse_failure(self) -> None:
        # NOTE: Only the byte bound refuses a file unread. The shared dispatcher reports every
        # JSON bound as artifact_parse_failed with a digest, the recordable parse class (ADR 0014;
        # ruled 2026-12-10, ADR 0021).
        result = ingest([finding()], limits=IngestLimits(max_json_nodes=20))
        self.assertEqual(attribution(result), ATTRIBUTION)
        self.assertEqual(
            [(item.code, item.message) for item in result.errors],
            [("artifact_parse_failed", "JSON contains more than 20 values")],
        )
        self.assertFalse(result.format_rejected)

    def test_the_node_bound_runs_before_the_format_gate_at_the_defaults(self) -> None:
        # Sol D1, Claude F1: past 500,000 values a compliance file is never read far enough to
        # be named, so it is a recordable parse failure, not a format refusal.
        compliance = finding()
        compliance["class_uid"] = 2003
        result = ingest([compliance] + [0] * DEFAULT_LIMITS.max_json_nodes)
        self.assertEqual(
            [(item.code, item.message) for item in result.errors],
            [("artifact_parse_failed", "JSON contains more than 500000 values")],
        )
        self.assertFalse(result.format_rejected)
        classification = classify_ingest(result)
        assert classification is not None
        self.assertIs(classification.failure_class, FailureClass.PARSE)

    def test_the_format_gate_runs_before_the_record_bound_at_the_defaults(self) -> None:
        compliance = finding()
        compliance["class_uid"] = 2003
        padding = [0] * DEFAULT_LIMITS.max_results_per_run
        refused = ingest([compliance, *padding])
        self.assertEqual([item.message for item in refused.errors], [COMPLIANCE_REFUSAL])
        self.assertTrue(refused.format_rejected)
        bounded = ingest([finding(), *padding])
        self.assertEqual(
            [item.message for item in bounded.errors],
            ["Prowler OCSF file contains 50001 findings; maximum is 50000"],
        )
        self.assertFalse(bounded.format_rejected)

    def test_a_file_of_exactly_the_record_bound_is_read(self) -> None:
        # Claude F7: the bound refuses only a file past it.
        records = [finding(), finding(check="other")]
        result = ingest(records, limits=IngestLimits(max_results_per_run=2))
        self.assertTrue(result.successful, result.errors)
        self.assertEqual(len(result.observations), 2)

    def test_the_per_observation_ceiling_is_a_guard_of_its_own(self) -> None:
        # Sol F2 (round 2): with the ceiling lowered and the artifact budget left far above the
        # observation, an observation at the ceiling reads and one byte past it is refused.
        reference = only(ingest([finding()]))
        size = len(reference.to_canonical_json().encode("utf-8"))
        self.assertGreater(DEFAULT_LIMITS.max_observation_bytes_per_artifact, 1000 * size)
        with mock.patch.object(ocsf_module, "MAX_OBSERVATION_JSON_BYTES", size):
            self.assertEqual(only(ingest([finding()])).observation_id, reference.observation_id)
        with mock.patch.object(ocsf_module, "MAX_OBSERVATION_JSON_BYTES", size - 1):
            result = ingest([finding()])
        self.assertEqual([item.code for item in result.errors], ["artifact_parse_failed"])
        self.assertIn(
            f"is {size} bytes of canonical JSON; maximum is {size - 1}", result.errors[0].message
        )
        self.assertEqual(result.observations, ())

    def test_the_record_and_observation_bounds_fail_closed(self) -> None:
        records = [finding(), finding(check="other")]
        result = ingest(records, limits=IngestLimits(max_results_per_run=1))
        self.assertEqual(
            [item.message for item in result.errors],
            ["Prowler OCSF file contains 2 findings; maximum is 1"],
        )
        self.assertFalse(result.format_rejected)
        result = ingest(records, limits=IngestLimits(max_observations_per_artifact=1))
        self.assertEqual(
            [item.message for item in result.errors],
            ["artifact yields more than 1 observations"],
        )
        result = ingest(records, limits=IngestLimits(max_observation_bytes_per_artifact=100))
        self.assertEqual([item.code for item in result.errors], ["artifact_parse_failed"])

    def test_the_observation_byte_budget_accumulates_across_observations(self) -> None:
        # Sol F-03 (round 4): each observation fits the budget alone, so only a running sum
        # refuses the pair, and neither observation is returned.
        records = [finding(), finding(check="other")]
        sizes = [
            len(observation.to_canonical_json().encode("utf-8"))
            for observation in ingest(records).observations
        ]
        self.assertEqual(len(sizes), 2)
        budget = max(sizes)
        self.assertLess(budget, sum(sizes))
        for record in records:
            with self.subTest(alone=record["metadata"]["event_code"]):
                limits = IngestLimits(max_observation_bytes_per_artifact=budget)
                alone = ingest([record], limits=limits)
                self.assertTrue(alone.successful, alone.errors)
        result = ingest(records, limits=IngestLimits(max_observation_bytes_per_artifact=budget))
        self.assertEqual(
            [(item.code, item.message) for item in result.errors],
            [
                (
                    "artifact_parse_failed",
                    f"artifact yields more than {budget} bytes of observation JSON",
                )
            ],
        )
        self.assertEqual(result.observations, ())


# *--- Report Path and Stigroll ---*


class CommandLineTests(unittest.TestCase):
    def test_ingest_and_report_read_a_prowler_file(self) -> None:
        records = [
            finding(),
            finding(check="iam_root_mfa_enabled", uid=f"arn:aws:iam::{ACCOUNT}:root"),
            finding(check="s3_bucket_public_access", status_code="PASS"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / NAME
            path.write_text(json.dumps(records), encoding="utf-8")
            database = Path(directory) / "history.db"
            code, out, err = run_cli(["ingest", str(path), "--db", str(database)])
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(out, f"{NAME}: recorded 3 observation(s)\n")

            output = Path(directory) / "vdt.json"
            code, _, err = run_cli(["report", "vdt", str(path), *REPORT_OPTIONS, "-o", str(output)])
            self.assertEqual(code, 0, err)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(len(report["vulnerabilities"]), 2)

    def test_stigroll_names_and_skips_a_prowler_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / NAME
            path.write_text(json.dumps([finding()]), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = stigroll.main([str(path)])
        self.assertEqual(code, 1)
        self.assertEqual(
            err.getvalue(),
            f"warning: {NAME} is a Prowler OCSF findings file; stigroll rolls up STIG "
            "checklists only, skipping\nerror: no findings parsed from any input\n",
        )


class ModuleSurfaceTests(unittest.TestCase):
    def test_the_adapter_reads_only_the_parsed_document(self) -> None:
        source = Path(ocsf_module.__file__).read_text(encoding="utf-8")
        for forbidden in ("open(", "urllib", "socket", "subprocess", "import os"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)

    def test_a_parse_runs_with_file_process_and_network_access_blocked(self) -> None:
        # Sol F3: a behavioural check beside the source scan, so an imported helper that
        # opened a file or a socket during a parse would fail here.
        records = [finding(), finding(uid=""), finding(check="other", time=None)]
        reference = ingest(records)
        assert reference.artifact is not None

        def refuse(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("the adapter reached outside the parsed document")

        targets = (
            "builtins.open",
            "io.open",
            "os.open",
            "socket.socket",
            "socket.create_connection",
            "subprocess.Popen",
            "urllib.request.urlopen",
        )
        with ExitStack() as stack:
            for target in targets:
                stack.enter_context(mock.patch(target, refuse))
            output = ProwlerOcsfAdapter().parse(
                ParsedDocument("json", records), reference.artifact, ingested_at=NOW
            )
        self.assertEqual(output.observations, reference.observations)
        self.assertEqual(output.diagnostics, reference.diagnostics)


# *--- Producer Fixtures (step 2) ---*

FIXTURES = Path(__file__).parent / "fixtures"
AWS_FIXTURE = "prowler-aws.ocsf.json"
AZURE_FIXTURE = "prowler-azure.ocsf.json"
GCP_FIXTURE = "prowler-gcp.ocsf.json"
LEGACY_FIXTURE = "prowler-4.2.1-aws.ocsf.json"
IAC_FIXTURE = "prowler-iac.ocsf.json"
KUBERNETES_FIXTURE = "prowler-kubernetes.ocsf.json"
COMPLIANCE_FIXTURE = "prowler-compliance-cis-3.0-aws.ocsf.json"
LONG_ID_FIXTURE = "prowler-long-id.ocsf.json"
READ_FIXTURES = (AWS_FIXTURE, AZURE_FIXTURE, GCP_FIXTURE)
REFUSED_FIXTURES = (
    LEGACY_FIXTURE,
    IAC_FIXTURE,
    KUBERNETES_FIXTURE,
    COMPLIANCE_FIXTURE,
    LONG_ID_FIXTURE,
)
# Each run's instant from its integer time, and the host's UTC offset its naive time_dt shows.
AWS_RUN = datetime(2025, 12, 8, 16, 14, 27, tzinfo=UTC)
AZURE_RUN = datetime(2025, 12, 9, 8, 41, 5, tzinfo=UTC)
GCP_RUN = datetime(2025, 12, 10, 22, 3, 51, tzinfo=UTC)
HOST_OFFSETS = {
    AWS_FIXTURE: timedelta(hours=-7),
    AZURE_FIXTURE: timedelta(hours=1),
    GCP_FIXTURE: timedelta(0),
}
OPEN = ObservationDisposition.OPEN
PASS = ObservationDisposition.PASS
NOT_REVIEWED = ObservationDisposition.NOT_REVIEWED
AZURE_SUBSCRIPTION = "3d9e7a10-5c2b-4f8e-a1d6-7b4c0e2f9a85"
AZURE_GROUP = f"/subscriptions/{AZURE_SUBSCRIPTION}/resourceGroups/rg-web-example-test/providers"

_Pinned = tuple[str, str, str, str, ObservationDisposition, datetime]

# Observation id, check id, resource id, context key, disposition and observed time of every
# observation a read fixture yields, in output order. A changed id or fixture byte fails here.
PINNED_OBSERVATIONS: dict[str, tuple[_Pinned, ...]] = {
    AWS_FIXTURE: (
        (
            "obs-e479b0c39bab6a7711eb106e02d505e9999799d3a7dbef5fea3da263a77701ae",
            "account_maintain_current_contact_details",
            "acct:aws:111122223333/arn:aws:iam::111122223333:root",
            "prowler|aws",
            NOT_REVIEWED,
            AWS_RUN,
        ),
        (
            "obs-59c6ab01963b45bb1f9aea3276eb5f916c8ca4456ce867285fa463acb267c576",
            "cloudwatch_log_group_retention_policy_specific_days_enabled",
            "acct:aws:111122223333/arn:aws:logs:us-east-1:111122223333:log-group:"
            "/app/orders.example.test:*",
            "prowler|aws",
            OPEN,
            AWS_RUN,
        ),
        (
            "obs-a74ff59faac80476a29e86596d78d6ec414b2f7caab83b91cad3dab5b9350a35",
            "iam_root_mfa_enabled",
            "acct:aws:111122223333/arn:aws:iam::111122223333:root",
            "prowler|aws",
            OPEN,
            AWS_RUN,
        ),
        (
            "obs-3cb2b9575598ece41a85f2c9438cd5cfa7f3dd50236bb29100f86d513e1cff34",
            "s3_bucket_default_encryption",
            "acct:aws:111122223333/arn:aws:s3:::logs.example.test",
            "prowler|aws",
            PASS,
            AWS_RUN,
        ),
        (
            "obs-a59ff6629a22e38d13e2054160ec47ac5a2bbf8fd1054c4d941d45669fdb729e",
            "s3_bucket_level_public_access_block",
            "acct:aws:111122223333/arn:aws:s3:::assets.example.test",
            "prowler|aws",
            OPEN,
            AWS_RUN,
        ),
    ),
    AZURE_FIXTURE: (
        (
            "obs-4b1fc68950f2e66697b3fee05c46555e5d15399ae5b36cab941cd483388fff20",
            "appinsights_ensure_is_configured",
            f"acct:azure:{AZURE_SUBSCRIPTION}/AppInsights",
            "prowler|azure",
            OPEN,
            AZURE_RUN,
        ),
        (
            "obs-145ef1247062658938587dc3bfbc4f506f35293aaa0542585a1bedefe3c6f9fc",
            "appinsights_ensure_is_configured",
            "acct:azure:sandbox%2Fdev%25test/AppInsights",
            "prowler|azure",
            OPEN,
            AZURE_RUN,
        ),
        (
            "obs-5f584f384024aa850667033dc81510b1abb1e863ff2bb6889886bb8be23dd875",
            "keyvault_rbac_enabled",
            f"acct:azure:{AZURE_SUBSCRIPTION}/{AZURE_GROUP}"
            "/Microsoft.KeyVault/vaults/kv-example-test",
            "prowler|azure",
            PASS,
            AZURE_RUN,
        ),
        (
            "obs-27113eb9a0967552c8a6014ec919a83cfdd91a0f5385dbdb8ac6d8f7f596b537",
            "storage_ensure_minimum_tls_version_12",
            f"acct:azure:{AZURE_SUBSCRIPTION}/{AZURE_GROUP}"
            "/Microsoft.Storage/storageAccounts/stexampletest01",
            "prowler|azure",
            OPEN,
            AZURE_RUN,
        ),
    ),
    GCP_FIXTURE: (
        (
            "obs-4dad01af7bc8d185ec1a4b460b9cbe87a755cdc7f31af43668119a3481d3f091",
            "apikeys_key_exists",
            "acct:gcp:example-project-1/example-project-1",
            "prowler|gcp",
            PASS,
            GCP_RUN,
        ),
        (
            "obs-68102d912b53184a4909195564c4f520fa40c768fece8880db3fcdcde7c321a6",
            "cloudsql_instance_automated_backups",
            "acct-name:gcp:example-project-1/us-central1/DatabaseInstance/sql-example-test",
            "prowler|gcp",
            OPEN,
            GCP_RUN,
        ),
        (
            "obs-f22732584ef280ee620f7d323ac21a6351790708b0911598f6ec2b2330209a3e",
            "compute_firewall_ssh_access_from_the_internet_allowed",
            "acct:gcp:example-project-1/4100000000000000001",
            "prowler|gcp",
            OPEN,
            GCP_RUN,
        ),
    ),
}
# Level, code and the coalesced location text of every diagnostic a read fixture raises.
PINNED_DIAGNOSTICS: dict[str, tuple[tuple[str, str, str], ...]] = {
    AWS_FIXTURE: (("warning", "results_suppressed", "(1 occurrence: [4].status_id)"),),
    AZURE_FIXTURE: (),
    GCP_FIXTURE: (
        ("warning", "resource_identity_fallback", "(1 occurrence: [2].resources[0].uid)"),
        ("info", "results_collapsed", "(1 occurrence: [3])"),
    ),
}
# The code, a message fragment and the unmintable reason of each refused fixture. The fragments
# are literal so a reworded refusal fails here too.
PINNED_REFUSALS: dict[str, tuple[str, str, UnmintableReason]] = {
    LEGACY_FIXTURE: (
        "artifact_parse_failed",
        "first record has no integer time; Prowler releases before 4.5.0 write none",
        UnmintableReason.FORMAT_REJECTED,
    ),
    IAC_FIXTURE: (
        "artifact_parse_failed",
        "Prowler provider 'iac' is not read; this build reads aws, azure and gcp findings",
        UnmintableReason.FORMAT_REJECTED,
    ),
    KUBERNETES_FIXTURE: (
        "artifact_parse_failed",
        "first record names no cloud.provider, as a Prowler Kubernetes finding does",
        UnmintableReason.FORMAT_REJECTED,
    ),
    COMPLIANCE_FIXTURE: (
        "artifact_parse_failed",
        "first record is a Prowler OCSF Compliance Finding (class_uid 2003); pass the Prowler "
        "findings file",
        UnmintableReason.FORMAT_REJECTED,
    ),
    LONG_ID_FIXTURE: (
        "identity_input_invalid",
        "(1 occurrence: [1].resources[0]; first: resource id is 576 characters; maximum is 512)",
        UnmintableReason.PARTIAL_READING,
    ),
}
# Member order as py-ocsf-models 0.10.0 declares it: the base event, the finding, then the class.
TOP_LEVEL_KEYS = [
    "message",
    "metadata",
    "severity_id",
    "severity",
    "status",
    "status_code",
    "status_detail",
    "status_id",
    "unmapped",
    "activity_name",
    "activity_id",
    "finding_info",
    "resources",
    "category_name",
    "category_uid",
    "class_name",
    "class_uid",
    "cloud",
    "remediation",
    "risk_details",
    "time",
    "time_dt",
    "type_uid",
    "type_name",
]
# The writer each read fixture follows: the 5.54.0 writer source, or the 5.4.0 samples.
WRITER_SHAPES = {
    AWS_FIXTURE: ("5.54.0", "1.5.0", ["analytic", "created_time", "created_time_dt", "desc"]),
    AZURE_FIXTURE: ("5.4.0", "1.4.0", ["created_time", "created_time_dt", "desc", "product_uid"]),
    GCP_FIXTURE: ("5.4.0", "1.4.0", ["created_time", "created_time_dt", "desc", "product_uid"]),
}
# The only twelve-digit numbers a fixture may hold: AWS documentation account ids and the
# made-up GCP organization.
SYNTHETIC_TWELVE_DIGITS = {"111122223333", "444455556666", "100000000001"}


def fixture_path(name: str) -> Path:
    return FIXTURES / name


def fixture_records(name: str) -> list[dict[str, Any]]:
    records = json.loads(fixture_path(name).read_text(encoding="ascii"))
    assert isinstance(records, list)
    return records


def fixture_result(name: str) -> IngestResult:
    return ingest_stig_artifact(fixture_path(name), ingested_at=NOW)


def pinned_row(observation: Observation) -> _Pinned:
    assert observation.observed_at is not None
    return (
        observation.observation_id,
        observation.source_record_id,
        observation.resource.resource_id,
        observation.context_key,
        observation.disposition,
        observation.observed_at,
    )


def by_check(result: IngestResult, check: str) -> list[Observation]:
    return [item for item in result.observations if item.source_record_id == check]


class FixtureFramingTests(unittest.TestCase):
    """Every fixture is written as Prowler writes a file, so the reader meets the real bytes."""

    def test_every_fixture_has_prowlers_array_framing_byte_for_byte(self) -> None:
        # Prowler writes "[", then each record as model_dump_json(indent=4) joined by ",", then
        # "]", with no newline between records and none at the end.
        for name in READ_FIXTURES + REFUSED_FIXTURES:
            with self.subTest(fixture=name):
                text = fixture_path(name).read_bytes().decode("ascii")
                framed = ",".join(json.dumps(item, indent=4) for item in fixture_records(name))
                self.assertEqual(text, f"[{framed}]")
                self.assertTrue(text.startswith("[{\n    ") and text.endswith("\n}]"))

    def test_read_fixtures_keep_the_writers_member_order_and_version(self) -> None:
        for name, (prowler, ocsf, finding_info_head) in WRITER_SHAPES.items():
            for index, record in enumerate(fixture_records(name)):
                with self.subTest(fixture=name, record=index):
                    self.assertEqual(list(record), TOP_LEVEL_KEYS)
                    self.assertEqual(list(record["finding_info"])[:4], finding_info_head)
                    self.assertEqual(record["metadata"]["product"]["version"], prowler)
                    self.assertEqual(record["metadata"]["version"], ocsf)
                    self.assertEqual(
                        list(record["cloud"]), ["account", "org", "provider", "region"]
                    )

    def test_each_read_record_has_one_resource_and_seconds_beside_naive_local_time(self) -> None:
        for name, offset in HOST_OFFSETS.items():
            for index, record in enumerate(fixture_records(name)):
                with self.subTest(fixture=name, record=index):
                    self.assertEqual(len(record["resources"]), 1)
                    seconds = record["time"]
                    self.assertIs(type(seconds), int)
                    self.assertLess(seconds, SECONDS_CEILING)
                    self.assertEqual(record["finding_info"]["created_time"], seconds)
                    self.assertEqual(record["finding_info"]["created_time_dt"], record["time_dt"])
                    local = datetime.fromisoformat(record["time_dt"])
                    self.assertIsNone(local.tzinfo)
                    self.assertNotEqual(local.microsecond, 0)
                    instant = datetime.fromtimestamp(seconds, UTC).replace(tzinfo=None)
                    self.assertEqual(local.replace(microsecond=0) - instant, offset)

    def test_refused_fixtures_carry_the_shape_they_are_refused_for(self) -> None:
        legacy = fixture_records(LEGACY_FIXTURE)
        self.assertTrue(all("time" not in item and "event_time" in item for item in legacy))
        self.assertEqual(legacy[0]["metadata"]["product"]["version"], "4.2.1")
        self.assertIsInstance(legacy[0]["finding_info"]["created_time"], str)
        (iac,) = fixture_records(IAC_FIXTURE)
        self.assertEqual((iac["cloud"]["provider"], iac["cloud"]["account"]["uid"]), ("iac", "iac"))
        self.assertEqual(iac["resources"][0]["uid"], iac["resources"][0]["name"])
        (kubernetes,) = fixture_records(KUBERNETES_FIXTURE)
        self.assertNotIn("cloud", kubernetes)
        self.assertEqual(kubernetes["metadata"]["profiles"], ["container", "datetime"])
        self.assertIn("namespace", kubernetes["resources"][0])
        compliance = fixture_records(COMPLIANCE_FIXTURE)
        self.assertEqual({item["class_uid"] for item in compliance}, {2003})
        self.assertEqual(len({item["metadata"]["event_code"] for item in compliance}), 1)
        self.assertTrue(all("cloud" not in item for item in compliance))
        good, long = fixture_records(LONG_ID_FIXTURE)
        self.assertEqual(len(long["resources"][0]["uid"]), 554)
        self.assertTrue(long["resources"][0]["uid"].startswith("arn:aws:iam::111122223333:role/"))
        self.assertLess(len(good["resources"][0]["uid"]), MAX_IDENTITY_CHARS)

    def test_fixture_data_is_synthetic(self) -> None:
        for name in READ_FIXTURES + REFUSED_FIXTURES:
            with self.subTest(fixture=name):
                text = fixture_path(name).read_text(encoding="ascii")
                numbers = set(re.findall(r"(?<!\d)\d{12}(?!\d)", text))
                self.assertLessEqual(numbers, SYNTHETIC_TWELVE_DIGITS)
                hosts = set(re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io)\b", text))
                self.assertEqual(hosts, set())
                self.assertNotIn("<", text)


class ProducerFixturePinTests(unittest.TestCase):
    """Each read fixture yields its pinned observations and diagnostics, and nothing else."""

    results: dict[str, IngestResult]

    @classmethod
    def setUpClass(cls) -> None:
        cls.results = {name: fixture_result(name) for name in READ_FIXTURES}

    def test_every_read_fixture_yields_its_pinned_observations_in_order(self) -> None:
        for name, expected in PINNED_OBSERVATIONS.items():
            with self.subTest(fixture=name):
                observed = tuple(pinned_row(item) for item in self.results[name].observations)
                self.assertEqual(observed, expected)

    def test_every_read_fixture_raises_only_its_pinned_diagnostics(self) -> None:
        for name, expected in PINNED_DIAGNOSTICS.items():
            with self.subTest(fixture=name):
                diagnostics = self.results[name].diagnostics
                self.assertEqual(
                    [(item.level.value, item.code) for item in diagnostics],
                    [(level, code) for level, code, _ in expected],
                )
                for diagnostic, (_, _, where) in zip(diagnostics, expected, strict=True):
                    self.assertTrue(diagnostic.message.endswith(where), diagnostic.message)
                    self.assertEqual(diagnostic.location, name)

    def test_every_observation_is_a_well_formed_prowler_cloud_record(self) -> None:
        for name, result in self.results.items():
            with self.subTest(fixture=name):
                self.assertTrue(result.successful, result.errors)
                self.assertFalse(result.withheld)
                self.assertEqual(attribution(result), ATTRIBUTION)
            for observation in result.observations:
                with self.subTest(fixture=name, observation=observation.observation_id):
                    self.assertEqual(observation.observation_id, observation.derived_observation_id)
                    self.assertEqual(
                        (observation.source_type, observation.source_tool),
                        (OCSF_SOURCE_TYPE, PROWLER_SOURCE_TOOL),
                    )
                    self.assertEqual(observation.resource.resource_type, CLOUD_RESOURCE_TYPE)
                    keys = [key for key, _value in observation.source_metadata]
                    self.assertEqual(keys, sorted(keys))
                    self.assertLessEqual(set(keys), OCSF_METADATA_KEYS)
                    self.assertEqual(
                        Observation.from_canonical_dict(
                            json.loads(observation.to_canonical_json())
                        ),
                        observation,
                    )

    def test_the_log_group_arn_ending_in_a_wildcard_is_kept_verbatim(self) -> None:
        (observation,) = by_check(
            self.results[AWS_FIXTURE], "cloudwatch_log_group_retention_policy_specific_days_enabled"
        )
        self.assertTrue(
            observation.resource.resource_id.endswith(":log-group:/app/orders.example.test:*")
        )
        self.assertEqual(md(observation)["resource_name"], "/app/orders.example.test")
        self.assertEqual(md(observation)["resource_type"], "AwsLogsLogGroup")

    def test_the_aws_muted_fail_stays_open_and_flagged(self) -> None:
        (observation,) = by_check(self.results[AWS_FIXTURE], "s3_bucket_level_public_access_block")
        self.assertIs(observation.disposition, OPEN)
        self.assertIs(observation.source_severity, SourceSeverity.HIGH)
        metadata = md(observation)
        self.assertEqual((metadata["status_code"], metadata["suppressed"]), ("FAIL", "true"))
        self.assertEqual(metadata["region"], "us-west-2")
        others = [
            item for item in self.results[AWS_FIXTURE].observations if item is not observation
        ]
        self.assertEqual({md(item)["suppressed"] for item in others}, {"false"})

    def test_the_aws_status_codes_and_severities_map_as_ruled(self) -> None:
        result = self.results[AWS_FIXTURE]
        found = {
            item.source_record_id: (md(item)["status_code"], item.disposition, item.source_severity)
            for item in result.observations
        }
        self.assertEqual(
            found,
            {
                "account_maintain_current_contact_details": (
                    "MANUAL",
                    NOT_REVIEWED,
                    SourceSeverity.MEDIUM,
                ),
                "cloudwatch_log_group_retention_policy_specific_days_enabled": (
                    "FAIL",
                    OPEN,
                    SourceSeverity.MEDIUM,
                ),
                "iam_root_mfa_enabled": ("FAIL", OPEN, SourceSeverity.CRITICAL),
                "s3_bucket_default_encryption": ("PASS", PASS, SourceSeverity.MEDIUM),
                "s3_bucket_level_public_access_block": ("FAIL", OPEN, SourceSeverity.HIGH),
            },
        )

    def test_the_integer_time_sets_the_clock_and_time_dt_is_kept_as_written(self) -> None:
        expected = {
            AWS_FIXTURE: ("1765210467", "2025-12-08T09:14:27.481205", "5.54.0", "1.5.0"),
            AZURE_FIXTURE: ("1765269665", "2025-12-09T09:41:05.207319", "5.4.0", "1.4.0"),
            GCP_FIXTURE: ("1765404231", "2025-12-10T22:03:51.660042", "5.4.0", "1.4.0"),
        }
        for name, (seconds, local, prowler, ocsf) in expected.items():
            for observation in self.results[name].observations:
                with self.subTest(fixture=name, check=observation.source_record_id):
                    metadata = md(observation)
                    self.assertEqual(
                        (metadata["time"], metadata["time_dt"], metadata["time_unit"]),
                        (seconds, local, "seconds"),
                    )
                    self.assertEqual(
                        (metadata["prowler_version"], metadata["ocsf_version"]), (prowler, ocsf)
                    )
                    self.assertEqual(
                        observation.observed_at, datetime.fromtimestamp(int(seconds), UTC)
                    )

    def test_the_service_is_the_resource_group_name_under_every_provider(self) -> None:
        # Sol F-03 (round 6): the service evidence is pinned for all three providers.
        expected = {
            AWS_FIXTURE: {
                "account_maintain_current_contact_details": "account",
                "cloudwatch_log_group_retention_policy_specific_days_enabled": "logs",
                "iam_root_mfa_enabled": "iam",
                "s3_bucket_default_encryption": "s3",
                "s3_bucket_level_public_access_block": "s3",
            },
            AZURE_FIXTURE: {
                "appinsights_ensure_is_configured": "appinsights",
                "keyvault_rbac_enabled": "keyvault",
                "storage_ensure_minimum_tls_version_12": "storage",
            },
            GCP_FIXTURE: {
                "apikeys_key_exists": "apikeys",
                "cloudsql_instance_automated_backups": "cloudsql",
                "compute_firewall_ssh_access_from_the_internet_allowed": "compute",
            },
        }
        for name, services in expected.items():
            with self.subTest(fixture=name):
                self.assertEqual(
                    {
                        (item.source_record_id, md(item).get("service"))
                        for item in self.results[name].observations
                    },
                    set(services.items()),
                )

    def test_one_bare_azure_uid_in_two_subscriptions_is_two_resources(self) -> None:
        found = by_check(self.results[AZURE_FIXTURE], "appinsights_ensure_is_configured")
        self.assertEqual(
            sorted((md(item)["account"], item.resource.resource_id) for item in found),
            [
                (AZURE_SUBSCRIPTION, f"acct:azure:{AZURE_SUBSCRIPTION}/AppInsights"),
                ("sandbox/dev%test", "acct:azure:sandbox%2Fdev%25test/AppInsights"),
            ],
        )
        self.assertEqual({item.context_key for item in found}, {"prowler|azure"})

    def test_an_azure_arm_id_follows_the_account_verbatim(self) -> None:
        (observation,) = by_check(self.results[AZURE_FIXTURE], "keyvault_rbac_enabled")
        self.assertEqual(
            observation.resource.resource_id,
            f"acct:azure:{AZURE_SUBSCRIPTION}/{AZURE_GROUP}"
            "/Microsoft.KeyVault/vaults/kv-example-test",
        )
        self.assertEqual(md(observation)["partition"], "AzureCloud")

    def test_the_gcp_repeat_folds_and_the_blank_uid_falls_back_to_the_name(self) -> None:
        result = self.results[GCP_FIXTURE]
        (firewall,) = by_check(result, "compute_firewall_ssh_access_from_the_internet_allowed")
        self.assertEqual(md(firewall)["occurrence_count"], "2")
        self.assertEqual(md(firewall)["resource_name"], "fw-allow-ssh")
        (database,) = by_check(result, "cloudsql_instance_automated_backups")
        self.assertEqual(
            database.resource.resource_id,
            "acct-name:gcp:example-project-1/us-central1/DatabaseInstance/sql-example-test",
        )
        self.assertEqual(md(database)["occurrence_count"], "1")
        self.assertEqual({"partition" in md(item) for item in result.observations}, {False})
        self.assertEqual(len(fixture_records(GCP_FIXTURE)), 4)
        self.assertEqual(len(result.observations), 3)

    def test_every_read_fixture_is_recorded_through_the_command_line(self) -> None:
        for name, expected in PINNED_OBSERVATIONS.items():
            with self.subTest(fixture=name), tempfile.TemporaryDirectory() as directory:
                database = Path(directory) / "history.db"
                code, out, err = run_cli(["ingest", str(fixture_path(name)), "--db", str(database)])
                self.assertEqual(code, 0, err)
                self.assertEqual(out, f"{name}: recorded {len(expected)} observation(s)\n")
                for level, code_name, _ in PINNED_DIAGNOSTICS[name]:
                    self.assertIn(f"{level}: {code_name}: ", err)
                self.assertNotIn("error:", err)


class RefusedFixtureTests(unittest.TestCase):
    """Each refused fixture fails with its pinned code and message and records nothing."""

    def test_each_refused_fixture_fails_with_its_pinned_code_and_reason(self) -> None:
        for name, (code, fragment, reason) in PINNED_REFUSALS.items():
            with self.subTest(fixture=name):
                result = fixture_result(name)
                self.assertEqual(attribution(result), ATTRIBUTION)
                self.assertEqual([item.code for item in result.errors], [code])
                self.assertIn(fragment, result.errors[0].message)
                self.assertEqual(result.errors[0].location, name)
                self.assertEqual(result.observations, ())
                format_refused = reason is UnmintableReason.FORMAT_REJECTED
                self.assertEqual(result.format_rejected, format_refused)
                self.assertEqual(result.withheld, not format_refused)
                classification = classify_ingest(result)
                assert classification is not None
                self.assertIs(classification.reason, reason)

    def test_each_refused_fixture_exits_one_and_records_nothing_under_either_flag(self) -> None:
        for name, (code, fragment, _) in PINNED_REFUSALS.items():
            with tempfile.TemporaryDirectory() as directory:
                database = Path(directory) / "history.db"
                for flag in ([], ["--record-failed-imports"]):
                    with self.subTest(fixture=name, flag=flag):
                        exit_code, out, err = run_cli(
                            ["ingest", str(fixture_path(name)), "--db", str(database), *flag]
                        )
                        self.assertEqual(exit_code, 1)
                        self.assertEqual(out, "")
                        self.assertIn(f"error: {code}: ", err)
                        self.assertIn(fragment, err)
                        self.assertIn(f"[{name}]", err)
                        self.assertNotIn("VDR-CSO-FAV", err)
                self.assertFalse(database.exists())


# *--- Goldens (step 3) ---*

GOLDEN = Path(__file__).parent / "golden"
#: The `vdt-ocsf` and `historical-ocsf` runs: the AWS, Azure and GCP read fixtures.
GOLDEN_ARTIFACTS = tuple(fixture_path(name) for name in READ_FIXTURES)
GOLDEN_PACKAGE_URI = "https://example.test/cpo"
GOLDEN_FROM = datetime(2025, 12, 1, tzinfo=UTC)
GOLDEN_TO = datetime(2025, 12, 31, 23, 59, 59, tzinfo=UTC)
#: After the last run (GCP) and inside every verified resource's three-day machine clock.
GOLDEN_AS_OF = datetime(2025, 12, 11, 12, tzinfo=UTC)
#: After the last run and before the as-of, so a substituted instant would show.
GOLDEN_INGESTED_AT = datetime(2025, 12, 11, 6, tzinfo=UTC)
#: Each case's check, provider context and detection time: one case per check per provider.
GOLDEN_CASES = {
    "case-46b483e05129dc6a": ("appinsights_ensure_is_configured", "azure", AZURE_RUN),
    "case-187e25cacdf745e3": ("cloudsql_instance_automated_backups", "gcp", GCP_RUN),
    "case-ac415960a00446f7": (
        "cloudwatch_log_group_retention_policy_specific_days_enabled",
        "aws",
        AWS_RUN,
    ),
    "case-21aabe05a7abdbd8": (
        "compute_firewall_ssh_access_from_the_internet_allowed",
        "gcp",
        GCP_RUN,
    ),
    "case-5615f451149786cc": ("iam_root_mfa_enabled", "aws", AWS_RUN),
    "case-ef4865e03397606b": ("s3_bucket_level_public_access_block", "aws", AWS_RUN),
    "case-9f3d71256d02f625": ("storage_ensure_minimum_tls_version_12", "azure", AZURE_RUN),
}
#: The bare Azure uid in two subscriptions: the one case with two members.
TWO_MEMBER_CASE = "case-46b483e05129dc6a"
GOLDEN_OBSERVATION_COUNTS = {AWS_FIXTURE: 5, AZURE_FIXTURE: 4, GCP_FIXTURE: 3}
LOG_GROUP_RESOURCE = (
    "acct:aws:111122223333/arn:aws:logs:us-east-1:111122223333:log-group:/app/orders.example.test:*"
)
ESCAPED_ACCOUNT_RESOURCE = "acct:azure:sandbox%2Fdev%25test/AppInsights"
STORAGE_ACCOUNT_RESOURCE = (
    f"acct:azure:{AZURE_SUBSCRIPTION}/{AZURE_GROUP}"
    "/Microsoft.Storage/storageAccounts/stexampletest01"
)
#: The `vdt-ocsf-coverage` inventory entries and each clock status the golden records.
COVERAGE_STATUSES = {
    LOG_GROUP_RESOURCE: {"VDR-TFR-MVX": "current", "VDR-TFR-PDD": "current"},
    "acct:aws:111122223333/arn:aws:s3:::archive.example.test": {
        "VDR-TFR-MVX": "missing",
        "VDR-TFR-PDD": "missing",
    },
    "acct:aws:111122223333/arn:aws:s3:::logs.example.test": {
        "VDR-TFR-MVX": "current",
        "VDR-TFR-PDD": "current",
    },
    STORAGE_ACCOUNT_RESOURCE: {
        "VDR-TFR-MVX": "current",
        "VDR-TFR-PDD": "current",
    },
    "arn:aws:iam::111122223333:root": {"VDR-TFR-MVX": "current", "VDR-TFR-PCD": "current"},
}


def golden_options(*, inventory: bool = False) -> ReportOptions:
    """Return the options the documented `vdt-ocsf` command line passes.

    With `inventory`, the options of the `vdt-ocsf-coverage` run: the same line plus
    `--inventory tests/fixtures/inventory-ocsf.json`.
    """
    return ReportOptions(
        certification_class=CertificationClass.C,
        package_uri=GOLDEN_PACKAGE_URI,
        period_from=GOLDEN_FROM,
        period_to=GOLDEN_TO,
        as_of=GOLDEN_AS_OF,
        calendar_timezone="UTC",
        inventory=load_inventory(fixture_path("inventory-ocsf.json")) if inventory else None,
    )


def compile_ocsf_golden(
    artifacts: Sequence[Path] = GOLDEN_ARTIFACTS, *, record_failed_imports: bool = False
) -> CompiledVdtReport:
    """Compile the `vdt-ocsf` golden the way the documented command line does."""
    return compile_vdt_report(
        list(artifacts), options=golden_options(), record_failed_imports=record_failed_imports
    )


def compile_ocsf_historical_golden(
    artifacts: Sequence[Path] = GOLDEN_ARTIFACTS, *, record_failed_imports: bool = False
) -> CompiledHistoricalReport:
    """Compile `historical-ocsf`; the snapshot reads no period, so the options match."""
    return compile_historical_report(
        list(artifacts), options=golden_options(), record_failed_imports=record_failed_imports
    )


def golden_bytes(name: str) -> tuple[bytes, bytes]:
    return (GOLDEN / f"{name}.json").read_bytes(), (GOLDEN / f"{name}.md").read_bytes()


def rendered(report: CompiledVdtReport | CompiledHistoricalReport) -> tuple[bytes, bytes]:
    return report.to_json().encode("utf-8"), report.to_markdown().encode("utf-8")


def stamp(instant: datetime) -> str:
    return instant.strftime("%Y-%m-%dT%H:%M:%SZ")


class OcsfGoldenTests(unittest.TestCase):
    """The OCSF goldens are the stateless compile of the three Prowler read fixtures.

    `tests/golden/vdt-ocsf.{json,md}` and `historical-ocsf.{json,md}` were generated through the
    command line with the options `golden_options` names (the historical command takes no
    period); the compiler reproduces them here, whatever order the files arrive in.
    """

    vdt: CompiledVdtReport
    historical: CompiledHistoricalReport

    @classmethod
    def setUpClass(cls) -> None:
        cls.vdt = compile_ocsf_golden()
        cls.historical = compile_ocsf_historical_golden()

    def test_the_vdt_golden_is_reproduced_byte_for_byte(self) -> None:
        self.assertEqual(rendered(self.vdt), golden_bytes("vdt-ocsf"))

    def test_the_historical_golden_is_reproduced_byte_for_byte(self) -> None:
        self.assertEqual(rendered(self.historical), golden_bytes("historical-ocsf"))

    def test_every_order_of_the_three_fixtures_yields_the_golden_bytes(self) -> None:
        for order in permutations(GOLDEN_ARTIFACTS):
            with self.subTest(order=[path.name for path in order]):
                self.assertEqual(rendered(compile_ocsf_golden(order)), golden_bytes("vdt-ocsf"))
                self.assertEqual(
                    rendered(compile_ocsf_historical_golden(order)),
                    golden_bytes("historical-ocsf"),
                )

    def test_the_flag_without_a_failure_changes_no_byte(self) -> None:
        self.assertEqual(
            rendered(compile_ocsf_golden(record_failed_imports=True)), golden_bytes("vdt-ocsf")
        )
        self.assertEqual(
            rendered(compile_ocsf_historical_golden(record_failed_imports=True)),
            golden_bytes("historical-ocsf"),
        )

    def test_both_goldens_validate_against_the_official_schemas(self) -> None:
        for report in (self.vdt, self.historical):
            with self.subTest(report=type(report).__name__):
                self.assertTrue(report.validation.is_valid)
                self.assertEqual(report.validation.issues, ())

    def test_the_goldens_attribute_the_prowler_parser_and_its_three_inputs(self) -> None:
        for report in (self.vdt, self.historical):
            extension = report.document["x-complyroll"]
            with self.subTest(report=type(report).__name__):
                self.assertEqual(
                    extension["parserVersions"], {OCSF_PARSER_NAME: OCSF_PARSER_VERSION}
                )
                self.assertEqual(
                    {item["name"]: item["observationCount"] for item in extension["artifacts"]},
                    GOLDEN_OBSERVATION_COUNTS,
                )
                self.assertEqual(
                    {item["parser"] for item in extension["artifacts"]}, {OCSF_PARSER_NAME}
                )

    def test_every_case_is_one_check_per_provider_detected_at_the_run_clock(self) -> None:
        contexts = {
            item.observation_id: item.context_key
            for path in GOLDEN_ARTIFACTS
            for item in fixture_result(path.name).observations
        }
        found = {
            item["providerTrackingId"]: (
                item["vulnerabilityDescription"].split(":")[0],
                {contexts[observation] for observation in item["x-complyroll"]["observationIds"]},
                item["detection"]["detectionSource"],
                item["detection"]["detectedAt"],
                item["x-complyroll"]["detectedAtSource"],
            )
            for item in self.vdt.document["vulnerabilities"]
        }
        self.assertEqual(list(found), list(GOLDEN_CASES))
        self.assertEqual(
            found,
            {
                tracking_id: (check, {f"prowler|{provider}"}, "prowler", stamp(run), "artifact")
                for tracking_id, (check, provider, run) in GOLDEN_CASES.items()
            },
        )
        self.assertIsNone(self.vdt.document["x-complyroll"]["detectionTimeAttestation"])

    def test_the_historical_snapshot_lists_the_same_cases(self) -> None:
        active = self.historical.document["activeVulnerabilities"]
        self.assertEqual([item["providerTrackingId"] for item in active], list(GOLDEN_CASES))
        self.assertEqual(self.historical.document["acceptedVulnerabilities"], [])

    def test_only_open_observations_reach_a_case_and_the_muted_fail_is_one(self) -> None:
        dispositions = {
            item.observation_id: item.disposition
            for path in GOLDEN_ARTIFACTS
            for item in fixture_result(path.name).observations
        }
        reported = {
            observation
            for item in self.vdt.document["vulnerabilities"]
            for observation in item["x-complyroll"]["observationIds"]
        }
        self.assertEqual(reported, {key for key, value in dispositions.items() if value is OPEN})
        (muted,) = by_check(fixture_result(AWS_FIXTURE), "s3_bucket_level_public_access_block")
        self.assertIn(muted.observation_id, reported)
        for item in self.vdt.document["vulnerabilities"]:
            with self.subTest(case=item["providerTrackingId"]):
                self.assertEqual(
                    {resource["resourceType"] for resource in item["x-complyroll"]["resources"]},
                    {CLOUD_RESOURCE_TYPE},
                )

    def test_the_two_member_case_lists_both_subscriptions(self) -> None:
        (case,) = [
            item
            for item in self.vdt.document["vulnerabilities"]
            if item["providerTrackingId"] == TWO_MEMBER_CASE
        ]
        self.assertEqual(
            [item["resourceId"] for item in case["x-complyroll"]["resources"]],
            [f"acct:azure:{AZURE_SUBSCRIPTION}/AppInsights", ESCAPED_ACCOUNT_RESOURCE],
        )

    def test_the_markdown_twins_carry_the_awkward_ids_with_only_their_punctuation_escaped(
        self,
    ) -> None:
        # Sol CR-05 (round 3): a cloud id's inline punctuation is escaped, so the log group's
        # `*` prints `\*`; "%", "/" and ":" open nothing and print as written.
        escaped_log_group = LOG_GROUP_RESOURCE.replace("*", "\\*")
        for name in ("vdt-ocsf", "historical-ocsf"):
            markdown = (GOLDEN / f"{name}.md").read_text(encoding="utf-8")
            with self.subTest(golden=name):
                self.assertIn(f"cloud {escaped_log_group}\n", markdown)
                self.assertNotIn(f"cloud {LOG_GROUP_RESOURCE}\n", markdown)
                self.assertIn(f", cloud {ESCAPED_ACCOUNT_RESOURCE}\n", markdown)
                self.assertIn(f"cloud acct:azure:{AZURE_SUBSCRIPTION}//subscriptions/", markdown)

    def test_a_cloud_id_is_escaped_in_the_affected_line_coverage_tables_and_evidence_lists(
        self,
    ) -> None:
        # Sol CR-05 (round 3): the affected-resources line, the coverage tables and the
        # evidence lists escape the punctuation of a cloud id that opens an inline construct,
        # so the twin prints the id the JSON carries; two `:*` ids on one line no longer pair
        # into emphasis. The assertions pin the escape spellings in the source text, since no
        # Markdown renderer is a project dependency (Sol F-06, round 4). The change tables have
        # their own test below. Prose that names an id, a recorded gap case's Description or a
        # diagnostic message, is not covered (Sol G-04 and Claude R6-1, round 6).
        prefix = f"acct:aws:{ACCOUNT}/"
        uids = {
            "link": "logs[shown](https://example.test/a)",
            "first wildcard": "arn:aws:logs:us-east-1:111122223333:log-group:/a:*",
            "second wildcard": "arn:aws:logs:us-east-1:111122223333:log-group:/b:*",
            "the rest": "x_y`z`<b>&amp;~~s~~|\\",
        }
        escaped = {
            "link": "logs\\[shown\\](https://example.test/a)",
            "first wildcard": "arn:aws:logs:us-east-1:111122223333:log-group:/a:\\*",
            "second wildcard": "arn:aws:logs:us-east-1:111122223333:log-group:/b:\\*",
            "the rest": "x\\_y\\`z\\`&lt;b&gt;&amp;amp;\\~\\~s\\~\\~\\|\\\\",
        }
        # Claude F3 (round 4): an untimed PASS on a registered id is listed under untimed
        # evidence, whose label escapes the id as the tables do.
        untimed_uid = "arn:aws:s3:::a_b*c"
        untimed = finding(uid=untimed_uid, status_code="PASS")
        # Claude L1 (round 5): the alias cell escapes a `cloud` alias id as the entry's own
        # cell does, so its `_` and `*` open no emphasis.
        alias_id = "alias_one*two"
        del untimed["time"]
        inventory_document = {
            "schema": "complyroll.inventory",
            "schemaVersion": 1,
            "name": "markdown-escapes",
            "resources": [
                {
                    "resourceType": "cloud",
                    "resourceId": prefix + uids["link"],
                    "machineBased": True,
                    "driftLikely": True,
                    "expectedSince": "2025-12-01T00:00:00Z",
                    "aliases": [{"resourceType": "cloud", "resourceId": alias_id}],
                },
                {
                    "resourceType": "cloud",
                    "resourceId": prefix + untimed_uid,
                    "machineBased": True,
                    "driftLikely": True,
                    "expectedSince": "2025-12-01T00:00:00Z",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / NAME
            records = [finding(uid=uid) for uid in uids.values()] + [untimed]
            path.write_text(json.dumps(records), "utf-8")
            inventory_path = Path(directory) / "inventory.json"
            inventory_path.write_text(json.dumps(inventory_document), encoding="utf-8")
            options = dataclasses.replace(
                golden_options(), inventory=load_inventory(inventory_path)
            )
            report = compile_vdt_report([path], options=options)
        document = json.loads(report.to_json())
        (vulnerability,) = document["vulnerabilities"]
        lines = report.to_markdown().splitlines()
        order = sorted(uids, key=lambda label: uids[label])
        self.assertIn(
            "- **Affected resources:** "
            + ", ".join(f"cloud {prefix}{escaped[label]}" for label in order),
            lines,
        )
        row = f"| cloud:{prefix}{escaped['link']} | machine | cloud:alias\\_one\\*two | "
        self.assertTrue(any(line.startswith(row) for line in lines), lines)
        self.assertEqual([line for line in lines if alias_id in line], [])
        for label in ("first wildcard", "second wildcard", "the rest"):
            with self.subTest(unregistered=label):
                self.assertIn(f"| cloud:{prefix}{escaped[label]} | 1 |", lines)
        self.assertIn(prefix + uids["link"], json.dumps(vulnerability, ensure_ascii=False))
        raw = [line for line in lines if prefix in line and f"{prefix}{uids['link']}" in line]
        self.assertEqual(raw, [])
        untimed_section = lines[lines.index("### Untimed evidence") :]
        untimed_label = f"- **cloud:{prefix}arn:aws:s3:::a\\_b\\*c:** "
        self.assertTrue(
            any(line.startswith(untimed_label) for line in untimed_section), untimed_section
        )
        self.assertEqual([line for line in lines if f"{prefix}{untimed_uid}" in line], [])
        coverage = document["x-complyroll"]["coverage"]
        self.assertIn(prefix + untimed_uid, {item["resourceId"] for item in coverage["resources"]})

    def test_a_cloud_id_is_escaped_in_the_change_tables(self) -> None:
        # Sol F-02 (round 6): a declared change names one inventoried and one uninventoried
        # cloud id, so both obligation rows, the evidence cell, the unregistered list and the
        # list of changes after as-of print the escape spellings.
        prefix = f"acct:aws:{ACCOUNT}/"
        uid = "arn:aws:s3:::a_b*c[d]"
        escaped = "arn:aws:s3:::a\\_b\\*c\\[d\\]"
        loose = "arn:aws:logs:us-east-1:111122223333:log-group:/z:*"
        loose_escaped = loose.replace("*", "\\*")
        registered = {"resourceType": "cloud", "resourceId": prefix + uid}
        unregistered = {"resourceType": "cloud", "resourceId": prefix + loose}
        inventory_document = {
            "schema": "complyroll.inventory",
            "schemaVersion": 1,
            "name": "change-escapes",
            "resources": [
                {
                    **registered,
                    "machineBased": True,
                    "driftLikely": True,
                    "expectedSince": "2025-12-01T00:00:00Z",
                }
            ],
        }

        def change(change_id: str, occurred_at: str, *resources: dict[str, str]) -> dict[str, Any]:
            return {
                "changeId": change_id,
                "kind": "modified",
                "occurredAt": occurred_at,
                "source": {"tool": "synthetic", "reference": change_id},
                "resources": list(resources),
                "significant": True,
                "rationale": "synthetic change",
            }

        changes_document = {
            "schema": "complyroll.changes",
            "schemaVersion": 1,
            "name": "change-escapes",
            "changes": [
                change("CHG-1", "2025-12-10T06:00:00Z", registered, unregistered),
                change("CHG-2", "2026-01-15T00:00:00Z", registered),
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / NAME
            path.write_text(json.dumps([finding(uid=uid)]), encoding="utf-8")
            inventory_path = Path(directory) / "inventory.json"
            inventory_path.write_text(json.dumps(inventory_document), encoding="utf-8")
            changes_path = Path(directory) / "changes.json"
            changes_path.write_text(json.dumps(changes_document), encoding="utf-8")
            options = dataclasses.replace(
                golden_options(),
                inventory=load_inventory(inventory_path),
                changes=load_changes(changes_path),
            )
            report = compile_vdt_report([path], options=options)
        block = json.loads(report.to_json())["x-complyroll"]["changes"]
        self.assertEqual(
            [item["resourceId"] for item in block["obligations"]], [prefix + loose, prefix + uid]
        )
        lines = report.to_markdown().splitlines()
        section = lines[lines.index("## Changes") :]
        label = f"cloud:{prefix}{escaped}"
        loose_label = f"cloud:{prefix}{loose_escaped}"
        rows = [line for line in section if line.startswith("| CHG-1 | cloud:")]
        self.assertEqual(len(rows), 2, rows)
        loose_cells, cells = ([cell.strip() for cell in row.split(" | ")] for row in rows)
        # Resource, Entry and Matched as name the resource; Evidence names what verified it.
        self.assertEqual((cells[1], cells[2], cells[4]), (label, label, label))
        self.assertTrue(cells[7].endswith(f" on {label} at 2025-12-10T12:00:00Z"), cells[7])
        self.assertEqual(loose_cells[1:3], [loose_label, "n/a"])
        self.assertIn(f"| {loose_label} | CHG-1 |", section)
        self.assertIn(f"| CHG-2 | 2026-01-15T00:00:00Z | {label} |", section)

    def test_the_coverage_golden_matches_the_acct_form_and_an_alias(self) -> None:
        document = json.loads((GOLDEN / "vdt-ocsf-coverage.json").read_text(encoding="utf-8"))
        coverage = document["x-complyroll"]["coverage"]
        found = {
            item["resourceId"]: {clock["ruleId"]: clock["status"] for clock in item["clocks"]}
            for item in coverage["resources"]
        }
        self.assertEqual(found, COVERAGE_STATUSES)
        by_resource = {item["resourceId"]: item for item in coverage["resources"]}
        (log_group,) = by_check(
            fixture_result(AWS_FIXTURE),
            "cloudwatch_log_group_retention_policy_specific_days_enabled",
        )
        evidence = by_resource[LOG_GROUP_RESOURCE]["clocks"][0]["evidence"]
        self.assertEqual(
            (evidence["observationId"], evidence["disposition"], evidence["at"]),
            (log_group.observation_id, "open", stamp(AWS_RUN)),
        )
        root = by_resource["arn:aws:iam::111122223333:root"]
        self.assertEqual(
            [item["resourceId"] for item in root["aliases"]],
            ["acct:aws:111122223333/arn:aws:iam::111122223333:root"],
        )
        self.assertEqual(
            {clock["evidence"]["resourceId"] for clock in root["clocks"]},
            {"acct:aws:111122223333/arn:aws:iam::111122223333:root"},
        )
        self.assertIn(
            {"observations": 1, "resourceId": ESCAPED_ACCOUNT_RESOURCE, "resourceType": "cloud"},
            coverage["unregistered"],
        )


class OperatorCloudIdTests(unittest.TestCase):
    """One escape rule for every `cloud` id, whatever its source (Kyle's ruling, 2026-12-11)."""

    def test_the_markdown_cloud_type_is_pinned_to_the_adapter_without_an_import(self) -> None:
        # Claude N1 (round 5): reports/ imports no adapter (ADR 0016), so the Markdown writer
        # keeps its own literal, pinned here to the adapter's constant.
        self.assertEqual(markdown_module.CLOUD_RESOURCE_TYPE, "cloud")
        self.assertEqual(markdown_module.CLOUD_RESOURCE_TYPE, CLOUD_RESOURCE_TYPE)

        # Sol CR-08 (round 7): `import x.y as z` and `from x import y` name a module too, so
        # every spelling of an import is read.
        def imported(source: str) -> set[str]:
            names: set[str] = set()
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Import):
                    names.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    names.update(f"{node.module or ''}.{alias.name}" for alias in node.names)
            return {name for name in names if "adapters" in name.split(".")}

        for spelling in (
            "import complyroll.adapters.ocsf as prowler",
            "import json, complyroll.adapters",
            "from complyroll.adapters.ocsf import CLOUD_RESOURCE_TYPE",
            "from complyroll.adapters import ocsf",
            "from complyroll import adapters",
            "from ..adapters import ocsf",
            "from .. import adapters",
            "def later():\n    import complyroll.adapters.ocsf",
        ):
            with self.subTest(spelling):
                self.assertEqual(len(imported(spelling)), 1)
        source = Path(markdown_module.__file__).read_text(encoding="utf-8")
        self.assertEqual(imported(source), set())

    def test_an_operator_cloud_entry_beside_another_format_is_escaped_only_in_markdown(
        self,
    ) -> None:
        # Sol A-01 and Claude F1 (round 4): an inventory entry of type `cloud` beside a SARIF
        # file, with no Prowler input at all, prints its id escaped in the Markdown twin; the
        # JSON carries the id exactly, as it did before this change.
        resource_id = "my_bucket*one"
        inventory_document = {
            "schema": "complyroll.inventory",
            "schemaVersion": 1,
            "name": "operator-cloud",
            "resources": [
                {
                    "resourceType": "cloud",
                    "resourceId": resource_id,
                    "machineBased": True,
                    "driftLikely": False,
                    "expectedSince": "2026-09-01T00:00:00Z",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            inventory_path = Path(directory) / "inventory.json"
            inventory_path.write_text(json.dumps(inventory_document), encoding="utf-8")
            options = ReportOptions(
                certification_class=CertificationClass.C,
                package_uri=GOLDEN_PACKAGE_URI,
                period_from=datetime(2026, 9, 1, tzinfo=UTC),
                period_to=datetime(2026, 9, 30, 23, 59, 59, tzinfo=UTC),
                as_of=datetime(2026, 10, 1, tzinfo=UTC),
                detected_at_attestation=datetime(2026, 9, 5, tzinfo=UTC),
                inventory=load_inventory(inventory_path),
            )
            report = compile_vdt_report([fixture_path("semgrep-code.sarif")], options=options)
        self.assertNotIn(OCSF_PARSER_NAME, report.to_json())
        coverage = json.loads(report.to_json())["x-complyroll"]["coverage"]
        self.assertEqual(
            [(item["resourceType"], item["resourceId"]) for item in coverage["resources"]],
            [("cloud", resource_id)],
        )
        lines = report.to_markdown().splitlines()
        named = [line for line in lines if "my" in line and "bucket" in line and "one" in line]
        self.assertGreaterEqual(len(named), 3)
        for line in named:
            with self.subTest(line=line):
                self.assertIn("cloud:my\\_bucket\\*one", line)
                self.assertNotIn(f"cloud:{resource_id}", line)
        row = "| cloud:my\\_bucket\\*one | machine |"
        self.assertTrue(any(line.startswith(row) for line in named))


class OcsfPathEquivalenceTests(StoreFixture):
    """The persisted path over the three Prowler fixtures reports the golden bytes.

    The adapter emits `observation.recorded` v1 on the existing artifact stream, so ingest,
    correlation and replay reach the stateless bytes with no attestation (ADR 0008 Decision 5).
    """

    def record(self, repository: EventRepository, paths: Sequence[Path]) -> None:
        for path in paths:
            record_ingest(
                repository,
                ingest_stig_artifact(path, ingested_at=GOLDEN_INGESTED_AT),
                metadata=self.metadata,
                ingested_at=GOLDEN_INGESTED_AT,
            )
        correlate_cases(repository, metadata=self.metadata, now=GOLDEN_INGESTED_AT)

    def test_history_reports_match_the_stateless_reports_and_the_goldens(self) -> None:
        self.record(self.repository, GOLDEN_ARTIFACTS)
        vdt = compile_vdt_report_from_history(self.repository, options=golden_options())
        historical = compile_historical_report_from_history(
            self.repository, options=golden_options()
        )
        # Claude CF4: the coverage golden is held on the store path too, from one inventory.
        coverage = compile_vdt_report_from_history(
            self.repository, options=golden_options(inventory=True)
        )
        self.assertEqual(rendered(vdt), golden_bytes("vdt-ocsf"))
        self.assertEqual(rendered(historical), golden_bytes("historical-ocsf"))
        self.assertEqual(rendered(coverage), golden_bytes("vdt-ocsf-coverage"))
        pairs = {
            "vdt": (vdt, compile_ocsf_golden()),
            "avi": (
                compile_avi_report_from_history(self.repository, options=golden_options()),
                compile_avi_report(list(GOLDEN_ARTIFACTS), options=golden_options()),
            ),
            "historical": (historical, compile_ocsf_historical_golden()),
            "vdt with inventory": (
                coverage,
                compile_vdt_report(list(GOLDEN_ARTIFACTS), options=golden_options(inventory=True)),
            ),
        }
        for label, (persisted, stateless) in pairs.items():
            with self.subTest(report=label):
                self.assertTrue(persisted.validation.is_valid)
                self.assertEqual(persisted.to_json(), stateless.to_json())
                self.assertEqual(persisted.to_markdown(), stateless.to_markdown())

    def test_every_ingest_order_reports_the_golden_bytes_from_history(self) -> None:
        for order in permutations(GOLDEN_ARTIFACTS):
            with self.subTest(order=[path.name for path in order]):
                repository = self.open_repository(self.fresh_workspace())
                self.record(repository, order)
                self.assertEqual(
                    rendered(compile_vdt_report_from_history(repository, options=golden_options())),
                    golden_bytes("vdt-ocsf"),
                )
                self.assertEqual(
                    rendered(
                        compile_historical_report_from_history(repository, options=golden_options())
                    ),
                    golden_bytes("historical-ocsf"),
                )

    def test_replay_reads_back_every_observation_byte_for_byte(self) -> None:
        self.record(self.repository, GOLDEN_ARTIFACTS)
        expected = sorted(
            item.to_canonical_json()
            for path in GOLDEN_ARTIFACTS
            for item in ingest_stig_artifact(path, ingested_at=GOLDEN_INGESTED_AT).observations
        )
        replayed = sorted(
            item.to_canonical_json() for item in rehydrate_observations(self.repository)
        )
        self.assertEqual(len(expected), sum(GOLDEN_OBSERVATION_COUNTS.values()))
        self.assertEqual(replayed, expected)
        self.assertEqual(audit_history(self.repository), ())
        recorded = [
            record
            for record in self.repository.read_all()
            if record.event_type == "observation.recorded"
        ]
        self.assertEqual(len(recorded), len(expected))
        for record in recorded:
            with self.subTest(observation=record.payload["observation_id"]):
                self.assertEqual(record.event_version, 1)

    def test_reingesting_the_same_bytes_records_nothing_new(self) -> None:
        self.record(self.repository, GOLDEN_ARTIFACTS)
        before = len(self.repository.read_all())
        self.record(self.repository, GOLDEN_ARTIFACTS)
        self.assertEqual(len(self.repository.read_all()), before)
        vdt = compile_vdt_report_from_history(self.repository, options=golden_options())
        self.assertEqual(rendered(vdt), golden_bytes("vdt-ocsf"))


if __name__ == "__main__":
    unittest.main()
