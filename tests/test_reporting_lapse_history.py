# ******************************************************************************
# *Title: Reporting Lapse History Tests*
# *Author: Kyle Versluis*
# *Description: cases response-gaps --reporting records lapsed cycles.*
# ******************************************************************************
"""Tests that a store records a lapsed reporting cycle once (ADR 0020, PR 4 plan D4, D10)."""

# *--- Imports ---*

from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock

from test_cli import PLANNED_ARTIFACT
from test_coverage_streams import metadata
from test_evaluation_order import orphan_created
from test_plan_lapse_history import AS_OF_TEXT, INGEST_TEXT, PLAN_LINE, PLANNED_CASE
from test_plan_lapse_history import StoreCase as PlanStoreCase
from test_reporting import MHR, MRH, log_of, walk
from test_reports import GOLDEN

from complyroll.correlation import group_open_observations
from complyroll.events import EventRepository, case_stream_id
from complyroll.history import writers as history_writers
from complyroll.policy import CertificationClass, CertificationProfile
from complyroll.reports import records as records_module
from complyroll.reports.response_gaps import reporting_lapse_observations
from complyroll.schemas import ReportSchema, validate_bundled_report_bytes
from complyroll.store import SQLiteEventStore

# *--- Fixtures ---*

SINCE = datetime(2026, 8, 1, 0, 0, tzinfo=UTC)
#: The Class C fourteen-day cycle runs from this on-time delivery and falls due 24 August.
MRH_DELIVERY = datetime(2026, 8, 10, 0, 0, tzinfo=UTC)
#: The planned store's run: the plan of 11 September and both reporting cycles have lapsed.
AS_OF = datetime(2026, 9, 15, 12, 0, tzinfo=UTC)
LOG_DOCUMENT: dict[str, Any] = {
    "schema": "complyroll.reporting",
    "schemaVersion": 1,
    "name": "history-reporting-log",
    "rules": [
        {"ruleId": MHR, "since": "2026-08-01T00:00:00Z"},
        {
            "ruleId": MRH,
            "since": "2026-08-01T00:00:00Z",
            "deliveries": [{"deliveredAt": "2026-08-10T00:00:00Z", "reference": "feed 1"}],
        },
    ],
}
LOG = log_of(*LOG_DOCUMENT["rules"], name=LOG_DOCUMENT["name"])
MHR_LINE = (
    f"{MHR} reporting cycle from 2026-08-01T00:00:00Z fell due 2026-09-01T00:00:00Z with no "
    "delivery declared by then"
)
MRH_LINE = (
    f"{MRH} reporting cycle from 2026-08-10T00:00:00Z fell due 2026-08-24T00:00:00Z with no "
    "delivery declared by then"
)
COUNT = "recorded {} response gap(s), skipped {} already-recorded response gap(s)"


def lapse_records(as_of: datetime = AS_OF) -> tuple[Any, ...]:
    return reporting_lapse_observations(walk(LOG, as_of), ingested_at=as_of)


class StoreCase(PlanStoreCase):
    """The planned store, driven through the command line with a declared reporting log."""

    def write_log(self, document: dict[str, Any] | None = None, name: str = "log.json") -> Path:
        path = self.workspace / name
        path.write_text(json.dumps(LOG_DOCUMENT if document is None else document), "utf-8")
        return path

    def with_log(self, *options: str, log: Path | None = None) -> tuple[int, str, str]:
        path = self.write_log() if log is None else log
        return self.response_gaps(
            *(options or ("--class", "C", "--as-of", AS_OF_TEXT)), "--reporting", str(path)
        )

    def store_bytes(self) -> bytes:
        return self.database.read_bytes()


# *--- Command ---*


class ReportingLapseCommandTests(StoreCase):
    """`cases response-gaps --reporting` records each lapsed cycle once, after the plans (D4)."""

    def test_the_run_records_both_rules_after_the_plan_marks_9_and_a_rerun_records_none(
        self,
    ) -> None:
        self.plan()
        code, out, err = self.with_log()
        self.assertEqual(code, 3, msg=err)
        mhr, mrh = lapse_records()
        plan_line, *rest = out.splitlines()
        self.assertTrue(plan_line.endswith(f": recorded {PLAN_LINE}"), msg=out)
        self.assertEqual(
            rest,
            [
                f"{mhr.observation_id}: recorded {MHR_LINE}",
                f"{mrh.observation_id}: recorded {MRH_LINE}",
                COUNT.format(3, 0),
            ],
        )
        self.assertEqual(self.schema_version(), 9)
        # The derivation's notes go to standard error, as a report given the log raises them.
        self.assertIn(f"warning: reporting_cycle_lapsed: the first MUST {MHR} reporting cycle", err)
        self.assertIn(f"warning: reporting_cycle_lapsed: the SHOULD {MRH} reporting cycle", err)
        events = self.event_count()
        code, out, err = self.with_log()
        self.assertEqual(code, 0, msg=err)
        self.assertEqual(out.splitlines()[-1], COUNT.format(0, 3))
        self.assertIn(f"{mhr.observation_id}: already_recorded {MHR_LINE}", out)
        self.assertEqual(self.event_count(), events)
        out, err = self.succeeds(["store", "verify", "--db", str(self.database)])
        self.assertTrue(out.startswith("ok: "), msg=err)

    def test_a_run_without_the_log_records_no_reporting_lapse_and_prints_nothing_new(
        self,
    ) -> None:
        self.plan()
        code, out, err = self.response_gaps()
        self.assertEqual(code, 3, msg=err)
        self.assertEqual(out.splitlines()[-1], COUNT.format(1, 0))
        self.assertNotIn("reporting", out + err)
        self.assertEqual(err, "")
        self.assertEqual(self.schema_version(), 8)

    def test_a_cycle_falls_due_strictly_before_it_records(self) -> None:
        self.plan()
        log = self.write_log({**LOG_DOCUMENT, "rules": LOG_DOCUMENT["rules"][:1]})
        at_due = ("--class", "C", "--as-of", "2026-09-01T00:00:00Z")
        code, out, err = self.with_log(*at_due, log=log)
        self.assertEqual((code, out.splitlines()[-1]), (0, COUNT.format(0, 0)), msg=err)
        self.assertEqual(self.schema_version(), 1)
        after = ("--class", "C", "--as-of", "2026-09-01T00:00:00.000001Z")
        code, out, err = self.with_log(*after, log=log)
        self.assertEqual(code, 3, msg=err)
        self.assertIn(f": recorded {MHR_LINE}", out)

    def test_a_late_delivery_added_after_the_record_keeps_the_same_record(self) -> None:
        self.plan()
        log = self.write_log({**LOG_DOCUMENT, "rules": LOG_DOCUMENT["rules"][:1]})
        self.assertEqual(self.with_log(log=log)[0], 3)
        late = {**LOG_DOCUMENT["rules"][0], "deliveries": [{"deliveredAt": "2026-09-05T00:00:00Z"}]}
        edited = self.write_log({**LOG_DOCUMENT, "rules": [late]}, "edited.json")
        code, out, err = self.with_log(log=edited)
        # The resumed window is the same record; the cycle from the late delivery is still open.
        self.assertEqual(code, 0, msg=err)
        self.assertIn(f"{lapse_records()[0].observation_id}: already_recorded {MHR_LINE}", out)

    def test_a_store_holding_no_case_records_a_reporting_lapse(self) -> None:
        self.succeeds(
            [
                "ingest",
                PLANNED_ARTIFACT,
                "--db",
                str(self.database),
                "--as-of",
                "2026-09-03T00:00:00Z",
            ]
        )
        code, out, err = self.with_log("--class", "C", "--as-of", "2026-09-02T00:00:00Z")
        self.assertEqual(code, 3, msg=err)
        self.assertEqual(out.splitlines()[-1], COUNT.format(2, 0))

    def test_a_second_log_is_refused_before_the_store_is_touched(self) -> None:
        self.plan()
        before = self.store_bytes()
        path = str(self.write_log())
        code, out, err = self.response_gaps(
            "--class", "C", "--as-of", AS_OF_TEXT, "--reporting", path, "--reporting", path
        )
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(
            err,
            "error: invalid_option: cases response-gaps takes one --reporting file, not 2\n",
        )
        self.assertEqual(self.store_bytes(), before)

    def test_a_malformed_or_missing_log_is_refused_as_input_and_writes_nothing(self) -> None:
        self.plan()
        before = self.store_bytes()
        bad = self.write_log({**LOG_DOCUMENT, "rules": [{"ruleId": "VER-TFR-EVU"}]}, "bad.json")
        for path in (bad, self.workspace / "absent.json"):
            with self.subTest(path=path.name):
                code, out, err = self.with_log(log=path)
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(err.startswith("error: invalid_input: "), msg=err)
                self.assertEqual(self.store_bytes(), before)

    def test_a_policy_without_a_reporting_rule_refuses_the_run(self) -> None:
        self.plan()
        before = self.store_bytes()
        selects = records_module._selects
        with mock.patch.object(
            records_module,
            "_selects",
            side_effect=lambda policy, rule_id: rule_id != MRH and selects(policy, rule_id),
        ):
            code, out, err = self.with_log()
        self.assertEqual((code, out), (1, ""))
        self.assertIn("error: reporting_rule_unavailable: a reporting log was supplied", err)
        self.assertEqual(self.store_bytes(), before)

    def test_the_writer_refuses_a_log_that_is_not_one_and_writes_nothing(self) -> None:
        self.plan()
        before = self.store_bytes()
        with SQLiteEventStore(self.database) as store:
            with self.assertRaisesRegex(TypeError, "reporting must be a ReportingLog"):
                history_writers.record_response_gaps(
                    EventRepository(store),
                    profile=CertificationProfile(CertificationClass.C),
                    as_of=AS_OF,
                    metadata=metadata(),
                    reporting="log.json",  # type: ignore[arg-type]
                )
        self.assertEqual(self.store_bytes(), before)

    def test_the_writer_records_what_the_command_records(self) -> None:
        self.plan()
        with SQLiteEventStore(self.database) as store:
            outcome = history_writers.record_response_gaps(
                EventRepository(store),
                profile=CertificationProfile(CertificationClass.C),
                as_of=AS_OF,
                metadata=metadata(),
                reporting=LOG,
            )
        self.assertEqual(
            [item.observation_id for item in outcome.recorded[1:]],
            [item.observation_id for item in lapse_records()],
        )
        self.assertEqual(
            [item.code for item in outcome.diagnostics],
            ["reporting_cycle_lapsed", "reporting_cycle_lapsed"],
        )


# *--- Refusals Over The New Kind ---*


class ReportingLapseRefusalTests(StoreCase):
    """The run's two refusals before the first append cover a reporting lapse (plan F14)."""

    def test_a_provider_id_equal_to_the_reporting_case_refuses_the_run(self) -> None:
        self.plan()
        (group,) = group_open_observations(lapse_records()[:1])
        opened = group.tracking_id
        self.reevaluate(trackingId=opened)
        log = self.write_log({**LOG_DOCUMENT, "rules": LOG_DOCUMENT["rules"][:1]})
        before = self.store_bytes()
        # Before the plan lapses, so the reporting lapse is the run's only new record.
        code, out, err = self.with_log("--class", "C", "--as-of", "2026-09-02T00:00:00Z", log=log)
        self.assertEqual((code, out), (1, ""), msg=err)
        self.assertIn(
            f"error: tracking_id_collision: effective tracking id '{opened}' is claimed by ", err
        )
        self.assertIn(f"this run would record the response gap of {opened}", err)
        self.assertEqual(self.store_bytes(), before)

    def test_a_disposition_with_no_evaluation_refuses_the_run(self) -> None:
        self.plan()
        orphan = "case-00000000000000ff"
        written = datetime(2026, 9, 4, 15, 0, tzinfo=UTC)
        disposition = {
            "status": "partially_mitigated",
            "closedDisposition": None,
            "acceptanceRationale": None,
            "recordedAt": "2026-09-04T15:00:00Z",
        }
        with SQLiteEventStore(self.database) as store:
            repository = EventRepository(store)
            for version, (event_type, payload) in enumerate(
                (
                    ("case.created", orphan_created(orphan)),
                    ("case.disposition_recorded", disposition),
                )
            ):
                repository.append(
                    case_stream_id(orphan),
                    event_type,
                    payload,
                    occurred_at=written,
                    metadata=metadata(),
                    expected_version=version,
                )
        before = self.store_bytes()
        # Before the plan lapses, so a reporting lapse is the only record the run would write.
        log = self.write_log({**LOG_DOCUMENT, "rules": LOG_DOCUMENT["rules"][:1]})
        code, out, err = self.with_log("--class", "C", "--as-of", "2026-09-02T00:00:00Z", log=log)
        self.assertEqual((code, out), (1, ""), msg=err)
        self.assertIn(f"error: disposition_without_evaluation: {orphan} records disposition", err)
        self.assertEqual(self.store_bytes(), before)


# *--- Listing ---*


class ReportingLapseListingTests(StoreCase):
    """`cases list` names a reporting lapse case by its context key, which carries D (S7)."""

    def test_a_store_whose_only_gap_case_is_a_reporting_lapse_lists_its_key(self) -> None:
        self.plan()
        log = self.write_log({**LOG_DOCUMENT, "rules": LOG_DOCUMENT["rules"][:1]})
        self.assertEqual(
            self.with_log("--class", "C", "--as-of", "2026-09-02T00:00:00Z", log=log)[0], 3
        )
        self.succeeds(["cases", "correlate", "--db", str(self.database)])
        out, _ = self.succeeds(["cases", "list", "--db", str(self.database)])
        header, *rows = out.splitlines()
        self.assertTrue(header.rstrip().endswith("CONTEXT KEY"), msg=header)
        key = f"{MHR}:cycle:2026-08-01T00:00:00Z:2026-09-01T00:00:00Z"
        self.assertTrue(any(row.rstrip().endswith(key) for row in rows), msg=out)
        self.assertTrue(
            any(row.startswith(PLANNED_CASE) and row.rstrip().endswith("-") for row in rows),
            msg=out,
        )


# *--- Golden ---*

GOLDEN_NAME = "historical-reporting-lapse"
GOLDEN_LOG = Path(__file__).parent / "fixtures" / "reporting-recorded.json"


class ReportingLapseGoldenTests(StoreCase):
    """The `historical-reporting-lapse` pair, cut from a store that recorded two lapsed cycles."""

    def build_golden_store(self) -> None:
        """The golden recipe: ingest the scan, record the log's lapses, then open their cases."""
        self.succeeds(
            ["ingest", PLANNED_ARTIFACT, "--db", str(self.database), "--as-of", INGEST_TEXT]
        )
        self.succeeds(["cases", "correlate", "--db", str(self.database)])
        code, _, err = self.with_log(log=GOLDEN_LOG)
        self.assertEqual(code, 3, msg=err)
        self.succeeds(["cases", "correlate", "--db", str(self.database)])

    def test_the_golden_store_reports_the_golden_twice_and_verifies(self) -> None:
        self.build_golden_store()
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                json_path = self.workspace / f"report-{attempt}.json"
                markdown_path = self.workspace / f"report-{attempt}.md"
                code, _, err = self.report(
                    "--reporting",
                    str(GOLDEN_LOG),
                    "-o",
                    str(json_path),
                    "--markdown",
                    str(markdown_path),
                )
                self.assertEqual(code, 0, msg=err)
                self.assertEqual(
                    json_path.read_bytes(), (GOLDEN / f"{GOLDEN_NAME}.json").read_bytes()
                )
                self.assertEqual(
                    markdown_path.read_bytes(), (GOLDEN / f"{GOLDEN_NAME}.md").read_bytes()
                )
        out, err = self.succeeds(["store", "verify", "--db", str(self.database)])
        self.assertTrue(out.startswith("ok: "), msg=err)
        self.assertEqual(self.schema_version(), 9)

    def test_the_golden_validates_and_carries_the_records_their_cases_and_the_keys(self) -> None:
        payload = (GOLDEN / f"{GOLDEN_NAME}.json").read_bytes()
        self.assertTrue(
            validate_bundled_report_bytes(ReportSchema.HISTORICAL_ACTIVITY, payload).is_valid
        )
        document = json.loads(payload)
        extension = document["x-complyroll"]
        self.assertEqual(
            [item["code"] for item in extension["diagnostics"]],
            ["reporting_cycle_lapsed", "reporting_cycle_lapsed"],
        )
        windows = [
            window for clock in extension["reporting"]["clocks"] for window in clock["windows"]
        ]
        self.assertEqual([window["recorded"] for window in windows], [True, True])
        markdown = (GOLDEN / f"{GOLDEN_NAME}.md").read_text(encoding="utf-8")
        for line in (MHR_LINE, MRH_LINE):
            self.assertIn(line, markdown)
        for window in windows:
            self.assertIn(f"### {window['trackingId']}: reporting-lapse", markdown)
        self.assertIn("for a lapsed reporting cycle, from the instant its cycle fell due", markdown)


if __name__ == "__main__":
    unittest.main()
