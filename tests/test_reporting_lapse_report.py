# ******************************************************************************
# *Title: Reporting Lapse Report Tests*
# *Author: Kyle Versluis*
# *Description: How a report reads a store holding a lapsed reporting cycle.*
# ******************************************************************************
"""Tests for the reporting-gap-aware report and its three notes (ADR 0020, PR 4 plan D8, D9)."""

# *--- Imports ---*

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from test_cli import PLANNED_ARTIFACT, run
from test_reporting import MHR, MRH, log_of, rule, walk
from test_reporting_lapse_history import LOG_DOCUMENT
from test_reporting_lapse_history import StoreCase as HistoryCase
from test_reports import options

from complyroll.models import ObservationDisposition
from complyroll.reports import DetectionAttestation, compile_record_set
from complyroll.reports.response_gaps import reporting_lapse_observations
from complyroll.schemas import ReportSchema, validate_bundled_report_bytes

# *--- Fixtures ---*

RECORD_AS_OF = "2026-09-15T12:00:00Z"
MHR_ONLY: dict[str, Any] = {**LOG_DOCUMENT, "rules": LOG_DOCUMENT["rules"][:1]}
MHR_KEY = f"{MHR}:cycle:2026-08-01T00:00:00Z:2026-09-01T00:00:00Z"
RECORDED_SENTENCE = (
    "A recorded cycle is a VDR-CSO-FAV system record of this run and names its tracking ID here"
)
DIVERGENCE_CODES = (
    "response_gap_unrecorded",
    "response_gap_contradicted",
    "response_gap_unmatched",
)


def rules_with(**deliveries: list[str]) -> dict[str, Any]:
    """Return the log with deliveries replaced per rule id (dashes as underscores)."""
    rules = []
    for item in LOG_DOCUMENT["rules"]:
        listed = deliveries.get(item["ruleId"].replace("-", "_"))
        if listed is None:
            rules.append(item)
        else:
            rules.append({**item, "deliveries": [{"deliveredAt": text} for text in listed]})
    return {**LOG_DOCUMENT, "rules": rules}


class ReportCase(HistoryCase):
    """A store that recorded reporting lapses, reported with or without a log."""

    def record(self, document: dict[str, Any] | None = None, as_of: str = RECORD_AS_OF) -> None:
        """Ingest the scan, record the log's lapses at `as_of`, and open their cases."""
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
        log = self.write_log(document, "recorded.json")
        code, _, err = self.with_log("--class", "C", "--as-of", as_of, log=log)
        self.assertEqual(code, 3, msg=err)
        self.succeeds(["cases", "correlate", "--db", str(self.database)])

    def document(
        self,
        log: dict[str, Any] | None = LOG_DOCUMENT,
        *,
        as_of: str = RECORD_AS_OF,
        certification_class: str = "C",
    ) -> tuple[dict[str, Any], str]:
        """Report the store as JSON and Markdown; `log` None runs with no reporting log."""
        json_path = self.workspace / "report.json"
        markdown_path = self.workspace / "report.md"
        argv = [
            "report",
            "historical",
            "--db",
            str(self.database),
            "--class",
            certification_class,
            "--package-uri",
            "https://example.test/cpo",
            "--as-of",
            as_of,
            "-o",
            str(json_path),
            "--markdown",
            str(markdown_path),
        ]
        if log is not None:
            argv += ["--reporting", str(self.write_log(log, "reported.json"))]
        code, _, err = run(argv)
        self.assertEqual(code, 0, msg=err)
        return json.loads(json_path.read_bytes()), markdown_path.read_text(encoding="utf-8")

    def notes(self, document: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            item
            for item in document["x-complyroll"]["diagnostics"]
            if item["code"] in DIVERGENCE_CODES
        ]

    def windows(self, document: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
        return {
            clock["ruleId"]: clock["windows"]
            for clock in document["x-complyroll"]["reporting"]["clocks"]
        }

    def tracking(self, document: dict[str, Any]) -> dict[str, str]:
        """Map each published record's context key to its tracking id, read from the history."""
        out, _ = self.succeeds(["cases", "list", "--db", str(self.database)])
        found = {}
        for row in out.splitlines()[1:]:
            cells = row.split()
            found[cells[-1]] = cells[0]
        return found


# *--- Awareness ---*


class ReportingAwarenessTests(ReportCase):
    """Awareness follows a stream of this kind's own head and a log, nothing else (D8)."""

    def test_an_aware_run_names_each_windows_record_in_both_forms(self) -> None:
        self.record()
        document, markdown = self.document()
        listed = self.tracking(document)
        windows = self.windows(document)
        self.assertEqual(
            [(item["recorded"], item["trackingId"]) for item in windows[MHR]],
            [(True, listed[MHR_KEY])],
        )
        self.assertEqual([item["recorded"] for item in windows[MRH]], [True])
        self.assertEqual(self.notes(document), [])
        self.assertIn(RECORDED_SENTENCE, markdown)
        self.assertIn(
            "| Rule | Anchor | Anchored at | Due at | Resumed at | Reference | Recorded | "
            "Tracking ID |",
            markdown,
        )
        self.assertIn(
            f"| {MHR} | declared | 2026-08-01T00:00:00Z | 2026-09-01T00:00:00Z | n/a | n/a | yes | "
            f"{listed[MHR_KEY]} |",
            markdown,
        )
        payload = (self.workspace / "report.json").read_bytes()
        self.assertTrue(
            validate_bundled_report_bytes(ReportSchema.HISTORICAL_ACTIVITY, payload).is_valid
        )

    def test_a_store_with_another_kind_only_writes_the_stateless_block(self) -> None:
        # A plan lapse turns on the family's notes and never this kind's keys or notes.
        self.plan()
        self.assertEqual(self.response_gaps()[0], 3)
        document, markdown = self.document()
        for windows in self.windows(document).values():
            for window in windows:
                self.assertNotIn("recorded", window)
                self.assertNotIn("trackingId", window)
        self.assertNotIn(RECORDED_SENTENCE, markdown)
        self.assertNotIn("| Recorded | Tracking ID |", markdown)
        self.assertEqual(self.notes(document), [])

    def test_a_run_with_no_log_has_no_block_and_reads_the_record_as_a_case(self) -> None:
        self.record()
        document, markdown = self.document(None)
        self.assertNotIn("reporting", document["x-complyroll"])
        self.assertNotIn("## Reporting", markdown)
        # No family note reads a reporting lapse as another kind (skeptic S3).
        self.assertEqual(self.notes(document), [])
        self.assertIn(
            f"{MHR} reporting cycle from 2026-08-01T00:00:00Z fell due 2026-09-01T00:00:00Z",
            markdown,
        )
        self.assertIn("for a lapsed reporting cycle, from the instant its cycle fell due", markdown)

    def test_the_library_refuses_awareness_with_no_log_and_a_partial_mapping(self) -> None:
        with self.assertRaisesRegex(ValueError, "needs a reporting log"):
            compile_record_set(
                artifacts=(),
                observations=(),
                ingest_diagnostics=(),
                evaluations_by_tracking_id={},
                attestation=DetectionAttestation(),
                options=options(),
                reporting_gap_aware=True,
            )
        result = walk(log_of(*LOG_DOCUMENT["rules"]), datetime(2026, 9, 15, 12, 0, tzinfo=UTC))
        # A record no compiled case carries, such as one a library caller hands in with another
        # disposition, is read by no note even when no window derives it: here a cycle from
        # 1 July, which this log, declared from 1 August, never runs.
        earlier = walk(log_of(rule(MHR, datetime(2026, 7, 1, tzinfo=UTC))), result.as_of)
        stray = reporting_lapse_observations(earlier, ingested_at=result.as_of)[0]
        self.assertNotEqual(stray.context_key, MHR_KEY)
        moved = replace(stray, disposition=ObservationDisposition.PASS)
        moved = replace(moved, observation_id=moved.derived_observation_id)
        record_set = compile_record_set(
            artifacts=(),
            observations=(moved,),
            ingest_diagnostics=(),
            evaluations_by_tracking_id={},
            attestation=DetectionAttestation(),
            options=replace(
                options(as_of=result.as_of, detected_at=None, period_from=None, period_to=None),
                reporting=result.log,
            ),
            reporting_gap_aware=True,
        )
        self.assertEqual(record_set.records, ())
        self.assertEqual(
            [item.code for item in record_set.diagnostics if item.code in DIVERGENCE_CODES],
            ["response_gap_unrecorded", "response_gap_unrecorded"],
        )
        with self.assertRaisesRegex(ValueError, "every window of the result"):
            result.to_dict(gap_records={result.windows[0]: None})
        self.assertEqual(len(result.windows), 2)


# *--- Notes ---*


class ReportingDivergenceTests(ReportCase):
    """Three notes, read only on an aware run, each on the record's own window (D9)."""

    def test_a_window_no_record_carries_is_unrecorded_at_the_logs_rule(self) -> None:
        self.record(MHR_ONLY)
        document, _ = self.document()
        windows = self.windows(document)
        self.assertEqual([item["recorded"] for item in windows[MHR]], [True])
        self.assertEqual(
            [(item["recorded"], item["trackingId"]) for item in windows[MRH]], [(False, None)]
        )
        (note,) = self.notes(document)
        self.assertEqual(note["code"], "response_gap_unrecorded")
        self.assertEqual(note["location"], f"history-reporting-log {MRH}")
        self.assertEqual(
            note["message"],
            f"the {MRH} reporting cycle from 2026-08-10T00:00:00Z fell due 2026-08-24T00:00:00Z "
            "with no delivery declared by then, and history records no response gap for it, so "
            "no case in this report carries it; cases response-gaps with this run's reporting "
            "log, as-of, class and calendar zone records it",
        )

    def test_a_delivery_inside_the_recorded_cycle_contradicts_it_and_gives_no_advice(
        self,
    ) -> None:
        self.record()
        for delivered in ("2026-08-20T00:00:00Z", "2026-09-01T00:00:00Z"):
            with self.subTest(delivered=delivered):
                document, _ = self.document(rules_with(VER_TFR_MHR=[delivered]))
                notes = [item for item in self.notes(document) if MHR in item["location"]]
                (note,) = notes
                self.assertEqual(note["code"], "response_gap_contradicted")
                self.assertEqual(note["location"], f"reporting-lapse {MHR} 2026-09-01T00:00:00Z")
                self.assertIn(
                    f"carries the recorded response gap of the {MHR} reporting cycle from "
                    "2026-08-01T00:00:00Z that fell due 2026-09-01T00:00:00Z, but the reporting "
                    f"log given to this run declares a delivery of {MHR} at {delivered}, inside "
                    "that cycle",
                    note["message"],
                )
                self.assertIn("the store holds no record of that log", note["message"])
                self.assertNotIn("false positive", note["message"])

    def test_the_contradiction_names_the_earliest_delivery_inside(self) -> None:
        self.record()
        document, _ = self.document(
            rules_with(VER_TFR_MHR=["2026-08-05T00:00:00Z", "2026-08-25T00:00:00Z"])
        )
        (note,) = [item for item in self.notes(document) if MHR in item["location"]]
        self.assertIn("declares a delivery of VER-TFR-MHR at 2026-08-05T00:00:00Z", note["message"])

    def test_a_delivery_at_the_anchor_or_after_the_due_instant_keeps_the_same_record(
        self,
    ) -> None:
        self.record()
        for delivered in ("2026-08-01T00:00:00Z", "2026-09-05T00:00:00Z"):
            with self.subTest(delivered=delivered):
                document, _ = self.document(rules_with(VER_TFR_MHR=[delivered]))
                self.assertEqual(self.windows(document)[MHR][0]["recorded"], True)
                self.assertEqual(
                    [item for item in self.notes(document) if MHR in item["location"]], []
                )

    def test_a_record_another_class_derives_no_window_for_is_unmatched(self) -> None:
        self.record()
        # Class B runs the VER-TFR-MRH clock monthly, so its cycle from 10 August falls due
        # 10 September: a window no record carries, and a record no window matches.
        document, _ = self.document(certification_class="B")
        codes = [(item["code"], item["location"]) for item in self.notes(document)]
        self.assertEqual(
            codes,
            [
                ("response_gap_unrecorded", f"history-reporting-log {MRH}"),
                ("response_gap_unmatched", f"reporting-lapse {MRH} 2026-08-24T00:00:00Z"),
            ],
        )
        message = self.notes(document)[1]["message"]
        self.assertIn("the reporting log given to it declares no delivery of VER-TFR-MRH", message)
        self.assertIn("so the log, class or calendar zone of this run may differ", message)

    def test_a_record_due_at_or_after_the_as_of_is_not_read(self) -> None:
        self.record()
        for as_of in ("2026-08-30T00:00:00Z", "2026-09-01T00:00:00Z"):
            with self.subTest(as_of=as_of):
                document, _ = self.document(as_of=as_of)
                self.assertEqual(self.notes(document), [])
                self.assertEqual(self.windows(document)[MHR], [])
                self.assertEqual(self.windows(document)[MRH][0]["recorded"], True)
        document, _ = self.document(as_of="2026-09-01T00:00:00.000001Z")
        self.assertEqual(self.windows(document)[MHR][0]["recorded"], True)

    def test_an_underived_record_is_read_once_its_due_instant_has_passed(self) -> None:
        self.record()
        document, _ = self.document(
            rules_with(VER_TFR_MHR=["2026-08-20T00:00:00Z"]), as_of="2026-09-01T00:00:00.000001Z"
        )
        self.assertEqual(
            [item["code"] for item in self.notes(document)], ["response_gap_contradicted"]
        )

    def test_the_new_notes_follow_the_reporting_notes_and_precede_the_familys(self) -> None:
        self.plan()
        # Recorded before the plan lapses, so only the MHR cycle is a record.
        log = self.write_log(MHR_ONLY, "early.json")
        self.assertEqual(
            self.with_log("--class", "C", "--as-of", "2026-09-02T00:00:00Z", log=log)[0], 3
        )
        self.succeeds(["cases", "correlate", "--db", str(self.database)])
        document, _ = self.document()
        codes = [
            (item["code"], item["location"])
            for item in document["x-complyroll"]["diagnostics"]
            if item["code"].startswith(("reporting_", "response_gap_"))
        ]
        self.assertEqual(
            codes,
            [
                ("reporting_cycle_lapsed", f"history-reporting-log {MHR}"),
                ("reporting_cycle_lapsed", f"history-reporting-log {MRH}"),
                ("response_gap_unrecorded", f"history-reporting-log {MRH}"),
                ("response_gap_unrecorded", "planned-response-lapse case-748ec5056f5557ed"),
            ],
        )

    def test_unrecorded_windows_and_underived_records_each_follow_rule_and_due_order(
        self,
    ) -> None:
        self.record()
        # Under Class B with an on-time MHR delivery, MRH has one new window no record carries,
        # and neither old record matches: MHR has a delivery inside its cycle, MRH none.
        late = rules_with(VER_TFR_MHR=["2026-08-20T00:00:00Z"])
        document, _ = self.document(late, certification_class="B")
        self.assertEqual(
            [(item["code"], item["location"]) for item in self.notes(document)],
            [
                ("response_gap_unrecorded", f"history-reporting-log {MRH}"),
                ("response_gap_contradicted", f"reporting-lapse {MHR} 2026-09-01T00:00:00Z"),
                ("response_gap_unmatched", f"reporting-lapse {MRH} 2026-08-24T00:00:00Z"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
