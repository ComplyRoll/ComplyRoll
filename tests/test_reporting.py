# ******************************************************************************
# *Title: Reporting Clock Tests*
# *Author: Kyle Versluis*
# *Description: The reporting walk, its block, its notes and both report forms.*
# ******************************************************************************
"""Tests for the reporting recurrence clocks a report carries with a reporting log (ADR 0020)."""

# *--- Imports ---*

from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from collections.abc import Sequence
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from functools import cache
from pathlib import Path
from typing import Any
from unittest import mock
from zoneinfo import ZoneInfo

from test_change_gap_divergences import AS_OF as GAP_AS_OF
from test_change_gap_divergences import CHANGE_SET as GAP_CHANGE_SET
from test_change_gap_divergences import INVENTORY as GAP_INVENTORY
from test_change_gap_divergences import recorded, stored
from test_cli import (
    ACCEPTED_EVALUATIONS,
    AVI_ARGUMENTS,
    CHANGES_ARGUMENTS,
    HISTORICAL_ARGUMENTS,
    HISTORICAL_REPORTING_ARGUMENTS,
    INGESTED_AT,
    LAPSED_REPORTING,
    LAPSED_REPORTING_ARGUMENTS,
    REPORT_ARGUMENTS,
    PersistedStoreTestCase,
    run,
)
from test_coverage_report import stripping
from test_reports import (
    ARTIFACTS,
    EXAMPLES,
    GOLDEN,
    REPORT_KINDS,
    ReportKind,
    markdown_section,
    options,
)
from test_response_gap_history import AFTER_TEXT, RECURRENCE_ARTIFACTS, StoreCase

from complyroll.adapters import DiagnosticLevel
from complyroll.cli import main
from complyroll.policy import (
    REPORTING_RULE_IDS,
    CertificationClass,
    CertificationProfile,
    RuleForce,
    RuleTimeframe,
    SelectedPolicy,
    TimeframeUnit,
    load_bundled_policy,
)
from complyroll.reports import (
    REPORT_DIAGNOSTIC_CODES,
    CompiledReport,
    DetectionAttestation,
    ReportCompileError,
    ReportingLog,
    ReportOptions,
    compile_avi_report,
    compile_historical_report,
    compile_record_set,
    compile_record_set_from_artifacts,
    compile_vdt_report,
    load_changes,
    load_evaluations,
    load_inventory,
    load_reporting_log,
    parse_reporting_log,
)
from complyroll.reports import records as records_module
from complyroll.reports.records import reporting_diagnostics
from complyroll.reports.reporting import (
    ReportingAnchor,
    ReportingClock,
    ReportingResult,
    ReportingStatus,
    ReportingWindow,
    derive_reporting,
)
from complyroll.schemas import ReportSchema, validate_bundled_report_bytes

# *--- Fixtures ---*

MHR = "VER-TFR-MHR"
MRH = "VER-TFR-MRH"
EXAMPLE_LOG = EXAMPLES / "reporting.json"
#: The `vdt-reporting-lapsed` golden's log: one VER-TFR-MHR delivery and no VER-TFR-MRH.
LAPSED_LOG: dict[str, Any] = json.loads(LAPSED_REPORTING.read_bytes())
JULY = datetime(2026, 7, 1, tzinfo=UTC)
AUGUST = datetime(2026, 8, 1, tzinfo=UTC)
SECOND = timedelta(seconds=1)
MICROSECOND = timedelta(microseconds=1)
GOLDEN_AS_OF = datetime(2026, 8, 21, 12, 0, tzinfo=UTC)
NEW_YORK = "America/New_York"
PHOENIX = "America/Phoenix"
BLOCK_KEYS = {"log", "asOf", "clocks"}
CLOCK_KEYS = {
    "ruleId",
    "force",
    "since",
    "status",
    "anchor",
    "anchorAt",
    "dueAt",
    "reference",
    "windows",
    "later",
}
WINDOW_KEYS = {"anchor", "anchorAt", "dueAt", "reference", "resumedAt"}
STDERR_LINE = re.compile(r"^(?:error|warning|info): ([a-z][a-z0-9_]*): ", re.MULTILINE)


@cache
def policy(
    certification_class: CertificationClass = CertificationClass.C, calendar: str = "UTC"
) -> SelectedPolicy:
    return load_bundled_policy(
        CertificationProfile(certification_class, calendar_timezone=calendar)
    )


def text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def rule(rule_id: str, since: datetime, *delivered: datetime | tuple[datetime, str]) -> Any:
    """Return one rule entry; a delivery is an instant, or an instant and its reference."""
    items = []
    for item in delivered:
        if isinstance(item, tuple):
            items.append({"deliveredAt": text(item[0]), "reference": item[1]})
        else:
            items.append({"deliveredAt": text(item)})
    return {"ruleId": rule_id, "since": text(since), "deliveries": items}


def log_of(*rules: Any, name: str = "test-reporting-log") -> ReportingLog:
    document = {
        "schema": "complyroll.reporting",
        "schemaVersion": 1,
        "name": name,
        "rules": list(rules),
    }
    return parse_reporting_log(json.dumps(document).encode("utf-8"))


def walk(
    log: ReportingLog,
    as_of: datetime,
    certification_class: CertificationClass = CertificationClass.C,
    calendar: str = "UTC",
) -> ReportingResult:
    return derive_reporting(log, policy(certification_class, calendar), as_of)


def clock_of(result: ReportingResult, rule_id: str = MHR) -> ReportingClock:
    (found,) = [item for item in result.clocks if item.rule_id == rule_id]
    return found


def month_after(start: datetime, calendar: str = "UTC") -> datetime:
    """Return one VER-TFR-MHR timeframe after `start`, as the policy computes it."""
    return policy(CertificationClass.C, calendar).reporting_deadline(MHR, start).due_at


def compile_kind(kind: ReportKind, report_options: ReportOptions) -> CompiledReport:
    evaluations = load_evaluations(ACCEPTED_EVALUATIONS)
    if kind == "avi":
        return compile_avi_report(list(ARTIFACTS), options=report_options, evaluations=evaluations)
    if kind == "historical":
        return compile_historical_report(
            list(ARTIFACTS), options=report_options, evaluations=evaluations
        )
    return compile_vdt_report(list(ARTIFACTS), options=report_options, evaluations=evaluations)


def with_log(log: ReportingLog | None, **overrides: Any) -> ReportOptions:
    return replace(options(**overrides), reporting=log)


def reporting_notes(report: CompiledReport) -> list[dict[str, str]]:
    return [item.to_dict() for item in report.diagnostics if item.code.startswith("reporting_")]


def write_log(directory: Path, payload: object, name: str = "reporting.json") -> Path:
    path = directory / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


# *--- Policy ---*


class ReportingDeadlineTests(unittest.TestCase):
    """`reporting_deadline` is the twin of `coverage_deadline` over the two reporting rules."""

    def test_only_the_two_reporting_rules_qualify(self) -> None:
        for rule_id in ("VDR-TFR-MVX", "VER-TFR-EVU", "VER-TFR-MAV", "ver-tfr-mhr"):
            with self.subTest(rule=rule_id):
                with self.assertRaisesRegex(ValueError, "is not a reporting rule"):
                    policy().reporting_deadline(rule_id, JULY)

    def test_each_rule_takes_its_class_timeframe_from_the_pinned_dataset(self) -> None:
        cases = {
            ("B", MHR): (RuleForce.MUST, datetime(2026, 8, 1, tzinfo=UTC)),
            ("C", MHR): (RuleForce.MUST, datetime(2026, 8, 1, tzinfo=UTC)),
            ("B", MRH): (RuleForce.SHOULD, datetime(2026, 8, 1, tzinfo=UTC)),
            ("C", MRH): (RuleForce.SHOULD, datetime(2026, 7, 15, tzinfo=UTC)),
        }
        for (class_name, rule_id), (force, due) in cases.items():
            with self.subTest(certification_class=class_name, rule=rule_id):
                selected = policy(CertificationClass(class_name))
                deadline = selected.reporting_deadline(rule_id, JULY)
                self.assertIs(deadline.force, force)
                self.assertEqual(deadline.due_at, due)
                self.assertEqual(deadline, selected.deadline_for_rule(rule_id, JULY))

    def test_an_unselected_rule_raises_as_any_missing_rule_does(self) -> None:
        selected = policy()
        thinned = replace(
            selected, rules=tuple(item for item in selected.rules if item.rule_id != MRH)
        )
        with self.assertRaisesRegex(ValueError, "not selected for Class C"):
            thinned.reporting_deadline(MRH, JULY)


def altered(base: SelectedPolicy) -> SelectedPolicy:
    """Return the policy with both reporting rules given a timeframe and force the dataset lacks."""
    rules = []
    for item in base.rules:
        if item.rule_id == MHR:
            item = replace(
                item,
                force=RuleForce.SHOULD,
                timeframe=RuleTimeframe(Decimal(2), TimeframeUnit.MONTHS),
            )
        elif item.rule_id == MRH:
            item = replace(
                item, force=RuleForce.MAY, timeframe=RuleTimeframe(Decimal(3), TimeframeUnit.DAYS)
            )
        rules.append(item)
    return replace(base, rules=tuple(rules))


class ReportingPolicySourceTests(unittest.TestCase):
    """Every timeframe and force comes from the policy the run holds, never from code."""

    def test_the_walk_and_the_block_take_timeframe_and_force_from_the_policy(self) -> None:
        log = log_of(rule(MHR, JULY), rule(MRH, JULY))
        result = derive_reporting(log, altered(policy()), JULY)
        monthly, historical = result.clocks

        self.assertEqual(
            (monthly.force, monthly.due_at), (RuleForce.SHOULD, datetime(2026, 9, 1, tzinfo=UTC))
        )
        self.assertEqual(
            (historical.force, historical.due_at), (RuleForce.MAY, JULY + timedelta(days=3))
        )
        block = result.to_dict()["clocks"]
        self.assertEqual(
            [(item["force"], item["dueAt"]) for item in block],
            [("SHOULD", "2026-09-01T00:00:00Z"), ("MAY", "2026-07-04T00:00:00Z")],
        )

    def test_a_report_takes_them_from_the_policy_it_selects(self) -> None:
        real = records_module.select_policy

        def select(snapshot: Any, profile: Any) -> SelectedPolicy:
            return altered(real(snapshot, profile))

        log = log_of(rule(MHR, JULY), rule(MRH, JULY), name="altered")
        with mock.patch.object(records_module, "select_policy", select):
            report = compile_kind("vdt", with_log(log))
        monthly, historical = report.document["x-complyroll"]["reporting"]["clocks"]
        self.assertEqual(
            (monthly["force"], monthly["dueAt"], monthly["status"]),
            ("SHOULD", "2026-09-01T00:00:00Z", "current"),
        )
        self.assertEqual(
            (historical["force"], historical["dueAt"], historical["status"]),
            ("MAY", "2026-07-04T00:00:00Z", "lapsed"),
        )
        (note,) = reporting_notes(report)
        self.assertIn("the first MAY VER-TFR-MRH reporting cycle", note["message"])
        self.assertIn("fell due at 2026-07-04T00:00:00Z", note["message"])


# *--- Walk ---*


class ReportingWalkTests(unittest.TestCase):
    """Each rule's walk from its declared start through its deliveries to as-of."""

    def test_a_log_that_lists_no_rule_carries_both_clocks_undeclared_with_their_force(
        self,
    ) -> None:
        result = walk(log_of(), AUGUST)
        self.assertEqual([item.rule_id for item in result.clocks], list(REPORTING_RULE_IDS))
        for item, force in zip(result.clocks, (RuleForce.MUST, RuleForce.SHOULD), strict=True):
            with self.subTest(rule=item.rule_id):
                self.assertIs(item.status, ReportingStatus.UNDECLARED)
                self.assertIs(item.force, force)
                self.assertIsNone(item.since)
                self.assertIsNone(item.due_at)
                self.assertEqual(item.windows, ())
                self.assertEqual(item.later, ())

    def test_a_start_after_as_of_is_unanchored_and_lists_every_delivery_as_later(self) -> None:
        start = datetime(2026, 9, 1, tzinfo=UTC)
        result = walk(log_of(rule(MHR, start, start, start + SECOND)), AUGUST)
        found = clock_of(result)

        self.assertIs(found.status, ReportingStatus.UNANCHORED)
        self.assertEqual(found.since, start)
        self.assertIsNone(found.anchor)
        self.assertIsNone(found.due_at)
        self.assertEqual(found.windows, ())
        self.assertEqual([item.delivered_at for item in found.later], [start, start + SECOND])

    def test_a_start_exactly_at_as_of_runs(self) -> None:
        found = clock_of(walk(log_of(rule(MHR, AUGUST)), AUGUST))
        self.assertIs(found.status, ReportingStatus.CURRENT)
        self.assertIs(found.anchor, ReportingAnchor.DECLARED)
        self.assertEqual(found.anchor_at, AUGUST)

    def test_a_declared_start_with_nothing_delivered_is_current_until_due_then_lapsed(
        self,
    ) -> None:
        due = month_after(JULY)
        log = log_of(rule(MHR, JULY))
        at_due = clock_of(walk(log, due))
        after = clock_of(walk(log, due + SECOND))

        self.assertIs(at_due.status, ReportingStatus.CURRENT)
        self.assertIs(at_due.anchor, ReportingAnchor.DECLARED)
        self.assertEqual(at_due.windows, ())
        self.assertIs(after.status, ReportingStatus.LAPSED)
        self.assertIs(after.anchor, ReportingAnchor.DECLARED)
        self.assertIsNone(after.reference)
        (window,) = after.windows
        self.assertIs(window.anchor, ReportingAnchor.DECLARED)
        self.assertEqual((window.anchor_at, window.due_at), (JULY, due))
        self.assertIsNone(window.resumed_at)

    def test_a_delivery_exactly_at_due_closes_its_cycle_and_one_second_later_lapses_it(
        self,
    ) -> None:
        due = month_after(JULY)
        on_time = clock_of(walk(log_of(rule(MHR, JULY, due)), due + timedelta(days=2)))
        late = clock_of(walk(log_of(rule(MHR, JULY, due + SECOND)), due + timedelta(days=2)))

        self.assertIs(on_time.status, ReportingStatus.CURRENT)
        self.assertEqual(on_time.windows, ())
        self.assertEqual(on_time.anchor_at, due)
        self.assertIs(late.status, ReportingStatus.CURRENT)
        (window,) = late.windows
        self.assertEqual(window.due_at, due)
        self.assertEqual(window.resumed_at, due + SECOND)
        self.assertEqual(late.anchor_at, due + SECOND)

    def test_a_delivery_under_a_microsecond_after_due_reads_as_on_time(self) -> None:
        # The inherited reader drops digits past the sixth (ADR 0020, Limits).
        log = log_of(
            {
                "ruleId": MHR,
                "since": text(JULY),
                "deliveries": [{"deliveredAt": "2026-08-01T00:00:00.0000009Z"}],
            }
        )
        found = clock_of(walk(log, AUGUST + timedelta(days=1)))
        self.assertEqual(found.windows, ())
        self.assertEqual(found.anchor_at, month_after(JULY))

    def test_a_delivery_one_microsecond_after_due_lapses_its_cycle(self) -> None:
        due = month_after(JULY)
        found = clock_of(walk(log_of(rule(MHR, JULY, due + MICROSECOND)), due + SECOND))
        (window,) = found.windows
        self.assertEqual((window.due_at, window.resumed_at), (due, due + MICROSECOND))

    def test_a_delivery_under_a_microsecond_after_as_of_reads_as_at_it_and_counts(self) -> None:
        # The as-of half of the inherited limit: the delivery reads at the as-of instant, and a
        # delivery at as-of counts.
        as_of = datetime(2026, 7, 20, 12, 0, tzinfo=UTC)
        log = log_of(
            {
                "ruleId": MHR,
                "since": text(JULY),
                "deliveries": [{"deliveredAt": "2026-07-20T12:00:00.0000009Z"}],
            }
        )
        found = clock_of(walk(log, as_of))
        self.assertEqual(found.later, ())
        self.assertEqual(found.anchor_at, as_of)
        self.assertIs(found.anchor, ReportingAnchor.DELIVERY)

    def test_a_delivery_exactly_at_as_of_counts_and_one_second_later_is_later(self) -> None:
        due = month_after(JULY)
        as_of = due + timedelta(days=3)
        at_as_of = clock_of(walk(log_of(rule(MHR, JULY, as_of)), as_of))
        after = clock_of(walk(log_of(rule(MHR, JULY, as_of + SECOND)), as_of))

        self.assertIs(at_as_of.status, ReportingStatus.CURRENT)
        self.assertEqual(at_as_of.anchor_at, as_of)
        self.assertEqual(at_as_of.later, ())
        self.assertEqual(len(at_as_of.windows), 1)
        self.assertEqual(at_as_of.windows[0].resumed_at, as_of)
        self.assertIs(after.status, ReportingStatus.LAPSED)
        self.assertIs(after.anchor, ReportingAnchor.DECLARED)
        self.assertEqual([item.delivered_at for item in after.later], [as_of + SECOND])
        self.assertIsNone(after.windows[-1].resumed_at)

    def test_a_later_delivery_is_listed_and_never_used(self) -> None:
        first = datetime(2026, 7, 10, tzinfo=UTC)
        late = datetime(2026, 9, 20, tzinfo=UTC)
        as_of = datetime(2026, 9, 1, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, JULY, first, (late, "after as-of"))), as_of))

        self.assertIs(found.status, ReportingStatus.LAPSED)
        self.assertEqual(found.anchor_at, first)
        self.assertEqual(found.due_at, month_after(first))
        (listed,) = found.later
        self.assertEqual((listed.delivered_at, listed.reference), (late, "after as-of"))

    def test_a_long_lapse_is_one_window_anchored_on_the_actual_delivery(self) -> None:
        # Five months late: one window, and the next cycle runs from the delivery, never from
        # a missed due date (ADR 0007 Decision 6).
        resumed = datetime(2026, 12, 5, 9, 30, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, JULY, (resumed, "r"))), resumed + SECOND))

        (window,) = found.windows
        self.assertEqual(window.anchor_at, JULY)
        self.assertEqual(window.resumed_at, resumed)
        self.assertIs(found.status, ReportingStatus.CURRENT)
        self.assertIs(found.anchor, ReportingAnchor.DELIVERY)
        self.assertEqual(found.anchor_at, resumed)
        self.assertEqual(found.due_at, datetime(2027, 1, 5, 9, 30, tzinfo=UTC))
        self.assertEqual(found.reference, "r")

    def test_every_lapse_is_its_own_window_in_time_order_with_its_anchor_reference(self) -> None:
        first = datetime(2026, 8, 10, tzinfo=UTC)
        second = datetime(2026, 10, 1, tzinfo=UTC)
        as_of = datetime(2026, 12, 1, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, JULY, (first, "one"), (second, "two"))), as_of))

        self.assertIs(found.status, ReportingStatus.LAPSED)
        self.assertEqual(
            [
                (item.anchor, item.anchor_at, item.due_at, item.resumed_at, item.reference)
                for item in found.windows
            ],
            [
                (ReportingAnchor.DECLARED, JULY, AUGUST, first, None),
                (ReportingAnchor.DELIVERY, first, month_after(first), second, "one"),
                (ReportingAnchor.DELIVERY, second, month_after(second), None, "two"),
            ],
        )

    def test_a_delivery_at_the_start_anchors_the_first_cycle(self) -> None:
        found = clock_of(walk(log_of(rule(MHR, JULY, (JULY, "kickoff"))), JULY + SECOND))
        self.assertIs(found.anchor, ReportingAnchor.DELIVERY)
        self.assertEqual(found.anchor_at, JULY)
        self.assertEqual(found.reference, "kickoff")

    def test_each_early_delivery_moves_the_cycle_to_its_own_instant(self) -> None:
        early = datetime(2026, 7, 5, tzinfo=UTC)
        earlier_still = datetime(2026, 7, 20, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, JULY, early, earlier_still)), AUGUST))
        self.assertEqual(found.anchor_at, earlier_still)
        self.assertEqual(found.due_at, datetime(2026, 8, 20, tzinfo=UTC))
        self.assertEqual(found.windows, ())

    def test_a_delivery_with_no_reference_anchors_with_none(self) -> None:
        delivered = datetime(2026, 7, 5, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, JULY, delivered)), AUGUST))
        self.assertIs(found.anchor, ReportingAnchor.DELIVERY)
        self.assertIsNone(found.reference)

    def test_the_historical_rule_runs_fourteen_days_in_class_c_and_a_month_in_class_b(
        self,
    ) -> None:
        log = log_of(rule(MRH, JULY))
        class_c = clock_of(walk(log, JULY, CertificationClass.C), MRH)
        class_b = clock_of(walk(log, JULY, CertificationClass.B), MRH)
        self.assertEqual(class_c.due_at, JULY + timedelta(days=14))
        self.assertIs(class_c.force, RuleForce.SHOULD)
        self.assertEqual(class_b.due_at, AUGUST)
        self.assertIs(class_b.force, RuleForce.SHOULD)

    def test_the_two_rules_walk_independently(self) -> None:
        delivered = datetime(2026, 7, 10, tzinfo=UTC)
        result = walk(log_of(rule(MHR, JULY, delivered), rule(MRH, JULY)), AUGUST)
        self.assertIs(clock_of(result, MHR).status, ReportingStatus.CURRENT)
        self.assertIs(clock_of(result, MRH).status, ReportingStatus.LAPSED)
        self.assertIs(clock_of(result, MRH).anchor, ReportingAnchor.DECLARED)

    def test_as_of_is_read_in_utc_whatever_its_offset(self) -> None:
        log = log_of(rule(MHR, JULY))
        due = month_after(JULY)
        local = (due + SECOND).astimezone(ZoneInfo(PHOENIX))
        self.assertIs(clock_of(walk(log, local)).status, ReportingStatus.LAPSED)
        self.assertIs(walk(log, local).as_of.tzinfo, UTC)

    def test_as_of_must_be_an_aware_datetime(self) -> None:
        with self.assertRaisesRegex(ValueError, "must include a timezone"):
            walk(log_of(), AUGUST.replace(tzinfo=None))
        with self.assertRaisesRegex(TypeError, "must be a datetime"):
            walk(log_of(), "2026-08-01T00:00:00Z")  # type: ignore[arg-type]


class CalendarMonthTests(unittest.TestCase):
    """A month clock is calendar arithmetic in the run's calendar zone (ADR 0007 Decision 6)."""

    def test_a_january_31_start_is_due_the_last_day_of_february(self) -> None:
        start = datetime(2026, 1, 31, 3, 0, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, start)), start))
        self.assertEqual(found.due_at, datetime(2026, 2, 28, 3, 0, tzinfo=UTC))

    def test_the_same_start_under_another_zone_is_due_at_a_different_instant(self) -> None:
        # 03:00 UTC on January 31 is 20:00 on January 30 in Phoenix; one month later is 20:00
        # on February 28 there (30 clamps to 28), which is 03:00 UTC on March 1.
        start = datetime(2026, 1, 31, 3, 0, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, start)), start, calendar=PHOENIX))
        local = found.due_at.astimezone(ZoneInfo(PHOENIX)) if found.due_at else None

        self.assertEqual(found.due_at, datetime(2026, 3, 1, 3, 0, tzinfo=UTC))
        self.assertIsNotNone(local)
        assert local is not None
        self.assertEqual((local.month, local.day, local.hour), (2, 28, 20))
        self.assertNotEqual(found.due_at, month_after(start))

    def test_a_month_landing_on_a_skipped_local_time_reads_it_with_the_earlier_offset(
        self,
    ) -> None:
        # 02:30 on 8 February 2026 in New York (EST) plus one month is 02:30 on 8 March, a time
        # the change to daylight saving skips. The arithmetic reads it with the offset before
        # the change, -05:00, so it is due at 07:30 UTC, which is 03:30 EDT.
        start = datetime(2026, 2, 8, 7, 30, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, start)), start, calendar=NEW_YORK))
        self.assertEqual(found.due_at, datetime(2026, 3, 8, 7, 30, tzinfo=UTC))
        assert found.due_at is not None
        local = found.due_at.astimezone(ZoneInfo(NEW_YORK))
        self.assertEqual(
            (local.hour, local.minute, local.utcoffset()), (3, 30, timedelta(hours=-4))
        )

    def test_a_month_landing_on_a_repeated_local_time_reads_its_first_occurrence(self) -> None:
        # 01:30 on 1 October 2026 in New York (EDT) plus one month is 01:30 on 1 November,
        # which the change back to standard time repeats. The arithmetic reads the first
        # occurrence, -04:00, so it is due at 05:30 UTC.
        start = datetime(2026, 10, 1, 5, 30, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, start)), start, calendar=NEW_YORK))
        self.assertEqual(found.due_at, datetime(2026, 11, 1, 5, 30, tzinfo=UTC))

    def test_the_month_arithmetic_keeps_the_anchors_fold(self) -> None:
        # Africa/Casablanca, 2012: the clocks went back at 03:00 on 20 July (+01:00 to
        # +00:00), so 02:30Z is the second 02:30 there, fold 1. One month later is 02:30 on
        # 20 August, a time the change forward at 02:00 skips. The shared month arithmetic
        # keeps fold 1, which reads a skipped time with the offset after the change, +01:00:
        # due at 01:30Z, an hour before the 02:30Z a fold 0 reading would give (ADR 0020,
        # Limits).
        start = datetime(2012, 7, 20, 2, 30, tzinfo=UTC)
        self.assertEqual(start.astimezone(ZoneInfo("Africa/Casablanca")).fold, 1)
        found = clock_of(walk(log_of(rule(MHR, start)), start, calendar="Africa/Casablanca"))
        self.assertEqual(found.due_at, datetime(2012, 8, 20, 1, 30, tzinfo=UTC))
        # The first 02:30 that day, fold 0, is 01:30Z and reads a month later at 02:30Z.
        first = datetime(2012, 7, 20, 1, 30, tzinfo=UTC)
        found = clock_of(walk(log_of(rule(MHR, first)), first, calendar="Africa/Casablanca"))
        self.assertEqual(found.due_at, datetime(2012, 8, 20, 2, 30, tzinfo=UTC))

    def test_a_day_clock_ignores_the_calendar_zone(self) -> None:
        start = datetime(2026, 10, 25, 5, 30, tzinfo=UTC)
        utc = clock_of(walk(log_of(rule(MRH, start)), start), MRH)
        new_york = clock_of(walk(log_of(rule(MRH, start)), start, calendar=NEW_YORK), MRH)
        self.assertEqual(utc.due_at, start + timedelta(days=14))
        self.assertEqual(new_york.due_at, utc.due_at)


class ReportingInvariantTests(unittest.TestCase):
    """The result types refuse a shape the walk never builds."""

    def test_a_clock_holds_its_status_rules(self) -> None:
        deadline = policy().reporting_deadline(MHR, JULY)
        cases: dict[str, dict[str, Any]] = {
            "undeclared with a start": {"status": ReportingStatus.UNDECLARED, "since": JULY},
            "declared rule with no start": {"status": ReportingStatus.CURRENT},
            "running with no anchor": {"status": ReportingStatus.CURRENT, "since": JULY},
            "unanchored with an anchor": {
                "status": ReportingStatus.UNANCHORED,
                "since": JULY,
                "anchor": ReportingAnchor.DECLARED,
                "deadline": deadline,
            },
            "lapsed with no open window": {
                "status": ReportingStatus.LAPSED,
                "since": JULY,
                "anchor": ReportingAnchor.DECLARED,
                "deadline": deadline,
            },
            "declared with a reference": {
                "status": ReportingStatus.CURRENT,
                "since": JULY,
                "anchor": ReportingAnchor.DECLARED,
                "deadline": deadline,
                "reference": "r",
            },
            "another rule's deadline": {
                "status": ReportingStatus.CURRENT,
                "since": JULY,
                "anchor": ReportingAnchor.DECLARED,
                "deadline": policy().reporting_deadline(MRH, JULY),
            },
        }
        for label, fields in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    ReportingClock(rule_id=MHR, force=RuleForce.MUST, **fields)

    def test_a_window_holds_its_rules(self) -> None:
        deadline = policy().reporting_deadline(MHR, JULY)
        with self.assertRaisesRegex(ValueError, "resumes only after"):
            ReportingWindow(MHR, ReportingAnchor.DECLARED, deadline, resumed_at=deadline.due_at)
        with self.assertRaisesRegex(ValueError, "no delivery reference"):
            ReportingWindow(MHR, ReportingAnchor.DECLARED, deadline, reference="r")
        with self.assertRaisesRegex(ValueError, "own rule"):
            ReportingWindow(MRH, ReportingAnchor.DECLARED, deadline)

    def test_a_result_carries_both_rules_in_order(self) -> None:
        result = walk(log_of(), AUGUST)
        with self.assertRaisesRegex(ValueError, "one clock per reporting rule"):
            replace(result, clocks=tuple(reversed(result.clocks)))
        with self.assertRaisesRegex(ValueError, "one clock per reporting rule"):
            replace(result, clocks=result.clocks[:1])


class ReportingBlockTests(unittest.TestCase):
    """The block's shape: the log by digest, as-of, and one clock per rule in rule id order."""

    def test_the_block_names_the_log_by_digest_and_carries_every_key(self) -> None:
        log = load_reporting_log(EXAMPLE_LOG)
        block = walk(log, GOLDEN_AS_OF).to_dict()

        self.assertEqual(set(block), BLOCK_KEYS)
        self.assertEqual(
            block["log"],
            {"name": log.name, "sha256": log.sha256, "sizeBytes": log.size_bytes},
        )
        self.assertEqual(block["asOf"], "2026-08-21T12:00:00Z")
        self.assertEqual([item["ruleId"] for item in block["clocks"]], [MHR, MRH])
        for item in block["clocks"]:
            self.assertEqual(set(item), CLOCK_KEYS)
            for window in item["windows"]:
                self.assertEqual(set(window), WINDOW_KEYS)
            for listed in item["later"]:
                self.assertEqual(set(listed), {"deliveredAt", "reference"})

    def test_the_example_log_at_the_golden_as_of(self) -> None:
        block = walk(load_reporting_log(EXAMPLE_LOG), GOLDEN_AS_OF).to_dict()
        monthly, historical = block["clocks"]

        self.assertEqual(
            {key: monthly[key] for key in ("status", "anchor", "anchorAt", "dueAt", "force")},
            {
                "status": "current",
                "anchor": "delivery",
                "anchorAt": "2026-08-04T15:00:00Z",
                "dueAt": "2026-09-04T15:00:00Z",
                "force": "MUST",
            },
        )
        self.assertEqual(
            monthly["windows"],
            [
                {
                    "anchor": "delivery",
                    "anchorAt": "2026-05-28T15:00:00Z",
                    "dueAt": "2026-06-28T15:00:00Z",
                    "reference": "monthly report ticket RPT-0528",
                    "resumedAt": "2026-07-06T15:00:00Z",
                }
            ],
        )
        self.assertEqual(
            monthly["later"],
            [
                {
                    "deliveredAt": "2026-09-02T15:00:00Z",
                    "reference": "monthly report ticket RPT-0902",
                }
            ],
        )
        # The second historical delivery lands exactly on its due instant and is on time.
        self.assertEqual(historical["status"], "current")
        self.assertEqual(historical["dueAt"], "2026-08-24T09:00:00Z")
        self.assertEqual(historical["windows"], [])
        self.assertEqual(historical["force"], "SHOULD")

    def test_an_undeclared_clock_publishes_nulls_and_empty_lists(self) -> None:
        block = walk(log_of(), AUGUST).to_dict()
        self.assertEqual(
            block["clocks"][1],
            {
                "ruleId": MRH,
                "force": "SHOULD",
                "since": None,
                "status": "undeclared",
                "anchor": None,
                "anchorAt": None,
                "dueAt": None,
                "reference": None,
                "windows": [],
                "later": [],
            },
        )

    def test_a_later_delivery_with_no_reference_publishes_null(self) -> None:
        late = datetime(2026, 9, 1, tzinfo=UTC)
        block = walk(log_of(rule(MHR, JULY, late)), AUGUST).to_dict()
        self.assertEqual(
            block["clocks"][0]["later"], [{"deliveredAt": text(late), "reference": None}]
        )


# *--- Reports ---*


class ReportingReportTests(unittest.TestCase):
    """Every report of a run with a log carries the block, its Markdown twin and its notes."""

    example: ReportingLog
    lapsed: ReportingLog
    bare: dict[ReportKind, CompiledReport]
    reports: dict[ReportKind, CompiledReport]

    @classmethod
    def setUpClass(cls) -> None:
        cls.example = load_reporting_log(EXAMPLE_LOG)
        cls.lapsed = parse_reporting_log(json.dumps(LAPSED_LOG).encode("utf-8"))
        cls.bare = {kind: compile_kind(kind, with_log(None)) for kind in REPORT_KINDS}
        cls.reports = {kind: compile_kind(kind, with_log(cls.lapsed)) for kind in REPORT_KINDS}

    def test_a_run_without_a_log_carries_no_block_and_no_section(self) -> None:
        for kind, report in self.bare.items():
            with self.subTest(report=kind):
                self.assertNotIn("reporting", report.document["x-complyroll"])
                self.assertNotIn("## Reporting", report.to_markdown())
                self.assertEqual(reporting_notes(report), [])

    def test_the_detail_golden_compiles_byte_identical_without_a_log(self) -> None:
        report = compile_vdt_report(
            list(ARTIFACTS),
            options=with_log(None),
            evaluations=load_evaluations(EXAMPLES / "evaluations.json"),
        )
        self.assertEqual(report.to_json(), (GOLDEN / "vdt-fixtures.json").read_text("utf-8"))
        self.assertEqual(report.to_markdown(), (GOLDEN / "vdt-fixtures.md").read_text("utf-8"))

    def test_every_report_carries_the_same_block(self) -> None:
        blocks = [report.document["x-complyroll"]["reporting"] for report in self.reports.values()]
        expected = walk(self.lapsed, options().as_of).to_dict()
        for block in blocks:
            self.assertEqual(block, expected)

    def test_the_log_adds_only_its_block_section_and_notes(self) -> None:
        for kind in REPORT_KINDS:
            with self.subTest(report=kind):
                document = json.loads(self.reports[kind].to_json())
                bare = json.loads(self.bare[kind].to_json())
                extension = document["x-complyroll"]
                del extension["reporting"]
                extension["diagnostics"] = [
                    item
                    for item in extension["diagnostics"]
                    if not item["code"].startswith("reporting_")
                ]
                self.assertEqual(document, bare)
                markdown = self.reports[kind].to_markdown()
                section = markdown_section(markdown, "Reporting")
                stripped = markdown.replace(f"\n## Reporting\n{section}", "")
                notes = [
                    line
                    for line in stripped.splitlines()
                    if "reporting_cycle_lapsed" not in line
                    and "reporting_rule_undeclared" not in line
                ]
                self.assertEqual(notes, self.bare[kind].to_markdown().splitlines())

    def test_a_lapsed_open_cycle_warns_on_every_report(self) -> None:
        for kind, report in self.reports.items():
            with self.subTest(report=kind):
                notes = reporting_notes(report)
                self.assertEqual(
                    notes,
                    [
                        {
                            "level": "warning",
                            "code": "reporting_cycle_lapsed",
                            "message": (
                                "the MUST VER-TFR-MHR reporting cycle that runs from the "
                                "delivery at 2026-06-25T16:00:00Z fell due at "
                                "2026-07-25T16:00:00Z, and the log states no delivery of it by "
                                "the run's as-of 2026-08-21T12:00:00Z"
                            ),
                            "location": "test-reporting-lapsed VER-TFR-MHR",
                        },
                        {
                            "level": "info",
                            "code": "reporting_rule_undeclared",
                            "message": (
                                "the reporting log does not list VER-TFR-MRH, so its SHOULD "
                                "reporting clock is not measured; list the rule with the "
                                "instant its obligation began to measure it"
                            ),
                            "location": "test-reporting-lapsed VER-TFR-MRH",
                        },
                    ],
                )

    def test_a_cycle_running_from_the_declared_start_has_its_own_wording(self) -> None:
        log = log_of(rule(MRH, JULY), name="declared-only")
        report = compile_kind("historical", with_log(log))
        # Rule id order: VER-TFR-MHR, undeclared here, is named before VER-TFR-MRH.
        undeclared, warning = reporting_notes(report)
        self.assertEqual(undeclared["code"], "reporting_rule_undeclared")
        self.assertEqual(undeclared["location"], "declared-only VER-TFR-MHR")
        self.assertEqual(
            warning,
            {
                "level": "warning",
                "code": "reporting_cycle_lapsed",
                "message": (
                    "the first SHOULD VER-TFR-MRH reporting cycle, which runs from the "
                    "obligation's declared start at 2026-07-01T00:00:00Z, fell due at "
                    "2026-07-15T00:00:00Z, and the log states no delivery of it by the run's "
                    "as-of 2026-08-21T12:00:00Z"
                ),
                "location": "declared-only VER-TFR-MRH",
            },
        )

    def test_a_cycle_that_lapsed_and_was_then_delivered_raises_no_note(self) -> None:
        report = compile_kind("vdt", with_log(self.example))
        self.assertEqual(reporting_notes(report), [])
        windows = report.document["x-complyroll"]["reporting"]["clocks"][0]["windows"]
        self.assertEqual(len(windows), 1)

    def test_the_notes_follow_the_coverage_notes(self) -> None:
        inventory = load_inventory(EXAMPLES / "inventory.json")
        report = compile_kind("vdt", with_log(self.lapsed, inventory=inventory))
        codes = [item.code for item in report.diagnostics]
        self.assertIn("drift_likelihood_unknown", codes)
        last_coverage = max(i for i, code in enumerate(codes) if code == "drift_likelihood_unknown")
        first_reporting = min(i for i, code in enumerate(codes) if code.startswith("reporting_"))
        self.assertLess(last_coverage, first_reporting)
        # The two notes sit together, in rule id order; a projection's own notes follow them.
        self.assertEqual(
            codes[first_reporting : first_reporting + 2],
            ["reporting_cycle_lapsed", "reporting_rule_undeclared"],
        )
        self.assertIn("coverage", report.document["x-complyroll"])
        self.assertIn("reporting", report.document["x-complyroll"])

    def test_the_codes_are_in_the_closed_set(self) -> None:
        for code in (
            "reporting_cycle_lapsed",
            "reporting_rule_undeclared",
            "reporting_rule_unavailable",
        ):
            self.assertIn(code, REPORT_DIAGNOSTIC_CODES)

    def test_a_policy_lacking_a_reporting_rule_refuses_the_run_at_the_log(self) -> None:
        with mock.patch.object(records_module, "select_policy", stripping(MRH)):
            with self.assertRaises(ReportCompileError) as caught:
                compile_kind("vdt", with_log(self.example))
        (diagnostic,) = caught.exception.diagnostics
        self.assertIs(diagnostic.level, DiagnosticLevel.ERROR)
        self.assertEqual(diagnostic.code, "reporting_rule_unavailable")
        self.assertEqual(diagnostic.location, "example-reporting-log")
        self.assertEqual(
            diagnostic.message,
            "a reporting log was supplied, but the Class C policy selects no VER-TFR-MRH rule, "
            "so no reporting clock can run",
        )

    def test_a_policy_lacking_a_reporting_rule_never_touches_a_run_without_a_log(self) -> None:
        with mock.patch.object(records_module, "select_policy", stripping(*REPORTING_RULE_IDS)):
            report = compile_kind("vdt", with_log(None))
        self.assertEqual(report.to_json(), self.bare["vdt"].to_json())

    def test_the_markdown_twin_carries_every_clock_window_and_later_delivery(self) -> None:
        for log in (self.example, self.lapsed):
            for kind in REPORT_KINDS:
                with self.subTest(log=log.name, report=kind):
                    report = compile_kind(kind, with_log(log))
                    assert_reporting_twin(self, report)

    def test_the_markdown_twin_names_every_later_delivery_of_both_rules(self) -> None:
        late = datetime(2026, 9, 1, tzinfo=UTC)
        log = log_of(
            rule(MHR, JULY, (late, "monthly late")),
            rule(MRH, JULY, late, (late + SECOND, "a|b <c>")),
        )
        report = compile_kind("historical", with_log(log))
        assert_reporting_twin(self, report)
        section = markdown_section(report.to_markdown(), "Reporting")
        later = section.split("\n### Deliveries after as-of\n", 1)[1]
        self.assertEqual(
            [line for line in later.splitlines() if line],
            [
                "- **VER-TFR-MHR:** 2026-09-01T00:00:00Z (monthly late)",
                "- **VER-TFR-MRH:** 2026-09-01T00:00:00Z (no reference); "
                "2026-09-01T00:00:01Z (a\\|b &lt;c&gt;)",
            ],
        )

    def test_both_lapsed_rules_warn_each_at_its_own_location(self) -> None:
        log = log_of(rule(MHR, JULY), rule(MRH, JULY), name="both-lapsed")
        report = compile_kind("vdt", with_log(log))
        notes = reporting_notes(report)
        self.assertEqual(
            [(item["level"], item["code"], item["location"]) for item in notes],
            [
                ("warning", "reporting_cycle_lapsed", "both-lapsed VER-TFR-MHR"),
                ("warning", "reporting_cycle_lapsed", "both-lapsed VER-TFR-MRH"),
            ],
        )
        self.assertIn("the first MUST VER-TFR-MHR reporting cycle", notes[0]["message"])
        self.assertIn("the first SHOULD VER-TFR-MRH reporting cycle", notes[1]["message"])

    def test_an_unanchored_clock_raises_no_note(self) -> None:
        start = datetime(2026, 9, 1, tzinfo=UTC)
        shapes = {
            "with a later delivery": rule(MHR, start, start),
            "with no delivery": rule(MHR, start),
        }
        for label, entry in shapes.items():
            with self.subTest(shape=label):
                report = compile_kind("vdt", with_log(log_of(entry, name="not-yet")))
                monthly = report.document["x-complyroll"]["reporting"]["clocks"][0]
                self.assertEqual(monthly["status"], "unanchored")
                self.assertEqual(len(monthly["later"]), len(entry["deliveries"]))
                # The only note is the INFO for the rule the log leaves out.
                self.assertEqual(
                    [(item["code"], item["location"]) for item in reporting_notes(report)],
                    [("reporting_rule_undeclared", "not-yet VER-TFR-MRH")],
                )

    def test_the_notes_follow_the_change_notes_and_close_the_record_set(self) -> None:
        inventory = load_inventory(EXAMPLES / "inventory.json")
        change_set = load_changes(EXAMPLES / "changes.json")
        evaluations = load_evaluations(ACCEPTED_EVALUATIONS)
        sets = {
            log is not None: compile_record_set_from_artifacts(
                list(ARTIFACTS),
                options=replace(options(inventory=inventory), changes=change_set, reporting=log),
                evaluations=evaluations,
            )
            for log in (None, self.lapsed)
        }
        bare = [item.code for item in sets[False].diagnostics]
        with_reporting = [item.code for item in sets[True].diagnostics]
        self.assertTrue([code for code in bare if code.startswith("change_")], bare)
        # Every note the record set raised without the log, the change notes included, comes
        # first and unchanged; the two reporting notes close it.
        self.assertEqual(
            with_reporting, [*bare, "reporting_cycle_lapsed", "reporting_rule_undeclared"]
        )

    def test_the_section_reads_its_empty_states(self) -> None:
        report = compile_kind("vdt", with_log(log_of(name="empty-log")))
        section = markdown_section(report.to_markdown(), "Reporting")
        self.assertIn("No reporting cycle lapsed.", section)
        self.assertIn("No delivery is stated after as-of.", section)
        self.assertIn("| VER-TFR-MHR | MUST | n/a | undeclared | n/a | n/a | n/a | n/a |", section)

    def test_a_reference_is_escaped_as_a_table_cell(self) -> None:
        log = log_of(rule(MHR, JULY, (datetime(2026, 8, 10, tzinfo=UTC), "a|b <c>")))
        section = markdown_section(compile_kind("vdt", with_log(log)).to_markdown(), "Reporting")
        self.assertIn("a\\|b &lt;c&gt;", section)
        self.assertNotIn("a|b", section)

    def test_report_options_take_only_a_reporting_log(self) -> None:
        with self.assertRaisesRegex(TypeError, "reporting must be a ReportingLog"):
            replace(options(), reporting=LAPSED_LOG)  # type: ignore[arg-type]
        self.assertIsNone(options().reporting)


def assert_reporting_twin(test: unittest.TestCase, report: CompiledReport) -> None:
    """Assert the Reporting section states every fact the reporting block carries."""

    block = report.document["x-complyroll"]["reporting"]
    section = markdown_section(report.to_markdown(), "Reporting")
    test.assertIn(block["log"]["sha256"], section)
    test.assertIn(f"({block['log']['sizeBytes']} bytes", section)
    test.assertIn(block["asOf"], section)
    rows = [line for line in section.splitlines() if line.startswith("| VER-TFR-")]
    clocks = block["clocks"]
    windows = [(item["ruleId"], window) for item in clocks for window in item["windows"]]
    test.assertEqual(len(rows), len(clocks) + len(windows))

    def cell(value: str | None) -> str:
        return "n/a" if value is None else value.replace("|", "\\|")

    for item, row in zip(clocks, rows, strict=False):
        test.assertEqual(
            row,
            f"| {item['ruleId']} | {item['force']} | {cell(item['since'])} | {item['status']} "
            f"| {cell(item['anchor'])} | {cell(item['anchorAt'])} | {cell(item['dueAt'])} "
            f"| {cell(item['reference'])} |",
        )
    for (rule_id, window), row in zip(windows, rows[len(clocks) :], strict=True):
        test.assertEqual(
            row,
            f"| {rule_id} | {window['anchor']} | {window['anchorAt']} | {window['dueAt']} "
            f"| {cell(window['resumedAt'])} | {cell(window['reference'])} |",
        )
    # The whole subsection, line for line and in order, as the block lists the deliveries.
    later = section.split("\n### Deliveries after as-of\n", 1)[1]
    expected = [
        f"- **{item['ruleId']}:** "
        + "; ".join(
            f"{listed['deliveredAt']} "
            f"({'no reference' if listed['reference'] is None else escaped(listed['reference'])})"
            for listed in item["later"]
        )
        for item in clocks
        if item["later"]
    ]
    test.assertEqual(
        [line for line in later.splitlines() if line],
        expected or ["No delivery is stated after as-of."],
    )


def escaped(value: str) -> str:
    """Escape a table cell as the Markdown twin does, written apart from it on purpose."""

    for old, new in (("\\", "\\\\"), ("|", "\\|"), ("<", "&lt;"), (">", "&gt;")):
        value = value.replace(old, new)
    return value.replace("\r", " ").replace("\n", " ")


# *--- Command Line ---*


class ReportingCommandTests(unittest.TestCase):
    """`--reporting` on every report command: one file, read once, refused as an input."""

    def argv(self, kind: str) -> list[str]:
        base = {"vdt": REPORT_ARGUMENTS, "avi": AVI_ARGUMENTS, "historical": HISTORICAL_ARGUMENTS}
        return list(base[kind])

    def test_every_report_command_reads_the_log_and_a_lapse_exits_0(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = write_log(Path(directory), LAPSED_LOG)
            for kind in REPORT_KINDS:
                with self.subTest(report=kind):
                    output = Path(directory) / f"{kind}.json"
                    code, out, err = run(
                        [*self.argv(kind), "--reporting", str(log), "-o", str(output)]
                    )
                    self.assertEqual(code, 0, msg=err)
                    self.assertEqual(out, "")
                    self.assertIn(
                        "warning: reporting_cycle_lapsed: the MUST VER-TFR-MHR reporting cycle",
                        err,
                    )
                    self.assertIn("info: reporting_rule_undeclared:", err)
                    self.assertIn("[test-reporting-lapsed VER-TFR-MHR]", err)
                    document = json.loads(output.read_text(encoding="utf-8"))
                    self.assertEqual(
                        document["x-complyroll"]["reporting"]["clocks"][0]["status"], "lapsed"
                    )

    def test_a_second_reporting_log_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            for kind in REPORT_KINDS:
                with self.subTest(report=kind):
                    code, out, err = run(
                        [
                            *self.argv(kind),
                            "--reporting",
                            str(EXAMPLE_LOG),
                            "--reporting",
                            str(EXAMPLE_LOG),
                            "-o",
                            str(output),
                        ]
                    )
                    self.assertEqual(code, 1)
                    self.assertEqual(out, "")
                    self.assertEqual(
                        err,
                        f"error: invalid_option: report {kind} takes one --reporting file, not 2\n",
                    )
                    self.assertFalse(output.exists())

    def test_an_invalid_log_is_refused_as_an_input_and_nothing_is_written(self) -> None:
        bad = dict(LAPSED_LOG, rules=[{"ruleId": "VER-TFR-HLO", "since": "2026-07-01T00:00:00Z"}])
        with tempfile.TemporaryDirectory() as directory:
            log = write_log(Path(directory), bad)
            output = Path(directory) / "report.json"
            markdown = Path(directory) / "report.md"
            code, out, err = run(
                [
                    *self.argv("vdt"),
                    "--reporting",
                    str(log),
                    "-o",
                    str(output),
                    "--markdown",
                    str(markdown),
                ]
            )
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertEqual(
                err,
                "error: invalid_input: reporting log rules[0]: ruleId must be VER-TFR-MHR or "
                "VER-TFR-MRH, got 'VER-TFR-HLO'\n",
            )
            self.assertFalse(output.exists())
            self.assertFalse(markdown.exists())

    def test_a_missing_log_is_refused_as_an_input(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, _, err = run(
                [*self.argv("historical"), "--reporting", str(Path(directory) / "absent.json")]
            )
        self.assertEqual(code, 1)
        self.assertTrue(err.startswith("error: invalid_input: reporting log cannot be read"), err)

    def test_the_log_is_an_input_no_output_may_overwrite(self) -> None:
        for target in ("-o", "--markdown"):
            with self.subTest(output=target), tempfile.TemporaryDirectory() as directory:
                log = write_log(Path(directory), LAPSED_LOG)
                before = log.read_bytes()
                other = Path(directory) / ("report.md" if target == "-o" else "report.json")
                other_flag = "--markdown" if target == "-o" else "-o"
                code, out, err = run(
                    [
                        *self.argv("vdt"),
                        "--reporting",
                        str(log),
                        target,
                        str(log),
                        other_flag,
                        str(other),
                    ]
                )
                self.assertEqual(code, 1, msg=err)
                self.assertEqual(out, "")
                self.assertEqual(
                    err, f"error: invalid_option: refusing to overwrite the input file {log}\n"
                )
                self.assertEqual(log.read_bytes(), before)
                self.assertFalse(other.exists())
                self.assertEqual(
                    sorted(path.name for path in Path(directory).iterdir()), [log.name]
                )

    def test_the_help_names_the_option_on_every_report(self) -> None:
        for kind in REPORT_KINDS:
            with self.subTest(report=kind):
                out = io.StringIO()
                with redirect_stdout(out), self.assertRaises(SystemExit):
                    main(["report", kind, "--help"])
                self.assertIn("--reporting FILE", out.getvalue())


class ReportingBothFormsTests(PersistedStoreTestCase):
    """A store report given the same log is the stateless report's bytes, on every report."""

    def persisted_argv(self, kind: str, log: Path) -> list[str]:
        argv = [
            "report",
            kind,
            "--db",
            str(self.database),
            "--class",
            "C",
            "--package-uri",
            "https://example.test/cpo",
        ]
        if kind != "historical":
            argv += ["--from", "2026-08-01T00:00:00Z", "--to", "2026-08-31T23:59:59Z"]
        return [*argv, "--as-of", INGESTED_AT, "--reporting", str(log)]

    def stateless_argv(self, kind: str, log: Path) -> list[str]:
        base: dict[str, Sequence[str]] = {
            "vdt": (*REPORT_ARGUMENTS[:-1], str(ACCEPTED_EVALUATIONS)),
            "avi": AVI_ARGUMENTS,
            "historical": HISTORICAL_ARGUMENTS,
        }
        return [*base[kind], "--reporting", str(log)]

    def test_the_store_report_is_byte_identical_to_the_stateless_one(self) -> None:
        self.populate(ACCEPTED_EVALUATIONS)
        lapsed = write_log(self.workspace, LAPSED_LOG, "lapsed.json")
        for log in (EXAMPLE_LOG, lapsed):
            for kind in REPORT_KINDS:
                with self.subTest(log=log.name, report=kind):
                    outputs = {}
                    for form, argv in (
                        ("stateless", self.stateless_argv(kind, log)),
                        ("store", self.persisted_argv(kind, log)),
                    ):
                        json_path = self.workspace / f"{form}.json"
                        markdown_path = self.workspace / f"{form}.md"
                        code, _, err = run(
                            [*argv, "-o", str(json_path), "--markdown", str(markdown_path)]
                        )
                        self.assertEqual(code, 0, msg=err)
                        outputs[form] = (json_path.read_bytes(), markdown_path.read_bytes())
                    self.assertEqual(outputs["store"], outputs["stateless"])
                    self.assertIn(b'"reporting": {', outputs["store"][0])
                    self.assertIn(b"## Reporting", outputs["store"][1])


class ReportingResponseGapOrderTests(StoreCase):
    """In a store holding a response gap stream, reporting notes precede its divergence notes."""

    def test_the_reporting_notes_come_before_the_response_gap_notes(self) -> None:
        # The recipe of `test_a_gap_derived_after_the_last_run_is_unrecorded`.
        self.remediate()
        self.assertEqual(self.response_gaps()[0], 3)
        self.ingest(RECURRENCE_ARTIFACTS[1], AFTER_TEXT)
        self.succeeds(["cases", "correlate", "--db", str(self.database)])
        self.attest()
        log = write_log(self.workspace, LAPSED_LOG, "lapsed.json")

        code, out, err = self.report("--reporting", str(log))

        self.assertEqual(code, 0, msg=err)
        codes = [
            item["code"]
            for item in json.loads(out)["x-complyroll"]["diagnostics"]
            if item["code"].startswith(("reporting_", "response_gap_"))
        ]
        expected = [
            "reporting_cycle_lapsed",
            "reporting_rule_undeclared",
            "response_gap_unrecorded",
        ]
        self.assertEqual(codes, expected)
        # Standard error prints the same notes in the same order.
        printed = [
            code for code in stderr_codes(err) if code.startswith(("reporting_", "response_gap_"))
        ]
        self.assertEqual(printed, expected)


def stderr_codes(err: str) -> list[str]:
    """Return the code of each `level: code: message` line on standard error, in order."""
    return [match.group(1) for match in STDERR_LINE.finditer(err)]


class ReportingCommandOrderTests(unittest.TestCase):
    """The order of the notes through the command line, beside a change file."""

    def test_a_run_with_changes_and_reporting_keeps_both_and_puts_the_change_notes_first(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "report.json"
            code, out, err = run(
                [*CHANGES_ARGUMENTS, "--reporting", str(LAPSED_REPORTING), "-o", str(json_path)]
            )
            self.assertEqual(code, 0, msg=err)
            self.assertEqual(out, "")
            document = json.loads(json_path.read_text(encoding="utf-8"))
        codes = [item["code"] for item in document["x-complyroll"]["diagnostics"]]
        last_change = max(i for i, code in enumerate(codes) if code.startswith("change_"))
        first_reporting = codes.index("reporting_cycle_lapsed")
        self.assertLess(last_change, first_reporting)
        self.assertEqual(
            codes[first_reporting : first_reporting + 2],
            ["reporting_cycle_lapsed", "reporting_rule_undeclared"],
        )
        # Standard error prints every note in the document's order.
        self.assertEqual(stderr_codes(err)[-len(codes) :], codes)
        # The change file is still read: without its two additions the document is the
        # `vdt-changes` golden.
        extension = document["x-complyroll"]
        del extension["reporting"]
        extension["diagnostics"] = [
            item for item in extension["diagnostics"] if not item["code"].startswith("reporting_")
        ]
        self.assertEqual(
            document, json.loads((GOLDEN / "vdt-changes.json").read_text(encoding="utf-8"))
        )


class ReportingChangeGapOrderTests(unittest.TestCase):
    """Read as a store holding change gaps is read, the reporting notes follow the gap notes."""

    def test_the_reporting_notes_follow_the_change_gap_notes(self) -> None:
        lab_01, _ = recorded()
        log = log_of(rule(MHR, JULY), name="gap-store-log")
        record_set = compile_record_set(
            artifacts=(),
            observations=(lab_01,),
            ingest_diagnostics=(),
            evaluations_by_tracking_id={},
            attestation=DetectionAttestation(),
            options=replace(
                options(inventory=GAP_INVENTORY, as_of=GAP_AS_OF, detected_at=None),
                reporting=log,
            ),
            stored_changes=stored(GAP_CHANGE_SET),
            change_gap_aware=True,
        )
        codes = [
            item.code
            for item in record_set.diagnostics
            if item.code.startswith(("change_gap_", "reporting_"))
        ]
        self.assertEqual(
            codes,
            ["change_gap_unrecorded", "reporting_cycle_lapsed", "reporting_rule_undeclared"],
        )


# *--- Golden ---*

#: Each reporting golden, its command-line run, its report kind and its class (plan D9).
REPORTING_GOLDENS: dict[str, tuple[Sequence[str], ReportSchema, CertificationClass]] = {
    "historical-reporting": (
        HISTORICAL_REPORTING_ARGUMENTS,
        ReportSchema.HISTORICAL_ACTIVITY,
        CertificationClass.C,
    ),
    "vdt-reporting-lapsed": (
        LAPSED_REPORTING_ARGUMENTS,
        ReportSchema.VULNERABILITY_DETAIL,
        CertificationClass.B,
    ),
}


class ReportingGoldenTests(unittest.TestCase):
    """The two reporting goldens: one per class, so both units and both notes are in bytes."""

    def golden(self, name: str) -> dict[str, Any]:
        document: dict[str, Any] = json.loads((GOLDEN / f"{name}.json").read_text("utf-8"))
        return document

    def test_the_command_line_reproduces_each_golden_pair_and_exits_0(self) -> None:
        for name, (argv, _, _) in REPORTING_GOLDENS.items():
            with self.subTest(golden=name), tempfile.TemporaryDirectory() as directory:
                json_path = Path(directory) / "report.json"
                markdown_path = Path(directory) / "report.md"
                code, out, err = run(
                    [*argv, "-o", str(json_path), "--markdown", str(markdown_path)]
                )
                self.assertEqual(code, 0, msg=err)
                self.assertEqual(out, "")
                self.assertNotIn("error:", err)
                self.assertEqual(json_path.read_bytes(), (GOLDEN / f"{name}.json").read_bytes())
                self.assertEqual(markdown_path.read_bytes(), (GOLDEN / f"{name}.md").read_bytes())

    def test_each_golden_validates_against_its_official_schema(self) -> None:
        for name, (_, schema, _) in REPORTING_GOLDENS.items():
            with self.subTest(golden=name):
                result = validate_bundled_report_bytes(
                    schema, (GOLDEN / f"{name}.json").read_bytes()
                )
                self.assertTrue(result.is_valid, result.issues)

    def test_each_golden_names_its_class_and_its_log_by_digest(self) -> None:
        logs = {"historical-reporting": EXAMPLE_LOG, "vdt-reporting-lapsed": LAPSED_REPORTING}
        for name, (_, _, certification_class) in REPORTING_GOLDENS.items():
            with self.subTest(golden=name):
                extension = self.golden(name)["x-complyroll"]
                log = load_reporting_log(logs[name])
                self.assertEqual(extension["certificationClass"], certification_class.value)
                self.assertEqual(
                    extension["reporting"]["log"],
                    {"name": log.name, "sha256": log.sha256, "sizeBytes": log.size_bytes},
                )

    def test_the_class_c_golden_pins_both_units_a_past_window_and_a_later_delivery(self) -> None:
        monthly, historical = self.golden("historical-reporting")["x-complyroll"]["reporting"][
            "clocks"
        ]
        self.assertEqual((monthly["status"], historical["status"]), ("current", "current"))
        # VER-TFR-MRH is 14 days in Class C, VER-TFR-MHR a calendar month.
        self.assertEqual(
            (historical["anchorAt"], historical["dueAt"]),
            ("2026-08-10T09:00:00Z", "2026-08-24T09:00:00Z"),
        )
        self.assertEqual(
            (monthly["anchorAt"], monthly["dueAt"]),
            ("2026-08-04T15:00:00Z", "2026-09-04T15:00:00Z"),
        )
        self.assertEqual(len(monthly["windows"]), 1)
        self.assertIsNotNone(monthly["windows"][0]["resumedAt"])
        self.assertEqual(
            [item["deliveredAt"] for item in monthly["later"]], ["2026-09-02T15:00:00Z"]
        )
        codes = [
            item["code"]
            for item in self.golden("historical-reporting")["x-complyroll"]["diagnostics"]
        ]
        self.assertFalse([code for code in codes if code.startswith("reporting_")])

    def test_the_class_b_golden_pins_an_open_lapse_its_warning_and_an_undeclared_rule(
        self,
    ) -> None:
        extension = self.golden("vdt-reporting-lapsed")["x-complyroll"]
        monthly, historical = extension["reporting"]["clocks"]
        self.assertEqual(monthly["status"], "lapsed")
        self.assertIsNone(monthly["windows"][-1]["resumedAt"])
        # A calendar month in Class B, from the delivery the cycle runs from.
        self.assertEqual(
            (monthly["anchorAt"], monthly["dueAt"]),
            ("2026-06-25T16:00:00Z", "2026-07-25T16:00:00Z"),
        )
        self.assertEqual(historical["status"], "undeclared")
        codes = {item["code"]: item["level"] for item in extension["diagnostics"]}
        self.assertEqual(codes["reporting_cycle_lapsed"], "warning")
        self.assertEqual(codes["reporting_rule_undeclared"], "info")

    def test_the_library_compiles_the_class_c_golden(self) -> None:
        report = compile_historical_report(
            list(ARTIFACTS),
            options=with_log(load_reporting_log(EXAMPLE_LOG), period_from=None, period_to=None),
            evaluations=load_evaluations(ACCEPTED_EVALUATIONS),
        )
        golden = GOLDEN / "historical-reporting"
        self.assertEqual(report.to_json(), golden.with_suffix(".json").read_text("utf-8"))
        self.assertEqual(report.to_markdown(), golden.with_suffix(".md").read_text("utf-8"))
        assert_reporting_twin(self, report)

    def test_the_library_compiles_the_class_b_golden(self) -> None:
        report = compile_vdt_report(
            list(ARTIFACTS),
            options=with_log(
                load_reporting_log(LAPSED_REPORTING), certification_class=CertificationClass.B
            ),
            evaluations=load_evaluations(EXAMPLES / "evaluations.json"),
        )
        golden = GOLDEN / "vdt-reporting-lapsed"
        self.assertEqual(report.to_json(), golden.with_suffix(".json").read_text("utf-8"))
        self.assertEqual(report.to_markdown(), golden.with_suffix(".md").read_text("utf-8"))
        assert_reporting_twin(self, report)

    def test_each_golden_is_its_run_without_the_log_plus_the_block_section_and_notes(
        self,
    ) -> None:
        # The Class C pair's base is the `historical-fixtures` golden. No golden is the Class B
        # run without a log, so its base is that run compiled here.
        bare_b = compile_vdt_report(
            list(ARTIFACTS),
            options=with_log(None, certification_class=CertificationClass.B),
            evaluations=load_evaluations(EXAMPLES / "evaluations.json"),
        )
        bases = {
            "historical-reporting": (
                (GOLDEN / "historical-fixtures.json").read_text("utf-8"),
                (GOLDEN / "historical-fixtures.md").read_text("utf-8"),
            ),
            "vdt-reporting-lapsed": (bare_b.to_json(), bare_b.to_markdown()),
        }
        for name, (base_json, base_markdown) in bases.items():
            json_text = (GOLDEN / f"{name}.json").read_text("utf-8")
            markdown = (GOLDEN / f"{name}.md").read_text("utf-8")
            with self.subTest(golden=name):
                document, rest = without_reporting(name, json_text, markdown)
                self.assertEqual(document, json.loads(base_json))
                self.assertEqual(json_text[-1:], base_json[-1:])
                self.assertEqual(rest, base_markdown)

    def test_the_stripping_removes_only_the_reporting_additions(self) -> None:
        # Each damaged golden must no longer equal its base, so the test above would fail on it.
        name = "historical-reporting"
        json_text = (GOLDEN / f"{name}.json").read_text("utf-8")
        markdown = (GOLDEN / f"{name}.md").read_text("utf-8")
        base_json = json.loads((GOLDEN / "historical-fixtures.json").read_text("utf-8"))
        base_markdown = (GOLDEN / "historical-fixtures.md").read_text("utf-8")
        invented = json.loads(json_text)
        invented["x-complyroll"]["diagnostics"].append(
            {"level": "info", "code": "reporting_invented", "message": "an invented note"}
        )
        self.assertNotEqual(without_reporting(name, json.dumps(invented), markdown)[0], base_json)
        mention = markdown.replace(
            "## Diagnostics\n\n", "## Diagnostics\n\nreporting_cycle_lapsed\n"
        )
        self.assertNotEqual(without_reporting(name, json_text, mention)[1], base_markdown)
        self.assertNotEqual(without_reporting(name, json_text, markdown[:-1])[1], base_markdown)


#: Each reporting golden's log, as-of and class, from which its notes are derived.
GOLDEN_LOGS: dict[str, tuple[Path, CertificationClass]] = {
    "historical-reporting": (EXAMPLE_LOG, CertificationClass.C),
    "vdt-reporting-lapsed": (LAPSED_REPORTING, CertificationClass.B),
}


def without_reporting(name: str, json_text: str, markdown: str) -> tuple[dict[str, Any], str]:
    """Remove exactly a golden's reporting additions: its block, its notes and its section.

    The notes are derived from the golden's log and removed one for one; any other note, a
    `reporting_` one included, and every other line stay, so a stray addition still differs.
    """

    path, certification_class = GOLDEN_LOGS[name]
    result = walk(load_reporting_log(path), GOLDEN_AS_OF, certification_class)
    notes = reporting_diagnostics(result)
    document = json.loads(json_text)
    extension = document["x-complyroll"]
    del extension["reporting"]
    for note in notes:
        extension["diagnostics"].remove(note.to_dict())
    section = markdown_section(markdown, "Reporting")
    block = f"\n## Reporting\n{section}"
    if markdown.count(block) != 1:
        raise AssertionError(f"{name}: the Reporting section is not there exactly once")
    rest = markdown.replace(block, "")
    for note in notes:
        line = (
            f"- **{note.level.value}** {note.code}: {escaped(note.message)} "
            f"[{escaped(note.location or '')}]\n"
        )
        if rest.count(line) != 1:
            raise AssertionError(f"{name}: the note line {note.code} is not there exactly once")
        rest = rest.replace(line, "")
    return document, rest


if __name__ == "__main__":
    unittest.main()
