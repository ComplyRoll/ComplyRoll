# ******************************************************************************
# *Title: Reporting Lapse Tests*
# *Author: Kyle Versluis*
# *Description: The lapsed reporting cycle record, its identity and its texts.*
# ******************************************************************************
"""Tests for a lapsed reporting cycle as a response gap record (ADR 0020, PR 4 plan D1, D5)."""

# *--- Imports ---*

from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

from test_reporting import MHR, MRH, log_of, rule, walk
from test_reports import options

from complyroll.models import (
    ObservationDisposition,
    ObservationOrigin,
    ResourceRef,
    SourceSeverity,
)
from complyroll.policy import CertificationClass, RuleForce
from complyroll.reports import DetectionAttestation, compile_record_set
from complyroll.reports import checks as checks_module
from complyroll.reports import markdown as markdown_module
from complyroll.reports.reporting import ReportingAnchor, ReportingResult, ReportingWindow
from complyroll.reports.reporting_input import REPORTING_SCHEMA
from complyroll.reports.response_gaps import (
    REPORTING_LAPSE_DESCRIPTION,
    REPORTING_LAPSE_METADATA_KEYS,
    REPORTING_LAPSE_SOURCE_TYPE,
    reporting_lapse_context_key,
    reporting_lapse_observation,
    reporting_lapse_observations,
    reporting_lapse_resource,
)

# *--- Fixtures ---*

SINCE = datetime(2026, 1, 1, 10, 0, tzinfo=UTC)
FIRST_DUE = datetime(2026, 2, 1, 10, 0, tzinfo=UTC)
LATE = datetime(2026, 2, 20, 10, 0, tzinfo=UTC)
SECOND_DUE = datetime(2026, 3, 20, 10, 0, tzinfo=UTC)
AS_OF = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)
INGESTED = datetime(2026, 4, 2, 0, 0, tzinfo=UTC)
#: One late delivery: the declared cycle is resumed, and the cycle it anchors is still open.
LOG = log_of(rule(MHR, SINCE, (LATE, "ticket 7")))


def result(log: object = LOG, **walked: object) -> ReportingResult:
    return walk(log, AS_OF, **walked)  # type: ignore[arg-type]


def windows(found: ReportingResult) -> list[ReportingWindow]:
    return [window for clock in found.clocks for window in clock.windows]


def text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


# *--- Records ---*


class ReportingLapseRecordTests(unittest.TestCase):
    """One record per lapsed window, carrying exactly the fields the plan fixes (D1)."""

    def test_each_lapsed_window_records_once_by_rule_then_due_instant(self) -> None:
        records = reporting_lapse_observations(result(), ingested_at=INGESTED)
        self.assertEqual(
            [item.context_key for item in records],
            [
                f"{MHR}:cycle:{text(SINCE)}:{text(FIRST_DUE)}",
                f"{MHR}:cycle:{text(LATE)}:{text(SECOND_DUE)}",
            ],
        )
        self.assertEqual([item.observed_at for item in records], [FIRST_DUE, SECOND_DUE])

    def test_both_rules_record_with_their_own_force(self) -> None:
        log = log_of(rule(MHR, SINCE), rule(MRH, SINCE))
        records = reporting_lapse_observations(
            walk(log, AS_OF, CertificationClass.B), ingested_at=INGESTED
        )
        self.assertEqual(
            [
                (item.metadata_value("reporting.rule"), item.metadata_value("reporting.force"))
                for item in records
            ],
            [(MHR, "MUST"), (MRH, "SHOULD")],
        )

    def test_a_result_with_no_lapsed_window_records_nothing(self) -> None:
        log = log_of(rule(MHR, SINCE))
        self.assertEqual(
            reporting_lapse_observations(walk(log, SINCE + timedelta(days=3)), ingested_at=AS_OF),
            (),
        )

    def test_the_record_carries_the_fields_its_builder_fixes(self) -> None:
        found = result()
        first, second = reporting_lapse_observations(found, ingested_at=INGESTED)
        self.assertEqual(first.source_type, REPORTING_LAPSE_SOURCE_TYPE)
        self.assertEqual(first.source_tool, "complyroll")
        self.assertEqual(
            (first.parser_name, first.parser_version), ("complyroll.reporting-cycle", "1")
        )
        self.assertEqual(first.source_record_id, "reporting-lapse")
        self.assertEqual(first.resource, ResourceRef(f"reporting/{MHR}", "logical"))
        self.assertIs(first.origin, ObservationOrigin.SYSTEM)
        self.assertIs(first.disposition, ObservationDisposition.OPEN)
        self.assertIs(first.source_severity, SourceSeverity.UNKNOWN)
        self.assertEqual(first.source_identifiers, ())
        self.assertEqual((first.source_artifact_digest, first.source_artifact_name), ("", ""))
        self.assertEqual(first.evidence_ids, (f"sha256:{LOG.sha256}",))
        self.assertEqual(first.ingested_at, INGESTED)
        self.assertEqual((first.observed_at, second.observed_at), (FIRST_DUE, SECOND_DUE))
        self.assertEqual(first.description, REPORTING_LAPSE_DESCRIPTION)
        self.assertEqual(
            first.title,
            f"{MHR} reporting cycle from {text(SINCE)} fell due {text(FIRST_DUE)} with no "
            "delivery declared by then (VDR-CSO-FAV)",
        )
        self.assertEqual(
            dict(first.source_metadata),
            {
                "reporting.anchor": "declared",
                "reporting.anchorAt": text(SINCE),
                "reporting.dueAt": text(FIRST_DUE),
                "reporting.force": "MUST",
                "reporting.logSha256": LOG.sha256,
                "reporting.rule": MHR,
            },
        )
        self.assertEqual(
            tuple(key for key, _ in first.source_metadata), REPORTING_LAPSE_METADATA_KEYS
        )
        self.assertEqual(second.metadata_value("reporting.anchor"), "delivery")
        self.assertEqual(first.observation_id, first.derived_observation_id)

    def test_neither_the_reference_nor_the_log_name_is_recorded(self) -> None:
        second = reporting_lapse_observations(result(), ingested_at=INGESTED)[1]
        for field in (second.title, second.description, repr(second.source_metadata)):
            with self.subTest(field=field[:40]):
                self.assertNotIn("ticket 7", field)
                self.assertNotIn(LOG.name, field)

    def test_its_source_type_is_not_the_logs_schema_id(self) -> None:
        self.assertNotEqual(REPORTING_LAPSE_SOURCE_TYPE, REPORTING_SCHEMA)


# *--- Identity ---*


class ReportingLapseIdentityTests(unittest.TestCase):
    """The id moves with the rule, the anchor instant and the due instant, and nothing else."""

    def first(self, found: ReportingResult, ingested_at: datetime = INGESTED) -> str:
        return reporting_lapse_observations(found, ingested_at=ingested_at)[0].observation_id

    def test_the_ingest_time_and_the_as_of_do_not_move_it(self) -> None:
        later = walk(LOG, AS_OF + timedelta(days=30))
        self.assertEqual(self.first(result()), self.first(later, AS_OF + timedelta(days=31)))

    def test_the_log_digest_does_not_move_it(self) -> None:
        renamed = log_of(rule(MHR, SINCE, (LATE, "ticket 7")), name="another-reporting-log")
        self.assertNotEqual(renamed.sha256, LOG.sha256)
        self.assertEqual(self.first(result(renamed)), self.first(result()))

    def test_the_class_does_not_move_it_while_the_due_instant_holds(self) -> None:
        self.assertEqual(self.first(walk(LOG, AS_OF, CertificationClass.B)), self.first(result()))

    def test_the_anchor_kind_and_the_force_do_not_move_it(self) -> None:
        window = windows(result())[0]
        base = reporting_lapse_observation(window, log=LOG, ingested_at=INGESTED)
        for moved in (
            replace(window, anchor=ReportingAnchor.DELIVERY),
            replace(window, deadline=replace(window.deadline, force=RuleForce.SHOULD)),
        ):
            with self.subTest(window=moved):
                other = reporting_lapse_observation(moved, log=LOG, ingested_at=INGESTED)
                self.assertEqual(other.observation_id, base.observation_id)
                self.assertNotEqual(other.source_metadata, base.source_metadata)

    def test_the_calendar_zone_moves_it_with_the_due_instant(self) -> None:
        # A cycle across the March daylight saving change falls due an hour apart in the two zones.
        log = log_of(rule(MHR, datetime(2026, 2, 20, 10, 0, tzinfo=UTC)))
        zoned = walk(log, AS_OF, calendar="America/New_York")
        plain = walk(log, AS_OF)
        self.assertEqual(windows(zoned)[0].anchor_at, windows(plain)[0].anchor_at)
        self.assertEqual(windows(zoned)[0].due_at, datetime(2026, 3, 20, 9, 0, tzinfo=UTC))
        self.assertEqual(windows(plain)[0].due_at, datetime(2026, 3, 20, 10, 0, tzinfo=UTC))
        self.assertNotEqual(self.first(zoned), self.first(plain))

    def test_two_anchors_falling_due_at_one_instant_are_two_records(self) -> None:
        # Month-end clamping: a declared start on 30 January and a delivery on 31 January both
        # fall due on 28 February, so only the anchor in the key tells the two cycles apart.
        declared = walk(log_of(rule(MHR, datetime(2026, 1, 30, 10, 0, tzinfo=UTC))), AS_OF)
        delivered = walk(
            log_of(
                rule(
                    MHR,
                    datetime(2026, 1, 1, 10, 0, tzinfo=UTC),
                    datetime(2026, 1, 31, 10, 0, tzinfo=UTC),
                )
            ),
            AS_OF,
        )
        left, right = windows(declared)[0], windows(delivered)[0]
        self.assertEqual(left.due_at, right.due_at)
        self.assertNotEqual(left.anchor_at, right.anchor_at)
        self.assertNotEqual(self.first(declared), self.first(delivered))

    def test_fractional_seconds_reach_the_key_the_metadata_the_title_and_the_instant(self) -> None:
        since = datetime(2026, 1, 1, 10, 0, 0, 250000, tzinfo=UTC)
        (record,) = reporting_lapse_observations(
            walk(log_of(rule(MHR, since)), AS_OF), ingested_at=INGESTED
        )
        anchor, due = "2026-01-01T10:00:00.250000Z", "2026-02-01T10:00:00.250000Z"
        self.assertEqual(record.context_key, f"{MHR}:cycle:{anchor}:{due}")
        self.assertEqual(
            (record.metadata_value("reporting.anchorAt"), record.metadata_value("reporting.dueAt")),
            (anchor, due),
        )
        self.assertIn(f"from {anchor} fell due {due}", record.title)
        self.assertEqual(record.observed_at, datetime(2026, 2, 1, 10, 0, 0, 250000, tzinfo=UTC))
        # A whole second earlier is another cycle and another record.
        (whole,) = reporting_lapse_observations(
            walk(log_of(rule(MHR, since.replace(microsecond=0))), AS_OF), ingested_at=INGESTED
        )
        self.assertNotEqual(whole.observation_id, record.observation_id)

    def test_two_offsets_of_one_instant_are_one_record(self) -> None:
        window = windows(result())[0]
        plus_five = timezone(timedelta(hours=5))
        shifted = replace(
            window,
            deadline=replace(
                window.deadline,
                start_at=window.deadline.start_at.astimezone(plus_five),
                due_at=window.deadline.due_at.astimezone(plus_five),
            ),
        )
        base = reporting_lapse_observation(window, log=LOG, ingested_at=INGESTED)
        other = reporting_lapse_observation(shifted, log=LOG, ingested_at=INGESTED)
        self.assertEqual(other.observation_id, base.observation_id)
        self.assertEqual(other.source_metadata, base.source_metadata)
        self.assertEqual(other.title, base.title)


# *--- Refusals ---*


class ReportingLapseRefusalTests(unittest.TestCase):
    """Each builder refuses what no derivation hands it."""

    def test_the_context_key_refuses_another_rule_an_empty_cycle_and_a_naive_instant(
        self,
    ) -> None:
        with self.assertRaisesRegex(ValueError, "not a reporting rule"):
            reporting_lapse_context_key("VER-TFR-EVU", SINCE, FIRST_DUE)
        with self.assertRaisesRegex(ValueError, "falls due after its anchor"):
            reporting_lapse_context_key(MHR, FIRST_DUE, FIRST_DUE)
        with self.assertRaisesRegex(ValueError, "falls due after its anchor"):
            reporting_lapse_context_key(MHR, FIRST_DUE, SINCE)
        with self.assertRaisesRegex(ValueError, "aware datetime"):
            reporting_lapse_context_key(MHR, SINCE.replace(tzinfo=None), FIRST_DUE)
        self.assertEqual(
            reporting_lapse_context_key(MRH, SINCE, FIRST_DUE),
            f"{MRH}:cycle:{text(SINCE)}:{text(FIRST_DUE)}",
        )

    def test_the_resource_refuses_another_rule(self) -> None:
        with self.assertRaisesRegex(ValueError, "not a reporting rule"):
            reporting_lapse_resource("VDR-TFR-PSD")
        self.assertEqual(reporting_lapse_resource(MRH), ResourceRef(f"reporting/{MRH}", "logical"))

    def test_the_builders_refuse_what_is_not_their_input(self) -> None:
        window = windows(result())[0]
        stranger: Any = object()
        with self.assertRaisesRegex(TypeError, "ReportingWindow"):
            reporting_lapse_observation(stranger, log=LOG, ingested_at=INGESTED)
        with self.assertRaisesRegex(TypeError, "ReportingLog"):
            reporting_lapse_observation(window, log=stranger, ingested_at=INGESTED)
        with self.assertRaisesRegex(TypeError, "ReportingResult"):
            reporting_lapse_observations(object(), ingested_at=INGESTED)  # type: ignore[arg-type]

    def test_a_window_of_another_rule_is_refused(self) -> None:
        window = windows(result())[0]
        other = replace(
            window,
            rule_id="VER-TFR-EVU",
            deadline=replace(window.deadline, rule_id="VER-TFR-EVU"),
        )
        with self.assertRaisesRegex(ValueError, "not a reporting rule"):
            reporting_lapse_observation(other, log=LOG, ingested_at=INGESTED)


# *--- Texts ---*


class ReportingLapseTextTests(unittest.TestCase):
    """The three reserved-type tables name the kind (plan D5, ADR 0015 Decision 25)."""

    def record(self) -> object:
        log = log_of(rule(MHR, datetime(2026, 6, 1, 10, 0, tzinfo=UTC)))
        (found,) = reporting_lapse_observations(
            walk(log, datetime(2026, 8, 21, 12, 0, tzinfo=UTC)), ingested_at=INGESTED
        )
        return found

    def test_its_case_compiles_as_a_lapsed_reporting_cycle_detected_when_it_fell_due(
        self,
    ) -> None:
        record = self.record()
        record_set = compile_record_set(
            artifacts=(),
            observations=(record,),  # type: ignore[arg-type]
            ingest_diagnostics=(),
            evaluations_by_tracking_id={},
            attestation=DetectionAttestation(),
            options=options(detected_at=None, period_from=None, period_to=None),
        )
        (compiled,) = record_set.records
        self.assertEqual(compiled.detected_at, datetime(2026, 7, 1, 10, 0, tzinfo=UTC))
        self.assertEqual(compiled.detected_at_source, "system")
        self.assertEqual([item.rule_id for item in compiled.deadlines], ["VER-TFR-EVU"])

    def test_each_table_names_the_kind(self) -> None:
        self.assertEqual(
            checks_module.system_record_kind(REPORTING_LAPSE_SOURCE_TYPE), "lapsed reporting cycle"
        )
        sentence = markdown_module._system_detection_sentence({REPORTING_LAPSE_SOURCE_TYPE})
        self.assertIn("for a lapsed reporting cycle, from the instant its cycle fell due", sentence)
        found = checks_module.evaluation_order_diagnostic(
            tracking_id="case-0000000000000001",
            location="reporting-lapse",
            detected_at=FIRST_DUE,
            detected_source="system",
            completed_at=FIRST_DUE - timedelta(seconds=1),
            source_type=REPORTING_LAPSE_SOURCE_TYPE,
        )
        assert found is not None
        self.assertTrue(
            found.message.endswith(
                "a lapsed reporting cycle is detected when its cycle fell due, so evaluate it at "
                "or after that instant, or correct completedAt"
            )
        )


if __name__ == "__main__":
    unittest.main()
