# ******************************************************************************
# *Title: Reporting Lapse Stream Tests*
# *Author: Kyle Versluis*
# *Description: The reporting lapse head, its audits and store schema 9.*
# ******************************************************************************
"""Tests for `response_gap.reporting_lapsed` and store schema 9 (ADR 0020, PR 4 plan D6, D7)."""

# *--- Imports ---*

from __future__ import annotations

import re
import unittest
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest import mock

from test_coverage_streams import StoreCase, pending, rebuilt
from test_plan_lapse_streams import EIGHTH, plan_record, record_plan
from test_reporting import MHR, MRH, log_of, rule, walk
from test_response_gap_streams import SEVENTH, lapse_record, record_gap, recurrence_record
from test_response_gaps import CASE_ID, fail

from complyroll.events import (
    RESPONSE_GAP_HEAD_TYPES,
    RESPONSE_GAP_PLAN_LAPSED,
    RESPONSE_GAP_RECORDED,
    RESPONSE_GAP_REPORTING_LAPSED,
    RESPONSE_GAP_REPORTING_SCHEMA_VERSION,
    RESPONSE_GAP_STREAM_EVENT_TYPES,
    EventContractError,
    response_gap_head_payload,
    response_gap_head_type,
    response_gap_record_disagreement,
    response_gap_stream_id_of,
)
from complyroll.events import repository as repository_module
from complyroll.history import HistoryError, audit_history, rehydrate_observations
from complyroll.models import Observation, ResourceRef
from complyroll.policy import CertificationClass
from complyroll.reports import response_gaps as builder
from complyroll.reports.response_gaps import reporting_lapse_observations
from complyroll.store import SUPPORTED_SCHEMA_VERSION, SQLiteEventStore, UnsupportedSchemaError
from complyroll.store import sqlite as sqlite_module

# *--- Fixtures ---*

SINCE = datetime(2026, 7, 1, 0, 0, tzinfo=UTC)
DUE = datetime(2026, 8, 1, 0, 0, tzinfo=UTC)
AS_OF = datetime(2026, 8, 21, 12, 0, tzinfo=UTC)
SINCE_TEXT = "2026-07-01T00:00:00Z"
DUE_TEXT = "2026-08-01T00:00:00Z"
NINTH = (9, "reporting lapse heads, ADR 0020")
LOG = log_of(rule(MHR, SINCE), rule(MRH, SINCE))
KEY = f"{MHR}:cycle:{SINCE_TEXT}:{DUE_TEXT}"


def reporting_record(rule_id: str = MHR) -> Observation:
    """Return the lapse of the first cycle of `rule_id`, declared 1 July, under Class B."""
    records = reporting_lapse_observations(
        walk(LOG, AS_OF, CertificationClass.B), ingested_at=AS_OF
    )
    (found,) = [item for item in records if item.metadata_value("reporting.rule") == rule_id]
    return found


def reporting_events(
    record: Observation, head: Mapping[str, Any] | None = None, *, head_type: str | None = None
) -> list[tuple[str, dict[str, Any]]]:
    """Return the two events one reporting lapse stream holds: its head, then its record."""
    return [
        (
            response_gap_head_type(record) if head_type is None else head_type,
            dict(response_gap_head_payload(record) if head is None else head),
        ),
        ("observation.recorded", record.to_canonical_dict()),
    ]


def record_reporting(repository: Any, record: Observation) -> str:
    """Record one reporting lapse through the repository, as the writer does."""
    stream_id = response_gap_stream_id_of(record)
    repository.append_batch(
        stream_id,
        tuple(pending(event_type, payload) for event_type, payload in reporting_events(record)),
        expected_version=0,
    )
    return stream_id


def with_metadata(record: Observation, **values: str) -> Observation:
    """Return the record with metadata values replaced, under the id it now derives."""
    replaced = {**dict(record.source_metadata), **values}
    return rebuilt(record, source_metadata=tuple(sorted(replaced.items())))


def key_damage(record: Observation) -> tuple[tuple[str, Observation, str], ...]:
    """Return the record with its force key removed, and with a seventh key added."""
    missing = rebuilt(
        record,
        source_metadata=tuple(
            item for item in record.source_metadata if item[0] != "reporting.force"
        ),
    )
    extra = with_metadata(record, **{"reporting.class": "C"})
    return (
        ("missing force", missing, "its metadata has no 'reporting.force'"),
        ("extra key", extra, "its metadata carries 'reporting.class', which a reporting record"),
    )


def breach(test: unittest.TestCase, record: Observation, why: str) -> None:
    """Hold the record check to an identity breach whose text names `why`."""
    problem = repository_module.response_gap_record_problem(
        response_gap_stream_id_of(record), "observation.recorded", record.to_canonical_dict()
    )
    assert problem is not None, f"no breach for {why}"
    test.assertEqual(problem[0], "responsegap_identity_breach")
    test.assertIn(why, problem[1])


# *--- Identity ---*


class ReportingLapseIdentityConstantTests(unittest.TestCase):
    """The event layer spells each reporting lapse constant the report layer writes."""

    def test_the_repository_spells_the_builders_constants(self) -> None:
        for name in (
            "REPORTING_LAPSE_SOURCE_TYPE",
            "REPORTING_LAPSE_PARSER_NAME",
            "REPORTING_LAPSE_PARSER_VERSION",
            "REPORTING_LAPSE_RECORD_ID",
            "REPORTING_LAPSE_RESOURCE_TYPE",
            "REPORTING_LAPSE_RESOURCE_PREFIX",
            "REPORTING_LAPSE_TITLE",
            "REPORTING_LAPSE_DESCRIPTION",
            "REPORTING_LAPSE_METADATA_KEYS",
        ):
            with self.subTest(name=name):
                self.assertEqual(getattr(repository_module, name), getattr(builder, name))
        self.assertEqual(
            repository_module.RESPONSE_GAP_SOURCE_TOOL, builder.REPORTING_LAPSE_SOURCE_TOOL
        )

    def test_the_head_is_a_third_type_on_the_same_stream_kind(self) -> None:
        self.assertEqual(RESPONSE_GAP_REPORTING_LAPSED, "response_gap.reporting_lapsed")
        self.assertEqual(
            RESPONSE_GAP_HEAD_TYPES,
            (RESPONSE_GAP_RECORDED, RESPONSE_GAP_PLAN_LAPSED, RESPONSE_GAP_REPORTING_LAPSED),
        )
        self.assertEqual(
            RESPONSE_GAP_STREAM_EVENT_TYPES,
            {*RESPONSE_GAP_HEAD_TYPES, "observation.recorded"},
        )
        record = reporting_record()
        self.assertEqual(response_gap_stream_id_of(record), f"response-gap/{record.fingerprint}")
        self.assertEqual(response_gap_head_type(record), RESPONSE_GAP_REPORTING_LAPSED)
        self.assertEqual(response_gap_head_type(plan_record()), RESPONSE_GAP_PLAN_LAPSED)

    def test_the_head_is_read_off_the_record(self) -> None:
        self.assertEqual(
            response_gap_head_payload(reporting_record()),
            {
                "rule": MHR,
                "contextKey": KEY,
                "dueAt": DUE_TEXT,
                "anchor": "declared",
                "anchorAt": SINCE_TEXT,
                "logSha256": LOG.sha256,
            },
        )

    def test_the_earlier_heads_keep_their_payloads_and_fields(self) -> None:
        self.assertEqual(
            response_gap_head_payload(plan_record()),
            {
                "caseTrackingId": CASE_ID,
                "contextKey": f"{CASE_ID}:planned:2026-08-12T16:00:00Z:2",
                "estimatedAt": "2026-08-12T16:00:00Z",
                "targetRating": 2,
            },
        )
        self.assertEqual(
            sorted(response_gap_head_payload(recurrence_record())),
            sorted(
                (
                    "kind",
                    "caseTrackingId",
                    "contextKey",
                    "remediatedAt",
                    "observationId",
                    "observationDetectedAt",
                    "firstSeenAt",
                    "windowClosedAt",
                    "rule",
                )
            ),
        )

    def test_a_head_is_refused_for_a_record_missing_a_key(self) -> None:
        record = reporting_record()
        trimmed = rebuilt(
            record,
            source_metadata=tuple(
                item for item in record.source_metadata if item[0] != "reporting.logSha256"
            ),
        )
        with self.assertRaisesRegex(ValueError, "has no reporting.logSha256"):
            response_gap_head_payload(trimmed)


# *--- Contract ---*


class ReportingLapseContractTests(StoreCase):
    """The reporting lapse head contract is closed and requires six fields."""

    def test_the_head_validates(self) -> None:
        for rule_id in (MHR, MRH):
            with self.subTest(rule=rule_id):
                self.repository.validate_payload(
                    RESPONSE_GAP_REPORTING_LAPSED,
                    response_gap_head_payload(reporting_record(rule_id)),
                )

    def test_a_malformed_head_is_refused(self) -> None:
        head = dict(response_gap_head_payload(reporting_record()))
        for label, broken in (
            ("missing", {key: value for key, value in head.items() if key != "logSha256"}),
            ("extra", {**head, "kind": "reporting"}),
            ("other rule", {**head, "rule": "VER-TFR-EVU"}),
            ("anchor", {**head, "anchor": "verification"}),
            ("digest case", {**head, "logSha256": LOG.sha256.upper()}),
            ("digest short", {**head, "logSha256": LOG.sha256[:63]}),
            ("digest newline", {**head, "logSha256": f"{LOG.sha256}\n"}),
            ("offset", {**head, "dueAt": "2026-07-31T20:00:00-04:00"}),
            ("anchor instant", {**head, "anchorAt": "2026-02-30T00:00:00Z"}),
            ("blank key", {**head, "contextKey": " "}),
            ("null anchor", {**head, "anchorAt": None}),
        ):
            with self.subTest(label):
                with self.assertRaises(EventContractError):
                    self.repository.validate_payload(RESPONSE_GAP_REPORTING_LAPSED, broken)

    def test_no_head_contract_takes_another_heads_payload(self) -> None:
        for head_type, payload in (
            (RESPONSE_GAP_RECORDED, response_gap_head_payload(reporting_record())),
            (RESPONSE_GAP_PLAN_LAPSED, response_gap_head_payload(reporting_record())),
            (RESPONSE_GAP_REPORTING_LAPSED, response_gap_head_payload(plan_record())),
        ):
            with self.subTest(head_type=head_type):
                with self.assertRaises(EventContractError):
                    self.repository.validate_payload(head_type, payload)


# *--- Append ---*


class ReportingLapseAppendTests(StoreCase):
    """A reporting lapse stream is written whole and once, head first, held to its record."""

    def test_a_whole_stream_appends_and_marks_schema_9(self) -> None:
        self.assertEqual(self.store.schema_version, 1)
        stream_id = record_reporting(self.repository, reporting_record())
        self.assertEqual(self.store.schema_version, RESPONSE_GAP_REPORTING_SCHEMA_VERSION)
        self.assertEqual(self.migrations()[-3:], [SEVENTH, EIGHTH, NINTH])
        self.assertEqual([version for version, _ in self.migrations()], [1, 2, 3, 4, 5, 6, 7, 8, 9])
        self.assertEqual(self.repository.current_version(stream_id), 2)
        self.assertTrue(self.repository.holds_response_gap_stream())
        self.assertEqual(
            [item.observation_id for item in rehydrate_observations(self.repository)],
            [reporting_record().observation_id],
        )
        self.assertEqual(audit_history(self.repository), ())

    def test_the_earlier_kinds_keep_their_schemas_and_a_reporting_lapse_moves_it_to_9(
        self,
    ) -> None:
        record_gap(self.repository, recurrence_record())
        record_gap(self.repository, lapse_record())
        self.assertEqual(self.store.schema_version, 7)
        record_plan(self.repository, plan_record())
        self.assertEqual(self.store.schema_version, 8)
        record_reporting(self.repository, reporting_record())
        self.assertEqual(self.store.schema_version, 9)
        self.assertEqual(self.migrations()[-1], NINTH)
        record_reporting(self.repository, reporting_record(MRH))
        self.assertEqual(
            [item.observation_id for item in rehydrate_observations(self.repository)],
            [
                recurrence_record().observation_id,
                lapse_record().observation_id,
                plan_record().observation_id,
                reporting_record().observation_id,
                reporting_record(MRH).observation_id,
            ],
        )
        self.assertEqual(audit_history(self.repository), ())

    def test_every_shape_but_the_whole_batch_is_refused_and_writes_nothing(self) -> None:
        record = reporting_record()
        stream_id = response_gap_stream_id_of(record)
        head, observed = reporting_events(record)
        for label, events, version in (
            ("head alone", [head], 0),
            ("record first", [observed, head], 0),
            ("three events", [head, observed, observed], 0),
            ("two heads", [head, head], 0),
            ("a later version", [head, observed], 2),
        ):
            with self.subTest(shape=label):
                with self.assertRaises(EventContractError) as caught:
                    self.repository.append_batch(
                        stream_id,
                        tuple(pending(event_type, payload) for event_type, payload in events),
                        expected_version=version,
                    )
                self.assertIn(stream_id, str(caught.exception))
        self.assertEqual(self.store.latest_sequence, 0)
        self.assertEqual(self.store.schema_version, 1)

    def test_the_head_order_and_write_once_texts_name_every_head(self) -> None:
        stream_id = response_gap_stream_id_of(reporting_record())
        every = (
            "response_gap.recorded, response_gap.plan_lapsed or response_gap.reporting_lapsed head"
        )
        self.assertIn(every, repository_module.response_gap_head_order_message(stream_id))
        self.assertIn(every, repository_module.response_gap_write_once_message(stream_id))

    def test_a_second_write_is_refused(self) -> None:
        stream_id = record_reporting(self.repository, reporting_record())
        with self.assertRaises(EventContractError):
            record_reporting(self.repository, reporting_record())
        self.assertEqual(self.repository.current_version(stream_id), 2)

    def test_a_head_of_another_type_is_refused(self) -> None:
        record = reporting_record()
        plan = plan_record()
        for label, stream_id, events in (
            (
                "reporting record under the plan head",
                response_gap_stream_id_of(record),
                reporting_events(
                    record, response_gap_head_payload(plan), head_type=RESPONSE_GAP_PLAN_LAPSED
                ),
            ),
            (
                "plan record under the reporting head",
                response_gap_stream_id_of(plan),
                [
                    (RESPONSE_GAP_REPORTING_LAPSED, response_gap_head_payload(record)),
                    ("observation.recorded", plan.to_canonical_dict()),
                ],
            ),
        ):
            with self.subTest(label):
                with self.assertRaisesRegex(EventContractError, "whose head is"):
                    self.repository.append_batch(
                        stream_id,
                        tuple(pending(event_type, payload) for event_type, payload in events),
                        expected_version=0,
                    )
        self.assertEqual(self.store.latest_sequence, 0)
        self.assertEqual(self.store.schema_version, 1)

    def test_a_head_that_disagrees_with_its_record_is_refused(self) -> None:
        record = reporting_record()
        head = dict(response_gap_head_payload(record))
        for field_name, value in (
            ("rule", MRH),
            ("contextKey", f"{MHR}:cycle:{SINCE_TEXT}:2026-08-02T00:00:00Z"),
            ("dueAt", "2026-08-02T00:00:00Z"),
            ("anchor", "delivery"),
            ("anchorAt", "2026-07-02T00:00:00Z"),
            ("logSha256", "b" * 64),
        ):
            with self.subTest(field=field_name):
                self.assertIsNotNone(
                    response_gap_record_disagreement(
                        response_gap_stream_id_of(record),
                        {**head, field_name: value},
                        record.to_canonical_dict(),
                        head_type=RESPONSE_GAP_REPORTING_LAPSED,
                    )
                )
                with self.assertRaisesRegex(EventContractError, "the two describe one gap"):
                    self.repository.append_batch(
                        response_gap_stream_id_of(record),
                        tuple(
                            pending(event_type, payload)
                            for event_type, payload in reporting_events(
                                record, {**head, field_name: value}
                            )
                        ),
                        expected_version=0,
                    )
        self.assertEqual(self.store.latest_sequence, 0)

    def test_a_record_edited_in_a_field_the_fingerprint_does_not_cover_is_refused(self) -> None:
        record = reporting_record()
        for field_name, value, why in (
            ("title", "edited", "its title is"),
            ("description", "edited", "its description is"),
            ("evidence_ids", (f"sha256:{'b' * 64}",), "its evidence ids are"),
            ("evidence_ids", (), "its evidence ids are"),
        ):
            with self.subTest(field=field_name, value=value):
                with self.assertRaisesRegex(EventContractError, why):
                    record_reporting(self.repository, rebuilt(record, **{field_name: value}))
        self.assertEqual(self.store.latest_sequence, 0)

    def test_a_metadata_value_its_writer_never_records_is_refused(self) -> None:
        record = reporting_record()
        due_moved = "2026-08-02T00:00:00Z"
        for label, edited, why in (
            ("rule", with_metadata(record, **{"reporting.rule": "VER-TFR-EVU"}), "not a reporting"),
            ("rule moved", with_metadata(record, **{"reporting.rule": MRH}), "its resource is"),
            (
                "resource",
                rebuilt(record, resource=ResourceRef("reporting/x", "logical")),
                "its resource is",
            ),
            ("force", with_metadata(record, **{"reporting.force": "MAY"}), "reporting.force is"),
            (
                "force of the other rule",
                with_metadata(record, **{"reporting.force": "SHOULD"}),
                "not the force the pinned rules give VER-TFR-MHR (MUST)",
            ),
            ("anchor", with_metadata(record, **{"reporting.anchor": "verification"}), "anchor is"),
            (
                "anchor spelling",
                with_metadata(record, **{"reporting.anchorAt": "2026-07-01T00:00:00.000000Z"}),
                "reporting.anchorAt is",
            ),
            (
                "due spelling",
                with_metadata(record, **{"reporting.dueAt": "2026-08-01T00:00:00+00:00"}),
                "reporting.dueAt is",
            ),
            (
                "due moved",
                with_metadata(record, **{"reporting.dueAt": due_moved}),
                "where the record is observed at",
            ),
            (
                "anchor at due",
                with_metadata(record, **{"reporting.anchorAt": DUE_TEXT}),
                "not before its due instant",
            ),
            (
                "anchor after due",
                with_metadata(record, **{"reporting.anchorAt": "2026-08-05T00:00:00Z"}),
                "not before its due instant",
            ),
            (
                "ingested at due",
                rebuilt(record, ingested_at=DUE),
                "not after its due instant",
            ),
            (
                "ingested before due",
                rebuilt(record, ingested_at=DUE - timedelta(seconds=1)),
                "not after its due instant",
            ),
            (
                "digest",
                with_metadata(record, **{"reporting.logSha256": LOG.sha256.upper()}),
                "reporting.logSha256 is",
            ),
            (
                "digest moved",
                with_metadata(record, **{"reporting.logSha256": "b" * 64}),
                "its evidence ids are",
            ),
            (
                "context key",
                rebuilt(record, context_key=f"{KEY}:x"),
                "its context key is",
            ),
            (
                "anchor moved",
                with_metadata(record, **{"reporting.anchorAt": "2026-07-02T00:00:00Z"}),
                "its context key is",
            ),
        ):
            with self.subTest(label):
                breach(self, edited, why)

    def test_a_missing_or_extra_metadata_key_is_refused_in_a_whole_batch(self) -> None:
        record = reporting_record()
        head = dict(response_gap_head_payload(record))
        for label, edited, why in key_damage(record):
            with self.subTest(label):
                with self.assertRaisesRegex(EventContractError, re.escape(why)):
                    self.repository.append_batch(
                        response_gap_stream_id_of(edited),
                        (
                            pending(RESPONSE_GAP_REPORTING_LAPSED, head),
                            pending("observation.recorded", edited.to_canonical_dict()),
                        ),
                        expected_version=0,
                    )
        self.assertEqual(self.store.latest_sequence, 0)
        self.assertEqual(self.store.schema_version, 1)

    def test_a_record_ingested_just_after_its_due_instant_is_whole(self) -> None:
        record = rebuilt(reporting_record(), ingested_at=DUE + timedelta(microseconds=1))
        self.assertIsNone(
            repository_module.response_gap_record_problem(
                response_gap_stream_id_of(record),
                "observation.recorded",
                record.to_canonical_dict(),
            )
        )

    def test_the_force_is_held_to_the_rule_it_names(self) -> None:
        self.assertEqual(repository_module._reporting_rule_forces(MHR), frozenset({"MUST"}))
        self.assertEqual(repository_module._reporting_rule_forces(MRH), frozenset({"SHOULD"}))
        breach(
            self,
            with_metadata(reporting_record(MRH), **{"reporting.force": "MUST"}),
            "not the force the pinned rules give VER-TFR-MRH (SHOULD)",
        )

    def test_only_a_response_gap_record_names_a_stream(self) -> None:
        with self.assertRaisesRegex(ValueError, "or 'complyroll.reporting-cycle' names a response"):
            response_gap_stream_id_of(fail("lab-01", AS_OF))


# *--- Policy ---*


class ReportingLapsePolicyTests(StoreCase):
    """A rule the pinned rules select in no class is a named fault, never a traceback."""

    def test_a_stored_lapse_of_a_rule_no_class_selects_is_an_identity_breach(self) -> None:
        record_reporting(self.repository, reporting_record())
        real = repository_module.select_policy

        def without_mhr(snapshot: Any, profile: Any) -> Any:
            policy = real(snapshot, profile)
            return replace(policy, rules=tuple(r for r in policy.rules if r.rule_id != MHR))

        repository_module._reporting_rule_forces.cache_clear()
        self.addCleanup(repository_module._reporting_rule_forces.cache_clear)
        with mock.patch.object(repository_module, "select_policy", side_effect=without_mhr):
            self.assertEqual(repository_module._reporting_rule_forces(MHR), frozenset())
            self.assertEqual(repository_module._reporting_rule_forces(MRH), frozenset({"SHOULD"}))
            faults = [
                fault
                for fault in audit_history(self.repository)
                if fault.code == "responsegap_identity_breach"
            ]
            (fault,) = faults
            why = (
                "its metadata reporting.rule is VER-TFR-MHR, which the pinned rules select in "
                "no supported class, so no force can be held to it"
            )
            self.assertIn(why, fault.message)
            with self.assertRaises(HistoryError) as caught:
                rehydrate_observations(self.repository)
            self.assertIn(why, str(caught.exception))

    def test_a_rule_one_class_still_selects_keeps_that_class_force(self) -> None:
        record_reporting(self.repository, reporting_record())
        real = repository_module.select_policy
        self.addCleanup(repository_module._reporting_rule_forces.cache_clear)
        for missing in CertificationClass:
            with self.subTest(missing=missing.value):

                def without_mhr_in_one(snapshot: Any, profile: Any, missing: Any = missing) -> Any:
                    policy = real(snapshot, profile)
                    if profile.certification_class is not missing:
                        return policy
                    return replace(policy, rules=tuple(r for r in policy.rules if r.rule_id != MHR))

                repository_module._reporting_rule_forces.cache_clear()
                with mock.patch.object(
                    repository_module, "select_policy", side_effect=without_mhr_in_one
                ):
                    self.assertEqual(
                        repository_module._reporting_rule_forces(MHR), frozenset({"MUST"})
                    )
                    self.assertEqual(audit_history(self.repository), ())
                    self.assertEqual(
                        [item.observation_id for item in rehydrate_observations(self.repository)],
                        [reporting_record().observation_id],
                    )


# *--- Schema ---*


class ReportingLapseSchemaTests(StoreCase):
    """A store that records a reporting lapse is schema 9; one that records none keeps its own."""

    def test_this_build_opens_schema_9(self) -> None:
        self.assertEqual(SUPPORTED_SCHEMA_VERSION, RESPONSE_GAP_REPORTING_SCHEMA_VERSION)
        self.assertEqual(sqlite_module._MIGRATION_DESCRIPTIONS[9], NINTH[1])

    def test_a_schema_8_build_refuses_a_store_holding_a_reporting_lapse(self) -> None:
        record_reporting(self.repository, reporting_record())
        self.store.close()
        with mock.patch.object(sqlite_module, "SUPPORTED_SCHEMA_VERSION", 8):
            with self.assertRaises(UnsupportedSchemaError) as caught:
                SQLiteEventStore(self.path)
        self.assertIn("database schema 9 is newer than supported schema 8", str(caught.exception))

    def test_a_schema_8_build_still_opens_a_store_holding_only_the_earlier_kinds(self) -> None:
        record_plan(self.repository, plan_record())
        self.store.close()
        with mock.patch.object(sqlite_module, "SUPPORTED_SCHEMA_VERSION", 8):
            reopened = SQLiteEventStore(self.path)
            self.addCleanup(reopened.close)
            self.assertEqual(reopened.schema_version, 8)

    def test_a_refused_append_leaves_the_schema(self) -> None:
        record_plan(self.repository, plan_record())
        record = reporting_record()
        head = dict(response_gap_head_payload(record), anchor="delivery")
        with self.assertRaises(EventContractError):
            self.repository.append_batch(
                response_gap_stream_id_of(record),
                tuple(pending(kind, payload) for kind, payload in reporting_events(record, head)),
                expected_version=0,
            )
        self.assertEqual(self.store.schema_version, 8)
        self.assertEqual(self.migrations()[-1], EIGHTH)


# *--- Audit And Reader ---*


class ReportingLapseAuditTests(StoreCase):
    """Whatever a report from the store refuses as a fault of the event log, verify rejects."""

    def refused(self, code: str) -> None:
        """Hold the reader to a refusal and the audit to the same fault, by text."""
        faults = [fault for fault in audit_history(self.repository) if fault.code == code]
        self.assertTrue(faults, f"the audit names no {code}")
        with self.assertRaises(HistoryError) as caught:
            rehydrate_observations(self.repository)
        self.assertTrue(
            any(fault.message in str(caught.exception) for fault in faults),
            f"{caught.exception} names none of {[fault.message for fault in faults]}",
        )

    def stage_reporting(self, events: list[tuple[str, dict[str, Any]]], **kwargs: Any) -> None:
        stream_id = kwargs.pop("stream_id", response_gap_stream_id_of(reporting_record()))
        self.stage(stream_id, events, requires_schema=kwargs.pop("schema", 9))

    def test_a_head_alone_is_incomplete(self) -> None:
        self.stage_reporting(reporting_events(reporting_record())[:1])
        self.refused("responsegap_incomplete")

    def test_a_second_record_or_a_second_head_of_any_type_is_overfull(self) -> None:
        head, observed = reporting_events(reporting_record())
        plan_head = (RESPONSE_GAP_PLAN_LAPSED, response_gap_head_payload(plan_record()))
        for label, events in (
            ("second record", [head, observed, observed]),
            ("second head", [head, plan_head, observed]),
        ):
            with self.subTest(label):
                self.setUp()
                self.stage_reporting(events)
                self.refused("responsegap_overfull")

    def test_a_record_ahead_of_its_head_is_a_stream_mismatch(self) -> None:
        head, observed = reporting_events(reporting_record())
        self.stage_reporting([observed, head])
        self.refused("responsegap_stream_mismatch")

    def test_a_head_that_disagrees_or_is_of_another_type_is_an_identity_breach(self) -> None:
        record = reporting_record()
        for label, events in (
            (
                "digest",
                reporting_events(
                    record, {**response_gap_head_payload(record), "logSha256": "b" * 64}
                ),
            ),
            (
                "other type",
                reporting_events(
                    record,
                    response_gap_head_payload(plan_record()),
                    head_type=RESPONSE_GAP_PLAN_LAPSED,
                ),
            ),
        ):
            with self.subTest(label):
                self.setUp()
                self.stage_reporting(events)
                self.refused("responsegap_identity_breach")

    def test_an_edited_record_is_an_identity_breach(self) -> None:
        edited = with_metadata(reporting_record(), **{"reporting.force": "SHOULD"})
        self.stage_reporting(reporting_events(edited), stream_id=response_gap_stream_id_of(edited))
        self.refused("responsegap_identity_breach")

    def test_a_reporting_head_in_a_store_below_schema_9_names_9_and_is_still_read(self) -> None:
        for schema in (8, 7, 1):
            with self.subTest(schema=schema):
                self.setUp()
                self.stage_reporting(reporting_events(reporting_record()), schema=schema)
                faults = audit_history(self.repository)
                self.assertEqual([fault.code for fault in faults], ["responsegap_schema_unmarked"])
                self.assertEqual(
                    faults[0].message,
                    f"response gap stream {response_gap_stream_id_of(reporting_record())!r} holds "
                    f"a response_gap.reporting_lapsed in a store at schema {schema}; a store "
                    "holding a reporting lapse head is marked schema 9, so a build that cannot "
                    "read it refuses it rather than misreading it",
                )
                # Content-neutral, as every marker fault is: no reader refuses it.
                self.assertEqual(
                    [item.observation_id for item in rehydrate_observations(self.repository)],
                    [reporting_record().observation_id],
                )

    def test_a_missing_or_extra_metadata_key_is_an_identity_breach_in_history(self) -> None:
        record = reporting_record()
        head = dict(response_gap_head_payload(record))
        for label, edited, why in key_damage(record):
            with self.subTest(label):
                self.setUp()
                self.stage_reporting(
                    [
                        (RESPONSE_GAP_REPORTING_LAPSED, head),
                        ("observation.recorded", edited.to_canonical_dict()),
                    ],
                    stream_id=response_gap_stream_id_of(edited),
                )
                self.refused("responsegap_identity_breach")
                (fault,) = [
                    item
                    for item in audit_history(self.repository)
                    if item.code == "responsegap_identity_breach"
                ]
                self.assertIn(why, fault.message)

    def test_the_reporting_fault_is_named_first_beside_an_unmarked_plan(self) -> None:
        self.stage(
            response_gap_stream_id_of(plan_record()),
            [
                (RESPONSE_GAP_PLAN_LAPSED, response_gap_head_payload(plan_record())),
                ("observation.recorded", plan_record().to_canonical_dict()),
            ],
            requires_schema=7,
        )
        self.stage_reporting(reporting_events(reporting_record()), schema=7)
        faults = audit_history(self.repository)
        self.assertEqual([fault.code for fault in faults], ["responsegap_schema_unmarked"])
        self.assertIn("holds a response_gap.reporting_lapsed", faults[0].message)

    def test_a_plan_at_schema_8_beside_no_reporting_lapse_is_no_fault(self) -> None:
        self.stage(
            response_gap_stream_id_of(plan_record()),
            [
                (RESPONSE_GAP_PLAN_LAPSED, response_gap_head_payload(plan_record())),
                ("observation.recorded", plan_record().to_canonical_dict()),
            ],
            requires_schema=8,
        )
        self.assertEqual(audit_history(self.repository), ())


if __name__ == "__main__":
    unittest.main()
