"""ADR 0008 Decisions 3 and 4: the writers append the change, and nothing but the change.

Every store below is driven through the library writers, the same calls the command line
makes, so what these tests pin belongs to the history layer rather than to one command
surface. A writer that stops being idempotent, a refusal that stops refusing, or a fact
the store keeps that stops warning all show up here as a sequence number that moved when
it should have stood still.
"""

from __future__ import annotations

import itertools
import json
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from test_events import DIGEST, GOOD_PAYLOADS, with_value
from test_replay import bad_rules, pure_execution_failure, record_hold
from test_reports import TRUNCATED_SHA256, hostile_checklist, options

from complyroll.adapters import (
    DiagnosticLevel,
    FailureClass,
    FailureClassification,
    IngestDiagnostic,
    IngestResult,
    classify_ingest,
    failure_diagnostics,
    ingest_stig_artifact,
    system_observation_for,
)
from complyroll.adapters.sarif import SARIF_PARSER_VERSION
from complyroll.correlation import VulnerabilityGroup, group_open_observations
from complyroll.events import (
    EVENT_CONTRACTS,
    FAILURE_HELD,
    FAILURE_STREAM_SCHEMA_VERSION,
    HELD_FAILURE_SCHEMA_VERSION,
    EventContractError,
    EventMetadata,
    EventRepository,
    PendingEvent,
    artifact_stream_id,
    case_stream_id,
    failure_duplicate_observation_message,
    failure_head_order_message,
    failure_hold_orphan_message,
    failure_identity_breach,
    failure_stream_id,
    iso_utc,
    parse_utc,
)
from complyroll.history import (
    ARTIFACT_INGESTED,
    AUDIT_FAULT_CODES,
    CASE_CREATED,
    CASE_DISPOSITION_RECORDED,
    CASE_EVALUATED,
    CASE_OBSERVATION_LINKED,
    CASE_PAIN_REDUCED,
    DETECTION_ATTESTED,
    FAILURE_RECORDED,
    OBSERVATION_RECORDED,
    ArtifactRecord,
    AttestationOutcome,
    CaseNotFoundError,
    CorrelationOutcome,
    DispositionRecord,
    EvaluationMatchError,
    EvaluationOutcome,
    FailureOutcome,
    HistoryError,
    HistoryFault,
    IngestOutcome,
    apply_evaluations,
    artifact_history,
    artifact_records,
    attest_detection,
    audit_history,
    case_history,
    correlate_cases,
    fold_all_cases,
    fold_case,
    fold_case_records,
    reading_elsewhere,
    record_failure,
    record_ingest,
    rehydrate_observations,
    superseded_artifact_records,
)
from complyroll.history import writers as history_writers
from complyroll.history.fold import (
    _ORDER_CHECKED_BESIDE,
    FailureRecord,
    _artifact_record,
    _ArtifactStreamView,
    _failure_is_superseded,
    _failure_record,
    _FailureStreamView,
    _is_numeric_version,
    _newest_stream,
    _read_artifact_streams,
    _read_failure_streams,
    _replaced_readings,
    _split_streams,
    _StreamSplit,
)
from complyroll.models import CaseStatus, Observation
from complyroll.reports import EvaluationSet, load_evaluations, parse_evaluations
from complyroll.reports import model as model_module
from complyroll.reports import records as records_module
from complyroll.reports.replay import compile_record_set_from_history
from complyroll.store import (
    EventRecord,
    EventStoreBusyError,
    EventStoreError,
    NewEvent,
    SQLiteEventStore,
)

REPO_ROOT = Path(__file__).parent.parent
FIXTURES = REPO_ROOT / "tests" / "fixtures"
EXAMPLES = REPO_ROOT / "examples"

ARTIFACTS = (
    FIXTURES / "ubuntu-host.cklb",
    FIXTURES / "windows-host.ckl",
    FIXTURES / "openscap-results.xml",
)

#: The instant the fixtures are ingested at, matching the golden report's `--as-of`.
INGESTED_AT = datetime(2026, 8, 21, 12, 0, tzinfo=UTC)
#: The instant every fixture case attests, matching the golden report.
ATTESTED_AT = datetime(2026, 8, 1, 0, 0, tzinfo=UTC)
#: A later filing time, used to prove the clerical fields do not change content.
FILED_LATER = datetime(2026, 8, 22, 9, 30, tzinfo=UTC)
RATIONALE = "The fixtures declare no assessment timestamp; the assessment ran on 1 August."

#: V-260470 on the Ubuntu host, the first entry in `examples/evaluations.json`.
UBUNTU_CASE = "case-1f3e011db93cc89e"
#: V-253260 on the Windows host, the entry that carries a PAIN reduction.
WINDOWS_CASE = "case-490f49bfdd1bd019"
#: V-260469, a case the example file never evaluates.
UNEVALUATED_CASE = "case-9bed0d8f88355393"
#: A well-formed tracking id no fixture produces.
SPARE_CASE = "case-00000000000000ff"

#: A deterministic run identifier that is also a real one: `run-` plus a canonical
#: version-4 UUID, which is what `EventMetadata` now requires of every stored envelope.
RUN_ID = "run-00000000-0000-4000-8000-000000000002"

#: A failed reading: the log stops partway and does not parse (parse class).
# Versions after the shipped SARIF parser, for a fixture re-read under another version.
SARIF_NEXT = str(int(SARIF_PARSER_VERSION) + 1)
SARIF_AFTER_NEXT = str(int(SARIF_PARSER_VERSION) + 2)
TRUNCATED = FIXTURES / "failed-truncated.sarif"
#: A failed reading: the checklist parses, but its rules are invalid and nothing imports
#: (content class).
INVALID_RULES = FIXTURES / "failed-invalid-rules.cklb"
#: A reading that imports, from a scanner run that reported its own failure (side record).
INVOCATION = FIXTURES / "failed-invocation.sarif"
#: The instant `failed-invocation.sarif` declares its failed invocation ran at.
INVOCATION_CLOCK = datetime(2026, 8, 4, 10, 0, tzinfo=UTC)
#: The system cases the three failures open, the first two recorded at `INGESTED_AT` and
#: the third at `INVOCATION_CLOCK`, matching `tests/test_reports.py`.
TRUNCATED_CASE = "case-d3bb8e4fb3b61a5f"
INVALID_RULES_CASE = "case-088261de64a0133c"
INVOCATION_CASE = "case-f03af85468885cad"


def relabelled(observation: Observation, source_record_id: str) -> Observation:
    """Return the same observation as a different finding on the same artifact.

    Both the fingerprint and the identifier of an artifact-bound observation derive from
    its fields, so moving the source record moves both. The result names the artifact its
    stream names, which keeps the identity check satisfied, and is a finding that stream
    does not already carry, which keeps it out of the duplicate check: an overfull stream
    and a stream holding one observation twice are different faults and need different
    fixtures.
    """

    moved = replace(observation, source_record_id=source_record_id)
    return replace(moved, observation_id=moved.derived_observation_id)


#: One XCCDF result whose every finding carries a source timestamp.
TIMESTAMPED_XCCDF = """<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="timed">
  <TestResult id="timed" end-time="2026-08-03T09:00:00Z">
    <target>lab-timed</target>
    <rule-result idref="xccdf_org.ssgproject.content_rule_banner_etc_issue" severity="medium">
      <result>fail</result>
      <ident system="https://public.cyber.mil/stigs/cci/">CCI-000048</ident>
    </rule-result>
  </TestResult>
</Benchmark>
"""

#: The same rule seen twice, once with a source timestamp and once without.
PARTIAL_XCCDF = """<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="mixed">
  <TestResult id="shared" end-time="2026-08-03T09:00:00Z">
    <target>lab-timed</target>
    <rule-result idref="xccdf_org.ssgproject.content_rule_banner_etc_issue" severity="medium">
      <result>fail</result>
      <ident system="https://public.cyber.mil/stigs/cci/">CCI-000048</ident>
    </rule-result>
  </TestResult>
  <TestResult id="shared">
    <target>lab-untimed</target>
    <rule-result idref="xccdf_org.ssgproject.content_rule_banner_etc_issue" severity="medium">
      <result>fail</result>
      <ident system="https://public.cyber.mil/stigs/cci/">CCI-000048</ident>
    </rule-result>
  </TestResult>
</Benchmark>
"""


def example_payload() -> dict[str, Any]:
    """Read the shipped evaluations file back as a mutable payload."""

    value = json.loads((EXAMPLES / "evaluations.json").read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise AssertionError("examples/evaluations.json must hold a JSON object")
    return value


def evaluations_of(payload: Mapping[str, Any]) -> EvaluationSet:
    """Parse a mutated payload through the same bounded reader the CLI uses."""

    return parse_evaluations(json.dumps(payload).encode("utf-8"))


def entry_for(payload: Mapping[str, Any], source_record_id: str) -> dict[str, Any]:
    """Return the payload entry that selects one source record, for mutation in place."""

    for entry in payload["evaluations"]:
        if entry["match"]["sourceRecordId"] == source_record_id:
            return dict(entry) if not isinstance(entry, dict) else entry
    raise AssertionError(f"examples/evaluations.json has no entry for {source_record_id}")


def drop_entry(payload: dict[str, Any], source_record_id: str) -> None:
    """Remove one entry, leaving a file that no longer states anything about that case."""

    payload["evaluations"] = [
        entry
        for entry in payload["evaluations"]
        if entry["match"]["sourceRecordId"] != source_record_id
    ]


class WriterFixture(unittest.TestCase):
    """A temporary store plus the writers, called exactly as a command would call them."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workspace = Path(directory.name)
        self.database = self.workspace / "history.db"
        store = SQLiteEventStore(self.database)
        self.addCleanup(store.close)
        self.repository = EventRepository(store)
        self.metadata = EventMetadata(actor="tester", run_id=RUN_ID)

    @property
    def latest_sequence(self) -> int:
        """Return the global sequence the log has reached."""

        return self.repository.store.latest_sequence

    def ingest(
        self,
        paths: Sequence[Path] = ARTIFACTS,
        *,
        ingested_at: datetime = INGESTED_AT,
    ) -> tuple[IngestOutcome, ...]:
        """Record every artifact in the order the golden report lists them."""

        outcomes: list[IngestOutcome] = []
        for path in paths:
            result = ingest_stig_artifact(Path(path), ingested_at=ingested_at)
            outcomes.append(
                record_ingest(
                    self.repository,
                    result,
                    metadata=self.metadata,
                    ingested_at=ingested_at,
                )
            )
        return tuple(outcomes)

    def correlate(self) -> CorrelationOutcome:
        return correlate_cases(self.repository, metadata=self.metadata, now=INGESTED_AT)

    def tracking_ids(self) -> tuple[str, ...]:
        return tuple(case.tracking_id for case in fold_all_cases(self.repository))

    def attest(
        self,
        tracking_ids: Sequence[str] | None = None,
        *,
        detected_at: datetime = ATTESTED_AT,
        rationale: str = RATIONALE,
        now: datetime = INGESTED_AT,
    ) -> AttestationOutcome:
        selected = self.tracking_ids() if tracking_ids is None else tuple(tracking_ids)
        return attest_detection(
            self.repository,
            selected,
            detected_at=detected_at,
            rationale=rationale,
            metadata=self.metadata,
            now=now,
        )

    def evaluate(
        self,
        evaluations: EvaluationSet | None = None,
        *,
        now: datetime = INGESTED_AT,
    ) -> EvaluationOutcome:
        source = (
            load_evaluations(EXAMPLES / "evaluations.json") if evaluations is None else evaluations
        )
        return apply_evaluations(self.repository, source, metadata=self.metadata, now=now)

    def populate(self) -> None:
        """Run the three writers that precede evaluation, in documented order."""

        self.ingest()
        self.correlate()
        self.attest()

    def write_artifact(self, name: str, text: str) -> Path:
        """Write one artifact into the workspace and return its path."""

        path = self.workspace / name
        path.write_text(text, encoding="utf-8")
        return path

    def append_raw(
        self,
        stream_id: str,
        event_type: str,
        payload: Mapping[str, Any],
        *,
        expected_version: int,
    ) -> None:
        """Append one contract-valid event the writers would never produce.

        Stored history outlives the code that wrote it, so the fold has to survive
        shapes no current writer emits. Writing them through the repository is the only
        deterministic way to reach those shapes inside one test.
        """

        self.repository.append(
            stream_id,
            event_type,
            payload,
            occurred_at=INGESTED_AT,
            metadata=self.metadata,
            expected_version=expected_version,
        )

    def append_unchecked(
        self,
        stream_id: str,
        event_type: str,
        payload: Mapping[str, Any],
        *,
        expected_version: int,
    ) -> None:
        """Append one event straight to the store, past every check the repository makes.

        `EventRepository` refuses a payload no writer should produce, which is what makes
        it the wrong tool for staging one. History written by another tool, or by a
        version whose checks arrived later, is still history the fold has to survive, so
        the shapes the repository now turns away are staged underneath it.
        """

        self.repository.store.append(
            stream_id,
            [
                NewEvent(
                    event_type=event_type,
                    occurred_at=INGESTED_AT,
                    payload=dict(payload),
                    metadata=self.metadata.to_dict(),
                )
            ],
            expected_version=expected_version,
        )

    def case_created_payload(self, tracking_id: str) -> dict[str, Any]:
        """Return a contract-valid `case.created` payload for one tracking id."""

        return {
            "trackingId": tracking_id,
            "sourceType": "ckl",
            "sourceRecordId": "V-000001",
            "contextKey": "A retired benchmark",
            "title": "A weakness recorded by an earlier run",
            "description": "Recorded from an artifact that is no longer supplied.",
            "createdAt": iso_utc(INGESTED_AT),
        }

    def interrupt_ingest(self, path: Path, *, keep: int) -> tuple[str, int]:
        """Record an artifact's head and only its first `keep` observations.

        A run that dies after opening the stream leaves exactly this shape. The head
        still declares the full observation count, because the parser had already
        produced them all when it was written.
        """

        result = ingest_stig_artifact(Path(path), ingested_at=INGESTED_AT)
        artifact = result.artifact
        self.assertIsNotNone(artifact)
        assert artifact is not None
        stream_id = artifact_stream_id(
            artifact.digest_sha256, artifact.parser_name, artifact.parser_version
        )
        head = PendingEvent(
            event_type=ARTIFACT_INGESTED,
            payload={
                "name": artifact.name,
                "sha256": artifact.digest_sha256,
                "sizeBytes": artifact.size_bytes,
                "mediaType": artifact.media_type,
                "parserName": artifact.parser_name,
                "parserVersion": artifact.parser_version,
                "ingestedAt": iso_utc(INGESTED_AT),
                "observationCount": len(result.observations),
                "diagnostics": [item.to_dict() for item in result.diagnostics],
            },
            occurred_at=INGESTED_AT,
            metadata=self.metadata,
        )
        tail = tuple(
            PendingEvent(
                event_type=OBSERVATION_RECORDED,
                payload=observation.to_canonical_dict(),
                occurred_at=INGESTED_AT,
                metadata=self.metadata,
            )
            for observation in result.observations[:keep]
        )
        self.repository.append_batch(stream_id, (head, *tail), expected_version=0)
        return stream_id, len(result.observations)

    def stream_types(self, stream_id: str) -> tuple[str, ...]:
        return tuple(record.event_type for record in self.repository.read_stream(stream_id))

    def case_event_types(self, tracking_id: str) -> tuple[str, ...]:
        return self.stream_types(case_stream_id(tracking_id))

    def assertAppendsNothing(self, call: Any) -> Any:
        """Run one writer and require that the log did not grow."""

        before = self.latest_sequence
        outcome = call()
        self.assertEqual(self.latest_sequence, before)
        return outcome

    def assertRefused(self, error: type[BaseException], call: Any) -> BaseException:
        """Require that a writer refused its input without appending anything."""

        before = self.latest_sequence
        with self.assertRaises(error) as caught:
            call()
        self.assertEqual(self.latest_sequence, before)
        return caught.exception


class IngestIdempotencyTests(WriterFixture):
    """ADR 0008 Decision 3: an artifact already in history is left alone."""

    def test_recording_the_same_artifacts_twice_appends_nothing(self) -> None:
        first = self.ingest()

        outcomes = self.assertAppendsNothing(self.ingest)

        self.assertTrue(all(outcome.appended for outcome in first))
        self.assertTrue(all(outcome.already_recorded for outcome in outcomes))
        self.assertEqual(
            [outcome.observation_count for outcome in outcomes],
            [outcome.observation_count for outcome in first],
        )

    def test_an_interrupted_ingest_appends_only_the_missing_tail(self) -> None:
        stream_id, total = self.interrupt_ingest(ARTIFACTS[0], keep=2)
        after_crash = self.latest_sequence

        outcome = self.ingest([ARTIFACTS[0]])[0]

        self.assertTrue(outcome.appended)
        self.assertEqual(self.latest_sequence - after_crash, total - 2)
        self.assertEqual(outcome.stream_id, stream_id)
        self.assertEqual(
            self.stream_types(stream_id),
            (ARTIFACT_INGESTED, *([OBSERVATION_RECORDED] * total)),
        )

    def test_a_resumed_ingest_records_each_observation_exactly_once(self) -> None:
        self.interrupt_ingest(ARTIFACTS[0], keep=2)

        self.ingest([ARTIFACTS[0]])
        observations = rehydrate_observations(self.repository)
        identifiers = [observation.observation_id for observation in observations]

        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertEqual(
            identifiers,
            [
                observation.observation_id
                for observation in ingest_stig_artifact(
                    ARTIFACTS[0], ingested_at=INGESTED_AT
                ).observations
            ],
        )

    def test_a_resumed_ingest_keeps_the_instant_the_stream_opened_with(self) -> None:
        # One artifact ingestion is one instant. A run interrupted on Friday and
        # resumed on Saturday under a different --as-of would otherwise leave two
        # ingestion times inside one stream, and no reader could say which was the
        # artifact's.
        stream_id, total = self.interrupt_ingest(ARTIFACTS[0], keep=2)
        later = INGESTED_AT + timedelta(days=1)

        self.ingest([ARTIFACTS[0]], ingested_at=later)

        records = self.repository.read_stream(stream_id)
        head = records[0]
        self.assertEqual(head.event_type, ARTIFACT_INGESTED)
        self.assertEqual(len(records), total + 1)
        opened_at = parse_utc(head.payload["ingestedAt"])
        self.assertEqual(opened_at, INGESTED_AT)
        self.assertEqual(
            {
                parse_utc(record.payload["ingested_at"])
                for record in records
                if record.event_type == OBSERVATION_RECORDED
            },
            {opened_at},
        )

    def test_a_resumed_tail_still_rehydrates_and_keeps_its_identities(self) -> None:
        stream_id, _ = self.interrupt_ingest(ARTIFACTS[0], keep=2)
        expected = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT).observations

        self.ingest([ARTIFACTS[0]], ingested_at=INGESTED_AT + timedelta(days=1))

        self.assertEqual(rehydrate_observations(self.repository), expected)
        self.assertEqual(len(self.repository.read_stream(stream_id)), len(expected) + 1)

    def test_a_resumed_ingest_is_idempotent_once_it_completes(self) -> None:
        self.interrupt_ingest(ARTIFACTS[0], keep=2)
        self.ingest([ARTIFACTS[0]])

        outcome = self.assertAppendsNothing(lambda: self.ingest([ARTIFACTS[0]]))[0]

        self.assertTrue(outcome.already_recorded)

    def test_a_stream_holding_more_observations_than_the_parser_produced_is_refused(
        self,
    ) -> None:
        stream_id, total = self.interrupt_ingest(ARTIFACTS[0], keep=6)
        # A finding of its own rather than a second copy of one the stream holds: a copy
        # is refused at append as a duplicate, and this test is about the count.
        spare = relabelled(
            ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT).observations[0],
            "V-999999",
        )
        self.append_raw(
            stream_id,
            OBSERVATION_RECORDED,
            spare.to_canonical_dict(),
            expected_version=total + 1,
        )

        error = self.assertRefused(HistoryError, lambda: self.ingest([ARTIFACTS[0]]))

        self.assertIn("but the parser produced", str(error))

    def test_a_parser_that_now_reads_another_count_is_refused_not_resumed(self) -> None:
        # The same bytes under the same parser version, read into one more observation, as
        # a reading change shipped without a version bump does. The resume used to append
        # the extra one, and the stream then held more than its head declared.
        self.ingest([ARTIFACTS[0]])
        result = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
        spare = relabelled(result.observations[0], "V-999999")
        grown = replace(result, observations=(*result.observations, spare))

        for reading in (grown, replace(result, observations=result.observations[:-1])):
            with self.subTest(count=len(reading.observations)):
                error = self.assertRefused(
                    HistoryError,
                    lambda reading=reading: record_ingest(
                        self.repository,
                        reading,
                        metadata=self.metadata,
                        ingested_at=INGESTED_AT,
                    ),
                )
                self.assertIn("needs a new version", str(error))
        self.assertEqual(audit_history(self.repository), ())

    def test_a_stream_that_does_not_begin_with_the_artifact_is_refused(self) -> None:
        result = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
        artifact = result.artifact
        assert artifact is not None
        stream_id = artifact_stream_id(
            artifact.digest_sha256, artifact.parser_name, artifact.parser_version
        )
        self.append_raw(
            stream_id,
            OBSERVATION_RECORDED,
            result.observations[0].to_canonical_dict(),
            expected_version=0,
        )

        error = self.assertRefused(HistoryError, lambda: self.ingest([ARTIFACTS[0]]))

        self.assertIn("begins with", str(error))

    def test_an_ingest_that_failed_cannot_be_recorded_as_history(self) -> None:
        broken = self.write_artifact("broken.ckl", "<CHECKLIST><unclosed>")
        result = ingest_stig_artifact(broken, ingested_at=INGESTED_AT)

        error = self.assertRefused(
            HistoryError,
            lambda: record_ingest(
                self.repository,
                result,
                metadata=self.metadata,
                ingested_at=INGESTED_AT,
            ),
        )

        self.assertIn("only a successful ingest", str(error))


class CorrelationIdempotencyTests(WriterFixture):
    """ADR 0008 Decision 3: a case is created once and an observation is linked once."""

    def test_correlating_twice_creates_nothing_and_links_nothing(self) -> None:
        self.ingest()
        first = self.correlate()

        again = self.assertAppendsNothing(self.correlate)

        self.assertEqual(len(first.created), 6)
        self.assertEqual(first.linked, 6)
        self.assertEqual(first.skipped_links, 0)
        self.assertEqual(again.created, ())
        self.assertEqual(again.linked, 0)
        self.assertEqual(again.skipped_links, 6)

    def test_a_later_artifact_links_only_its_own_observations(self) -> None:
        self.ingest([ARTIFACTS[0]])
        self.correlate()
        before = self.latest_sequence

        self.ingest([ARTIFACTS[1]])
        after_ingest = self.latest_sequence
        outcome = self.correlate()

        self.assertEqual(outcome.created, (WINDOWS_CASE,))
        self.assertEqual(outcome.linked, 1)
        self.assertEqual(outcome.skipped_links, 3)
        self.assertEqual(self.latest_sequence - after_ingest, 2)
        self.assertGreater(after_ingest, before)


class CorrelationFoldTests(WriterFixture):
    """ADR 0008: correlate folds every case stream it may extend before its first append.

    A stream a report refuses stops the run with the report's own error and leaves nothing
    behind, called alone and inside a caller's open transaction. The damaged stream is the
    Ubuntu case, the third group correlate visits, behind two groups it creates, so a fold
    that ran after the first append would already have appended.
    """

    def setUp(self) -> None:
        super().setUp()
        self.ingest()
        self.groups = {
            group.tracking_id: group
            for group in group_open_observations(rehydrate_observations(self.repository))
        }
        self.assertEqual(list(self.groups)[2], UBUNTU_CASE)

    def created(self, group: VulnerabilityGroup) -> dict[str, Any]:
        return history_writers._case_created_payload(group, INGESTED_AT)

    def linked(self, tracking_id: str) -> dict[str, Any]:
        (observation,) = self.groups[tracking_id].observations
        return history_writers._link_payload(observation)

    def stage(self, *events: tuple[str, Mapping[str, Any]]) -> None:
        """Write the Ubuntu case stream underneath the repository, as another tool might."""

        for version, (event_type, payload) in enumerate(events):
            self.append_unchecked(
                case_stream_id(UBUNTU_CASE), event_type, payload, expected_version=version
            )

    def report_refusal(self) -> BaseException:
        with self.assertRaises((HistoryError, EventContractError)) as caught:
            compile_record_set_from_history(self.repository, options=options(detected_at=None))
        return caught.exception

    def refused(self) -> BaseException:
        """Require correlate to refuse with nothing appended, alone and in a transaction.

        Inside a caller's open transaction the writer's own scope is a no-op, so a run that
        appended before refusing would commit with the caller's block. The refusal is
        caught inside the block, the block commits, and still nothing is in the log.
        """

        before = self.latest_sequence
        with self.assertRaises((HistoryError, EventContractError)) as caught:
            self.correlate()
        self.assertEqual(self.latest_sequence, before)
        with self.repository.transaction(), self.assertRaises(type(caught.exception)):
            self.correlate()
        self.assertEqual(self.latest_sequence, before)
        return caught.exception

    def test_a_case_stream_correlate_would_extend_that_does_not_fold_is_refused(self) -> None:
        group = self.groups[UBUNTU_CASE]
        mismatched = {**self.created(group), "trackingId": "case-ffffffffffffffff"}
        overlinked = {**self.linked(WINDOWS_CASE), "planted": "x"}
        shapes: dict[str, tuple[tuple[str, Mapping[str, Any]], ...]] = {
            "a creation naming another tracking id": ((CASE_CREATED, mismatched),),
            "a link with a property its contract does not publish": (
                (CASE_CREATED, self.created(group)),
                (CASE_OBSERVATION_LINKED, overlinked),
            ),
            "an observation copied onto the case stream": (
                (CASE_CREATED, self.created(group)),
                (OBSERVATION_RECORDED, group.observations[0].to_canonical_dict()),
            ),
            "a stream with nothing left to link": (
                (CASE_CREATED, self.created(group)),
                (CASE_OBSERVATION_LINKED, {**self.linked(UBUNTU_CASE), "planted": "x"}),
            ),
        }
        for label, events in shapes.items():
            with self.subTest(label):
                self.setUp()
                self.stage(*events)

                error = self.refused()

                expected = self.report_refusal()
                self.assertIs(type(error), type(expected))
                self.assertEqual(str(error), str(expected))

    def test_every_existing_case_stream_is_folded_not_only_the_first(self) -> None:
        # The Ubuntu host's three cases are correlated first, so their streams exist. The
        # Windows case, the first group correlate visits, still has a creation and a link to
        # append when the second or the last existing stream is found damaged, so a run
        # that folded only the first existing stream, or folded after an append, fails here.
        damages: dict[str, tuple[str, Mapping[str, Any]]] = {
            "a link with a property its contract does not publish": (
                CASE_OBSERVATION_LINKED,
                {**self.linked(WINDOWS_CASE), "planted": "x"},
            ),
            "an observation copied onto the case stream": (
                OBSERVATION_RECORDED,
                self.groups[WINDOWS_CASE].observations[0].to_canonical_dict(),
            ),
        }
        for position in ("second", "last"):
            for label, (event_type, payload) in damages.items():
                with self.subTest(position=position, damage=label):
                    WriterFixture.setUp(self)
                    self.ingest([ARTIFACTS[0]])
                    self.correlate()
                    self.ingest(ARTIFACTS[1:])
                    visited = [
                        group.tracking_id
                        for group in group_open_observations(
                            rehydrate_observations(self.repository)
                        )
                    ]
                    existing = [
                        tracking_id
                        for tracking_id in visited
                        if self.repository.read_stream(case_stream_id(tracking_id))
                    ]
                    self.assertEqual(visited[0], WINDOWS_CASE)
                    self.assertEqual(len(existing), 3)
                    self.assertEqual(existing[:2], [UNEVALUATED_CASE, UBUNTU_CASE])
                    target = existing[1] if position == "second" else existing[-1]
                    self.append_unchecked(
                        case_stream_id(target), event_type, payload, expected_version=2
                    )

                    error = self.refused()

                    expected = self.report_refusal()
                    self.assertIs(type(error), type(expected))
                    self.assertEqual(str(error), str(expected))
                    self.assertEqual(self.case_event_types(WINDOWS_CASE), ())

    def test_damage_on_a_case_stream_correlate_does_not_extend_does_not_stop_it(self) -> None:
        # A stale case is in no group, so correlate never folds it (ADR 0008 amendment
        # 2026-10-14 (second)). The report still refuses the store.
        payload = {**self.case_created_payload(SPARE_CASE), "trackingId": "case-ffffffffffffffff"}
        self.append_unchecked(case_stream_id(SPARE_CASE), CASE_CREATED, payload, expected_version=0)

        outcome = self.correlate()

        self.assertEqual(len(outcome.created), 6)
        self.assertEqual(outcome.linked, 6)
        self.assertIn("records tracking id 'case-ffffffffffffffff'", str(self.report_refusal()))

    def test_a_rescan_links_exactly_its_new_observations(self) -> None:
        self.correlate()
        rescan = self.write_artifact(
            "rescan.xml",
            ARTIFACTS[2]
            .read_text(encoding="utf-8")
            .replace("<target>lab-ubuntu-02</target>", "<target>lab-rescan</target>"),
        )
        self.ingest([rescan])
        before = self.latest_sequence

        outcome = self.correlate()

        self.assertEqual(outcome.created, ())
        self.assertEqual(outcome.linked, 2)
        self.assertEqual(outcome.skipped_links, 6)
        self.assertEqual(self.latest_sequence - before, 2)
        self.assertAppendsNothing(self.correlate)


class AttestationTests(WriterFixture):
    """ADR 0008 Decision 3 and the amendment: attest once, and only where it matters."""

    def setUp(self) -> None:
        super().setUp()
        self.ingest()
        self.correlate()

    def test_attesting_twice_appends_nothing(self) -> None:
        first = self.attest()

        again = self.assertAppendsNothing(self.attest)

        self.assertEqual(len(first.attested), 6)
        self.assertEqual(first.skipped, ())
        self.assertEqual(again.attested, ())
        self.assertEqual(len(again.skipped), 6)

    def test_the_same_attestation_filed_later_still_appends_nothing(self) -> None:
        self.attest()

        again = self.assertAppendsNothing(lambda: self.attest(now=FILED_LATER))

        self.assertEqual(len(again.skipped), 6)

    def test_a_changed_rationale_appends_one_attestation_per_case(self) -> None:
        self.attest([UBUNTU_CASE])
        before = self.latest_sequence

        outcome = self.attest([UBUNTU_CASE], rationale="The assessment window moved.")

        self.assertEqual(outcome.attested, (UBUNTU_CASE,))
        self.assertEqual(self.latest_sequence - before, 1)
        self.assertEqual(
            self.case_event_types(UBUNTU_CASE).count(DETECTION_ATTESTED),
            2,
        )

    def test_a_changed_instant_appends_a_second_attestation(self) -> None:
        self.attest([UBUNTU_CASE])
        before = self.latest_sequence

        outcome = self.attest([UBUNTU_CASE], detected_at=datetime(2026, 7, 15, tzinfo=UTC))

        self.assertEqual(outcome.attested, (UBUNTU_CASE,))
        self.assertEqual(self.latest_sequence - before, 1)

    def test_a_case_whose_every_link_is_timestamped_is_not_applicable(self) -> None:
        self.ingest([self.write_artifact("timed.xml", TIMESTAMPED_XCCDF)])
        self.correlate()
        timed = tuple(
            case.tracking_id
            for case in fold_all_cases(self.repository)
            if case.links and all(link.observed_at is not None for link in case.links)
        )
        self.assertEqual(len(timed), 1)

        outcome = self.assertAppendsNothing(lambda: self.attest(timed))

        self.assertEqual(outcome.not_applicable, timed)
        self.assertEqual(outcome.attested, ())
        self.assertEqual(outcome.skipped, ())
        self.assertNotIn(DETECTION_ATTESTED, self.case_event_types(timed[0]))

    def test_a_partly_timestamped_case_is_not_applicable(self) -> None:
        # The compiler takes the earliest known source time for a partly timestamped
        # group (artifact-partial, ADR 0007 amendment), so an attestation recorded here
        # could never reach a report. Recording it would state a detection time the
        # report never uses.
        self.ingest([self.write_artifact("partial.xml", PARTIAL_XCCDF)])
        self.correlate()
        partial = tuple(
            case.tracking_id
            for case in fold_all_cases(self.repository)
            if len(case.links) == 2 and any(link.observed_at is not None for link in case.links)
        )
        self.assertEqual(len(partial), 1)

        outcome = self.assertAppendsNothing(lambda: self.attest(partial))

        self.assertEqual(outcome.not_applicable, partial)
        self.assertEqual(outcome.attested, ())
        self.assertEqual(outcome.skipped, ())
        self.assertNotIn(DETECTION_ATTESTED, self.case_event_types(partial[0]))

    def test_a_case_with_no_links_is_attested(self) -> None:
        self.append_raw(
            case_stream_id(SPARE_CASE),
            CASE_CREATED,
            self.case_created_payload(SPARE_CASE),
            expected_version=0,
        )

        outcome = self.attest([SPARE_CASE])

        self.assertEqual(outcome.attested, (SPARE_CASE,))
        self.assertEqual(outcome.not_applicable, ())

    def test_an_unknown_case_is_refused_and_records_nothing(self) -> None:
        error = self.assertRefused(CaseNotFoundError, lambda: self.attest([SPARE_CASE]))

        self.assertIn(SPARE_CASE, str(error))
        self.assertEqual(self.repository.read_stream(case_stream_id(SPARE_CASE)), ())

    def test_a_blank_rationale_is_refused(self) -> None:
        error = self.assertRefused(HistoryError, lambda: self.attest(rationale="   "))

        self.assertIn("rationale must be non-blank text", str(error))


class EvaluationIdempotencyTests(WriterFixture):
    """ADR 0008 Decisions 3 and 4: identical appends nothing, different appends once."""

    def setUp(self) -> None:
        super().setUp()
        self.populate()

    def test_applying_the_same_file_twice_appends_nothing(self) -> None:
        first = self.evaluate()

        again = self.assertAppendsNothing(self.evaluate)

        self.assertEqual(first.appended, 4)
        self.assertEqual(first.skipped, 0)
        self.assertEqual(again.appended, 0)
        self.assertEqual(again.evaluations_skipped, 2)
        self.assertEqual(again.reductions_skipped, 1)
        self.assertEqual(again.dispositions_skipped, 1)
        self.assertEqual(again.warnings, ())

    def test_applying_the_same_file_later_still_appends_nothing(self) -> None:
        self.evaluate()

        again = self.assertAppendsNothing(lambda: self.evaluate(now=FILED_LATER))

        self.assertEqual(again.appended, 0)

    def test_a_changed_pain_appends_exactly_one_event(self) -> None:
        self.evaluate()
        before = self.latest_sequence
        payload = example_payload()
        entry_for(payload, "V-260470")["pain"] = 5

        outcome = self.evaluate(evaluations_of(payload))

        self.assertEqual(self.latest_sequence - before, 1)
        self.assertEqual(outcome.evaluations_appended, 1)
        self.assertEqual(outcome.evaluations_skipped, 1)
        self.assertEqual(outcome.appended, 1)

    def test_both_evaluations_stay_readable_and_the_latest_is_current(self) -> None:
        self.evaluate()
        payload = example_payload()
        entry_for(payload, "V-260470")["pain"] = 5

        self.evaluate(evaluations_of(payload))
        case = fold_case(self.repository, UBUNTU_CASE)
        current = case.current_evaluation
        assert current is not None

        self.assertEqual(case.evaluation_count, 2)
        self.assertEqual([int(item.pain) for item in case.evaluations], [3, 5])
        self.assertEqual(int(current.pain), 5)
        self.assertLess(case.evaluations[0].sequence, case.evaluations[1].sequence)

    def test_the_history_listing_shows_both_evaluations(self) -> None:
        self.evaluate()
        payload = example_payload()
        entry_for(payload, "V-260470")["pain"] = 5
        self.evaluate(evaluations_of(payload))

        entries = case_history(self.repository, UBUNTU_CASE)
        evaluated = [item for item in entries if item.event_type == CASE_EVALUATED]

        self.assertEqual(len(evaluated), 2)
        self.assertIn("evaluated PAIN 3", evaluated[0].summary)
        self.assertIn("evaluated PAIN 5", evaluated[1].summary)
        self.assertEqual({item.actor for item in evaluated}, {"tester"})

    def test_a_new_reduction_appends_one_event_and_keeps_the_first(self) -> None:
        self.evaluate()
        before = self.latest_sequence
        payload = example_payload()
        entry_for(payload, "V-253260")["painReductionEvents"].append(
            {"reducedAt": "2026-08-19T16:00:00Z", "rating": 3}
        )

        outcome = self.evaluate(evaluations_of(payload))
        case = fold_case(self.repository, WINDOWS_CASE)

        self.assertEqual(self.latest_sequence - before, 1)
        self.assertEqual(outcome.reductions_appended, 1)
        self.assertEqual(outcome.reductions_skipped, 1)
        self.assertEqual(len(case.pain_reductions), 2)
        self.assertEqual(outcome.warnings, ())

    def test_an_unevaluated_case_is_left_untouched(self) -> None:
        self.evaluate()

        case = fold_case(self.repository, UNEVALUATED_CASE)

        self.assertEqual(case.evaluations, ())
        self.assertIsNone(case.disposition)
        self.assertIsNone(case.current_evaluation)


class EvaluationMatchTests(WriterFixture):
    """A file that does not select exactly one case per entry is refused whole."""

    def setUp(self) -> None:
        super().setUp()
        self.populate()

    def test_an_entry_matching_no_case_is_refused(self) -> None:
        payload = example_payload()
        entry_for(payload, "V-260470")["match"] = {"sourceRecordId": "V-999999"}

        error = self.assertRefused(
            EvaluationMatchError, lambda: self.evaluate(evaluations_of(payload))
        )

        self.assertIn("no case matches", str(error))
        self.assertIn("evaluations[0]", str(error))

    def test_an_ambiguous_entry_is_refused(self) -> None:
        source = ARTIFACTS[0].read_text(encoding="utf-8")
        twin = self.write_artifact(
            "ubuntu-host-2.cklb",
            source.replace("Canonical Ubuntu 24.04 LTS STIG", "Canonical Ubuntu 22.04 STIG"),
        )
        self.ingest([twin])
        self.correlate()
        payload = example_payload()
        entry_for(payload, "V-260470")["match"] = {"sourceRecordId": "V-260470"}

        error = self.assertRefused(
            EvaluationMatchError, lambda: self.evaluate(evaluations_of(payload))
        )

        self.assertIn("matches 2 cases", str(error))
        self.assertIn("contextKey", str(error))

    def test_two_entries_claiming_one_case_are_refused(self) -> None:
        payload = example_payload()
        payload["evaluations"].append(dict(entry_for(payload, "V-260470")))

        error = self.assertRefused(
            EvaluationMatchError, lambda: self.evaluate(evaluations_of(payload))
        )

        self.assertIn("is already evaluated by", str(error))
        self.assertIn(UBUNTU_CASE, str(error))

    def test_every_problem_in_one_file_is_reported_together(self) -> None:
        payload = example_payload()
        entry_for(payload, "V-260470")["match"] = {"sourceRecordId": "V-999999"}
        entry_for(payload, "V-253260")["match"] = {"sourceRecordId": "V-999998"}
        before = self.latest_sequence

        with self.assertRaises(EvaluationMatchError) as caught:
            self.evaluate(evaluations_of(payload))

        self.assertEqual(self.latest_sequence, before)
        self.assertEqual(len(caught.exception.problems), 2)


class EffectiveIdCollisionTests(WriterFixture):
    """The amendment: two cases may not end one run sharing one effective identifier."""

    def setUp(self) -> None:
        super().setUp()
        self.populate()

    def test_two_overrides_to_one_identifier_are_refused_in_one_run(self) -> None:
        payload = example_payload()
        entry_for(payload, "V-260470")["trackingId"] = "PROV-1"
        entry_for(payload, "V-253260")["trackingId"] = "PROV-1"

        error = self.assertRefused(
            EvaluationMatchError, lambda: self.evaluate(evaluations_of(payload))
        )

        self.assertIn("PROV-1", str(error))
        self.assertIn("is claimed by", str(error))
        self.assertIn(UBUNTU_CASE, str(error))
        self.assertIn(WINDOWS_CASE, str(error))

    def test_a_long_colliding_override_is_quoted_within_the_bound(self) -> None:
        long = "PROV-" + "X" * 5000
        payload = example_payload()
        entry_for(payload, "V-260470")["trackingId"] = long
        entry_for(payload, "V-253260")["trackingId"] = long

        error = self.assertRefused(
            EvaluationMatchError, lambda: self.evaluate(evaluations_of(payload))
        )

        self.assertIn(f"effective tracking id '{long[:199]}... (5007 characters) is", str(error))
        self.assertNotIn(long, str(error))

    def test_an_override_colliding_with_an_earlier_run_is_refused(self) -> None:
        first = example_payload()
        entry_for(first, "V-260470")["trackingId"] = "PROV-7"
        self.evaluate(evaluations_of(first))
        recorded = self.latest_sequence

        second = example_payload()
        drop_entry(second, "V-260470")
        entry_for(second, "V-253260")["trackingId"] = "PROV-7"
        error = self.assertRefused(
            EvaluationMatchError, lambda: self.evaluate(evaluations_of(second))
        )

        self.assertEqual(self.latest_sequence, recorded)
        self.assertIn("recorded history", str(error))
        self.assertIn("PROV-7", str(error))
        self.assertEqual(fold_case(self.repository, UBUNTU_CASE).effective_tracking_id, "PROV-7")

    def test_an_override_onto_another_case_correlation_id_is_refused(self) -> None:
        payload = example_payload()
        entry_for(payload, "V-260470")["trackingId"] = UNEVALUATED_CASE

        error = self.assertRefused(
            EvaluationMatchError, lambda: self.evaluate(evaluations_of(payload))
        )

        self.assertIn(UNEVALUATED_CASE, str(error))

    def test_distinct_overrides_are_accepted(self) -> None:
        payload = example_payload()
        entry_for(payload, "V-260470")["trackingId"] = "PROV-1"
        entry_for(payload, "V-253260")["trackingId"] = "PROV-2"

        outcome = self.evaluate(evaluations_of(payload))
        identifiers = {case.effective_tracking_id for case in fold_all_cases(self.repository)}

        self.assertEqual(outcome.identifications_appended, 2)
        self.assertIn("PROV-1", identifiers)
        self.assertIn("PROV-2", identifiers)

    def test_re_stating_the_same_override_appends_nothing(self) -> None:
        payload = example_payload()
        entry_for(payload, "V-260470")["trackingId"] = "PROV-1"
        self.evaluate(evaluations_of(payload))

        again = self.assertAppendsNothing(lambda: self.evaluate(evaluations_of(payload)))

        self.assertEqual(again.identifications_skipped, 1)
        self.assertEqual(again.warnings, ())


class RetainedFactTests(WriterFixture):
    """The amendment: omissions do not retract, and the operator is told so."""

    def setUp(self) -> None:
        super().setUp()
        self.populate()
        self.evaluate()

    def warnings_for(self, payload: Mapping[str, Any]) -> tuple[str, ...]:
        """Apply a mutated file and return the lines its warnings print."""

        return tuple(item.render() for item in self.evaluate(evaluations_of(payload)).warnings)

    def test_dropping_a_pain_reduction_keeps_it_and_warns(self) -> None:
        payload = example_payload()
        entry_for(payload, "V-253260")["painReductionEvents"] = []

        warnings = self.warnings_for(payload)
        case = fold_case(self.repository, WINDOWS_CASE)

        self.assertEqual(len(warnings), 1)
        self.assertTrue(warnings[0].startswith("warning: reduction_retained: "))
        self.assertIn(WINDOWS_CASE, warnings[0])
        self.assertIn("PAIN 4 at 2026-08-12T16:00:00Z", warnings[0])
        # A dropped reduction is fixed by a new evaluations entry, not by a disposition.
        # The warning said "a new disposition" here for a while, which sent the operator
        # to the wrong field of the file.
        self.assertIn("new evaluation entry with a rationale", warnings[0])
        self.assertNotIn("new disposition", warnings[0])
        self.assertEqual(len(case.pain_reductions), 1)

    def test_omitting_the_reduction_key_entirely_warns_the_same_way(self) -> None:
        payload = example_payload()
        del entry_for(payload, "V-253260")["painReductionEvents"]

        warnings = self.warnings_for(payload)

        self.assertEqual(len(warnings), 1)
        self.assertTrue(warnings[0].startswith("warning: reduction_retained: "))

    def test_dropping_a_disposition_keeps_it_and_warns(self) -> None:
        payload = example_payload()
        del entry_for(payload, "V-260470")["disposition"]

        warnings = self.warnings_for(payload)
        case = fold_case(self.repository, UBUNTU_CASE)
        disposition = case.disposition
        assert disposition is not None

        self.assertEqual(len(warnings), 1)
        self.assertTrue(warnings[0].startswith("warning: disposition_retained: "))
        self.assertIn(UBUNTU_CASE, warnings[0])
        self.assertIn("partially_mitigated", warnings[0])
        # This one really is fixed by a new disposition, so the wording differs from the
        # reduction warning on purpose.
        self.assertIn("new disposition with a rationale", warnings[0])
        self.assertEqual(disposition.status.value, "partially_mitigated")

    def test_dropping_a_tracking_id_override_keeps_it_and_warns(self) -> None:
        payload = example_payload()
        entry_for(payload, "V-260470")["trackingId"] = "PROV-7"
        self.evaluate(evaluations_of(payload))

        warnings = self.warnings_for(example_payload())
        case = fold_case(self.repository, UBUNTU_CASE)

        self.assertEqual(len(warnings), 1)
        self.assertTrue(warnings[0].startswith("warning: identification_retained: "))
        self.assertIn(UBUNTU_CASE, warnings[0])
        self.assertIn("PROV-7", warnings[0])
        self.assertEqual(case.provider_tracking_id, "PROV-7")
        self.assertEqual(case.effective_tracking_id, "PROV-7")

    def test_a_long_retained_override_is_quoted_within_the_bound(self) -> None:
        # CL4B-05: providerTrackingId has no length cap, and the warning quoted it whole.
        long = "PROV-" + "X" * 5000
        payload = example_payload()
        entry_for(payload, "V-260470")["trackingId"] = long
        self.evaluate(evaluations_of(payload))

        (warning,) = self.warnings_for(example_payload())

        self.assertIn(f"override '{long[:199]}... ({len(long) + 2} characters) stands", warning)
        self.assertNotIn(long, warning)

    def test_a_retained_fact_appends_nothing(self) -> None:
        payload = example_payload()
        entry_for(payload, "V-253260")["painReductionEvents"] = []
        del entry_for(payload, "V-260470")["disposition"]

        outcome = self.assertAppendsNothing(lambda: self.evaluate(evaluations_of(payload)))

        self.assertEqual(outcome.appended, 0)
        self.assertEqual(len(outcome.warnings), 2)

    def test_an_entry_a_file_drops_entirely_warns_about_nothing(self) -> None:
        payload = example_payload()
        drop_entry(payload, "V-260470")

        warnings = self.warnings_for(payload)

        self.assertEqual(warnings, ())

    def test_a_file_that_states_everything_it_recorded_warns_about_nothing(self) -> None:
        self.assertEqual(self.evaluate().warnings, ())


class FoldRefusalTests(WriterFixture):
    """Stored payloads are untrusted bytes: a shape that does not fit raises."""

    def setUp(self) -> None:
        super().setUp()
        self.ingest()
        self.correlate()

    def test_a_case_stream_that_does_not_begin_with_creation_is_refused(self) -> None:
        stream_id = case_stream_id(SPARE_CASE)
        self.append_raw(
            stream_id,
            DETECTION_ATTESTED,
            {
                "detectedAt": iso_utc(ATTESTED_AT),
                "rationale": RATIONALE,
                "attestedAt": iso_utc(INGESTED_AT),
            },
            expected_version=0,
        )

        with self.assertRaises(HistoryError) as caught:
            fold_case(self.repository, SPARE_CASE)

        self.assertIn("begins with 'detection.attested'", str(caught.exception))

    def test_the_audit_names_a_case_stream_that_does_not_begin_with_creation(self) -> None:
        # The fold refuses it, so the audit names it in the fold's words (CL-81).
        stream_id = case_stream_id(SPARE_CASE)
        self.append_raw(
            stream_id,
            DETECTION_ATTESTED,
            {
                "detectedAt": iso_utc(ATTESTED_AT),
                "rationale": RATIONALE,
                "attestedAt": iso_utc(INGESTED_AT),
            },
            expected_version=0,
        )
        (record,) = self.repository.read_stream(stream_id)
        with self.assertRaises(HistoryError) as caught:
            fold_case(self.repository, SPARE_CASE)

        self.assertEqual(
            audit_history(self.repository),
            (HistoryFault(record.sequence, "case_stream_mismatch", str(caught.exception)),),
        )
        self.assertEqual(
            str(caught.exception),
            f"case {SPARE_CASE!r} begins with 'detection.attested', not 'case.created'",
        )

    def test_the_audit_names_a_second_creation_the_repository_accepts(self) -> None:
        # The writer appends it and the fold refuses it, so the audit names it (CL-81).
        created = next(
            record for record in self.repository.read_all() if record.event_type == "case.created"
        )
        version = len(self.repository.read_stream(created.stream_id))
        self.append_raw(
            created.stream_id, "case.created", created.payload, expected_version=version
        )
        recreated = self.repository.read_stream(created.stream_id)[-1]
        tracking_id = created.stream_id.removeprefix("case/")
        with self.assertRaises(HistoryError) as caught:
            fold_case(self.repository, tracking_id)

        self.assertEqual(
            audit_history(self.repository),
            (HistoryFault(recreated.sequence, "case_stream_mismatch", str(caught.exception)),),
        )
        self.assertEqual(
            str(caught.exception),
            f"case {tracking_id!r} carries unexpected event 'case.created' at sequence "
            f"{recreated.sequence}",
        )

    def test_an_integral_float_is_named_on_each_event_type_that_holds_a_number(self) -> None:
        # Each passed the contract as `integer` and stopped a reader's `_count`, and beside
        # `event_metadata_invalid` verify passed over it (CL6A-D-02).
        artifact = artifact_stream_id(DIGEST, "complyroll.cklb", "1")
        failure = failure_stream_id(DIGEST, "complyroll.sarif", "1")
        healthy = EventMetadata(actor="tester").to_dict()
        for event_type, stream_id, schema, change in (
            ("artifact.ingested", artifact, 1, {"sizeBytes": 4096.0}),
            ("artifact.ingested", artifact, 1, {"observationCount": 0.0}),
            ("case.evaluated", case_stream_id(SPARE_CASE), 1, {"pain": 3.0}),
            ("case.pain_reduced", case_stream_id(SPARE_CASE), 1, {"rating": 1.0}),
            ("failure.recorded", failure, FAILURE_STREAM_SCHEMA_VERSION, {"sizeBytes": 1.0}),
            ("failure.held", failure, HELD_FAILURE_SCHEMA_VERSION, {"sizeBytes": 1.0}),
        ):
            for metadata in (healthy, {**healthy, "runId": "run-not-a-uuid"}):
                with self.subTest(event_type=event_type, change=change, metadata=metadata):
                    store = SQLiteEventStore(":memory:")
                    self.addCleanup(store.close)
                    (record,) = store.append(
                        stream_id,
                        [
                            NewEvent(
                                event_type=event_type,
                                occurred_at=INGESTED_AT,
                                payload={**GOOD_PAYLOADS[event_type], **change},
                                metadata=metadata,
                            )
                        ],
                        expected_version=0,
                        requires_schema=schema,
                    )

                    faults = audit_history(EventRepository(store))

                    ((name, value),) = change.items()
                    self.assertIn(
                        HistoryFault(
                            record.sequence,
                            "payload_contract_invalid",
                            f"{event_type} version 1 payload is invalid: /{name}: type: {value} is "
                            "not of type 'integer'",
                        ),
                        faults,
                    )
                    self.assertEqual(
                        any(fault.code == "event_metadata_invalid" for fault in faults),
                        metadata is not healthy,
                    )

    def mismatched_creation(self) -> None:
        """Stage a case stream whose creation event names a different case.

        The repository refuses this at append now, so it is staged underneath it. The
        fold still has to refuse it: the check that stops it being written protects new
        history, not the history already on disk.
        """

        payload = self.case_created_payload(SPARE_CASE)
        payload["trackingId"] = "case-ffffffffffffffff"
        self.append_unchecked(case_stream_id(SPARE_CASE), CASE_CREATED, payload, expected_version=0)

    def test_a_case_stream_whose_creation_names_another_tracking_id_is_refused(self) -> None:
        self.mismatched_creation()

        with self.assertRaises(HistoryError) as caught:
            fold_case(self.repository, SPARE_CASE)

        self.assertIn("records tracking id 'case-ffffffffffffffff'", str(caught.exception))

    def test_a_mismatched_creation_is_refused_at_append_as_well(self) -> None:
        payload = self.case_created_payload(SPARE_CASE)
        payload["trackingId"] = "case-ffffffffffffffff"

        error = self.assertRefused(
            EventContractError,
            lambda: self.append_raw(
                case_stream_id(SPARE_CASE), CASE_CREATED, payload, expected_version=0
            ),
        )

        self.assertIn("records tracking id 'case-ffffffffffffffff'", str(error))

    def test_a_mismatched_creation_stops_every_reader_of_the_log(self) -> None:
        self.mismatched_creation()

        with self.assertRaises(HistoryError):
            fold_all_cases(self.repository)
        with self.assertRaises(HistoryError):
            self.evaluate()

    def artifact_payload(self) -> dict[str, Any]:
        """Return one contract-valid `artifact.ingested` payload."""

        return {
            "name": "ubuntu-host.cklb",
            "sha256": "a" * 64,
            "sizeBytes": 1,
            "mediaType": "application/json",
            "parserName": "complyroll.cklb",
            "parserVersion": "1",
            "ingestedAt": iso_utc(INGESTED_AT),
            "observationCount": 0,
            "diagnostics": [],
        }

    def test_a_case_stream_carrying_an_artifact_event_is_refused(self) -> None:
        # Staged underneath the repository, which now turns this away at append. The
        # fold reads history other tools and older versions wrote, so it refuses too.
        stream_id = case_stream_id(SPARE_CASE)
        self.append_raw(
            stream_id, CASE_CREATED, self.case_created_payload(SPARE_CASE), expected_version=0
        )
        self.append_unchecked(
            stream_id, ARTIFACT_INGESTED, self.artifact_payload(), expected_version=1
        )

        with self.assertRaises(HistoryError) as caught:
            fold_case(self.repository, SPARE_CASE)

        self.assertIn("unexpected event 'artifact.ingested'", str(caught.exception))

    def test_an_artifact_event_on_a_case_stream_is_refused_at_append_as_well(self) -> None:
        stream_id = case_stream_id(SPARE_CASE)
        self.append_raw(
            stream_id, CASE_CREATED, self.case_created_payload(SPARE_CASE), expected_version=0
        )

        error = self.assertRefused(
            EventContractError,
            lambda: self.append_raw(
                stream_id, ARTIFACT_INGESTED, self.artifact_payload(), expected_version=1
            ),
        )

        self.assertIn("does not belong on stream", str(error))

    def test_folding_a_case_no_stream_carries_is_refused(self) -> None:
        with self.assertRaises(CaseNotFoundError) as caught:
            fold_case(self.repository, SPARE_CASE)

        self.assertIn(SPARE_CASE, str(caught.exception))

    def test_a_history_listing_for_an_unknown_case_is_refused(self) -> None:
        with self.assertRaises(CaseNotFoundError):
            case_history(self.repository, SPARE_CASE)

    def test_a_stored_payload_that_broke_its_contract_is_refused(self) -> None:
        stream_id = case_stream_id(SPARE_CASE)
        self.append_raw(
            stream_id, CASE_CREATED, self.case_created_payload(SPARE_CASE), expected_version=0
        )
        self.repository.store.append(
            stream_id,
            [
                NewEvent(
                    event_type=CASE_PAIN_REDUCED,
                    occurred_at=INGESTED_AT,
                    payload={"reducedAt": iso_utc(ATTESTED_AT), "rating": 9},
                    metadata=self.metadata.to_dict(),
                )
            ],
            expected_version=1,
        )

        with self.assertRaises(EventContractError) as caught:
            fold_case(self.repository, SPARE_CASE)

        self.assertIn("case.pain_reduced version 1 payload is invalid", str(caught.exception))


#: Every `case.disposition_recorded` shape `reports.evaluations` refuses, paired with the
#: field a contract issue must point at. The fold used to re-raise three of these itself,
#: in branches no stored payload could reach because every reader validates first.
INCOHERENT_DISPOSITIONS: tuple[tuple[str, str, dict[str, Any]], ...] = (
    ("closed names no closing disposition", "closedDisposition", {"closedDisposition": None}),
    (
        "a closing disposition without a closed status",
        "closedDisposition",
        {"status": "remediated"},
    ),
    (
        "a rationale on a status that accepts no risk",
        "acceptanceRationale",
        {
            "status": "remediated",
            "closedDisposition": None,
            "acceptanceRationale": "Nobody accepted anything.",
        },
    ),
    (
        "accepted with no rationale",
        "acceptanceRationale",
        {"status": "accepted", "closedDisposition": None},
    ),
    (
        "closed as accepted with no rationale",
        "acceptanceRationale",
        {"closedDisposition": "accepted"},
    ),
    (
        "accepted with an empty rationale",
        "acceptanceRationale",
        {"status": "accepted", "closedDisposition": None, "acceptanceRationale": ""},
    ),
    (
        "accepted with a whitespace rationale",
        "acceptanceRationale",
        {"status": "accepted", "closedDisposition": None, "acceptanceRationale": "   "},
    ),
)


class DispositionConsistencyTests(WriterFixture):
    """A stored disposition is untrusted bytes, so every reader validates before it reads.

    `reports.evaluations` refuses a closed case that names no closing disposition, an
    acceptance rationale on a status that accepts no risk, and an accepted risk with no
    rationale, whitespace included. The contract refuses all four at append and every
    reader re-validates against the same contract on the way back out, so `DispositionRecord`
    carries no cross-field rule of its own: one rule set, checked in one place, and no
    shape `store verify` can certify that `report vdt --db` then refuses.
    """

    def setUp(self) -> None:
        super().setUp()
        self.ingest([ARTIFACTS[0]])
        self.correlate()

    def record(self, **overrides: Any) -> DispositionRecord:
        """Build one folded disposition, coherent unless an override breaks it."""

        values: dict[str, Any] = {
            "sequence": 1,
            "status": CaseStatus.CLOSED,
            "closed_disposition": CaseStatus.REMEDIATED,
            "acceptance_rationale": None,
            "recorded_at": INGESTED_AT,
        }
        values.update(overrides)
        return DispositionRecord(**values)

    def payload(self, **overrides: Any) -> dict[str, Any]:
        """Return one `case.disposition_recorded` payload, coherent by default."""

        body: dict[str, Any] = {
            "status": "closed",
            "closedDisposition": "remediated",
            "acceptanceRationale": None,
            "recordedAt": iso_utc(INGESTED_AT),
        }
        body.update(overrides)
        return body

    def open_case(self) -> str:
        """Create one spare case stream and return its stream id."""

        stream_id = case_stream_id(SPARE_CASE)
        self.append_raw(
            stream_id, CASE_CREATED, self.case_created_payload(SPARE_CASE), expected_version=0
        )
        return stream_id

    def test_a_coherent_disposition_is_built(self) -> None:
        for label, values in (
            ("closed as remediated", {}),
            (
                "accepted with a rationale",
                {
                    "status": CaseStatus.ACCEPTED,
                    "closed_disposition": None,
                    "acceptance_rationale": "The agency accepts the residual risk.",
                },
            ),
            (
                "closed as accepted with a rationale",
                {
                    "closed_disposition": CaseStatus.ACCEPTED,
                    "acceptance_rationale": "The agency accepts the residual risk.",
                },
            ),
            (
                "false positive",
                {"status": CaseStatus.FALSE_POSITIVE, "closed_disposition": None},
            ),
        ):
            with self.subTest(shape=label):
                self.assertIsInstance(self.record(**values), DispositionRecord)

    def test_every_shape_rule_belongs_to_the_contract(self) -> None:
        # The record used to re-raise cross-field rules the contract's `allOf` already
        # decides, and no stored payload could ever reach them: every reader validates
        # against the contract before it builds a record. The refusal is asserted where
        # it happens, and building a record from values no payload can carry is the
        # caller's business rather than a second copy of the rule.
        for label, field_name, payload_values in INCOHERENT_DISPOSITIONS:
            with self.subTest(shape=label):
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload(
                        CASE_DISPOSITION_RECORDED, self.payload(**payload_values)
                    )

                self.assertIn(f"/{field_name}", str(caught.exception))

    def test_accepting_risk_needs_a_rationale(self) -> None:
        # `_DISPOSITION_CONSISTENCY` in `complyroll.events.contracts` decides this, so the
        # refusal is asserted against the contract rather than against a second copy of
        # the rule inside `DispositionRecord`, which no longer carries one.
        for status, closed in (("accepted", None), ("closed", "accepted")):
            with self.subTest(status=status):
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload(
                        CASE_DISPOSITION_RECORDED,
                        self.payload(
                            status=status,
                            closedDisposition=closed,
                            acceptanceRationale=None,
                        ),
                    )

                self.assertIn("/acceptanceRationale", str(caught.exception))

    def test_a_blank_rationale_is_no_rationale(self) -> None:
        # `minLength: 1` counts three spaces as a rationale, so `acceptanceRationale`
        # carries `_NON_BLANK_PATTERN` as well. This was the one rule the fold still kept
        # to itself, which is why a store `store verify` called clean was refused by
        # `report vdt --db` as invalid history.
        for blank in ("", " ", "   ", "\t", "\n", "\u00a0"):
            with self.subTest(rationale=repr(blank)):
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload(
                        CASE_DISPOSITION_RECORDED,
                        self.payload(
                            status="accepted",
                            closedDisposition=None,
                            acceptanceRationale=blank,
                        ),
                    )

                self.assertIn("/acceptanceRationale", str(caught.exception))

    def test_a_real_rationale_is_accepted(self) -> None:
        # The other half of the rule: text with something in it still stores, and the
        # record built from it reads that text back unchanged.
        payload = self.payload(
            status="accepted",
            closedDisposition=None,
            acceptanceRationale=" The agency accepts the residual risk until the rebuild. ",
        )
        self.repository.validate_payload(CASE_DISPOSITION_RECORDED, payload)
        stream_id = self.open_case()
        self.append_raw(stream_id, CASE_DISPOSITION_RECORDED, payload, expected_version=1)

        disposition = fold_case(self.repository, SPARE_CASE).disposition

        self.assertIsNotNone(disposition)
        assert disposition is not None
        self.assertTrue(disposition.accepts_risk)
        self.assertEqual(
            disposition.acceptance_rationale,
            " The agency accepts the residual risk until the rebuild. ",
        )

    def test_the_repository_refuses_each_shape_the_parser_refuses(self) -> None:
        stream_id = self.open_case()
        for label, field_name, values in INCOHERENT_DISPOSITIONS:
            with self.subTest(shape=label):
                error = self.assertRefused(
                    EventContractError,
                    lambda values=values: self.append_raw(  # type: ignore[misc]
                        stream_id,
                        CASE_DISPOSITION_RECORDED,
                        self.payload(**values),
                        expected_version=1,
                    ),
                )
                self.assertIn(f"/{field_name}", str(error))

    def test_a_smuggled_whitespace_rationale_is_refused_and_reported(self) -> None:
        # The repository refuses this payload now, so reaching the fold with it means
        # going around the repository. Written straight into the store, it is refused by
        # `fold_case` as a contract failure and reported by `audit_history` as one, which
        # is the pairing that was missing: the fold refused it and the audit did not.
        stream_id = self.open_case()
        self.append_unchecked(
            stream_id,
            CASE_DISPOSITION_RECORDED,
            self.payload(status="accepted", closedDisposition=None, acceptanceRationale="   "),
            expected_version=1,
        )

        with self.assertRaises(EventContractError) as caught:
            fold_case(self.repository, SPARE_CASE)

        self.assertIn("/acceptanceRationale", str(caught.exception))
        faults = audit_history(self.repository)
        self.assertEqual([fault.code for fault in faults], ["payload_contract_invalid"])
        self.assertIn("/acceptanceRationale", faults[0].message)

    def test_a_stream_carrying_an_incoherent_disposition_is_refused(self) -> None:
        # Written straight into the store, around the repository that would have refused
        # it. The fold validates every payload against its contract before it parses one,
        # so the refusal is an `EventContractError` and not a `HistoryError`: the two are
        # siblings under `ValueError` and neither is the other. The class decides what an
        # operator reads, because `complyroll.cli` maps `EventContractError` to
        # `event_contract_invalid` and `HistoryError` to `history_invalid`. This is where
        # the branches the record used to carry are covered now that they are gone: each
        # shape gets its own case stream, so each refusal is attributed to its own shape.
        for index, (label, field_name, values) in enumerate(INCOHERENT_DISPOSITIONS):
            with self.subTest(shape=label):
                tracking_id = f"case-{index:016x}"
                stream_id = case_stream_id(tracking_id)
                self.append_raw(
                    stream_id,
                    CASE_CREATED,
                    self.case_created_payload(tracking_id),
                    expected_version=0,
                )
                self.repository.store.append(
                    stream_id,
                    [
                        NewEvent(
                            event_type=CASE_DISPOSITION_RECORDED,
                            occurred_at=INGESTED_AT,
                            payload=self.payload(**values),
                            metadata=self.metadata.to_dict(),
                        )
                    ],
                    expected_version=1,
                )

                with self.assertRaises(EventContractError) as caught:
                    fold_case(self.repository, tracking_id)

                self.assertIn(f"/{field_name}", str(caught.exception))
                self.assertIsInstance(caught.exception, ValueError)
                self.assertNotIsInstance(caught.exception, HistoryError)

    def test_every_reader_of_the_log_refuses_a_smuggled_incoherent_disposition(self) -> None:
        # `fold_all_cases` walks the whole log rather than one stream, so a single
        # incoherent disposition anywhere stops it too rather than folding into a
        # plausible-looking case beside the healthy ones. The class is `EventContractError`
        # here too, which is why `report vdt --db` reports `event_contract_invalid` for
        # this store rather than `history_invalid`.
        stream_id = self.open_case()
        self.repository.store.append(
            stream_id,
            [
                NewEvent(
                    event_type=CASE_DISPOSITION_RECORDED,
                    occurred_at=INGESTED_AT,
                    payload=self.payload(closedDisposition=None),
                    metadata=self.metadata.to_dict(),
                )
            ],
            expected_version=1,
        )

        with self.assertRaises(EventContractError) as caught:
            fold_all_cases(self.repository)

        self.assertIn("/closedDisposition", str(caught.exception))
        self.assertNotIsInstance(caught.exception, HistoryError)
        self.assertIn(
            "payload_contract_invalid",
            [fault.code for fault in audit_history(self.repository)],
        )


class StoredObservationTests(WriterFixture):
    """`observation.recorded` is a frozen contract, and the fold reads it strictly."""

    def stored_observation(self, **overrides: Any) -> dict[str, Any]:
        """Return one fixture observation's canonical dictionary, mutated in place."""

        result = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
        payload = result.observations[0].to_canonical_dict()
        payload.update(overrides)
        return payload

    def own_stream(self, payload: Mapping[str, Any]) -> str:
        """Return the artifact stream one observation payload's own identity names.

        Every check below is about the payload rather than about where it sits, so it is
        stored on the stream it belongs on; an observation on somebody else's stream is a
        different fault with its own test.
        """

        return artifact_stream_id(
            str(payload["source_artifact_digest"]),
            str(payload["parser_name"]),
            str(payload["parser_version"]),
        )

    def record(self, payload: Mapping[str, Any]) -> None:
        self.append_raw(
            self.own_stream(payload),
            OBSERVATION_RECORDED,
            payload,
            expected_version=0,
        )

    def smuggle(self, payload: Mapping[str, Any], *, stream_id: str | None = None) -> None:
        """Store one observation payload around the repository, past its checks.

        The repository reads every observation payload back through the reader before
        storing it, so a payload the reader refuses can only reach the log through
        another writer, an older version, or hand editing. This is how such history
        comes to exist inside one test.
        """

        self.repository.store.append(
            self.own_stream(payload) if stream_id is None else stream_id,
            [
                NewEvent(
                    event_type=OBSERVATION_RECORDED,
                    occurred_at=INGESTED_AT,
                    payload=payload,
                    metadata=self.metadata.to_dict(),
                )
            ],
            expected_version=0,
        )

    def test_a_recorded_observation_rehydrates_to_an_equal_observation(self) -> None:
        self.ingest([ARTIFACTS[0]])
        expected = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT).observations

        self.assertEqual(rehydrate_observations(self.repository), expected)

    def test_a_tampered_fingerprint_is_refused(self) -> None:
        self.smuggle(self.stored_observation(fingerprint="c" * 64))

        with self.assertRaises(HistoryError) as caught:
            rehydrate_observations(self.repository)

        self.assertIn("fingerprint does not match", str(caught.exception))

    def test_a_tampered_field_that_moves_the_fingerprint_is_refused(self) -> None:
        self.smuggle(self.stored_observation(source_record_id="V-000000"))

        with self.assertRaises(HistoryError) as caught:
            rehydrate_observations(self.repository)

        self.assertIn("fingerprint does not match", str(caught.exception))

    def test_a_non_canonical_timestamp_is_refused_before_it_is_stored(self) -> None:
        # Six digits of fraction is what `isoformat` emits when there are any, so the
        # contract's pattern admits this text; the writer would never produce it for a
        # whole second. The repository therefore reads every observation payload back
        # through the reader before storing it, so the spelling never reaches the log.
        for text in (
            "2026-08-21T12:00:00.000000+00:00",
            "2026-08-21T12:00:00-00:00",
            "2026-08-21T12:00:00+24:00",
            "2026-02-30T12:00:00+00:00",
        ):
            with self.subTest(timestamp=text):
                error = self.assertRefused(
                    EventContractError,
                    lambda text=text: self.record(  # type: ignore[misc]
                        self.stored_observation(ingested_at=text)
                    ),
                )
                self.assertIn("is not readable", str(error))
        self.assertEqual(self.repository.store.latest_sequence, 0)

    def test_a_non_canonical_timestamp_stored_around_the_repository_is_refused(self) -> None:
        # History that reached the log without passing through the repository is still
        # read through the same reader, which refuses what the writer could not have
        # written.
        self.smuggle(self.stored_observation(ingested_at="2026-08-21T12:00:00.000000+00:00"))

        with self.assertRaises(HistoryError) as caught:
            rehydrate_observations(self.repository)

        self.assertIn("canonical timestamp text", str(caught.exception))
        self.assertIn("is not a readable observation", str(caught.exception))

    def test_the_contract_refuses_a_spelling_before_it_can_be_stored(self) -> None:
        # The other spellings never reach the reader at all: the repository refuses
        # them at append, so the log cannot hold history the replay path would choke
        # on (ADR 0008 Decision 1).
        for text in (
            "2026-08-21T12:00:00Z",
            "2026-08-21T12:00:00.000+00:00",
            "2026-08-21T12:00:00+01:02:03",
        ):
            with self.subTest(timestamp=text):
                error = self.assertRefused(
                    EventContractError,
                    lambda text=text: self.record(  # type: ignore[misc]
                        self.stored_observation(ingested_at=text)
                    ),
                )
                self.assertIn("/ingested_at", str(error))

    def test_a_tampered_payload_is_refused_before_it_is_stored(self) -> None:
        for overrides in (
            {"fingerprint": "c" * 64},
            {"source_record_id": "V-000000"},
            {"observation_id": "obs-someone-elses-name"},
        ):
            with self.subTest(overrides=overrides):
                error = self.assertRefused(
                    EventContractError,
                    lambda overrides=overrides: self.record(  # type: ignore[misc]
                        self.stored_observation(**overrides)
                    ),
                )
                self.assertIn("is not readable", str(error))
        self.assertEqual(self.repository.store.latest_sequence, 0)

    def test_an_artifact_observation_renamed_at_rest_is_refused(self) -> None:
        self.smuggle(self.stored_observation(observation_id="obs-someone-elses-name"))

        with self.assertRaises(HistoryError) as caught:
            rehydrate_observations(self.repository)

        self.assertIn("observation_id does not match", str(caught.exception))

    def test_a_contract_invalid_payload_is_described_as_contract_invalid(self) -> None:
        # The identity check reads the payload, so a payload missing one of the three
        # identity keys used to be described as an event "on the wrong stream ... version
        # None": the check reporting a field the payload simply does not have, and
        # pointing the operator at the stream when the payload is what is wrong. The
        # payload is validated first now, so the fold and the audit say the same thing.
        payload = self.stored_observation()
        del payload["parser_version"]
        self.smuggle(payload, stream_id=self.own_stream(self.stored_observation()))

        for reader in (rehydrate_observations, artifact_records, artifact_history):
            with self.subTest(reader=reader.__name__):
                with self.assertRaises(HistoryError) as caught:
                    reader(self.repository)

                message = str(caught.exception)
                self.assertIn("is not a readable observation", message)
                self.assertIn("'parser_version' is a required property", message)
                self.assertNotIn("on the wrong stream", message)
                self.assertNotIn("version None", message)

        self.assertEqual(
            [fault.code for fault in audit_history(self.repository)],
            ["payload_contract_invalid"],
        )

    def test_a_contract_invalid_artifact_head_is_described_the_same_way(self) -> None:
        stream_id = self.own_stream(self.stored_observation())
        self.append_unchecked(
            stream_id,
            ARTIFACT_INGESTED,
            {"name": "ubuntu-host.cklb", "sha256": "not a digest"},
            expected_version=0,
        )

        with self.assertRaises(HistoryError) as caught:
            artifact_records(self.repository)

        self.assertIn("is not a readable artifact record", str(caught.exception))

    def test_an_observation_on_another_artifacts_stream_is_refused(self) -> None:
        # A payload the reader is perfectly happy with, stored on a stream that names
        # different bytes. Nothing in the payload is wrong, so the refusal has to come
        # from the disagreement between the payload and the stream.
        foreign = artifact_stream_id("b" * 64, "complyroll.cklb", "1")
        payload = self.stored_observation()
        self.smuggle(payload, stream_id=foreign)

        for reader in (rehydrate_observations, artifact_records, artifact_history):
            with self.subTest(reader=reader.__name__):
                with self.assertRaises(HistoryError) as caught:
                    reader(self.repository)

                message = str(caught.exception)
                self.assertIn("is on the wrong stream", message)
                self.assertIn("records digest", message)
                self.assertIn(str(payload["source_artifact_digest"]), message)
                self.assertIn(foreign, message)

    def test_an_artifact_event_naming_another_artifact_is_refused_by_the_fold(self) -> None:
        # The head of a stream can lie about its own identity the same way an observation
        # can. A stream whose artifact event names other bytes would report those bytes.
        foreign = artifact_stream_id("b" * 64, "complyroll.cklb", "1")
        self.repository.store.append(
            foreign,
            [
                NewEvent(
                    event_type=ARTIFACT_INGESTED,
                    occurred_at=INGESTED_AT,
                    payload={
                        "name": "ubuntu-host.cklb",
                        "sha256": "c" * 64,
                        "sizeBytes": 4096,
                        "mediaType": "application/json",
                        "parserName": "complyroll.cklb",
                        "parserVersion": "1",
                        "ingestedAt": iso_utc(INGESTED_AT),
                        "observationCount": 0,
                        "diagnostics": [],
                    },
                    metadata=self.metadata.to_dict(),
                )
            ],
            expected_version=0,
        )

        for reader in (rehydrate_observations, artifact_records, artifact_history):
            with self.subTest(reader=reader.__name__):
                with self.assertRaises(HistoryError) as caught:
                    reader(self.repository)

                message = str(caught.exception)
                self.assertIn("is on the wrong stream", message)
                self.assertIn("c" * 64, message)
                self.assertIn(foreign, message)


class _FailingRepository(EventRepository):
    """A repository that dies part way through writing one artifact.

    A crash between batches is the failure `record_ingest` has to survive, and it cannot be
    staged from outside: the writer decides how many batches to use. This stands in for the
    process that stopped, so the test can ask what the store kept.
    """

    def __init__(self, store: SQLiteEventStore, *, fail_on_batch: int) -> None:
        super().__init__(store)
        self.fail_on_batch = fail_on_batch
        self.batches = 0

    def append_batch(
        self,
        stream_id: str,
        events: Sequence[PendingEvent],
        *,
        expected_version: int,
    ) -> tuple[Any, ...]:
        self.batches += 1
        if self.batches == self.fail_on_batch:
            raise RuntimeError("the ingest process stopped between batches")
        return super().append_batch(stream_id, events, expected_version=expected_version)


class ConcurrentWriterTests(WriterFixture):
    """Two runs of one command may not both fold a store neither of them has finished.

    The effective-tracking-id rule is a claim about every case in the log. Two runs that
    each folded the store without the other's writes could both pass it and both commit the
    same provider identifier, leaving history in a shape `report vdt` refuses to compile.
    The writers hold one `BEGIN IMMEDIATE` from the fold to the last append, so the second
    run waits, re-folds, and sees the first.
    """

    def setUp(self) -> None:
        super().setUp()
        self.populate()

    def other_repository(self, *, busy_timeout_ms: int = 100) -> EventRepository:
        """Open a second store on the same file, as a second run of a command would."""

        store = SQLiteEventStore(self.database, busy_timeout_ms=busy_timeout_ms)
        self.addCleanup(store.close)
        return EventRepository(store)

    def test_a_second_evaluate_is_busy_while_the_first_holds_the_write_lock(self) -> None:
        other = self.other_repository()
        payload = example_payload()
        entry_for(payload, "V-260470")["trackingId"] = "PROV-1"

        with self.repository.transaction():
            with self.assertRaises(EventStoreBusyError):
                apply_evaluations(
                    other, evaluations_of(payload), metadata=self.metadata, now=INGESTED_AT
                )

        self.assertEqual(self.latest_sequence, other.store.latest_sequence)
        self.assertEqual(
            [case.effective_tracking_id for case in fold_all_cases(other)],
            [case.tracking_id for case in fold_all_cases(other)],
        )

    def test_every_writing_command_takes_the_write_lock(self) -> None:
        other = self.other_repository()
        result = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)

        with self.repository.transaction():
            with self.assertRaises(EventStoreBusyError):
                correlate_cases(other, metadata=self.metadata, now=INGESTED_AT)
            with self.assertRaises(EventStoreBusyError):
                attest_detection(
                    other,
                    [UBUNTU_CASE],
                    detected_at=ATTESTED_AT,
                    rationale=RATIONALE,
                    metadata=self.metadata,
                    now=INGESTED_AT,
                )
            with self.assertRaises(EventStoreBusyError):
                record_ingest(other, result, metadata=self.metadata, ingested_at=INGESTED_AT)

    def test_the_second_run_re_folds_and_refuses_the_collision_the_first_committed(
        self,
    ) -> None:
        first = example_payload()
        entry_for(first, "V-260470")["trackingId"] = "PROV-7"
        second = example_payload()
        drop_entry(second, "V-260470")
        entry_for(second, "V-253260")["trackingId"] = "PROV-7"
        other = self.other_repository()

        apply_evaluations(
            self.repository, evaluations_of(first), metadata=self.metadata, now=INGESTED_AT
        )
        committed = self.latest_sequence
        with self.assertRaises(EvaluationMatchError) as caught:
            apply_evaluations(
                other, evaluations_of(second), metadata=self.metadata, now=INGESTED_AT
            )

        self.assertIn("PROV-7", str(caught.exception))
        self.assertIn("is claimed by", str(caught.exception))
        self.assertEqual(self.latest_sequence, committed)

    def test_the_folded_store_never_carries_two_identical_effective_ids(self) -> None:
        first = example_payload()
        entry_for(first, "V-260470")["trackingId"] = "PROV-7"
        second = example_payload()
        drop_entry(second, "V-260470")
        entry_for(second, "V-253260")["trackingId"] = "PROV-7"
        other = self.other_repository()

        apply_evaluations(
            self.repository, evaluations_of(first), metadata=self.metadata, now=INGESTED_AT
        )
        with self.assertRaises(EvaluationMatchError):
            apply_evaluations(
                other, evaluations_of(second), metadata=self.metadata, now=INGESTED_AT
            )

        identifiers = [case.effective_tracking_id for case in fold_all_cases(other)]
        self.assertIn("PROV-7", identifiers)
        self.assertEqual(len(identifiers), len(set(identifiers)))

    def test_the_store_still_refuses_a_nested_transaction(self) -> None:
        # The writers join an open transaction rather than opening one, but the store's
        # own guard is unchanged: a second `transaction()` is still refused rather than
        # opening an inner scope whose commit would not be one.
        with self.repository.transaction():
            with self.assertRaises(EventStoreError) as caught:
                with self.repository.transaction():
                    pass  # pragma: no cover - the guard raises on the way in

        self.assertIn("already inside a transaction", str(caught.exception))


class BatchedWriterTests(WriterFixture):
    """Several writer calls can be made one transaction, so a batch is all-or-nothing.

    Each writer is atomic on its own, which left `complyroll ingest` recording artifact
    one durably and then failing on artifact two while its buffered summary printed
    nothing. A writer now joins a transaction its caller already holds, so the caller
    decides where the boundary is (ADR 0008, second amendment).
    """

    def artifact_stream(self, path: Path) -> str:
        result = ingest_stig_artifact(path, ingested_at=INGESTED_AT)
        artifact = result.artifact
        assert artifact is not None
        return artifact_stream_id(
            artifact.digest_sha256, artifact.parser_name, artifact.parser_version
        )

    def record(self, path: Path) -> IngestOutcome:
        return record_ingest(
            self.repository,
            ingest_stig_artifact(path, ingested_at=INGESTED_AT),
            metadata=self.metadata,
            ingested_at=INGESTED_AT,
        )

    def test_a_writer_inside_an_open_transaction_commits_with_the_block(self) -> None:
        with self.repository.transaction():
            self.record(ARTIFACTS[0])
            self.record(ARTIFACTS[1])

        self.assertEqual(len(artifact_records(self.repository)), 2)
        self.assertEqual(audit_history(self.repository), ())

    def test_a_failure_after_the_first_writer_rolls_both_back(self) -> None:
        before = self.latest_sequence

        with self.assertRaisesRegex(RuntimeError, "the run stopped"):
            with self.repository.transaction():
                self.record(ARTIFACTS[0])
                raise RuntimeError("the run stopped on the second artifact")

        self.assertEqual(self.latest_sequence, before)
        self.assertEqual(self.repository.read_stream(self.artifact_stream(ARTIFACTS[0])), ())

    def test_a_refused_second_artifact_leaves_the_first_out_of_history(self) -> None:
        # What the command surface needs: a run that fails on artifact two is a run that
        # recorded nothing, so an empty summary and an empty store say the same thing.
        first = self.artifact_stream(ARTIFACTS[0])
        with self.assertRaises(EventContractError):
            with self.repository.transaction():
                self.record(ARTIFACTS[0])
                self.repository.append(
                    first,
                    CASE_CREATED,
                    self.case_created_payload(SPARE_CASE),
                    occurred_at=INGESTED_AT,
                    metadata=self.metadata,
                    expected_version=self.repository.current_version(first),
                )

        self.assertEqual(self.latest_sequence, 0)
        self.assertEqual(artifact_records(self.repository), ())

    def test_every_writer_joins_a_transaction_the_caller_holds(self) -> None:
        before = self.latest_sequence

        with self.assertRaisesRegex(RuntimeError, "the run stopped"):
            with self.repository.transaction():
                for path in ARTIFACTS:
                    self.record(path)
                correlate_cases(self.repository, metadata=self.metadata, now=INGESTED_AT)
                attest_detection(
                    self.repository,
                    self.tracking_ids(),
                    detected_at=ATTESTED_AT,
                    rationale=RATIONALE,
                    metadata=self.metadata,
                    now=INGESTED_AT,
                )
                apply_evaluations(
                    self.repository,
                    load_evaluations(EXAMPLES / "evaluations.json"),
                    metadata=self.metadata,
                    now=INGESTED_AT,
                )
                raise RuntimeError("the run stopped after every writer")

        self.assertEqual(self.latest_sequence, before)
        self.assertEqual(fold_all_cases(self.repository), ())

    def test_the_writers_own_scope_is_a_no_op_inside_an_open_transaction(self) -> None:
        # `SQLiteEventStore.transaction` refuses to nest, so a writer that opened its own
        # unconditionally could not be called inside a caller's block at all. Joining is
        # what makes the caller's boundary the only one.
        with self.repository.transaction():
            self.assertTrue(self.repository.store.in_transaction)
            self.record(ARTIFACTS[0])
            self.assertTrue(self.repository.store.in_transaction)

        self.assertFalse(self.repository.store.in_transaction)

    def test_the_batch_is_durable_for_another_connection_once_the_block_exits(self) -> None:
        # Reading back through the writer's own connection cannot tell a commit from an
        # open transaction. A second connection can.
        with self.repository.transaction():
            self.record(ARTIFACTS[0])
            self.record(ARTIFACTS[1])

        reader = SQLiteEventStore(self.database, busy_timeout_ms=100)
        self.addCleanup(reader.close)

        self.assertEqual(len(artifact_records(EventRepository(reader))), 2)

    def test_nothing_reaches_another_connection_when_the_block_fails(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "the run stopped"):
            with self.repository.transaction():
                self.record(ARTIFACTS[0])
                self.record(ARTIFACTS[1])
                raise RuntimeError("the run stopped after the second artifact")

        reader = SQLiteEventStore(self.database, busy_timeout_ms=100)
        self.addCleanup(reader.close)

        self.assertEqual(artifact_records(EventRepository(reader)), ())
        self.assertEqual(EventRepository(reader).store.latest_sequence, 0)

    def test_a_writer_on_its_own_still_commits_on_its_own(self) -> None:
        self.record(ARTIFACTS[0])

        self.assertFalse(self.repository.store.in_transaction)
        self.assertEqual(len(artifact_records(self.repository)), 1)

    def test_a_lone_writer_is_durable_for_another_connection(self) -> None:
        self.record(ARTIFACTS[0])

        reader = SQLiteEventStore(self.database, busy_timeout_ms=100)
        self.addCleanup(reader.close)

        self.assertEqual(len(artifact_records(EventRepository(reader))), 1)


class AtomicIngestTests(WriterFixture):
    """One artifact is one transaction: every observation, or none of them.

    An artifact event declares its observation count. A run that died between batches used
    to leave that claim standing over a prefix, and both `store verify` and the replay
    accepted it, so a report could quietly cover fewer findings than the artifact held.
    """

    def artifact_stream(self, path: Path) -> str:
        result = ingest_stig_artifact(path, ingested_at=INGESTED_AT)
        artifact = result.artifact
        assert artifact is not None
        return artifact_stream_id(
            artifact.digest_sha256, artifact.parser_name, artifact.parser_version
        )

    def test_a_failure_between_batches_records_nothing(self) -> None:
        stream_id = self.artifact_stream(ARTIFACTS[0])
        result = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
        failing = _FailingRepository(self.repository.store, fail_on_batch=2)

        with mock.patch.object(history_writers, "MAX_BATCH_EVENTS", 2):
            with self.assertRaisesRegex(RuntimeError, "stopped between batches"):
                record_ingest(failing, result, metadata=self.metadata, ingested_at=INGESTED_AT)

        self.assertGreater(failing.batches, 1)
        self.assertEqual(self.latest_sequence, 0)
        self.assertEqual(self.repository.read_stream(stream_id), ())

    def test_the_artifact_can_be_recorded_again_after_a_failed_run(self) -> None:
        stream_id = self.artifact_stream(ARTIFACTS[0])
        result = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
        failing = _FailingRepository(self.repository.store, fail_on_batch=2)
        with mock.patch.object(history_writers, "MAX_BATCH_EVENTS", 2):
            with self.assertRaises(RuntimeError):
                record_ingest(failing, result, metadata=self.metadata, ingested_at=INGESTED_AT)

        outcome = self.ingest([ARTIFACTS[0]])[0]

        self.assertTrue(outcome.appended)
        self.assertEqual(len(self.repository.read_stream(stream_id)), len(result.observations) + 1)
        self.assertEqual(rehydrate_observations(self.repository), result.observations)

    def test_a_recorded_artifact_is_committed_for_another_connection(self) -> None:
        self.ingest([ARTIFACTS[0]])
        reader = SQLiteEventStore(self.database, busy_timeout_ms=100)
        self.addCleanup(reader.close)

        observations = rehydrate_observations(EventRepository(reader))

        self.assertEqual(
            observations, ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT).observations
        )

    def test_many_batches_still_commit_as_one_artifact(self) -> None:
        stream_id = self.artifact_stream(ARTIFACTS[0])
        result = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)

        with mock.patch.object(history_writers, "MAX_BATCH_EVENTS", 2):
            outcome = record_ingest(
                self.repository, result, metadata=self.metadata, ingested_at=INGESTED_AT
            )

        self.assertTrue(outcome.appended)
        self.assertEqual(len(self.repository.read_stream(stream_id)), len(result.observations) + 1)


class IncompleteArtifactTests(WriterFixture):
    """A stream holding fewer observations than it declared is refused, not reported from."""

    def setUp(self) -> None:
        super().setUp()
        self.stream_id, self.total = self.interrupt_ingest(ARTIFACTS[0], keep=2)

    def test_the_fold_refuses_an_incomplete_artifact_stream(self) -> None:
        for reader in (artifact_records, rehydrate_observations, artifact_history):
            with self.subTest(reader=reader.__name__):
                with self.assertRaises(HistoryError) as caught:
                    reader(self.repository)

                self.assertEqual(
                    str(caught.exception),
                    f"artifact stream {self.stream_id!r} is incomplete: declared "
                    f"{self.total} observations, found 2",
                )

    def test_the_audit_reports_it_instead_of_raising(self) -> None:
        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["artifact_incomplete"])
        self.assertEqual(faults[0].sequence, 1)
        self.assertIn(f"declared {self.total} observations, found 2", faults[0].message)

    def test_resuming_the_stream_makes_it_readable_again(self) -> None:
        self.ingest([ARTIFACTS[0]])

        self.assertEqual(audit_history(self.repository), ())
        self.assertEqual(len(artifact_records(self.repository)), 1)
        self.assertEqual(
            rehydrate_observations(self.repository),
            ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT).observations,
        )


class OverfullArtifactTests(WriterFixture):
    """A stream holding more observations than it declared is refused, not reported from.

    The mirror image of an incomplete stream. An incomplete one understates its artifact;
    an overfull one puts a finding in the report the artifact never carried, because the
    extra observation was copied in from somewhere else and counted twice (ADR 0008,
    second amendment).
    """

    def setUp(self) -> None:
        super().setUp()
        self.parsed = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
        artifact = self.parsed.artifact
        assert artifact is not None
        self.stream_id = artifact_stream_id(
            artifact.digest_sha256, artifact.parser_name, artifact.parser_version
        )
        self.total = len(self.parsed.observations)
        self.ingest([ARTIFACTS[0]])
        # One more finding on the stream's own artifact: it names exactly the artifact the
        # stream names and is not a repeat of anything already there, so nothing but the
        # count is out of place. A repeat is a duplicate, which is its own fault code.
        self.extra = relabelled(self.parsed.observations[0], "V-999999")
        self.append_unchecked(
            self.stream_id,
            OBSERVATION_RECORDED,
            self.extra.to_canonical_dict(),
            expected_version=self.total + 1,
        )

    def test_the_fold_refuses_an_overfull_artifact_stream(self) -> None:
        for reader in (artifact_records, rehydrate_observations, artifact_history):
            with self.subTest(reader=reader.__name__):
                with self.assertRaises(HistoryError) as caught:
                    reader(self.repository)

                self.assertEqual(
                    str(caught.exception),
                    f"artifact stream {self.stream_id!r} is overfull: declared "
                    f"{self.total} observations, found {self.total + 1}",
                )

    def test_the_audit_reports_it_instead_of_raising(self) -> None:
        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["artifact_overfull"])
        self.assertEqual(faults[0].sequence, 1)
        self.assertIn(
            f"declared {self.total} observations, found {self.total + 1}",
            faults[0].message,
        )

    def test_a_later_head_cannot_revise_the_count_the_first_one_declared(self) -> None:
        # The first `artifact.ingested` on a stream is the head of record, so appending a
        # second one that declares the larger count does not talk the fault away.
        self.append_unchecked(
            self.stream_id,
            ARTIFACT_INGESTED,
            {
                "name": "ubuntu-host.cklb",
                "sha256": self.parsed.artifact.digest_sha256 if self.parsed.artifact else "",
                "sizeBytes": 4096,
                "mediaType": "application/json",
                "parserName": "complyroll.cklb",
                "parserVersion": "1",
                "ingestedAt": iso_utc(INGESTED_AT),
                "observationCount": self.total + 1,
                "diagnostics": [],
            },
            expected_version=self.total + 2,
        )

        self.assertEqual(
            [fault.code for fault in audit_history(self.repository)], ["artifact_overfull"]
        )
        with self.assertRaises(HistoryError):
            rehydrate_observations(self.repository)

    def test_the_overfull_code_is_published(self) -> None:
        self.assertIn("artifact_overfull", AUDIT_FAULT_CODES)


class DuplicateObservationTests(WriterFixture):
    """A head that declares the larger count and carries copies is a forged stream.

    The count check adds up and the identity check is satisfied, because every event names
    exactly the artifact its stream names. What is wrong is that one observation identifier
    appears twice, so one finding rehydrates twice and the report carries it twice
    (ADR 0008, second amendment).
    """

    def setUp(self) -> None:
        super().setUp()
        self.parsed = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
        artifact = self.parsed.artifact
        assert artifact is not None
        self.stream_id = artifact_stream_id(
            artifact.digest_sha256, artifact.parser_name, artifact.parser_version
        )
        self.observation = self.parsed.observations[0]
        self.append_raw(
            self.stream_id,
            ARTIFACT_INGESTED,
            {
                "name": artifact.name,
                "sha256": artifact.digest_sha256,
                "sizeBytes": artifact.size_bytes,
                "mediaType": artifact.media_type,
                "parserName": artifact.parser_name,
                "parserVersion": artifact.parser_version,
                "ingestedAt": iso_utc(INGESTED_AT),
                "observationCount": 2,
                "diagnostics": [],
            },
            expected_version=0,
        )
        payload = self.observation.to_canonical_dict()
        self.append_unchecked(self.stream_id, OBSERVATION_RECORDED, payload, expected_version=1)
        self.append_unchecked(self.stream_id, OBSERVATION_RECORDED, payload, expected_version=2)
        self.duplicate_sequence = self.repository.store.latest_sequence

    def test_the_count_and_the_identity_checks_both_pass(self) -> None:
        # The point of the fixture: neither older check can see this, which is why the
        # stream needed a check of its own.
        records = self.repository.read_stream(self.stream_id)
        observations = [record for record in records if record.event_type == OBSERVATION_RECORDED]

        self.assertEqual(records[0].payload["observationCount"], len(observations))
        self.assertEqual(
            {record.payload["source_artifact_digest"] for record in observations},
            {self.parsed.artifact.digest_sha256 if self.parsed.artifact else ""},
        )

    def test_the_fold_refuses_a_repeated_observation(self) -> None:
        for reader in (artifact_records, rehydrate_observations, artifact_history):
            with self.subTest(reader=reader.__name__):
                with self.assertRaises(HistoryError) as caught:
                    reader(self.repository)

                message = str(caught.exception)
                self.assertIn(self.stream_id, message)
                self.assertIn(self.observation.observation_id, message)
                self.assertIn("more than once", message)

    def test_the_audit_reports_it_instead_of_raising(self) -> None:
        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["artifact_duplicate_observation"])
        self.assertEqual(faults[0].sequence, self.duplicate_sequence)
        self.assertIn(self.observation.observation_id, faults[0].message)

    def test_the_audit_reports_the_repeat_rather_than_the_first_copy(self) -> None:
        # The first copy is history; the second is the one that puts a finding in the
        # report twice, so it is the event the fault is attributed to.
        first = next(
            record
            for record in self.repository.read_stream(self.stream_id)
            if record.event_type == OBSERVATION_RECORDED
        )

        self.assertNotEqual(audit_history(self.repository)[0].sequence, first.sequence)

    def test_the_writer_refuses_to_add_a_third_copy(self) -> None:
        error = self.assertRefused(
            EventContractError,
            lambda: self.append_raw(
                self.stream_id,
                OBSERVATION_RECORDED,
                self.observation.to_canonical_dict(),
                expected_version=3,
            ),
        )

        self.assertIn("more than once", str(error))

    def test_the_duplicate_code_is_published(self) -> None:
        self.assertIn("artifact_duplicate_observation", AUDIT_FAULT_CODES)
        self.assertEqual(list(AUDIT_FAULT_CODES), sorted(AUDIT_FAULT_CODES))

    def test_a_clean_stream_of_distinct_findings_is_read_normally(self) -> None:
        # The control: the same shape with two different findings reads back as two.
        store = SQLiteEventStore(":memory:")
        self.addCleanup(store.close)
        self.repository = EventRepository(store)
        self.ingest([ARTIFACTS[0]])

        self.assertEqual(audit_history(self.repository), ())
        self.assertEqual(
            len(rehydrate_observations(self.repository)), len(self.parsed.observations)
        )


class FoldContractSweepTests(unittest.TestCase):
    """The rule a fold reads a field by is one its contract already holds, over a value bank.

    This is what the ADR 0008 amendment 2026-10-26 claims and no more: every field of every
    event a fold reads as a record, against these values. `observation.recorded` reads through
    its contract, so it has nothing to sweep, and a coverage head is compared to its gap record
    by `coverage_record_disagreement` rather than read by a fold. A change gap head is compared
    the same way, to its record and to its change, by `change_gap_record_disagreement` and
    `change_gap_change_disagreement`, and is never read into a record either.
    """

    BANK: tuple[Any, ...] = (
        None,
        True,
        False,
        0,
        1,
        5,
        6,
        -1,
        0.0,
        1.0,
        5.0,
        1.5,
        10**400,
        "",
        " ",
        "x",
        "closed",
        "accepted",
        "2026-08-21T12:00:00Z",
        "2026-08-21T12:00:00+01:00",
        "2026-02-30T12:00:00Z",
        "2026-08-21T24:00:00Z",
        "0001-01-01T00:30:00+01:00",
        "9999-12-31T23:59:59-23:59",
        "case-ffffffffffffffff",
        [],
        ["x"],
        [1],
        [""],
        {},
        {"a": 1},
    )
    #: What a fold refuses and a contract cannot tell: the tracking id another stream names,
    #: which the audit names as `case_tracking_id_mismatch`.
    NAMED_ELSEWHERE = {("case.created", "/trackingId", "case-ffffffffffffffff")}

    def setUp(self) -> None:
        store = SQLiteEventStore(":memory:")
        self.addCleanup(store.close)
        self.repository = EventRepository(store)
        self.tracking_id = GOOD_PAYLOADS["case.created"]["trackingId"]

    def record(self, event_type: str, payload: Mapping[str, Any], sequence: int = 1) -> EventRecord:
        return EventRecord(
            sequence=sequence,
            event_id=f"event-{sequence}",
            stream_id="stream",
            stream_version=sequence,
            event_type=event_type,
            event_version=1,
            occurred_at=INGESTED_AT,
            recorded_at=INGESTED_AT,
            payload=dict(payload),
            metadata={},
            payload_sha256="",
        )

    def fold(self, event_type: str, payload: Mapping[str, Any]) -> None:
        """Read one payload as the fold of its stream kind reads it."""

        if event_type == "artifact.ingested":
            _artifact_record(self.repository, self.record(event_type, payload))
        elif event_type in ("failure.recorded", "failure.held"):
            _failure_record(self.repository, self.record(event_type, payload))
        elif event_type == CASE_CREATED:
            fold_case_records(self.repository, self.tracking_id, [self.record(event_type, payload)])
        else:
            created = self.record(CASE_CREATED, GOOD_PAYLOADS[CASE_CREATED])
            read = self.record(event_type, payload, 2)
            fold_case_records(self.repository, self.tracking_id, [created, read])

    def pointers(self, schema: Mapping[str, Any], prefix: str = "") -> list[str]:
        found: list[str] = []
        for name, subschema in schema.get("properties", {}).items():
            found.append(f"{prefix}/{name}")
            found.extend(self.pointers(subschema, f"{prefix}/{name}"))
        return found

    def test_no_fold_refuses_a_value_its_contract_passes(self) -> None:
        passed = 0
        refused: set[tuple[str, str, Any]] = set()
        for (event_type, _), schema in EVENT_CONTRACTS.items():
            if event_type in (
                "observation.recorded",
                "coverage.recorded",
                "change.recorded",
                "change.gap_recorded",
                "response_gap.recorded",
                "response_gap.plan_lapsed",
                "response_gap.reporting_lapsed",
            ):
                continue
            self.fold(event_type, GOOD_PAYLOADS[event_type])
            for pointer in self.pointers(schema):
                for value in self.BANK:
                    payload = with_value(GOOD_PAYLOADS[event_type], pointer, value)
                    try:
                        self.repository.validate_payload(event_type, payload)
                    except EventContractError:
                        continue
                    passed += 1
                    try:
                        self.fold(event_type, payload)
                    except HistoryError:
                        refused.add((event_type, pointer, value))
        self.assertEqual(refused, self.NAMED_ELSEWHERE)
        # The bank must keep reaching the fold, or the sweep says nothing.
        self.assertGreater(passed, 300)


class AuditHistoryTests(WriterFixture):
    """`audit_history` describes a damaged log rather than stopping at its first problem."""

    def setUp(self) -> None:
        super().setUp()
        self.ingest([ARTIFACTS[0]])
        self.correlate()

    def spare_stream(self) -> str:
        return case_stream_id(SPARE_CASE)

    def append_with_metadata(
        self,
        stream_id: str,
        event_type: str,
        payload: Mapping[str, Any],
        metadata: Mapping[str, str],
        *,
        expected_version: int,
    ) -> None:
        """Write one event with an envelope the repository would refuse."""

        self.repository.store.append(
            stream_id,
            [
                NewEvent(
                    event_type=event_type,
                    occurred_at=INGESTED_AT,
                    payload=dict(payload),
                    metadata=dict(metadata),
                )
            ],
            expected_version=expected_version,
        )

    def test_a_healthy_log_reports_nothing(self) -> None:
        self.ingest()
        self.correlate()
        self.attest()
        self.evaluate()

        self.assertEqual(audit_history(self.repository), ())

    def test_the_case_stream_fault_is_not_one_the_order_check_runs_beside(self) -> None:
        # A store carrying it is not folded: the check would raise on it and be swallowed, so
        # the ADR 0008 amendment 2026-10-26 keeps it outside this set (CL6A-D-07).
        self.assertNotIn("case_stream_mismatch", _ORDER_CHECKED_BESIDE)
        # Moved on purpose in change PR 3 task 4: a change gap marker left low joins the set,
        # and again in ADR 0019: a response gap marker left low joins it too.
        self.assertEqual(
            _ORDER_CHECKED_BESIDE,
            {
                "event_metadata_invalid",
                "failure_schema_unmarked",
                "coverage_schema_unmarked",
                "change_schema_unmarked",
                "changegap_schema_unmarked",
                "responsegap_schema_unmarked",
            },
        )

    def test_the_published_codes_are_a_sorted_tuple(self) -> None:
        # Which codes are published is pinned whole in test_cli, against the codes its
        # `store verify` tests cover.
        self.assertEqual(AUDIT_FAULT_CODES, tuple(sorted(AUDIT_FAULT_CODES)))

    def test_a_payload_that_broke_its_contract_is_reported(self) -> None:
        self.append_unchecked(
            self.spare_stream(),
            CASE_CREATED,
            self.case_created_payload(SPARE_CASE),
            expected_version=0,
        )
        self.append_unchecked(
            self.spare_stream(),
            CASE_PAIN_REDUCED,
            {"reducedAt": iso_utc(ATTESTED_AT), "rating": 9},
            expected_version=1,
        )

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["payload_contract_invalid"])
        self.assertIn("/rating", faults[0].message)

    def test_an_impossible_instant_at_rest_is_reported(self) -> None:
        self.append_unchecked(
            self.spare_stream(),
            CASE_CREATED,
            {**self.case_created_payload(SPARE_CASE), "createdAt": "2026-02-30T12:00:00Z"},
            expected_version=0,
        )

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["payload_contract_invalid"])
        self.assertIn("/createdAt", faults[0].message)

    def test_an_observation_the_reader_refuses_is_reported(self) -> None:
        # The audit runs the same reader the replay runs, so a payload that satisfies the
        # schema and not the reader is a fault rather than a clean bill of health.
        parsed = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
        payload = parsed.observations[0].to_canonical_dict()
        payload["fingerprint"] = "c" * 64
        self.append_unchecked(
            artifact_stream_id("b" * 64, "complyroll.cklb", "1"),
            OBSERVATION_RECORDED,
            payload,
            expected_version=0,
        )

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["payload_contract_invalid"])
        self.assertIn("not readable", faults[0].message)

    def test_an_event_on_the_wrong_kind_of_stream_is_reported(self) -> None:
        self.append_unchecked(
            artifact_stream_id("b" * 64, "complyroll.cklb", "1"),
            CASE_CREATED,
            self.case_created_payload(SPARE_CASE),
            expected_version=0,
        )

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["event_stream_mismatch"])
        self.assertIn("case.created", faults[0].message)
        self.assertIn("artifact/", faults[0].message)

    def test_a_creation_naming_another_case_is_reported(self) -> None:
        payload = self.case_created_payload(SPARE_CASE)
        payload["trackingId"] = "case-ffffffffffffffff"
        self.append_unchecked(self.spare_stream(), CASE_CREATED, payload, expected_version=0)

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["case_tracking_id_mismatch"])
        self.assertIn("case-ffffffffffffffff", faults[0].message)
        self.assertIn(SPARE_CASE, faults[0].message)

    def test_a_metadata_envelope_outside_the_rules_is_reported(self) -> None:
        self.append_with_metadata(
            self.spare_stream(),
            CASE_CREATED,
            self.case_created_payload(SPARE_CASE),
            {
                "actor": "kyle",
                "method": "not-cli",
                "tool": "complyroll",
                "toolVersion": "0.1.0",
                "runId": "run-not-run-uuid4",
            },
            expected_version=0,
        )

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["event_metadata_invalid"])
        self.assertIn("method", faults[0].message)
        self.assertIn("runId", faults[0].message)

    def test_an_observation_on_another_artifacts_stream_is_reported(self) -> None:
        # The stored mirror of the append refusal: history that reached the log before the
        # check existed has to be described rather than silently rehydrated.
        foreign = artifact_stream_id("b" * 64, "complyroll.cklb", "1")
        payload = (
            ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
            .observations[0]
            .to_canonical_dict()
        )
        self.append_unchecked(foreign, OBSERVATION_RECORDED, payload, expected_version=0)

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["artifact_stream_mismatch"])
        self.assertIn("observation.recorded records digest", faults[0].message)
        self.assertIn(str(payload["source_artifact_digest"]), faults[0].message)
        self.assertIn(foreign, faults[0].message)

    def test_an_artifact_event_naming_another_artifact_is_reported(self) -> None:
        # `observationCount: 0` leaves the stream complete, so the identity fault is the
        # only thing the audit has to say about it.
        foreign = artifact_stream_id("b" * 64, "complyroll.cklb", "1")
        self.append_unchecked(
            foreign,
            ARTIFACT_INGESTED,
            {
                "name": "ubuntu-host.cklb",
                "sha256": "c" * 64,
                "sizeBytes": 4096,
                "mediaType": "application/json",
                "parserName": "complyroll.cklb",
                "parserVersion": "1",
                "ingestedAt": iso_utc(INGESTED_AT),
                "observationCount": 0,
                "diagnostics": [],
            },
            expected_version=0,
        )

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["artifact_stream_mismatch"])
        self.assertIn("artifact.ingested records digest", faults[0].message)
        self.assertIn("c" * 64, faults[0].message)
        self.assertIn("b" * 64, faults[0].message)

    def test_an_unreadable_payload_is_not_asked_about_its_identity(self) -> None:
        # A payload its own contract already refused says nothing dependable about the
        # artifact it came from, so the audit reports the contract failure alone rather
        # than a second fault derived from fields it cannot trust.
        foreign = artifact_stream_id("b" * 64, "complyroll.cklb", "1")
        payload = (
            ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
            .observations[0]
            .to_canonical_dict()
        )
        payload["fingerprint"] = "c" * 64
        self.append_unchecked(foreign, OBSERVATION_RECORDED, payload, expected_version=0)

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["payload_contract_invalid"])

    def test_an_envelope_naming_another_tool_is_reported(self) -> None:
        # `tool` is checked at rest by the same rules that refuse it at append, so an
        # envelope naming another generator cannot be refused on the way in and called
        # healthy later.
        self.append_with_metadata(
            self.spare_stream(),
            CASE_CREATED,
            self.case_created_payload(SPARE_CASE),
            {
                "actor": "kyle",
                "method": "cli",
                "tool": "stigroll",
                "toolVersion": "0.1.0",
                "runId": RUN_ID,
            },
            expected_version=0,
        )

        faults = audit_history(self.repository)

        self.assertEqual([fault.code for fault in faults], ["event_metadata_invalid"])
        self.assertEqual(faults[0].message, "tool must be 'complyroll'")

    def test_every_fault_in_one_log_is_reported_in_sequence_order(self) -> None:
        stream_id = self.spare_stream()
        payload = self.case_created_payload(SPARE_CASE)
        payload["trackingId"] = "case-ffffffffffffffff"
        self.append_with_metadata(
            stream_id,
            CASE_CREATED,
            payload,
            {
                "actor": "kyle",
                "method": "cli",
                "tool": "complyroll",
                "toolVersion": "0.1.0",
                "runId": "run-fixed",
            },
            expected_version=0,
        )
        self.append_unchecked(
            stream_id,
            CASE_PAIN_REDUCED,
            {"reducedAt": iso_utc(ATTESTED_AT), "rating": 9},
            expected_version=1,
        )

        faults = audit_history(self.repository)
        sequences = [fault.sequence for fault in faults]

        self.assertEqual(
            [(fault.sequence, fault.code) for fault in faults],
            [
                (sequences[0], "case_tracking_id_mismatch"),
                (sequences[0], "event_metadata_invalid"),
                (sequences[-1], "payload_contract_invalid"),
            ],
        )
        self.assertEqual(sequences, sorted(sequences))

    def test_a_fault_renders_as_one_line(self) -> None:
        self.append_unchecked(
            self.spare_stream(),
            CASE_CREATED,
            {**self.case_created_payload(SPARE_CASE), "createdAt": "2026-02-30T12:00:00Z"},
            expected_version=0,
        )

        rendered = audit_history(self.repository)[0].render()

        self.assertTrue(rendered.startswith("sequence "))
        self.assertIn("payload_contract_invalid", rendered)


class ParserSupersessionTests(WriterFixture):
    """One artifact digest, several parser streams: only the newest is current.

    Replay used to read every historical stream for the same bytes while the stateless path
    ran only the installed parser, so re-ingesting an artifact under a newer parser broke
    the byte identity ADR 0008 Decision 5 promises and reported every finding twice.
    """

    def setUp(self) -> None:
        super().setUp()
        self.parsed = ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT)
        artifact = self.parsed.artifact
        assert artifact is not None
        self.artifact = artifact

    def restamped(self, observation: Observation, parser_version: str) -> Observation:
        """Return the same finding as a newer parser version would have recorded it.

        The identifier of an artifact-bound observation derives from its fields, parser
        version included, so moving the version has to move the identifier with it.
        """

        moved = replace(observation, parser_version=parser_version)
        return replace(moved, observation_id=moved.derived_observation_id)

    def write_stream(self, parser_version: str, observations: Sequence[Observation]) -> str:
        """Record one artifact stream for the fixture digest under one parser version."""

        stream_id = artifact_stream_id(
            self.artifact.digest_sha256, self.artifact.parser_name, parser_version
        )
        head = PendingEvent(
            event_type=ARTIFACT_INGESTED,
            payload={
                "name": self.artifact.name,
                "sha256": self.artifact.digest_sha256,
                "sizeBytes": self.artifact.size_bytes,
                "mediaType": self.artifact.media_type,
                "parserName": self.artifact.parser_name,
                "parserVersion": parser_version,
                "ingestedAt": iso_utc(INGESTED_AT),
                "observationCount": len(observations),
                "diagnostics": [],
            },
            occurred_at=INGESTED_AT,
            metadata=self.metadata,
        )
        tail = tuple(
            PendingEvent(
                event_type=OBSERVATION_RECORDED,
                payload=observation.to_canonical_dict(),
                occurred_at=INGESTED_AT,
                metadata=self.metadata,
            )
            for observation in observations
        )
        self.repository.append_batch(stream_id, (head, *tail), expected_version=0)
        return stream_id

    def versioned(self, parser_version: str) -> tuple[Observation, ...]:
        return tuple(
            self.restamped(observation, parser_version) for observation in self.parsed.observations
        )

    def fresh_repository(self) -> None:
        """Point the fixture at an empty log, so one pair cannot see another's streams.

        The version pairs below are each a whole scenario. Sharing one store between them
        would leave three streams for one digest in the third subtest and decide the
        comparison on history the pair never wrote.
        """

        store = SQLiteEventStore(":memory:")
        self.addCleanup(store.close)
        self.repository = EventRepository(store)

    def current_stream(self) -> str:
        """Return the one stream the fold reads for the fixture digest."""

        history = artifact_history(self.repository)
        self.assertEqual(len(history.current), 1)
        return history.current[0].stream_id

    def test_the_newest_parser_stream_is_the_only_one_folded(self) -> None:
        older = self.write_stream("1", self.parsed.observations)
        newer = self.write_stream("2", self.versioned("2"))

        history = artifact_history(self.repository)

        self.assertEqual([record.stream_id for record in history.current], [newer])
        self.assertEqual([record.stream_id for record in history.superseded], [older])
        self.assertEqual(
            [record.stream_id for record in superseded_artifact_records(self.repository)],
            [older],
        )
        self.assertEqual(history.current[0].parser_version, "2")

    def test_only_the_newest_streams_observations_are_rehydrated(self) -> None:
        self.write_stream("1", self.parsed.observations)
        self.write_stream("2", self.versioned("2"))

        observations = rehydrate_observations(self.repository)

        self.assertEqual(observations, self.versioned("2"))
        self.assertEqual(len(observations), len(self.parsed.observations))

    def test_parser_versions_compare_as_numbers_not_as_text(self) -> None:
        nine = self.write_stream("9", self.versioned("9"))
        ten = self.write_stream("10", self.versioned("10"))

        history = artifact_history(self.repository)

        self.assertEqual([record.stream_id for record in history.current], [ten])
        self.assertEqual([record.stream_id for record in history.superseded], [nine])
        self.assertEqual(history.current[0].parser_version, "10")

    def test_dotted_numeric_versions_compare_component_by_component(self) -> None:
        older = self.write_stream("1.9.0", self.versioned("1.9.0"))
        newer = self.write_stream("1.10.0", self.versioned("1.10.0"))

        history = artifact_history(self.repository)

        self.assertEqual([record.stream_id for record in history.current], [newer])
        self.assertEqual([record.stream_id for record in history.superseded], [older])

    def test_a_larger_number_outranks_a_smaller_one_in_either_order(self) -> None:
        for first, second, winner in (
            ("2", "10", "10"),
            ("10", "2", "10"),
            ("9", "10", "10"),
        ):
            with self.subTest(first=first, second=second):
                self.fresh_repository()
                streams = {
                    first: self.write_stream(first, self.versioned(first)),
                    second: self.write_stream(second, self.versioned(second)),
                }

                self.assertEqual(self.current_stream(), streams[winner])

    def test_numerically_equal_versions_leave_the_later_stream_current(self) -> None:
        # `1`, `1.0`, and `01` are one version, so no spelling wins on how it was written:
        # the tie falls to the later-recorded stream like any other tie. `1.0` used to beat
        # `1` on component count alone, which overrode the later-recorded rule in silence,
        # and `01` sorted below `1` as text for the same invisible reason.
        for first, second in (
            ("1", "1.0"),
            ("1.0", "1"),
            ("1", "01"),
            ("01", "1"),
            ("1.0.0", "1"),
            ("1", "1.0.0"),
        ):
            with self.subTest(first=first, second=second):
                self.fresh_repository()
                self.write_stream(first, self.versioned(first))
                later = self.write_stream(second, self.versioned(second))

                history = artifact_history(self.repository)

                self.assertEqual([record.stream_id for record in history.current], [later])
                self.assertEqual(history.current[0].parser_version, second)
                self.assertEqual([record.parser_version for record in history.superseded], [first])

    def test_a_deeper_version_still_outranks_a_shorter_one(self) -> None:
        # Dropping trailing zeros must not flatten a version that really is later: only a
        # zero tail goes, so `1.0.1` keeps its third component and beats `1` whichever
        # order the two streams were recorded in.
        for first, second in (("1", "1.0.1"), ("1.0.1", "1")):
            with self.subTest(first=first, second=second):
                self.fresh_repository()
                streams = {
                    first: self.write_stream(first, self.versioned(first)),
                    second: self.write_stream(second, self.versioned(second)),
                }

                self.assertEqual(self.current_stream(), streams["1.0.1"])

    def test_the_tie_break_reads_only_the_newest_streams_observations(self) -> None:
        # The point of picking a winner: the loser's findings stay out of the report, so
        # one artifact ingested twice under two spellings of one version is counted once.
        self.fresh_repository()
        self.write_stream("1", self.versioned("1"))
        self.write_stream("1.0", self.versioned("1.0"))

        observations = rehydrate_observations(self.repository)

        self.assertEqual(observations, self.versioned("1.0"))
        self.assertEqual(len(observations), len(self.parsed.observations))

    def test_a_version_that_is_not_numeric_makes_the_group_compare_as_text(self) -> None:
        beta = self.write_stream("2.0-rc1", self.versioned("2.0-rc1"))
        two = self.write_stream("2", self.versioned("2"))

        history = artifact_history(self.repository)

        self.assertEqual([record.stream_id for record in history.current], [beta])
        self.assertEqual([record.stream_id for record in history.superseded], [two])

    def test_the_remaining_observations_equal_a_fresh_parse(self) -> None:
        # The stateless-equivalent property: an older parser stream beside the installed
        # one leaves exactly the observations a fresh run of the installed parser produces,
        # which is what keeps the two report paths byte-identical.
        self.write_stream("0", self.versioned("0"))
        self.ingest([ARTIFACTS[0]])

        self.assertEqual(
            rehydrate_observations(self.repository),
            ingest_stig_artifact(ARTIFACTS[0], ingested_at=INGESTED_AT).observations,
        )
        self.assertEqual(
            [record.parser_version for record in artifact_records(self.repository)],
            [self.artifact.parser_version],
        )

    def test_one_stream_per_digest_supersedes_nothing(self) -> None:
        self.ingest()

        history = artifact_history(self.repository)

        self.assertEqual(history.superseded, ())
        self.assertEqual(len(history.current), len(ARTIFACTS))

    def test_a_superseded_stream_is_still_intact_history(self) -> None:
        older = self.write_stream("1", self.parsed.observations)
        self.write_stream("2", self.versioned("2"))

        self.assertEqual(audit_history(self.repository), ())
        self.assertEqual(len(self.repository.read_stream(older)), len(self.parsed.observations) + 1)


class NumericVersionPredicateTests(unittest.TestCase):
    """`str.isdigit` is wider than `int`, and the comparison has to agree with `int`.

    U+00B2 (superscript two) and U+2460 (circled digit one) are digits to `str.isdigit`
    and are not numbers to `int`. The numeric branch calls `int` on every component it
    was told was numeric, so either spelling used to take that branch and raise
    `ValueError` out of `artifact_history` instead of falling back to the text order.
    """

    #: Characters `str.isdigit` accepts and `int` refuses. Written as codepoints so the
    #: source stays ASCII and each one says which character it is.
    INT_HOSTILE_DIGITS = (chr(0x00B2), chr(0x2460))
    #: A digit `int` does accept. It is still not an ASCII digit, so it compares as text:
    #: ordering it numerically would make one version equal to a different spelling of it.
    ARABIC_INDIC_FIVE = chr(0x0665)

    def view(self, parser_version: str, sequence: int) -> _ArtifactStreamView:
        """Build one artifact stream view carrying nothing but a parser version."""

        record = ArtifactRecord(
            name="host.cklb",
            sha256="a" * 64,
            size_bytes=1,
            media_type="application/json",
            parser_name="complyroll.cklb",
            parser_version=parser_version,
            ingested_at=INGESTED_AT,
            observation_count=0,
            diagnostics=(),
            stream_id=f"artifact/{'a' * 64}/complyroll.cklb/{parser_version}",
            sequence=sequence,
        )
        return _ArtifactStreamView(stream_id=record.stream_id, record=record, observations=())

    def version_of(self, view: _ArtifactStreamView) -> str:
        """Return one view's parser version, failing the test when it carries no record."""

        self.assertIsNotNone(view.record)
        assert view.record is not None
        return view.record.parser_version

    def test_a_digit_int_refuses_is_not_a_numeric_version(self) -> None:
        for digit in self.INT_HOSTILE_DIGITS:
            with self.subTest(codepoint=f"U+{ord(digit):04X}"):
                self.assertTrue(digit.isdigit())
                with self.assertRaises(ValueError):
                    int(digit)

                self.assertFalse(_is_numeric_version(digit))
                self.assertFalse(_is_numeric_version(f"1.{digit}"))

    def test_a_non_ascii_digit_int_accepts_is_still_compared_as_text(self) -> None:
        # U+0665 parses as 5, so the old predicate ordered it against ASCII versions as a
        # number and made two different strings one version. The predicate is ASCII, so
        # a version spelled this way keeps its own text order instead.
        digit = self.ARABIC_INDIC_FIVE

        self.assertTrue(digit.isdigit())
        self.assertEqual(int(digit), 5)
        self.assertFalse(_is_numeric_version(digit))

        winner = _newest_stream((self.view(digit, 1), self.view("9", 2)))

        self.assertEqual(self.version_of(winner), digit)

    def test_such_a_version_compares_as_text_and_never_raises(self) -> None:
        # Text order, not a crash. U+00B2 sorts above every ASCII digit, so it wins the
        # pair whichever order the two streams were recorded in, and the numeric branch
        # that would have called int() on it is never taken.
        superscript = chr(0x00B2)
        for first, second in ((superscript, "2"), ("2", superscript)):
            with self.subTest(first=first, second=second):
                candidates = (self.view(first, 1), self.view(second, 2))

                winner = _newest_stream(candidates)

                self.assertEqual(self.version_of(winner), superscript)

    def test_ascii_numeric_versions_still_compare_as_numbers(self) -> None:
        winner = _newest_stream((self.view("9", 1), self.view("10", 2)))

        self.assertTrue(_is_numeric_version("10"))
        self.assertEqual(self.version_of(winner), "10")

    def compiled_failure(
        self,
        parser_version: str,
        *,
        sha256: str = "a" * 64,
        observed_at: datetime = INGESTED_AT,
    ) -> model_module.CompiledDetectionFailure:
        """Build one report failure entry differing from its siblings only as asked."""

        return model_module.CompiledDetectionFailure(
            name="host.sarif",
            sha256=sha256,
            size_bytes=1,
            parser="complyroll.sarif",
            parser_version=parser_version,
            failure_class="parse",
            failure_codes=("artifact_parse_failed",),
            observed_at=observed_at,
            clock="as-of",
            tracking_id=SPARE_CASE,
        )

    def listed_versions(
        self, failures: Sequence[model_module.CompiledDetectionFailure]
    ) -> list[str]:
        """Return the versions in the order the report lists these failures."""

        return [
            item.parser_version for item in records_module._ordered_detection_failures(failures)
        ]

    def test_the_report_decides_numeric_versions_per_digest(self) -> None:
        # One text version under another digest must not turn this digest's versions into
        # text, where 10 would sort before 9.
        failures = (
            self.compiled_failure("10"),
            self.compiled_failure("9"),
            self.compiled_failure("2.0-rc1", sha256="b" * 64),
        )

        self.assertEqual(self.listed_versions(failures), ["9", "10", "2.0-rc1"])

    def test_the_instant_breaks_a_numeric_tie_before_the_version_as_written(self) -> None:
        # 01 and 1 are one number; the earlier instant goes first although "01" < "1".
        later = INGESTED_AT + timedelta(hours=1)
        failures = (
            self.compiled_failure("01", observed_at=later),
            self.compiled_failure("1"),
        )

        self.assertEqual(self.listed_versions(failures), ["1", "01"])

    def test_the_report_compares_versions_with_trailing_zeros_dropped(self) -> None:
        # 1 and 1.0 are one number, so the instant decides and the later 1 goes last.
        later = INGESTED_AT + timedelta(hours=1)
        failures = (
            self.compiled_failure("1", observed_at=later),
            self.compiled_failure("1.0"),
        )

        self.assertEqual(self.listed_versions(failures), ["1.0", "1"])

    def test_the_report_lists_last_the_version_the_fold_elects(self) -> None:
        # The report reproduces the fold's rule because it cannot import the history
        # package, so the two are checked against each other over every group of these
        # versions: two spellings of one number, a pair text orders the wrong way, a digit
        # `int` refuses, and a version that is not numeric at all. The newest of every group
        # fixes the whole order. Sequences follow text order, the report's last tie-break,
        # so a numeric tie falls the same way in both.
        versions = ("1", "1.0", "9", "10", "\u00b2", "2.0-rc1")
        for size in range(1, len(versions) + 1):
            for group in itertools.combinations(versions, size):
                with self.subTest(group=group):
                    rank = {version: index for index, version in enumerate(sorted(group), 1)}
                    views = [self.view(version, rank[version]) for version in group]
                    failures = [self.compiled_failure(version) for version in group]

                    elected = self.version_of(_newest_stream(views))
                    listed = records_module._ordered_detection_failures(failures)[-1]

                    self.assertEqual(listed.parser_version, elected)


class RecordFailureTests(WriterFixture):
    """A detection process failure is written whole, once, and never resumed (ADR 0014).

    A failure stream holds one head and the one system observation the failure mints: a
    `failure.recorded` head, or a `failure.held` one when another failure stream of the
    digest already holds that observation. The writer is idempotent the way `record_ingest`
    is, with one difference:
    a stream holding half of that pair is refused, because no writer ever wrote half of one,
    and finishing it would put a record in history that nothing read.
    """

    def read(
        self, path: Path, *, ingested_at: datetime = INGESTED_AT
    ) -> tuple[IngestResult, FailureClassification]:
        """Read one artifact and return the reading with the classification it earns."""

        result = ingest_stig_artifact(path, ingested_at=ingested_at)
        classification = classify_ingest(result)
        self.assertIsNotNone(classification)
        assert classification is not None
        return result, classification

    def record(
        self,
        result: IngestResult,
        classification: FailureClassification,
        *,
        ingested_at: datetime = INGESTED_AT,
    ) -> FailureOutcome:
        return record_failure(
            self.repository,
            result,
            classification,
            metadata=self.metadata,
            ingested_at=ingested_at,
        )

    def events_of(self, stream_id: str) -> list[tuple[str, dict[str, Any]]]:
        """Return each event one stream holds, as its type and payload."""

        return [
            (record.event_type, dict(record.payload))
            for record in self.repository.read_stream(stream_id)
        ]

    def fresh_repository(self) -> None:
        """Point the fixture at an empty log, so one staged stream cannot see another."""

        store = SQLiteEventStore(":memory:")
        self.addCleanup(store.close)
        self.repository = EventRepository(store)

    def test_a_failed_reading_is_recorded_as_a_head_and_its_system_observation(self) -> None:
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        expected = system_observation_for(
            result, classification, name=artifact.name, observed_at=INGESTED_AT
        )

        outcome = self.record(result, classification)

        stream_id = failure_stream_id(
            artifact.digest_sha256, artifact.parser_name, artifact.parser_version
        )
        self.assertTrue(outcome.appended)
        self.assertFalse(outcome.already_recorded)
        self.assertEqual(outcome.stream_id, stream_id)
        self.assertEqual(outcome.observation_id, expected.observation_id)
        self.assertIs(outcome.failure_class, FailureClass.PARSE)
        events = self.events_of(stream_id)
        self.assertEqual(
            [event_type for event_type, _payload in events],
            [FAILURE_RECORDED, OBSERVATION_RECORDED],
        )
        head, observation = events[0][1], events[1][1]
        self.assertEqual(
            head,
            {
                "name": "failed-truncated.sarif",
                "sha256": artifact.digest_sha256,
                "sizeBytes": artifact.size_bytes,
                "mediaType": artifact.media_type,
                "parserName": artifact.parser_name,
                "parserVersion": artifact.parser_version,
                "ingestedAt": iso_utc(INGESTED_AT),
                "failureClass": "parse",
                "failureCodes": ["artifact_parse_failed"],
                "clock": "as-of",
                "diagnostics": [
                    item.to_dict()
                    for item in failure_diagnostics(result, classification, name=artifact.name)
                ],
            },
        )
        self.assertEqual(observation, expected.to_canonical_dict())
        self.assertEqual(self.repository.store.schema_version, FAILURE_STREAM_SCHEMA_VERSION)

    def test_the_head_keeps_the_failed_readings_diagnostics_demoted(self) -> None:
        result, classification = self.read(INVALID_RULES)
        artifact = result.artifact
        assert artifact is not None

        outcome = self.record(result, classification)

        self.assertIs(outcome.failure_class, FailureClass.CONTENT)
        head = self.events_of(outcome.stream_id)[0][1]
        self.assertEqual(
            [item["code"] for item in head["diagnostics"]],
            [
                "invalid_rules",
                "no_observations",
                "source_timestamp_missing",
                "detection_failure_recorded",
            ],
        )
        self.assertEqual({item["level"] for item in head["diagnostics"]}, {"warning"})
        self.assertEqual(head["failureCodes"], ["invalid_rules", "no_observations"])
        self.assertEqual(
            head["diagnostics"],
            [item.to_dict() for item in outcome.diagnostics],
        )

    def test_a_rerun_appends_nothing_even_at_a_later_instant(self) -> None:
        result, classification = self.read(TRUNCATED)
        first = self.record(result, classification)
        sequence = self.latest_sequence
        later = INGESTED_AT + timedelta(days=1)
        moved_result, moved_classification = self.read(TRUNCATED, ingested_at=later)

        again = self.record(result, classification)
        moved = self.record(moved_result, moved_classification, ingested_at=later)

        self.assertIs(first.failure_class, FailureClass.PARSE)
        for outcome in (again, moved):
            self.assertTrue(outcome.already_recorded)
            self.assertEqual(outcome.stream_id, first.stream_id)
            # The later instant would mint a different identifier; the stored one is named.
            self.assertEqual(outcome.observation_id, first.observation_id)
            # Nothing is written, and the rerun still reports the reading as the first run
            # did: its class, and its diagnostics with the notice.
            self.assertIs(outcome.failure_class, first.failure_class)
            self.assertEqual(outcome.diagnostics, first.diagnostics)
        self.assertEqual(self.latest_sequence, sequence)

    def test_a_rerun_names_the_class_history_holds_not_the_fresh_one(self) -> None:
        # CL-45: a reading of the same bytes that this build classifies another way, such as a
        # log an earlier build recorded as content, met its own stream on rerun, and the
        # notice named the class this run would mint while history kept the first one.
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        content, _content_classification = self.read(INVALID_RULES)
        bumped = replace(result, artifact=replace(artifact, parser_version=SARIF_NEXT))
        for label, reading in (("recorded", result), ("held", bumped)):
            with self.subTest(label):
                self.fresh_repository()
                first = self.record(result, classification)
                if label == "held":
                    first = self.record(bumped, classification)
                rerun = replace(reading, diagnostics=content.diagnostics)
                rerun_classification = classify_ingest(rerun)
                assert rerun_classification is not None
                self.assertIs(rerun_classification.failure_class, FailureClass.CONTENT)
                sequence = self.latest_sequence

                again = self.record(rerun, rerun_classification)

                self.assertTrue(again.already_recorded)
                self.assertEqual(again.stream_id, first.stream_id)
                self.assertIs(again.failure_class, FailureClass.PARSE)
                notices = [
                    item for item in again.diagnostics if item.code == "detection_failure_recorded"
                ]
                self.assertEqual(
                    notices,
                    [
                        item
                        for item in first.diagnostics
                        if item.code == "detection_failure_recorded"
                    ],
                )
                self.assertIn("of class parse ", notices[0].message)
                self.assertEqual(self.latest_sequence, sequence)

    def test_a_half_written_stream_is_refused_rather_than_resumed(self) -> None:
        self.record(*self.read(TRUNCATED))
        stream_id = self.repository.read_all()[0].stream_id
        head, observation = self.events_of(stream_id)
        shapes = {
            "head only": ([head], "is incomplete"),
            "observation only": ([observation], "is incomplete"),
            "head twice": ([head, head, observation], "is overfull"),
            "a foreign event": (
                [head, observation, (ARTIFACT_INGESTED, head[1])],
                "holds an event no failure stream carries",
            ),
        }
        for label, (staged, reason) in shapes.items():
            with self.subTest(label):
                self.fresh_repository()
                for version, (event_type, payload) in enumerate(staged):
                    self.append_unchecked(stream_id, event_type, payload, expected_version=version)
                sequence = self.latest_sequence

                with self.assertRaises(HistoryError) as caught:
                    self.record(*self.read(TRUNCATED))

                self.assertIn(reason, str(caught.exception))
                self.assertIn("refused rather than resumed", str(caught.exception))
                self.assertEqual(self.latest_sequence, sequence)

    def test_one_system_observation_is_recorded_once_per_digest_then_held(self) -> None:
        # The system observation's identity is the digest and the instant, never the
        # parser, so the same failure read again under another parser version at the same
        # instant is the observation another stream already holds. The reading's own stream
        # stores it as a hold beneath that stream, and only the first stream records it.
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        first = self.record(result, classification)
        sequence = self.latest_sequence
        bumped = replace(result, artifact=replace(artifact, parser_version=SARIF_NEXT))
        bumped_stream = failure_stream_id(artifact.digest_sha256, artifact.parser_name, SARIF_NEXT)

        outcome = self.record(bumped, classification)

        self.assertTrue(outcome.appended)
        self.assertEqual(outcome.stream_id, bumped_stream)
        self.assertEqual(outcome.held_by, first.stream_id)
        self.assertEqual(outcome.observation_id, first.observation_id)
        self.assertIsNone(first.held_by)
        self.assertEqual(self.latest_sequence, sequence + 2)
        events = self.events_of(bumped_stream)
        self.assertEqual(
            [event_type for event_type, _ in events], [FAILURE_HELD, OBSERVATION_RECORDED]
        )
        self.assertEqual(events[1][1]["observation_id"], first.observation_id)
        self.assertEqual(
            [event_type for event_type, _ in self.events_of(first.stream_id)],
            [FAILURE_RECORDED, OBSERVATION_RECORDED],
        )
        self.assertEqual(self.repository.store.schema_version, HELD_FAILURE_SCHEMA_VERSION)

    def test_another_instant_is_another_system_observation(self) -> None:
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        first = self.record(result, classification)
        later = INGESTED_AT + timedelta(days=1)
        bumped = replace(result, artifact=replace(artifact, parser_version=SARIF_NEXT))

        outcome = self.record(bumped, classification, ingested_at=later)

        self.assertTrue(outcome.appended)
        self.assertEqual(
            outcome.stream_id,
            failure_stream_id(artifact.digest_sha256, artifact.parser_name, SARIF_NEXT),
        )
        self.assertNotEqual(outcome.observation_id, first.observation_id)

    def test_a_failure_another_failure_stream_holds_is_named_with_a_warning(self) -> None:
        # The failure is recorded as a hold on the reading's own stream however its parser
        # and version differ from the holder's, and the WARNING naming the holder follows
        # the `detection_failure_recorded` notice. Neither the digest's order nor the parser
        # decides it: only a rerun of a recorded failure stays silent. The outcome and the
        # hold's head carry the reading's own class.
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        cases = {
            "an older version": ("1", None, artifact.parser_name, "2"),
            "a newer version": ("2", None, artifact.parser_name, "1"),
            "numerically older": ("9", None, artifact.parser_name, "10"),
            "older as text": ("10", "2.0-rc1", artifact.parser_name, "9"),
            "the same version spelled another way": ("1.0", None, artifact.parser_name, "1"),
            "another parser": ("1", None, "complyroll.other", "2"),
        }
        for label, (held, prior, parser_name, version) in cases.items():
            with self.subTest(label):
                self.fresh_repository()
                if prior is not None:
                    self.record(
                        replace(result, artifact=replace(artifact, parser_version=prior)),
                        classification,
                        ingested_at=INGESTED_AT - timedelta(days=1),
                    )
                first = self.record(
                    replace(result, artifact=replace(artifact, parser_version=held)),
                    classification,
                )
                sequence = self.latest_sequence
                reading = replace(
                    result,
                    artifact=replace(artifact, parser_name=parser_name, parser_version=version),
                )

                outcome = self.record(reading, classification)

                self.assertTrue(outcome.appended)
                self.assertEqual(
                    outcome.stream_id,
                    failure_stream_id(artifact.digest_sha256, parser_name, version),
                )
                self.assertEqual(outcome.held_by, first.stream_id)
                self.assertEqual(self.latest_sequence, sequence + 2)
                self.assertIs(outcome.failure_class, FailureClass.PARSE)
                (head_type, head), _ = self.events_of(outcome.stream_id)
                self.assertEqual((head_type, head["failureClass"]), (FAILURE_HELD, "parse"))
                diagnostics = failure_diagnostics(reading, classification, name=artifact.name)
                self.assertEqual(diagnostics[-1].code, "detection_failure_recorded")
                self.assertEqual(
                    outcome.diagnostics,
                    (
                        *diagnostics,
                        IngestDiagnostic(
                            level=DiagnosticLevel.WARNING,
                            code=history_writers.FAILURE_HELD_BY_ANOTHER_STREAM,
                            message=(
                                f"{first.stream_id} already holds this failure's system "
                                f"observation, so the failure is recorded under {parser_name} "
                                f"{version} as a hold on it; a report carries the earliest "
                                "record of that observation that no reading of these bytes "
                                "supersedes"
                            ),
                        ),
                    ),
                )

    def test_a_hold_keeps_the_truncation_notice(self) -> None:
        # 70 diagnostics, 62 kept, then the truncation notice and the recorded notice. A hold
        # keeps both and adds the WARNING after them, and its head stores what a recorded
        # head would, without the WARNING (ADR 0014, amendment 2026-10-13).
        path = self.workspace / "bad-rules.cklb"
        path.write_text(json.dumps(bad_rules(69)), encoding="utf-8")
        result, classification = self.read(path)
        artifact = result.artifact
        assert artifact is not None
        first = self.record(
            replace(result, artifact=replace(artifact, parser_version="0")), classification
        )

        outcome = self.record(result, classification)

        self.assertTrue(outcome.appended)
        self.assertEqual(outcome.held_by, first.stream_id)
        diagnostics = failure_diagnostics(result, classification, name=artifact.name)
        self.assertEqual(
            [item.code for item in diagnostics[-2:]],
            ["failure_diagnostics_truncated", "detection_failure_recorded"],
        )
        self.assertEqual(
            [item.code for item in outcome.diagnostics[-3:]],
            [
                "failure_diagnostics_truncated",
                "detection_failure_recorded",
                "failure_held_by_another_stream",
            ],
        )
        self.assertEqual(outcome.diagnostics[:-1], diagnostics)
        head = self.events_of(outcome.stream_id)[0]
        self.assertEqual(head, (FAILURE_HELD, head[1]))
        self.assertEqual(head[1]["diagnostics"], [item.to_dict() for item in diagnostics])

    def test_a_rerun_of_the_same_stream_carries_no_holder_warning(self) -> None:
        result, classification = self.read(TRUNCATED)
        first = self.record(result, classification)

        again = self.record(result, classification)

        self.assertTrue(again.already_recorded)
        self.assertEqual(again.stream_id, first.stream_id)
        self.assertEqual(again.diagnostics, first.diagnostics)
        self.assertNotIn(
            history_writers.FAILURE_HELD_BY_ANOTHER_STREAM,
            [item.code for item in again.diagnostics],
        )

    def test_a_rerun_of_a_hold_repeats_its_warning_at_any_instant(self) -> None:
        # A rerun finds the reading's own stream, as a rerun of a recorded failure does, and
        # names the holder again, so every run that meets the hold says so. The first
        # instant wins: the stored observation is named, not the one a later instant would
        # mint (ADR 0014, amendment 2026-10-13).
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        first = self.record(result, classification)
        bumped = replace(result, artifact=replace(artifact, parser_version=SARIF_NEXT))
        hold = self.record(bumped, classification)
        sequence = self.latest_sequence
        later = INGESTED_AT + timedelta(days=1)
        moved_result, moved_classification = self.read(TRUNCATED, ingested_at=later)
        assert moved_result.artifact is not None
        moved = replace(
            moved_result, artifact=replace(moved_result.artifact, parser_version=SARIF_NEXT)
        )
        self.assertIs(hold.failure_class, FailureClass.PARSE)

        for label, (reading, reading_classification, at) in {
            "the same instant": (bumped, classification, INGESTED_AT),
            "a later instant": (moved, moved_classification, later),
        }.items():
            with self.subTest(label):
                again = self.record(reading, reading_classification, ingested_at=at)

                self.assertTrue(again.already_recorded)
                self.assertEqual(again.stream_id, hold.stream_id)
                self.assertEqual(again.held_by, first.stream_id)
                self.assertEqual(again.observation_id, first.observation_id)
                self.assertIs(again.failure_class, hold.failure_class)
                self.assertEqual(again.diagnostics, hold.diagnostics)
                self.assertEqual(
                    again.diagnostics[-1].code, history_writers.FAILURE_HELD_BY_ANOTHER_STREAM
                )
                self.assertEqual(self.latest_sequence, sequence)

    def test_every_hold_of_one_observation_names_the_recorded_failure_above_it(self) -> None:
        # A second hold of one observation is written beneath the same recorded failure as
        # the first: the WARNING names the first stream holding the observation, never an
        # earlier hold, on the first run and on every rerun (ADR 0014, amendment 2026-10-13).
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        first = self.record(result, classification)
        readings = [
            replace(result, artifact=replace(artifact, parser_version=version))
            for version in (SARIF_NEXT, SARIF_AFTER_NEXT)
        ]

        holds = [self.record(reading, classification) for reading in readings]
        reruns = [self.record(reading, classification) for reading in readings]

        self.assertEqual([outcome.appended for outcome in holds], [True, True])
        self.assertEqual([outcome.appended for outcome in reruns], [False, False])
        for outcome in (*holds, *reruns):
            with self.subTest(stream=outcome.stream_id, appended=outcome.appended):
                self.assertEqual(outcome.held_by, first.stream_id)
                self.assertTrue(outcome.diagnostics[-1].message.startswith(f"{first.stream_id} "))
        self.assertEqual(
            [event_type for event_type, _ in self.events_of(holds[1].stream_id)],
            [FAILURE_HELD, OBSERVATION_RECORDED],
        )

    def test_a_hold_stores_what_its_reading_records_where_nothing_holds_it(self) -> None:
        # One payload for both heads: a hold differs from the failure the same reading
        # records in an empty store only in its head's type. The WARNING is the run's and is
        # not stored, and the observation is the reading's own, under the holder's id.
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        bumped = replace(result, artifact=replace(artifact, parser_version=SARIF_NEXT))
        alone = self.record(bumped, classification)
        head, observation = self.events_of(alone.stream_id)
        self.assertEqual(head[0], FAILURE_RECORDED)
        self.fresh_repository()
        first = self.record(result, classification)

        held = self.record(bumped, classification)

        self.assertEqual(held.stream_id, alone.stream_id)
        self.assertEqual(held.observation_id, first.observation_id)
        self.assertEqual(self.events_of(held.stream_id), [(FAILURE_HELD, head[1]), observation])
        self.assertEqual(held.diagnostics[:-1], alone.diagnostics)

    def test_a_rerun_of_a_hold_beneath_no_recorded_failure_is_refused(self) -> None:
        # A hold is written only beneath a recorded failure, so a rerun that finds none above
        # the reading's own hold is reading history no writer wrote, and nothing is written.
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        self.record(result, classification)
        bumped = replace(result, artifact=replace(artifact, parser_version=SARIF_NEXT))
        hold = self.record(bumped, classification)
        (_, head), observation = self.events_of(hold.stream_id)
        # Version 3's recorded failure of the same observation, restaged below as a hold.
        self.fresh_repository()
        above = self.record(
            replace(result, artifact=replace(artifact, parser_version=SARIF_AFTER_NEXT)),
            classification,
        ).stream_id
        (_, above_head), above_observation = self.events_of(above)
        shapes = {
            "no stream above it": (
                [],
                failure_hold_orphan_message(hold.stream_id, hold.observation_id, None),
            ),
            "a hold above it": (
                [(above, (FAILURE_HELD, above_head)), (above, above_observation)],
                failure_hold_orphan_message(above, hold.observation_id, None),
            ),
        }
        for label, (staged, message) in shapes.items():
            with self.subTest(label):
                self.fresh_repository()
                versions: dict[str, int] = {}
                for stream_id, (event_type, payload) in (
                    *staged,
                    (hold.stream_id, (FAILURE_HELD, head)),
                    (hold.stream_id, observation),
                ):
                    version = versions.get(stream_id, 0)
                    self.append_unchecked(stream_id, event_type, payload, expected_version=version)
                    versions[stream_id] = version + 1
                sequence = self.latest_sequence

                with self.assertRaises(HistoryError) as caught:
                    self.record(bumped, classification)

                self.assertEqual(str(caught.exception), message)
                self.assertEqual(self.latest_sequence, sequence)

    def test_a_holder_whose_stream_id_names_no_reading_is_refused_as_history(self) -> None:
        # The holder is found by the digest's prefix alone. The writer folds the store before
        # it writes a hold, so a malformed holder is a HistoryError and nothing is written.
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        self.record(result, classification)
        stream_id = self.repository.read_all()[0].stream_id
        events = self.events_of(stream_id)
        prefix = f"failure/{artifact.digest_sha256}/{artifact.parser_name}"
        for holder in (prefix, f"{prefix}/1/extra"):
            with self.subTest(holder=holder):
                self.fresh_repository()
                for version, (event_type, payload) in enumerate(events):
                    self.append_unchecked(holder, event_type, payload, expected_version=version)
                sequence = self.latest_sequence
                bumped = replace(result, artifact=replace(artifact, parser_version=SARIF_NEXT))

                with self.assertRaises(HistoryError) as caught:
                    self.record(bumped, classification)

                self.assertIn(f"stream {holder!r} names no failed reading", str(caught.exception))
                self.assertEqual(self.latest_sequence, sequence)

    def test_a_refused_hold_inside_a_callers_transaction_writes_nothing(self) -> None:
        # A caller's open transaction makes the writer's own scope a no-op, so only folding
        # before the append keeps a caller that catches the refusal from committing a hold.
        result, classification = self.read(TRUNCATED)
        artifact = result.artifact
        assert artifact is not None
        self.record(result, classification)
        events = self.events_of(self.repository.read_all()[0].stream_id)
        holder = f"failure/{artifact.digest_sha256}/{artifact.parser_name}"
        self.fresh_repository()
        for version, (event_type, payload) in enumerate(events):
            self.append_unchecked(holder, event_type, payload, expected_version=version)
        sequence = self.latest_sequence
        schema = self.repository.store.schema_version
        bumped = replace(result, artifact=replace(artifact, parser_version=SARIF_NEXT))

        with self.repository.transaction(), self.assertRaises(HistoryError):
            self.record(bumped, classification)

        self.assertEqual(self.latest_sequence, sequence)
        self.assertEqual(self.repository.store.schema_version, schema)
        self.assertEqual({event.stream_id for event in self.repository.read_all()}, {holder})

    def test_record_ingest_still_refuses_a_failed_reading(self) -> None:
        for path in (TRUNCATED, INVALID_RULES):
            with self.subTest(path=path.name):
                result = ingest_stig_artifact(path, ingested_at=INGESTED_AT)

                with self.assertRaises(HistoryError):
                    record_ingest(
                        self.repository,
                        result,
                        metadata=self.metadata,
                        ingested_at=INGESTED_AT,
                    )

                self.assertEqual(self.latest_sequence, 0)
                self.assertEqual(self.repository.store.schema_version, 1)

    def test_a_side_record_head_holds_only_its_own_notice(self) -> None:
        # The artifact imported, so its stream already carries `execution_unsuccessful`;
        # repeating it on the failure head would report it twice on replay.
        result, classification = self.read(INVOCATION)
        self.assertTrue(classification.side_record)
        ingested = record_ingest(
            self.repository, result, metadata=self.metadata, ingested_at=INGESTED_AT
        )

        outcome = self.record(result, classification)

        self.assertIs(outcome.failure_class, FailureClass.EXECUTION)
        (_head_type, head), (_observation_type, observation) = self.events_of(outcome.stream_id)
        self.assertEqual(
            [item["code"] for item in head["diagnostics"]],
            ["detection_failure_recorded"],
        )
        self.assertEqual(head["clock"], "invocation")
        self.assertEqual(head["failureCodes"], ["execution_unsuccessful"])
        self.assertEqual(head["ingestedAt"], iso_utc(INGESTED_AT))
        self.assertEqual(parse_utc(observation["observed_at"]), INVOCATION_CLOCK)
        self.assertEqual(parse_utc(observation["ingested_at"]), INGESTED_AT)
        artifact_head = self.repository.read_stream(ingested.stream_id)[0].payload
        self.assertIn(
            "execution_unsuccessful",
            [item["code"] for item in artifact_head["diagnostics"]],
        )

    def test_the_head_names_the_failure_the_way_its_observation_does(self) -> None:
        hidden = chr(0x200B)
        path = self.workspace / f"scan{hidden}.sarif"
        path.write_bytes(TRUNCATED.read_bytes())
        result, classification = self.read(path)
        artifact = result.artifact
        assert artifact is not None
        self.assertIn(hidden, artifact.name)

        outcome = self.record(result, classification)

        (_head_type, head), (_observation_type, observation) = self.events_of(outcome.stream_id)
        self.assertEqual(head["name"], observation["source_metadata"]["artifact.name"])
        self.assertNotIn(hidden, head["name"])
        self.assertTrue(all(hidden not in item["location"] for item in head["diagnostics"]))

    def test_an_unmintable_or_foreign_classification_is_refused(self) -> None:
        result, classification = self.read(TRUNCATED)
        _other, foreign = self.read(INVALID_RULES)
        refused = {
            "unmintable": (classification.read_elsewhere(), "only a mintable"),
            "foreign": (foreign, "classification does not describe this result"),
        }
        for label, (given, message) in refused.items():
            with self.subTest(label):
                with self.assertRaises(HistoryError) as caught:
                    self.record(result, given)

                self.assertIn(message, str(caught.exception))
                self.assertEqual(self.latest_sequence, 0)
                self.assertEqual(self.repository.store.schema_version, 1)

        with self.assertRaises(ValueError):
            self.record(result, classification, ingested_at=INGESTED_AT.replace(tzinfo=None))
        self.assertEqual(self.latest_sequence, 0)

    def test_a_failure_recorded_inside_a_callers_transaction_rolls_back_with_it(self) -> None:
        result, classification = self.read(TRUNCATED)

        with self.assertRaises(RuntimeError), self.repository.transaction():
            self.record(result, classification)
            raise RuntimeError("the caller's run fails after the failure was written")

        self.assertEqual(self.latest_sequence, 0)
        self.assertEqual(self.repository.store.schema_version, 1)


class FailureHistoryTests(WriterFixture):
    """Failure streams read back: whole, once, and into correlation (ADR 0014)."""

    def record_failed(self, path: Path, *, ingested_at: datetime = INGESTED_AT) -> FailureOutcome:
        """Record one failed reading the way `ingest --record-failed-imports` does."""

        result = ingest_stig_artifact(path, ingested_at=ingested_at)
        classification = classify_ingest(result)
        assert classification is not None
        return record_failure(
            self.repository,
            result,
            classification,
            metadata=self.metadata,
            ingested_at=ingested_at,
        )

    def stage(self, stream_id: str, events: Sequence[tuple[str, Mapping[str, Any]]]) -> None:
        """Append events to one new stream underneath the repository, in order."""

        for version, (event_type, payload) in enumerate(events):
            self.append_unchecked(stream_id, event_type, payload, expected_version=version)

    def recorded_pair(self, path: Path = TRUNCATED) -> tuple[str, dict[str, Any], dict[str, Any]]:
        """Record one failed log's failure in a scratch log and return its stream.

        The fixture's own store stays empty, so a test stages exactly the shape it is
        about from payloads the writer really produces.
        """

        store = SQLiteEventStore(":memory:")
        self.addCleanup(store.close)
        scratch, self.repository = self.repository, EventRepository(store)
        try:
            outcome = self.record_failed(path)
            head, observation = self.repository.read_stream(outcome.stream_id)
        finally:
            self.repository = scratch
        return outcome.stream_id, dict(head.payload), dict(observation.payload)

    def test_a_recorded_failure_is_current_and_rehydrates_its_system_observation_once(
        self,
    ) -> None:
        # The failure stream's observation is read by the failure reader alone. Read as
        # an artifact stream too, it would be a headless stream outside every rule and
        # rehydrate a second time.
        self.ingest()
        before = rehydrate_observations(self.repository)
        result = ingest_stig_artifact(TRUNCATED, ingested_at=INGESTED_AT)
        classification = classify_ingest(result)
        assert classification is not None and result.artifact is not None
        outcome = self.record_failed(TRUNCATED)

        history = artifact_history(self.repository)
        observations = rehydrate_observations(self.repository)

        self.assertEqual(len(history.current), len(ARTIFACTS))
        self.assertEqual(history.superseded, ())
        self.assertEqual(history.superseded_failures, ())
        self.assertEqual(len(history.current_failures), 1)
        failure = history.current_failures[0]
        self.assertEqual(failure.stream_id, outcome.stream_id)
        self.assertEqual(failure.name, "failed-truncated.sarif")
        self.assertEqual(failure.sha256, result.artifact.digest_sha256)
        self.assertIs(failure.failure_class, FailureClass.PARSE)
        self.assertEqual(failure.failure_codes, ("artifact_parse_failed",))
        self.assertEqual(failure.clock, "as-of")
        self.assertEqual(failure.ingested_at, INGESTED_AT)
        self.assertEqual(
            failure.diagnostics,
            failure_diagnostics(result, classification, name=result.artifact.name),
        )
        self.assertEqual(dict(history.replaced_by), {})
        expected = system_observation_for(
            result, classification, name=result.artifact.name, observed_at=INGESTED_AT
        )
        self.assertEqual(observations, (*before, expected))
        self.assertEqual(audit_history(self.repository), ())

    def test_a_failure_stream_that_is_not_one_head_and_one_observation_is_refused(
        self,
    ) -> None:
        stream_id, head, observation = self.recorded_pair()
        shapes: dict[str, tuple[list[tuple[str, Mapping[str, Any]]], str]] = {
            "head only": ([(FAILURE_RECORDED, head)], "is incomplete"),
            "observation only": ([(OBSERVATION_RECORDED, observation)], "is incomplete"),
            "head twice": (
                [
                    (FAILURE_RECORDED, head),
                    (OBSERVATION_RECORDED, observation),
                    (FAILURE_RECORDED, head),
                ],
                "is overfull",
            ),
            "observation twice": (
                [
                    (FAILURE_RECORDED, head),
                    (OBSERVATION_RECORDED, observation),
                    (OBSERVATION_RECORDED, observation),
                ],
                "is overfull",
            ),
        }
        for label, (events, message) in shapes.items():
            with self.subTest(label):
                store = SQLiteEventStore(":memory:")
                self.addCleanup(store.close)
                self.repository = EventRepository(store)
                self.stage(stream_id, events)

                for read in (artifact_history, rehydrate_observations):
                    with self.assertRaises(HistoryError) as caught:
                        read(self.repository)

                    self.assertIn(message, str(caught.exception))
                    self.assertIn(stream_id, str(caught.exception))

    def test_a_whole_failure_stream_out_of_order_or_at_odds_with_itself_is_refused(
        self,
    ) -> None:
        # One head and one observation, each well formed and naming its own reading, so
        # only the order of the two or what they say about each other is wrong. The writer
        # stores codes sorted, so a head listing them in another order describes a failure
        # its record, read back only in the writer's spelling, cannot.
        stream_id, head, observation = self.recorded_pair()
        two_codes, two_head, two_observation = self.recorded_pair(INVALID_RULES)
        self.assertEqual(two_head["failureCodes"], ["invalid_rules", "no_observations"])
        shapes: dict[str, tuple[str, list[tuple[str, Mapping[str, Any]]], int, str]] = {
            "observation first": (
                stream_id,
                [(OBSERVATION_RECORDED, observation), (FAILURE_RECORDED, head)],
                1,
                f"failure stream {stream_id!r} does not open with its failure.recorded",
            ),
            "another clock in the head": (
                stream_id,
                [
                    (FAILURE_RECORDED, {**head, "clock": "invocation"}),
                    (OBSERVATION_RECORDED, observation),
                ],
                2,
                "records clock 'invocation' in its failure.recorded and failure.clock 'as-of'",
            ),
            "codes out of order in the head": (
                two_codes,
                [
                    (
                        FAILURE_RECORDED,
                        {**two_head, "failureCodes": ["no_observations", "invalid_rules"]},
                    ),
                    (OBSERVATION_RECORDED, two_observation),
                ],
                2,
                "records failureCodes ['no_observations', 'invalid_rules'] in its failure.recorded",
            ),
            "codes out of order in both": (
                two_codes,
                [
                    (
                        FAILURE_RECORDED,
                        {**two_head, "failureCodes": ["no_observations", "invalid_rules"]},
                    ),
                    (
                        OBSERVATION_RECORDED,
                        {
                            **two_observation,
                            "source_metadata": {
                                **two_observation["source_metadata"],
                                "failure.codes": '["no_observations","invalid_rules"]',
                            },
                        },
                    ),
                ],
                2,
                'failure.codes is \'["no_observations","invalid_rules"]\', not the compact',
            ),
        }
        for label, (stream, events, sequence, message) in shapes.items():
            with self.subTest(label):
                store = SQLiteEventStore(":memory:")
                self.addCleanup(store.close)
                self.repository = EventRepository(store)
                self.stage(stream, events)

                for read in (artifact_history, rehydrate_observations):
                    with self.assertRaises(HistoryError) as caught:
                        read(self.repository)

                    self.assertIn(message, str(caught.exception))
                # Staged underneath the repository, the store was never marked schema 2.
                faults = [
                    fault
                    for fault in audit_history(self.repository)
                    if fault.code != "failure_schema_unmarked"
                ]
                self.assertEqual(
                    [(fault.sequence, fault.code) for fault in faults],
                    [(sequence, "failure_stream_mismatch")],
                )
                self.assertIn(message, faults[0].message)

    def test_one_system_observation_on_two_failure_streams_is_refused(self) -> None:
        # Each stream is whole and names its own reading. Only the pair is wrong: the system
        # record's identity is the digest and the instant, never the parser, so reading both
        # would rehydrate one failure twice. The copy's metadata names its own stream's
        # version, which the fingerprint does not cover, so its identity is the original's.
        stream_id, head, observation = self.recorded_pair()
        other = failure_stream_id(head["sha256"], head["parserName"], SARIF_NEXT)
        copied = {
            **observation,
            "source_metadata": {
                **observation["source_metadata"],
                "artifact.parserVersion": SARIF_NEXT,
            },
        }
        self.stage(stream_id, [(FAILURE_RECORDED, head), (OBSERVATION_RECORDED, observation)])
        self.stage(
            other,
            [
                (FAILURE_RECORDED, {**head, "parserVersion": SARIF_NEXT}),
                (OBSERVATION_RECORDED, copied),
            ],
        )

        with self.assertRaises(HistoryError) as caught:
            rehydrate_observations(self.repository)

        self.assertIn(str(observation["observation_id"]), str(caught.exception))
        self.assertIn(stream_id, str(caught.exception))
        self.assertIn(other, str(caught.exception))
        faults = audit_history(self.repository)
        self.assertIn("failure_duplicate_observation", [fault.code for fault in faults])

    def test_a_failure_event_naming_another_reading_is_refused(self) -> None:
        stream_id, head, observation = self.recorded_pair()
        self.stage(
            stream_id,
            [
                (FAILURE_RECORDED, {**head, "parserVersion": SARIF_NEXT}),
                (OBSERVATION_RECORDED, observation),
            ],
        )

        with self.assertRaises(HistoryError) as caught:
            artifact_history(self.repository)

        self.assertIn("is on the wrong stream", str(caught.exception))
        codes = [fault.code for fault in audit_history(self.repository)]
        self.assertIn("failure_stream_mismatch", codes)

    def test_a_failure_stream_written_past_the_repository_leaves_the_store_unmarked(
        self,
    ) -> None:
        # Exactly what the writer records, staged underneath it: the stream is whole and
        # reads, and the audit still names the one thing wrong, the store's schema.
        stream_id, head, observation = self.recorded_pair()
        self.stage(stream_id, [(FAILURE_RECORDED, head), (OBSERVATION_RECORDED, observation)])

        faults = audit_history(self.repository)

        self.assertEqual(len(artifact_history(self.repository).current_failures), 1)
        self.assertEqual([fault.code for fault in faults], ["failure_schema_unmarked"])
        self.assertEqual(faults[0].sequence, 1)
        self.assertIn(stream_id, faults[0].message)

    def test_a_failure_stream_holding_only_its_observation_is_one_fault(self) -> None:
        # Written through the store at the failure schema, since the repository refuses it,
        # so the missing head is the only thing wrong. The observation opens a stream that
        # holds no head, and that stream is incomplete, not out of order as well.
        stream_id, _, observation = self.recorded_pair()
        (record,) = self.repository.store.append(
            stream_id,
            [
                NewEvent(
                    event_type=OBSERVATION_RECORDED,
                    occurred_at=INGESTED_AT,
                    payload=observation,
                    metadata=self.metadata.to_dict(),
                )
            ],
            expected_version=0,
            requires_schema=FAILURE_STREAM_SCHEMA_VERSION,
        )

        faults = audit_history(self.repository)

        self.assertEqual(
            [(fault.sequence, fault.code) for fault in faults],
            [(record.sequence, "failure_incomplete")],
        )
        self.assertIn("found 0 failure record(s) and 1 observation(s)", faults[0].message)

    def test_correlate_opens_one_system_case_per_current_failure_and_attest_skips_it(
        self,
    ) -> None:
        # A system observation carries its own instant, so its case already has a source
        # detection time and an attestation could never reach a report.
        self.ingest([*ARTIFACTS, INVOCATION])
        for path in (TRUNCATED, INVALID_RULES, INVOCATION):
            self.assertTrue(self.record_failed(path).appended)
        failures = (TRUNCATED_CASE, INVALID_RULES_CASE, INVOCATION_CASE)

        created = self.correlate().created
        attested = self.attest()

        for tracking_id in failures:
            with self.subTest(tracking_id):
                self.assertIn(tracking_id, created)
                self.assertIn(tracking_id, attested.not_applicable)
                self.assertNotIn(tracking_id, attested.attested)
        self.assertEqual(self.correlate().created, ())
        invocation = fold_case(self.repository, INVOCATION_CASE)
        self.assertEqual(len(invocation.links), 1)

    def failure_evaluation(self, *dropped: str) -> EvaluationSet:
        """Return the shipped evaluation of the truncated log's failure less some match keys."""

        payload = json.loads((EXAMPLES / "evaluations-failed.json").read_text(encoding="utf-8"))
        entry = payload["evaluations"][2]
        entry["match"] = {key: value for key, value in entry["match"].items() if key not in dropped}
        return evaluations_of({"evaluations": [entry]})

    def test_cases_evaluate_refuses_a_lone_failure_matched_without_its_context_key(
        self,
    ) -> None:
        # The same refusal, with the same text, as the stateless compile: one failure
        # matches the pair now, and the next failure of another digest would make the same
        # file ambiguous.
        self.record_failed(TRUNCATED)
        self.correlate()

        for label, dropped, remedy in (
            ("with sourceType", ("contextKey",), "contextKey"),
            # Moved on purpose in PR 3 step 8: the remedy names each key the entry leaves out.
            ("without sourceType", ("contextKey", "sourceType"), "contextKey and sourceType"),
            # Added in PR 3 step 8: the triple is required, so the pair is refused too.
            ("with contextKey alone", ("sourceType",), "sourceType"),
        ):
            with self.subTest(label):
                evaluations = self.failure_evaluation(*dropped)
                before = self.latest_sequence

                with self.assertRaises(EvaluationMatchError) as caught:
                    self.evaluate(evaluations)

                self.assertEqual(self.latest_sequence, before)
                described = evaluations.entries[0].match.describe()
                self.assertEqual(
                    caught.exception.problems,
                    (
                        f"evaluations[0]: {described} matches the detection process failure "
                        f"{TRUNCATED_CASE}; a detection process failure is matched by "
                        f"sourceRecordId, sourceType and contextKey together, so add {remedy}",
                    ),
                )
        outcome = self.evaluate(self.failure_evaluation())
        self.assertEqual(outcome.evaluations_appended, 1)

    def test_cases_evaluate_names_only_the_keys_an_ambiguous_match_leaves_out(self) -> None:
        # Ambiguity is checked before the lone-failure refusal, exactly as the stateless
        # compile checks it, and the remedy never asks for a key already given.
        hostile = self.write_artifact("hostile.cklb", hostile_checklist(TRUNCATED_SHA256))
        self.ingest([hostile])
        for path in (TRUNCATED, INVALID_RULES):
            self.record_failed(path)
        self.correlate()

        cases = (
            ("sourceType given", ("contextKey",), 2, "add contextKey"),
            ("contextKey given", ("sourceType",), 2, "add sourceType"),
            ("neither given", ("contextKey", "sourceType"), 3, "add contextKey or sourceType"),
        )
        for label, dropped, count, remedy in cases:
            with self.subTest(label):
                with self.assertRaises(EvaluationMatchError) as caught:
                    self.evaluate(self.failure_evaluation(*dropped))

                (problem,) = caught.exception.problems
                self.assertIn(f"matches {count} cases", problem)
                self.assertIn(f"); {remedy} (", problem)


class FailureSupersessionTests(WriterFixture):
    """One digest's artifact and failure streams, split by rules R1 to R5 (ADR 0014).

    The installed parser fails on the truncated log and reads the failed invocation, so a
    reading of the truncated bytes, and every other parser version here, is written as the
    parser that produced it would have written it. Each failure is recorded by the writer
    at its own instant, so each failure stream mints its own system record.
    """

    def setUp(self) -> None:
        super().setUp()
        self.instants = 0
        invocation = ingest_stig_artifact(INVOCATION, ingested_at=INGESTED_AT)
        #: The diagnostics of a reading that still reports the failed invocation.
        self.failed_invocation = invocation.diagnostics

    def fresh_repository(self) -> None:
        """Point the fixture at an empty log, so one scenario cannot see another's streams."""

        store = SQLiteEventStore(":memory:")
        self.addCleanup(store.close)
        self.repository = EventRepository(store)

    def reading(
        self,
        version: str,
        *,
        parser_name: str | None = None,
        source: Path = TRUNCATED,
        diagnostics: Sequence[IngestDiagnostic] = (),
    ) -> str:
        """Record one reading of the source's bytes, holding no findings, through the writer.

        The reading is moved to another parser the way `test_replay`'s `bumped` moves one,
        by replacing fields on the `IngestResult`. Its findings and diagnostics are dropped
        too, because the installed parser cannot read the truncated log at all.
        """

        result = ingest_stig_artifact(source, ingested_at=INGESTED_AT)
        assert result.artifact is not None
        artifact = replace(
            result.artifact,
            parser_name=parser_name or result.artifact.parser_name,
            parser_version=version,
        )
        moved = replace(result, artifact=artifact, observations=(), diagnostics=tuple(diagnostics))
        outcome = record_ingest(
            self.repository, moved, metadata=self.metadata, ingested_at=INGESTED_AT
        )
        self.assertTrue(outcome.appended)
        return outcome.stream_id

    def failure(self, version: str, *, source: Path = TRUNCATED) -> str:
        """Record the source's failed reading as one parser version would have failed it."""

        self.instants += 1
        at = INGESTED_AT + timedelta(minutes=self.instants)
        result = ingest_stig_artifact(source, ingested_at=at)
        assert result.artifact is not None
        moved = replace(result, artifact=replace(result.artifact, parser_version=version))
        if moved.failed_execution_at is not None:
            moved = replace(moved, failed_execution_at=at)
        classification = classify_ingest(moved)
        assert classification is not None
        outcome = record_failure(
            self.repository, moved, classification, metadata=self.metadata, ingested_at=at
        )
        self.assertTrue(outcome.appended)
        return outcome.stream_id

    def split(self) -> tuple[list[str], list[str], list[str], list[str]]:
        """Return the current and superseded artifact streams, then the failure streams."""

        history = artifact_history(self.repository)
        return (
            [record.stream_id for record in history.current],
            [record.stream_id for record in history.superseded],
            [record.stream_id for record in history.current_failures],
            [record.stream_id for record in history.superseded_failures],
        )

    def replacements(self) -> dict[str, str]:
        """Map each superseded artifact stream to the stream that replaced it."""

        history = artifact_history(self.repository)
        return {stream: record.stream_id for stream, record in history.replaced_by.items()}

    def test_a_newer_parser_that_cannot_read_the_bytes_replaces_the_reading(self) -> None:
        # R2: the report names the failure rather than an older parser's findings.
        one = self.reading("1")
        two = self.failure("2")

        self.assertEqual(self.split(), ([], [one], [two], []))
        self.assertEqual(self.replacements(), {one: two})

    def test_a_reading_at_the_failed_version_or_later_resolves_the_failure(self) -> None:
        # R3. At an equal version the reading wins whichever was recorded first: no
        # sequence breaks the tie, and a failure never replaces a reading at its version.
        for failed, read, failure_first in (
            ("1", "2", True),
            ("1", "1", True),
            ("1", "1", False),
            ("1.0", "1", False),
        ):
            with self.subTest(failed=failed, read=read, failure_first=failure_first):
                self.fresh_repository()
                if failure_first:
                    failure = self.failure(failed)
                    reading = self.reading(read)
                else:
                    reading = self.reading(read)
                    failure = self.failure(failed)

                self.assertEqual(self.split(), ([reading], [], [], [failure]))
                self.assertEqual(self.replacements(), {})

    def test_reads_and_failures_alternating_leave_the_newest_current(self) -> None:
        # The worked example: V1 reads, V2 fails, V3 reads, V4 fails. A failure V3
        # resolved stays resolved once V3 is itself replaced, because R3 counts every
        # reading of the digest, current or not.
        v1 = self.reading("1")
        v2 = self.failure("2")
        self.assertEqual(self.split(), ([], [v1], [v2], []))

        v3 = self.reading("3")
        self.assertEqual(self.split(), ([v3], [v1], [], [v2]))
        self.assertEqual(self.replacements(), {v1: v3})

        v4 = self.failure("4")
        self.assertEqual(self.split(), ([], [v1, v3], [v4], [v2]))
        self.assertEqual(self.replacements(), {v1: v4, v3: v4})

    def test_a_failure_a_reading_resolved_stays_resolved_when_a_newer_parser_fails(
        self,
    ) -> None:
        v1 = self.failure("1")
        v2 = self.reading("2")
        v3 = self.failure("3")

        self.assertEqual(self.split(), ([], [v2], [v3], [v1]))
        self.assertEqual(self.replacements(), {v2: v3})

    def test_a_failure_replaces_readings_only_when_its_parser_read_them_all(self) -> None:
        # Another parser still reads these bytes, so a newer version of this one failing
        # says nothing against the bytes: the newest reading stays current and the failure
        # is resolved by the other parser's reading (R2's condition, then R3).
        other = self.reading("1", parser_name="complyroll.other")
        one = self.reading("1")
        two = self.failure("2")

        self.assertEqual(self.split(), ([one], [other], [], [two]))
        self.assertEqual(self.replacements(), {other: one})

    def test_a_reading_under_another_parser_resolves_a_failure_at_any_version(self) -> None:
        failure = self.failure("5")
        reading = self.reading("1", parser_name="complyroll.other")

        self.assertEqual(self.split(), ([reading], [], [], [failure]))

    def test_an_execution_failure_outlives_every_reading_of_the_failed_invocation(
        self,
    ) -> None:
        # R4. A side record's own reading carries `execution_unsuccessful`, so it cannot
        # resolve the failure, and neither can a parser upgrade reading the same failed
        # run, nor a clean reading under another parser. Only this parser reading the
        # bytes as a successful run does.
        side = self.reading("1", source=INVOCATION, diagnostics=self.failed_invocation)
        failure = self.failure("1", source=INVOCATION)
        self.assertEqual(self.split(), ([side], [], [failure], []))

        upgraded = self.reading("2", source=INVOCATION, diagnostics=self.failed_invocation)
        self.assertEqual(self.split(), ([upgraded], [side], [failure], []))

        elsewhere = self.reading("3", parser_name="complyroll.other", source=INVOCATION)
        self.assertEqual(self.split(), ([elsewhere], [side, upgraded], [failure], []))

        clean = self.reading("4", source=INVOCATION)
        self.assertEqual(self.split(), ([clean], [side, upgraded, elsewhere], [], [failure]))

    def test_failures_never_supersede_one_another(self) -> None:
        # R5: two parser versions failing on the same bytes are two current failures.
        one = self.failure("1")
        two = self.failure("2")

        self.assertEqual(self.split(), ([], [], [one, two], []))

    def test_one_comparison_orders_every_stream_of_a_digest(self) -> None:
        # One version that is not numeric makes the whole digest compare as text, failure
        # streams included. Comparing the readings numerically here would elect 10, which
        # `1x` then replaces under text order (R2) while `9` resolves `1x` (R3), and
        # the bytes would leave the report altogether.
        nine = self.reading("9")
        ten = self.reading("10")
        odd = self.failure("1x")

        self.assertEqual(self.split(), ([nine], [ten], [], [odd]))

    def test_every_digest_keeps_one_current_stream_whatever_was_recorded(self) -> None:
        # The split never empties a digest, never names a superseded stream as a
        # replacement, and replaces every superseded reading, over every order of up to
        # three distinct reads and failures across numeric and text versions.
        steps = [(kind, version) for kind in ("read", "fail") for version in ("1", "2", "1x")]
        for size in range(1, 4):
            for scenario in itertools.permutations(steps, size):
                with self.subTest(scenario=scenario):
                    self.fresh_repository()
                    for kind, version in scenario:
                        if kind == "read":
                            self.reading(version)
                        else:
                            self.failure(version)

                    current, superseded, current_failures, _ = self.split()
                    replacements = self.replacements()

                    self.assertTrue(current or current_failures)
                    self.assertEqual(sorted(replacements), sorted(superseded))
                    for replacement in replacements.values():
                        self.assertIn(replacement, [*current, *current_failures])

    def elsewhere(self, version: str, failure_class: FailureClass | None) -> str | None:
        """Return the stream `reading_elsewhere` names against the truncated log failing."""

        holder = reading_elsewhere(
            artifact_history(self.repository),
            TRUNCATED_SHA256,
            parser_name="complyroll.sarif",
            parser_version=version,
            failure_class=failure_class,
        )
        return None if holder is None else holder.stream_id

    def test_ingest_refuses_exactly_the_failures_the_fold_supersedes_at_birth(self) -> None:
        # Given the class, a parse failure is refused exactly when R3 would supersede it
        # once recorded, over every order of up to two earlier reads and failures under
        # two parser names and numeric and text versions. Without the class, some of those
        # failures are recorded and superseded at birth.
        steps = [
            *(("read", name, version) for name in (None, "complyroll.other") for version in "12"),
            ("read", None, "1x"),
            *(("fail", None, version) for version in ("1", "2", "1x")),
        ]
        missed = 0
        for size in range(3):
            for scenario in itertools.permutations(steps, size):
                for candidate in ("1", "2", "1x"):
                    if ("fail", None, candidate) in scenario:
                        continue
                    with self.subTest(scenario=scenario, candidate=candidate):
                        self.fresh_repository()
                        for kind, name, version in scenario:
                            if kind == "read":
                                self.reading(version, parser_name=name)
                            else:
                                self.failure(version)
                        refused = self.elsewhere(candidate, FailureClass.PARSE)
                        unclassed = self.elsewhere(candidate, None)

                        failure = self.failure(candidate)

                        superseded_at_birth = failure in self.split()[3]
                        self.assertEqual(refused is not None, superseded_at_birth)
                        missed += superseded_at_birth and unclassed is None
        self.assertGreater(missed, 0)

    def test_a_version_that_turns_the_digest_to_text_order_is_weighed_in_that_order(
        self,
    ) -> None:
        # Version 10 is current while every version compares as a number. A failure at 10a
        # turns the digest to text order, where 9 follows it, so 9 would supersede it at
        # birth and become current again in place of 10.
        nine = self.reading("9")
        ten = self.reading("10")
        self.assertEqual(self.split(), ([ten], [nine], [], []))

        self.assertIsNone(self.elsewhere("10a", None))
        self.assertEqual(self.elsewhere("10a", FailureClass.PARSE), nine)

        failure = self.failure("10a")
        self.assertEqual(self.split(), ([nine], [ten], [], [failure]))

    def test_a_superseded_reading_decides_how_the_refusal_compares(self) -> None:
        # 10-rc is superseded, yet it turns the digest to text order, where the current 9
        # follows a failure at 10. Comparing the current readings alone would be numeric.
        nine = self.reading("9")
        rc = self.reading("10-rc")
        self.assertEqual(self.split(), ([nine], [rc], [], []))

        for failure_class in (None, FailureClass.PARSE):
            with self.subTest(failure_class=failure_class):
                self.assertEqual(self.elsewhere("10", failure_class), nine)

    def test_a_failure_stream_decides_how_the_refusal_compares(self) -> None:
        # The superseded failure at 10-rc turns the digest to text order just as a reading
        # would, so the current 9 keeps a failure at 10 out.
        nine = self.reading("9")
        rc = self.failure("10-rc")
        self.assertEqual(self.split(), ([nine], [], [], [rc]))

        for failure_class in (None, FailureClass.PARSE):
            with self.subTest(failure_class=failure_class):
                self.assertEqual(self.elsewhere("10", failure_class), nine)

    def test_a_resolved_failure_opens_no_case(self) -> None:
        self.failure("1")
        self.reading("2")

        self.assertEqual(rehydrate_observations(self.repository), ())
        self.assertEqual(self.correlate().created, ())


def _split_streams_ff88db1(
    artifacts: Sequence[_ArtifactStreamView],
    failures: Sequence[_FailureStreamView],
) -> _StreamSplit:
    """Split one log's streams under R1 to R5 alone, word for word as `ff88db1` did.

    The reference `NoHoldSplitTests` compares the fold against: the split before R6 (ADR
    0014, amendment 2026-10-13), kept here so the claim that a log with no hold splits as it
    did is checked against the old code rather than restated.
    """

    readings: dict[str, list[_ArtifactStreamView]] = {}
    heads: dict[str, ArtifactRecord] = {}
    for view in artifacts:
        if view.record is not None:
            readings.setdefault(view.record.sha256, []).append(view)
            heads[view.stream_id] = view.record
    failed: dict[str, list[_FailureStreamView]] = {}
    for failure in failures:
        failed.setdefault(failure.record.sha256, []).append(failure)

    replaced_by: dict[str, ArtifactRecord | FailureRecord] = {}
    superseded: set[str] = set()
    for digest in sorted(readings.keys() | failed.keys()):
        digest_readings = readings.get(digest, [])
        digest_failures = failed.get(digest, [])
        records = [heads[view.stream_id] for view in digest_readings]
        versions = [record.parser_version for record in records]
        versions.extend(failure.record.parser_version for failure in digest_failures)
        numeric = all(_is_numeric_version(version) for version in versions)
        if digest_readings:
            replaced_by.update(
                _replaced_readings(digest_readings, digest_failures, heads, numeric=numeric)
            )
        superseded.update(
            failure.stream_id
            for failure in digest_failures
            if _failure_is_superseded(failure.record, records, numeric=numeric)
        )
    superseded.update(replaced_by)
    return _StreamSplit(
        current=tuple(view for view in artifacts if view.stream_id not in superseded),
        superseded=tuple(view for view in artifacts if view.stream_id in superseded),
        current_failures=tuple(view for view in failures if view.stream_id not in superseded),
        superseded_failures=tuple(view for view in failures if view.stream_id in superseded),
        replaced_by=replaced_by,
    )


class NoHoldSplitTests(FailureSupersessionTests):
    """R6 changes nothing in a log with no hold (ADR 0014, amendment 2026-10-13).

    Every scenario `FailureSupersessionTests` writes runs again here, and each time one
    reads the split, the same log is also split by `_split_streams_ff88db1`. With no hold,
    no two standing failure streams of a digest hold one observation, so R6 leaves nothing
    dormant and the two splits agree stream for stream and replacement for replacement.
    """

    def assert_split_as_before(self) -> None:
        artifacts = _read_artifact_streams(self.repository)
        failures = _read_failure_streams(self.repository)
        split = _split_streams(artifacts, failures)

        self.assertEqual((split.dormant_failures, split.carried_by), ((), {}))
        self.assertEqual(split, _split_streams_ff88db1(artifacts, failures))

    def split(self) -> tuple[list[str], list[str], list[str], list[str]]:
        self.assert_split_as_before()
        return super().split()

    def replacements(self) -> dict[str, str]:
        self.assert_split_as_before()
        return super().replacements()


class HeldFailureTests(WriterFixture):
    """R6: one failure several streams of a digest hold is carried by one of them (ADR 0014).

    Under the hold amendment (2026-10-13) a failed reading whose system observation another
    failure stream already holds is stored on its own stream, beneath that one, as a hold.
    Each holder here is recorded by the writer and each hold is written by `record_hold`, as
    the amendment's writer writes one, so every store is one the repository accepts unless
    a test stages it underneath. Every failure of one digest here fails at one instant, so
    each of them mints the same system observation.
    """

    OTHER = "complyroll.other"

    def fresh_repository(self) -> None:
        """Point the fixture at an empty log, so one shape cannot see another's streams."""

        store = SQLiteEventStore(":memory:")
        self.addCleanup(store.close)
        self.repository = EventRepository(store)

    def failed(
        self,
        version: str,
        *,
        parser_name: str | None = None,
        source: Path = TRUNCATED,
        at: datetime = INGESTED_AT,
    ) -> IngestResult:
        """Return the source's reading as `parser_name` at `version` would have made it."""

        result = ingest_stig_artifact(source, ingested_at=at)
        assert result.artifact is not None
        artifact = replace(
            result.artifact,
            parser_name=parser_name or result.artifact.parser_name,
            parser_version=version,
        )
        return replace(result, artifact=artifact)

    def parse_failed(self, version: str, *, at: datetime) -> IngestResult:
        """Return the failed invocation's log as a parser that cannot parse it would read it."""

        error = IngestDiagnostic(
            level=DiagnosticLevel.ERROR,
            code="artifact_parse_failed",
            message="the log does not parse",
        )
        return replace(
            self.failed(version, source=INVOCATION, at=at),
            observations=(),
            diagnostics=(error,),
            failed_execution_at=None,
        )

    def record(self, result: IngestResult) -> str:
        """Record one failed reading through the writer, which records the failure."""

        classification = classify_ingest(result)
        assert classification is not None
        outcome = record_failure(
            self.repository,
            result,
            classification,
            metadata=self.metadata,
            ingested_at=INGESTED_AT,
        )
        self.assertTrue(outcome.appended)
        return outcome.stream_id

    def hold(self, result: IngestResult, *, at: datetime = INGESTED_AT) -> str:
        """Write one failed reading as a hold beneath the failure holding its observation."""

        return record_hold(self.repository, result, metadata=self.metadata, ingested_at=at)

    def reading(
        self, version: str, *, parser_name: str | None = None, source: Path = TRUNCATED
    ) -> str:
        """Record one clean reading of the source's bytes, holding no findings."""

        result = self.failed(version, parser_name=parser_name, source=source)
        clean = replace(result, observations=(), diagnostics=(), failed_execution_at=None)
        outcome = record_ingest(
            self.repository, clean, metadata=self.metadata, ingested_at=INGESTED_AT
        )
        self.assertTrue(outcome.appended)
        return outcome.stream_id

    def split(self) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
        """Return the current and superseded artifact streams, then the failure streams.

        The failure streams come current, superseded, then dormant.
        """

        history = artifact_history(self.repository)
        return (
            [record.stream_id for record in history.current],
            [record.stream_id for record in history.superseded],
            [record.stream_id for record in history.current_failures],
            [record.stream_id for record in history.superseded_failures],
            [record.stream_id for record in history.dormant_failures],
        )

    def carriers(self) -> dict[str, str]:
        """Map each dormant failure stream to the stream carrying its failure."""

        history = artifact_history(self.repository)
        return {stream: record.stream_id for stream, record in history.carried_by.items()}

    def replacements(self) -> dict[str, str]:
        """Map each superseded artifact stream to the stream that replaced it."""

        history = artifact_history(self.repository)
        return {stream: record.stream_id for stream, record in history.replaced_by.items()}

    def observation_of(self, stream_id: str) -> dict[str, Any]:
        """Return the system observation one failure stream stores."""

        (stored,) = [
            record
            for record in self.repository.read_stream(stream_id)
            if record.event_type == OBSERVATION_RECORDED
        ]
        return dict(stored.payload)

    def rehydrated(self) -> list[dict[str, Any]]:
        return [item.to_canonical_dict() for item in rehydrate_observations(self.repository)]

    def faults(self) -> list[tuple[int, str, str]]:
        """Return every fault the audit reports, as its sequence, code and message."""

        return [
            (fault.sequence, fault.code, fault.message) for fault in audit_history(self.repository)
        ]

    def scratch_pair(self, version: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
        """Record the truncated log failing under `version` in a scratch log, and return it.

        Returns the stream, its head and its system observation. The fixture's own log is
        left as it was, so a test stages exactly the shape it is about, past the repository,
        from payloads the writer really writes. Every version fails at `INGESTED_AT`, so every
        pair holds the same system observation.
        """

        store = SQLiteEventStore(":memory:")
        self.addCleanup(store.close)
        scratch, self.repository = self.repository, EventRepository(store)
        try:
            stream_id = self.record(self.failed(version))
            head, observation = self.repository.read_stream(stream_id)
        finally:
            self.repository = scratch
        return stream_id, dict(head.payload), dict(observation.payload)

    def stage(
        self,
        stream_id: str,
        events: Sequence[tuple[str, Mapping[str, Any]]],
        *,
        after: int = 0,
        requires_schema: int = HELD_FAILURE_SCHEMA_VERSION,
    ) -> list[int]:
        """Append events to one stream past the repository, one at a time, in order.

        `after` is the version the stream is already at, so two streams can interleave, and
        `requires_schema` is the schema the store is marked forward to, as the repository
        marks it for a hold. Returns each event's sequence.
        """

        sequences: list[int] = []
        for offset, (event_type, payload) in enumerate(events):
            (record,) = self.repository.store.append(
                stream_id,
                [
                    NewEvent(
                        event_type=event_type,
                        occurred_at=INGESTED_AT,
                        payload=dict(payload),
                        metadata=self.metadata.to_dict(),
                    )
                ],
                expected_version=after + offset,
                requires_schema=requires_schema,
            )
            sequences.append(record.sequence)
        return sequences

    def test_a_hold_beneath_a_standing_holder_is_dormant(self) -> None:
        # While the holder stands it carries the failure, so the report is the one it was
        # before the hold: the hold is neither current nor superseded and adds no record.
        holder = self.record(self.failed("1"))
        hold = self.hold(self.failed("2"))

        history = artifact_history(self.repository)
        self.assertEqual(self.split(), ([], [], [holder], [], [hold]))
        self.assertEqual(self.carriers(), {hold: holder})
        self.assertEqual(history.carried_by[hold], history.current_failures[0])
        self.assertEqual(history.dormant_failures[0].parser_version, "2")
        self.assertEqual(
            self.observation_of(hold)["observation_id"],
            self.observation_of(holder)["observation_id"],
        )
        self.assertEqual(self.rehydrated(), [self.observation_of(holder)])
        self.assertEqual(audit_history(self.repository), ())
        self.assertEqual(self.repository.store.schema_version, HELD_FAILURE_SCHEMA_VERSION)

    def test_a_hold_carries_once_a_reading_supersedes_its_holder(self) -> None:
        # R3 retires the holder for a reading at its version and leaves the hold, a version
        # newer, standing, so the hold carries: its own record is rehydrated, under the
        # holder's identity, and R2 retires the reading in favour of it.
        holder = self.record(self.failed("1"))
        hold = self.hold(self.failed("2"))
        reading = self.reading("1")

        self.assertEqual(self.split(), ([], [reading], [hold], [holder], []))
        self.assertEqual(self.carriers(), {})
        self.assertEqual(self.replacements(), {reading: hold})
        self.assertEqual(self.rehydrated(), [self.observation_of(hold)])
        self.assertEqual(self.rehydrated()[0]["source_metadata"]["artifact.parserVersion"], "2")
        self.assertEqual(audit_history(self.repository), ())

    def test_the_earliest_standing_hold_carries_and_the_next_takes_over_when_it_falls(
        self,
    ) -> None:
        holder = self.record(self.failed("1"))
        second = self.hold(self.failed("2"))
        third = self.hold(self.failed("3"))
        self.assertEqual(self.split(), ([], [], [holder], [], [second, third]))
        self.assertEqual(self.carriers(), {second: holder, third: holder})

        one = self.reading("1")
        self.assertEqual(self.split(), ([], [one], [second], [holder], [third]))
        self.assertEqual(self.carriers(), {third: second})
        # R2 weighs the carrier, never the dormant hold at the newest version.
        self.assertEqual(self.replacements(), {one: second})

        two = self.reading("2")
        self.assertEqual(self.split(), ([], [one, two], [third], [holder, second], []))
        self.assertEqual(self.replacements(), {one: third, two: third})

        three = self.reading("3")
        self.assertEqual(self.split(), ([three], [one, two], [], [holder, second, third], []))
        self.assertEqual(self.replacements(), {one: three, two: three})

    def test_r2_never_weighs_a_dormant_hold_and_weighs_a_carrying_one(self) -> None:
        # Weighed while dormant, the hold at 3 would retire the reading in favour of a
        # failure the report does not carry, and `artifact_superseded_by_failure` would name
        # it. Once the holder falls the hold carries, and R2 weighs it like any failure.
        one = self.reading("1")
        holder = self.record(self.failed("2"))
        hold = self.hold(self.failed("3"))
        self.assertEqual(self.split(), ([], [one], [holder], [], [hold]))
        self.assertEqual(self.replacements(), {one: holder})

        two = self.reading("2")
        self.assertEqual(self.split(), ([], [one, two], [hold], [holder], []))
        self.assertEqual(self.replacements(), {one: hold, two: hold})

    def test_a_hold_at_a_version_that_is_not_numeric_turns_its_digest_to_text_order(
        self,
    ) -> None:
        # Holds join the numeric decision, so a hold at 10a is never compared as a number.
        # Text order moves W from 10 to 9 while the holder stands, as a recorded failure at
        # 10a would, and 9 then supersedes the hold under R4.
        nine = self.reading("9", source=INVOCATION)
        ten = self.reading("10", source=INVOCATION)
        holder = self.record(
            pure_execution_failure(self.failed("1", parser_name=self.OTHER, source=INVOCATION))
        )
        self.assertEqual(self.split(), ([ten], [nine], [holder], [], []))

        hold = self.hold(pure_execution_failure(self.failed("10a", source=INVOCATION)))

        self.assertEqual(self.split(), ([nine], [ten], [holder], [hold], []))
        self.assertEqual(self.replacements(), {ten: nine})

    def test_the_fold_and_the_refusal_compare_a_digest_with_a_dormant_hold_one_way(
        self,
    ) -> None:
        # The dormant parse hold at 9-rc1 turns the digest to text order, where 9 follows
        # 10, so the fold's W is 9. `reading_elsewhere` counts the hold too and compares the
        # same way, so a failure under 11, which 9 follows in text order, is kept out by 9.
        # Leaving the dormant hold out would compare numerically and let it in.
        nine = self.reading("9", source=INVOCATION)
        self.reading("10", source=INVOCATION)
        holder = self.record(
            pure_execution_failure(self.failed("1", parser_name=self.OTHER, source=INVOCATION))
        )
        hold = self.hold(self.parse_failed("9-rc1", at=INVOCATION_CLOCK), at=INVOCATION_CLOCK)

        history = artifact_history(self.repository)
        self.assertEqual([record.stream_id for record in history.current], [nine])
        self.assertEqual(self.split()[2:], ([holder], [], [hold]))
        self.assertIs(history.dormant_failures[0].failure_class, FailureClass.PARSE)
        refused = reading_elsewhere(
            history,
            history.current[0].sha256,
            parser_name="complyroll.sarif",
            parser_version="11",
        )
        self.assertIsNotNone(refused)
        assert refused is not None
        self.assertEqual(refused.stream_id, nine)

    def test_the_carrier_is_the_stream_whose_observation_was_recorded_first(self) -> None:
        # Staged past the repository, a hold's head can come before its holder's while its
        # observation comes after the holder's. The holder still holds the observation first,
        # the order `failure_observations_of_digest` names a holder in, so the reader takes
        # the hold, the audit finds nothing, and R6 elects the holder by its observation,
        # not by its head.
        holder, holder_head, holder_observation = self.scratch_pair("1")
        hold, hold_head, hold_observation = self.scratch_pair("2")
        self.stage(hold, [(FAILURE_HELD, hold_head)])
        self.stage(
            holder,
            [(FAILURE_RECORDED, holder_head), (OBSERVATION_RECORDED, holder_observation)],
        )
        self.stage(hold, [(OBSERVATION_RECORDED, hold_observation)], after=1)

        history = artifact_history(self.repository)
        self.assertEqual(self.split(), ([], [], [holder], [], [hold]))
        self.assertEqual(self.carriers(), {hold: holder})
        self.assertLess(history.dormant_failures[0].sequence, history.current_failures[0].sequence)
        self.assertEqual(
            self.repository.failure_observations_of_digest(hold),
            {holder_observation["observation_id"]: holder},
        )
        self.assertEqual(self.rehydrated(), [holder_observation])
        self.assertEqual(audit_history(self.repository), ())

    def test_a_hold_with_no_recorded_failure_above_it_is_refused_and_named_once(self) -> None:
        # Staged past the repository, a hold can hold its observation first, sit beneath
        # another hold, or sit beneath a stream its own observation opens. The reader refuses
        # the first such hold it meets, and the audit names each, once a stream, at the
        # observation that shows it. A recorded failure after a hold of its observation is
        # a duplicate of that hold.
        holder, holder_head, holder_observation = self.scratch_pair("1")
        hold, hold_head, hold_observation = self.scratch_pair("2")
        third, third_head, third_observation = self.scratch_pair("3")
        observation_id = holder_observation["observation_id"]
        recorded = [(FAILURE_RECORDED, holder_head), (OBSERVATION_RECORDED, holder_observation)]
        held = [(FAILURE_HELD, hold_head), (OBSERVATION_RECORDED, hold_observation)]
        alone = failure_hold_orphan_message(hold, observation_id, None)
        beneath_an_opener = failure_hold_orphan_message(hold, observation_id, holder)
        shapes: dict[
            str,
            tuple[list[tuple[str, list[tuple[str, Mapping[str, Any]]]]], str, list[Any]],
        ] = {
            "a hold alone": ([(hold, held)], alone, [(2, "failure_hold_orphaned", alone)]),
            "a hold beneath a hold": (
                [
                    (hold, held),
                    (
                        third,
                        [(FAILURE_HELD, third_head), (OBSERVATION_RECORDED, third_observation)],
                    ),
                ],
                alone,
                [
                    (2, "failure_hold_orphaned", alone),
                    (
                        4,
                        "failure_hold_orphaned",
                        failure_hold_orphan_message(third, observation_id, hold),
                    ),
                ],
            ),
            "a hold before its holder": (
                [(hold, held), (holder, recorded)],
                alone,
                [
                    (2, "failure_hold_orphaned", alone),
                    (
                        4,
                        "failure_duplicate_observation",
                        failure_duplicate_observation_message(holder, observation_id, hold),
                    ),
                ],
            ),
            "a hold beneath a stream its observation opens": (
                [(holder, recorded[::-1]), (hold, held)],
                beneath_an_opener,
                [
                    (1, "failure_stream_mismatch", failure_head_order_message(holder)),
                    (4, "failure_hold_orphaned", beneath_an_opener),
                ],
            ),
            "a hold holding its observation twice": (
                [(hold, [*held, (OBSERVATION_RECORDED, hold_observation)])],
                alone,
                [
                    (
                        1,
                        "failure_overfull",
                        f"failure stream {hold!r} is overfull: a failure stream holds one "
                        "failure record and one observation, found 1 failure record(s) and 2 "
                        "observation(s)",
                    ),
                    (2, "failure_hold_orphaned", alone),
                ],
            ),
        }
        for label, (streams, refused, faults) in shapes.items():
            with self.subTest(label):
                self.fresh_repository()
                for stream_id, events in streams:
                    self.stage(stream_id, events)

                for read in (artifact_history, rehydrate_observations):
                    with self.assertRaises(HistoryError) as caught:
                        read(self.repository)

                    self.assertEqual(str(caught.exception), refused)
                self.assertEqual(
                    self.faults(),
                    faults,
                )

    def test_a_stream_holding_both_heads_is_overfull(self) -> None:
        stream_id, head, observation = self.scratch_pair("1")
        sequences = self.stage(
            stream_id,
            [
                (FAILURE_RECORDED, head),
                (OBSERVATION_RECORDED, observation),
                (FAILURE_HELD, head),
            ],
        )
        overfull = (
            f"failure stream {stream_id!r} is overfull: a failure stream holds one failure "
            "record and one observation, found 2 failure record(s) and 1 observation(s)"
        )

        for read in (artifact_history, rehydrate_observations):
            with self.assertRaises(HistoryError) as caught:
                read(self.repository)

            self.assertEqual(str(caught.exception), overfull)
        self.assertEqual(
            self.faults(),
            [(sequences[0], "failure_overfull", overfull)],
        )

    def test_a_hold_head_naming_another_reading_is_refused_and_named(self) -> None:
        # The fold reads a hold's parser and version from its head, as it reads a recorded
        # failure's, so the head is held to its stream id the same way: by the reader, which
        # refuses it at the head, and by the audit, which names it there.
        hold, head, observation = self.scratch_pair("2")
        for label, field, value in (
            ("another parser", "parserName", self.OTHER),
            ("another version", "parserVersion", "3"),
        ):
            with self.subTest(label):
                self.fresh_repository()
                self.record(self.failed("1"))
                stored = {**head, field: value}
                breach = failure_identity_breach(hold, FAILURE_HELD, stored)
                assert breach is not None
                self.assertTrue(breach.startswith(f"{FAILURE_HELD} records digest"))
                sequences = self.stage(
                    hold, [(FAILURE_HELD, stored), (OBSERVATION_RECORDED, observation)]
                )

                for read in (artifact_history, rehydrate_observations):
                    with self.assertRaises(HistoryError) as caught:
                        read(self.repository)

                    self.assertEqual(
                        str(caught.exception),
                        f"event {sequences[0]} is on the wrong stream: {breach}",
                    )
                self.assertEqual(
                    self.faults(),
                    [(sequences[0], "failure_stream_mismatch", breach)],
                )

    def test_a_hold_whose_head_and_record_disagree_is_refused_and_named_as_a_hold(self) -> None:
        # The fold reads a hold's head beside its system record, as it reads a recorded
        # failure's, so a hold whose two events describe two failures is refused by the
        # reader and named by the audit at the record, and both say the head is a hold.
        self.record(self.failed("1"))
        hold, head, observation = self.scratch_pair("2")
        sequences = self.stage(
            hold,
            [(FAILURE_HELD, {**head, "clock": "invocation"}), (OBSERVATION_RECORDED, observation)],
        )
        disagreement = (
            f"failure stream {hold!r} records clock 'invocation' in its failure.held and "
            "failure.clock 'as-of' in its system record; the two describe one failure"
        )

        for read in (artifact_history, rehydrate_observations):
            with self.assertRaises(HistoryError) as caught:
                read(self.repository)

            self.assertEqual(str(caught.exception), disagreement)
        self.assertEqual(
            self.faults(),
            [(sequences[1], "failure_stream_mismatch", disagreement)],
        )

    def test_a_hold_head_its_contract_refuses_is_named_as_a_hold(self) -> None:
        # No stored diagnostic is an ERROR, a hold's head included, and the reader says
        # which kind of head it could not read.
        self.record(self.failed("1"))
        hold, head, observation = self.scratch_pair("2")
        head["diagnostics"] = [{**head["diagnostics"][0], "level": "error"}]
        sequences = self.stage(hold, [(FAILURE_HELD, head), (OBSERVATION_RECORDED, observation)])

        with self.assertRaises(HistoryError) as caught:
            artifact_history(self.repository)

        self.assertTrue(
            str(caught.exception).startswith(
                f"event {sequences[0]} is not a readable failure hold: {FAILURE_HELD} version 1 "
                "payload is invalid: /diagnostics/0/level: enum:"
            )
        )
        self.assertEqual(
            [(fault.sequence, fault.code) for fault in audit_history(self.repository)],
            [(sequences[0], "payload_contract_invalid")],
        )

    def test_a_hold_in_a_store_below_schema_3_is_one_fault_at_the_hold(self) -> None:
        # The repository marks a store 3 in the transaction that writes its first hold, so a
        # hold in a store below 3 was written past it, and a build that reads failure streams
        # but predates holds would open the store and misread the hold. One fault names the
        # store's condition, at the hold, whichever of the two schemas the store is short of.
        holder, holder_head, holder_observation = self.scratch_pair("1")
        hold, hold_head, hold_observation = self.scratch_pair("2")
        for schema in (1, FAILURE_STREAM_SCHEMA_VERSION):
            with self.subTest(schema=schema):
                self.fresh_repository()
                self.stage(
                    holder,
                    [(FAILURE_RECORDED, holder_head), (OBSERVATION_RECORDED, holder_observation)],
                    requires_schema=schema,
                )
                sequences = self.stage(
                    hold,
                    [(FAILURE_HELD, hold_head), (OBSERVATION_RECORDED, hold_observation)],
                    requires_schema=schema,
                )

                self.assertEqual(self.repository.store.schema_version, schema)
                self.assertEqual(
                    self.faults(),
                    [
                        (
                            sequences[0],
                            "failure_schema_unmarked",
                            f"failure stream {hold!r} holds a {FAILURE_HELD} in a store at "
                            f"schema {schema}; a store holding a hold is marked schema 3, so a "
                            "build that cannot read holds refuses it rather than misreading it",
                        )
                    ],
                )
                # The reader reads the log: the schema is the store's condition, not a stream's.
                self.assertEqual(self.split()[2:], ([holder], [], [hold]))


class StorableVersionDigitLimitTests(unittest.TestCase):
    """H3: no version component a store can hold reaches the interpreter's digit limit."""

    def test_no_storable_version_component_reaches_the_int_digit_limit(self) -> None:
        import sys

        from complyroll.events.contracts import _MAX_STREAM_ID_LENGTH
        from complyroll.history.fold import _numeric_version

        longest = _MAX_STREAM_ID_LENGTH - len("failure/") - 64 - 2 - 1
        self.assertEqual(longest, 425)
        self.assertLess(longest, sys.int_info.str_digits_check_threshold)
        previous = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(sys.int_info.str_digits_check_threshold)
        try:
            self.assertEqual(_numeric_version("9" * longest), (int("9" * longest),))
        finally:
            sys.set_int_max_str_digits(previous)


if __name__ == "__main__":
    unittest.main()
