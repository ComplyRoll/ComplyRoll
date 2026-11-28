"""Tests for the published event contracts and the repository that enforces them."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
import uuid
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from complyroll import __version__
from complyroll.adapters import (
    ArtifactProvenance,
    DiagnosticLevel,
    IngestDiagnostic,
    IngestResult,
    classify_ingest,
    system_observation_for,
)
from complyroll.adapters.failures import CLASS_CODES, FAILURE_DIAGNOSTIC_CAP
from complyroll.events import (
    ARTIFACT_IDENTITY_KEYS,
    ARTIFACT_STREAM_EVENT_TYPES,
    CASE_STREAM_EVENT_TYPES,
    CHANGE_GAP_STREAM_EVENT_TYPES,
    CHANGE_STREAM_EVENT_TYPES,
    COVERAGE_STREAM_EVENT_TYPES,
    EVENT_CONTRACTS,
    EVENT_TYPES,
    FAILURE_CODE_VALUES,
    FAILURE_HEAD_TYPES,
    FAILURE_HELD,
    FAILURE_METADATA_KEYS,
    FAILURE_STREAM_EVENT_TYPES,
    HELD_FAILURE_SCHEMA_VERSION,
    METHOD_VALUES,
    READ_PAGE_SIZE,
    RESPONSE_GAP_STREAM_EVENT_TYPES,
    STREAM_EVENT_TYPES,
    TOOL_NAME,
    UNDISPOSED_STATUSES,
    ContractIssue,
    EventContractError,
    EventMetadata,
    EventRepository,
    PendingEvent,
    artifact_identity_breach,
    artifact_stream_components,
    artifact_stream_id,
    canonical_payload_digest,
    case_stream_id,
    coverage_stream_fingerprint,
    coverage_stream_id,
    duplicate_observation_message,
    event_belongs_on_stream,
    failure_duplicate_observation_message,
    failure_head_order_message,
    failure_hold_orphan_message,
    failure_identity_breach,
    failure_record_disagreement,
    failure_stream_components,
    failure_stream_id,
    is_artifact_stream,
    is_case_stream,
    is_coverage_stream,
    is_failure_stream,
    iso_utc,
    metadata_breaches,
    parse_utc,
    require_tracking_id,
    schema_for,
    stream_kind,
    timestamp_pointers_for,
    tracking_id_from_stream,
)
from complyroll.events.contracts import (
    _MAX_STREAM_ID_LENGTH,
    _UTC_TIMESTAMP,
    FAILURE_HELD_V1,
    FAILURE_RECORDED_V1,
    _contract_timestamp_pointers,
    _placement_problem,
    _timestamp_pointers,
)
from complyroll.events.repository import MAX_RENDERED_ISSUES, _unexpected_keys_message
from complyroll.models import (
    Observation,
    ObservationDisposition,
    ResourceRef,
    SourceSeverity,
)
from complyroll.store import (
    SUPPORTED_SCHEMA_VERSION,
    EventConcurrencyError,
    EventConflictError,
    EventRecord,
    NewEvent,
    SQLiteEventStore,
    UnsupportedSchemaError,
)
from complyroll.store.sqlite import SHOWN_LIMIT, bounded, shown

NOW = datetime(2026, 8, 21, 12, 0, tzinfo=UTC)
DIGEST = "a" * 64
TRACKING_ID = "case-0123456789abcdef"
STREAM_ID = f"case/{TRACKING_ID}"
ARTIFACT_STREAM_ID = f"artifact/{DIGEST}/complyroll.cklb/1"
FAILURE_STREAM_ID = f"failure/{DIGEST}/complyroll.sarif/1"
#: A coverage stream: one gap record's SYSTEM identity hash, which is a SHA-256 like `DIGEST`.
COVERAGE_STREAM_ID = f"coverage/{DIGEST}"
#: The same bytes failing under the next parser version: a hold beneath the stream above.
HELD_STREAM_ID = f"failure/{DIGEST}/complyroll.sarif/2"

#: A deterministic run identifier that is also a real one: `run-` plus a canonical
#: version-4 UUID. A fixed word like `run-fixed` used to stand here, which is exactly the
#: shape `EventMetadata` now refuses, and a fixture that could never be stored proves
#: nothing about what is stored.
RUN_ID = "run-00000000-0000-4000-8000-000000000001"

#: The one object in the registry that is deliberately an open map: `source_metadata`
#: carries whatever key/value pairs a source tool published, so its keys cannot be
#: enumerated in advance. Its values are still constrained to strings.
OPEN_MAP_POINTERS = frozenset({"observation.recorded/properties/source_metadata"})

#: Nested objects whose optional fields are intentional, so `required` is a strict
#: subset of `properties` rather than equal to it.
OPTIONAL_FIELD_POINTERS = frozenset(
    {
        "artifact.ingested/properties/diagnostics/items",
        "failure.held/properties/diagnostics/items",
        "failure.recorded/properties/diagnostics/items",
    }
)

#: The longest message an identity check may give, however long the payload value it
#: quotes: each quoted value is cut at 200 characters, and a stream id is at most 500.
IDENTITY_MESSAGE_BOUND = 1024


def observation(**overrides: object) -> Observation:
    """Build one artifact-bound observation whose canonical dictionary is a payload.

    The identifier defaults to the derived one every adapter assigns, because
    `Observation.from_canonical_dict` requires that of an artifact-bound observation
    and a fixture that could never be stored is not a fixture worth validating.
    """

    values: dict[str, object] = {
        "source_type": "cklb",
        "source_tool": "stig-viewer",
        "parser_name": "complyroll.cklb",
        "parser_version": "1",
        "source_record_id": "V-260470",
        "resource": ResourceRef("host-001", "host"),
        "observed_at": None,
        "ingested_at": NOW,
        "disposition": ObservationDisposition.OPEN,
        "source_severity": SourceSeverity.HIGH,
        "source_artifact_digest": DIGEST,
        "source_artifact_name": "ubuntu-host.cklb",
        "context_key": "Canonical Ubuntu 24.04 LTS STIG",
    }
    values.update(overrides)
    stated = values.pop("observation_id", None)
    built = Observation(observation_id="obs-placeholder", **values)  # type: ignore[arg-type]
    identifier = built.derived_observation_id if stated is None else stated
    return replace(built, observation_id=identifier)  # type: ignore[arg-type]


GOOD_PAYLOADS: dict[str, dict[str, Any]] = {
    "artifact.ingested": {
        "name": "ubuntu-host.cklb",
        "sha256": DIGEST,
        "sizeBytes": 4096,
        "mediaType": "application/json",
        "parserName": "complyroll.cklb",
        "parserVersion": "1",
        "ingestedAt": "2026-08-21T12:00:00Z",
        "observationCount": 6,
        "diagnostics": [
            {
                "level": "warning",
                "code": "source_timestamp_missing",
                "message": "the checklist declares no scan time",
                "location": "ubuntu-host.cklb",
            }
        ],
    },
    "observation.recorded": observation().to_canonical_dict(),
    "case.created": {
        "trackingId": TRACKING_ID,
        "sourceType": "cklb",
        "sourceRecordId": "V-260470",
        "contextKey": "Canonical Ubuntu 24.04 LTS STIG",
        "title": "Inactive accounts are not disabled",
        "description": "Inactive accounts are not disabled on the shared host.",
        "createdAt": "2026-08-21T12:00:00Z",
    },
    "case.observation_linked": {
        "observationId": "obs-001",
        "resourceId": "host-001",
        "resourceType": "host",
        "observedAt": None,
        "sourceTool": "stig-viewer",
        "sourceArtifactSha256": DIGEST,
        "sourceIdentifiers": ["CCI-000795"],
    },
    "detection.attested": {
        "detectedAt": "2026-08-01T00:00:00Z",
        "rationale": "Provider attests detection at the scan window open.",
        "attestedAt": "2026-08-21T12:00:00Z",
    },
    "case.evaluated": {
        "completedAt": "2026-08-04T12:00:00Z",
        "isInternetReachable": True,
        "isLikelyExploitable": True,
        "pain": 3,
        "potentialAgencyImpact": "Dormant accounts stay usable on a tenant-facing host.",
        "rationale": "Inactive accounts are not disabled and the host is reachable.",
        "evaluator": "Example Provider vulnerability team",
        "isFalsePositive": False,
        "supplementaryRiskInformation": None,
        "projectedNextReduction": {
            "estimatedAt": "2026-08-28T16:00:00Z",
            "targetRating": 2,
        },
    },
    "case.pain_reduced": {"reducedAt": "2026-08-12T16:00:00Z", "rating": 4},
    "case.disposition_recorded": {
        "status": "closed",
        "closedDisposition": "remediated",
        "acceptanceRationale": None,
        "recordedAt": "2026-08-21T12:00:00Z",
    },
    "case.identified": {"providerTrackingId": "PROV-2026-0001"},
    "failure.recorded": {
        "name": "failed-truncated.sarif",
        "sha256": DIGEST,
        "sizeBytes": 486,
        "mediaType": "application/sarif+json",
        "parserName": "complyroll.sarif",
        "parserVersion": "1",
        "ingestedAt": "2026-08-21T12:00:00Z",
        "failureClass": "parse",
        "failureCodes": ["artifact_parse_failed"],
        "clock": "as-of",
        "diagnostics": [
            {
                "level": "warning",
                "code": "artifact_parse_failed",
                "message": "SARIF log is not valid JSON",
                "location": "failed-truncated.sarif",
            },
            {
                "level": "warning",
                "code": "detection_failure_recorded",
                "message": "recorded a detection process failure of class parse",
                "location": "failed-truncated.sarif",
            },
        ],
    },
}

#: The same bytes failing under the next parser version at the same instant: a hold beneath
#: the recorded failure above, with exactly that head's properties.
GOOD_PAYLOADS["failure.held"] = {
    **deepcopy(GOOD_PAYLOADS["failure.recorded"]),
    "parserVersion": "2",
}

#: The head of a coverage stream: one MVX window under a job that closed with no
#: verification, named the way its gap record's metadata names it (ADR 0015).
GOOD_PAYLOADS["coverage.recorded"] = {
    "rule": "VDR-TFR-MVX",
    "contextKey": "VDR-TFR-MVX:job:nightly-openscap",
    "windowClosedAt": "2026-07-08T00:00:00Z",
    "anchor": "declared",
    "anchorAt": "2026-07-01T00:00:00Z",
    "inventorySha256": DIGEST,
}

#: One declared change as the bounded reader read it, the file it came from, and when the
#: run recorded it (ADR 0018).
GOOD_PAYLOADS["change.recorded"] = {
    "changeId": "CHG-1001",
    "kind": "created",
    "occurredAt": "2026-07-01T00:00:00Z",
    "source": {"tool": "terraform", "reference": "apply run 4411"},
    "resources": [{"resourceType": "host", "resourceId": "lab-win-01"}],
    "significant": True,
    "rationale": "New Windows host joined the boundary.",
    "detectBy": "2026-09-30T00:00:00Z",
    "job": "weekly-stig-checklist",
    "changesName": "example-changes",
    "changesSha256": DIGEST,
    "recordedAt": "2026-11-09T12:00:00Z",
}

#: The head of a change gap stream: CHG-1001's window on lab-win-01, which closed with no
#: verification (ADR 0018).
GOOD_PAYLOADS["change.gap_recorded"] = {
    "changeId": "CHG-1001",
    "contextKey": "VDR-CSO-DAC:change:CHG-1001",
    "windowClosedAt": "2026-09-30T00:00:00Z",
    "occurredAt": "2026-07-01T00:00:00Z",
    "changesSha256": DIGEST,
    "inventorySha256": DIGEST,
}

#: The head of a response gap stream: a remediation recorded 5 August that a scan of 10 August
#: contradicts (ADR 0019). Every field is required, so the lapse fields are null.
GOOD_PAYLOADS["response_gap.recorded"] = {
    "kind": "recurrence",
    "caseTrackingId": TRACKING_ID,
    "contextKey": f"{TRACKING_ID}:remediated:2026-08-05T12:00:00Z",
    "remediatedAt": "2026-08-05T12:00:00Z",
    "observationId": "obs-recurring",
    "observationDetectedAt": "2026-08-10T09:00:00Z",
    "firstSeenAt": None,
    "windowClosedAt": None,
    "rule": None,
}
#: The other kind of response gap head, a lapsed attestation, whose recurrence fields are null.
GOOD_LAPSE_HEAD: dict[str, Any] = {
    "kind": "attestation",
    "caseTrackingId": TRACKING_ID,
    "contextKey": TRACKING_ID,
    "remediatedAt": None,
    "observationId": None,
    "observationDetectedAt": None,
    "firstSeenAt": "2026-08-01T00:00:00Z",
    "windowClosedAt": "2026-08-06T00:00:00Z",
    "rule": "VER-TFR-EVU",
}
#: The head of a lapsed planned response's stream: a plan to reach N2 by 12 August that passed
#: unrecorded (ADR 0019, section of 2026-11-27). The target is an integer, as a rating is.
GOOD_PAYLOADS["response_gap.plan_lapsed"] = {
    "caseTrackingId": TRACKING_ID,
    "contextKey": f"{TRACKING_ID}:planned:2026-08-12T16:00:00Z:2",
    "estimatedAt": "2026-08-12T16:00:00Z",
    "targetRating": 2,
}
#: The head of a lapsed reporting cycle's stream: a monthly cycle from 1 July that fell due on
#: 1 August with no delivery declared by then (ADR 0020, section of 2026-11-28).
GOOD_PAYLOADS["response_gap.reporting_lapsed"] = {
    "rule": "VER-TFR-MHR",
    "contextKey": "VER-TFR-MHR:cycle:2026-07-01T00:00:00Z:2026-08-01T00:00:00Z",
    "dueAt": "2026-08-01T00:00:00Z",
    "anchor": "declared",
    "anchorAt": "2026-07-01T00:00:00Z",
    "logSha256": DIGEST,
}
#: The known-good payload a pointer is filled on when the default payload holds it as null.
POINTER_PAYLOADS: dict[tuple[str, str], dict[str, Any]] = {
    ("response_gap.recorded", "/firstSeenAt"): GOOD_LAPSE_HEAD,
    ("response_gap.recorded", "/windowClosedAt"): GOOD_LAPSE_HEAD,
}

#: One field per contract that the schema requires in UTC `Z` form. The two contracts
#: that accept a source offset are asserted separately below.
UTC_ONLY_FIELDS: dict[str, str] = {
    "artifact.ingested": "ingestedAt",
    "failure.recorded": "ingestedAt",
    "failure.held": "ingestedAt",
    "coverage.recorded": "windowClosedAt",
    "case.created": "createdAt",
    "detection.attested": "detectedAt",
    "case.evaluated": "completedAt",
    "case.pain_reduced": "reducedAt",
    "case.disposition_recorded": "recordedAt",
}

#: One enum field per contract that carries one, with a value outside the enum.
BAD_ENUM_VALUES: dict[str, tuple[str, Any]] = {
    "observation.recorded": ("disposition", "sideways"),
    "case.disposition_recorded": ("status", "active"),
    "failure.recorded": ("failureClass", "network"),
    "failure.held": ("failureClass", "network"),
    "coverage.recorded": ("anchor", "guessed"),
}

#: The two PAIN-bearing contracts and the integer field each constrains to 1 through 5.
PAIN_FIELDS: dict[str, str] = {
    "case.evaluated": "pain",
    "case.pain_reduced": "rating",
}

#: The two `observation.recorded` fields that carry a source offset rather than the
#: UTC `Z` form, because the payload is exactly `Observation.to_canonical_dict()`.
OBSERVATION_TIMESTAMP_FIELDS: tuple[str, ...] = ("observed_at", "ingested_at")

#: Spellings `observation.recorded` must refuse: the writer cannot produce them and
#: `Observation.from_canonical_dict` refuses to read them back, so a contract that
#: accepted them would let the repository store history the replay reader rejects.
#: The offset carrying seconds is not RFC 3339 either.
UNCANONICAL_TIMESTAMPS: tuple[str, ...] = (
    "2026-08-01T00:00:00Z",
    "2026-08-01T00:00:00.000+00:00",
    "2026-08-01T00:00:00+01:02:03",
)

#: Spellings `datetime.isoformat()` does produce for an aware datetime.
CANONICAL_TIMESTAMPS: tuple[str, ...] = (
    "2026-08-01T00:00:00+00:00",
    "2026-08-01T00:00:00.000001-07:00",
)

#: Offsets a source may legitimately declare, one per shape `isoformat` can emit.
SOURCE_OFFSETS: tuple[timezone, ...] = (
    UTC,
    timezone(timedelta(hours=-7)),
    timezone(timedelta(hours=5, minutes=30)),
    timezone(timedelta(hours=-9, minutes=-30)),
    timezone(timedelta(hours=14)),
)

#: `case.disposition_recorded` payloads that are coherent, and must stay accepted.
COHERENT_DISPOSITIONS: tuple[tuple[str, dict[str, Any]], ...] = (
    (
        "closed as remediated",
        {"status": "closed", "closedDisposition": "remediated", "acceptanceRationale": None},
    ),
    (
        "accepted with a rationale",
        {
            "status": "accepted",
            "closedDisposition": None,
            "acceptanceRationale": "The agency accepts the residual risk until the rebuild.",
        },
    ),
    (
        "closed as accepted with a rationale",
        {
            "status": "closed",
            "closedDisposition": "accepted",
            "acceptanceRationale": "The agency accepts the residual risk until the rebuild.",
        },
    ),
)

#: `case.disposition_recorded` payloads `reports.evaluations` refuses, each with the
#: field a contract issue must point at. Storing any of them would put a shape in
#: history that no evaluations file could have produced, and the last three would route
#: a vulnerability out of the detail report carrying no rationale at all: `minLength: 1`
#: counts three spaces as a rationale, so the property carries a non-blank pattern too.
INCOHERENT_DISPOSITIONS: tuple[tuple[str, str, dict[str, Any]], ...] = (
    (
        "closed names no closing disposition",
        "closedDisposition",
        {"status": "closed", "closedDisposition": None, "acceptanceRationale": None},
    ),
    (
        "a closing disposition on a status that is not closed",
        "closedDisposition",
        {
            "status": "remediated",
            "closedDisposition": "remediated",
            "acceptanceRationale": None,
        },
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
        "accepted without a rationale",
        "acceptanceRationale",
        {"status": "accepted", "closedDisposition": None, "acceptanceRationale": None},
    ),
    (
        "closed as accepted without a rationale",
        "acceptanceRationale",
        {"status": "closed", "closedDisposition": "accepted", "acceptanceRationale": None},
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


#: Every contract's instant-valued fields, written out rather than derived, so publishing
#: a new timestamp field without teaching the repository to parse it fails here.
EXPECTED_TIMESTAMP_POINTERS: dict[str, tuple[str, ...]] = {
    "artifact.ingested": ("/ingestedAt",),
    "case.created": ("/createdAt",),
    "case.disposition_recorded": ("/recordedAt",),
    "case.evaluated": ("/completedAt", "/projectedNextReduction/estimatedAt"),
    "case.identified": (),
    "case.observation_linked": ("/observedAt",),
    "case.pain_reduced": ("/reducedAt",),
    "change.gap_recorded": ("/occurredAt", "/windowClosedAt"),
    "change.recorded": ("/detectBy", "/occurredAt", "/recordedAt"),
    "coverage.recorded": ("/anchorAt", "/windowClosedAt"),
    "detection.attested": ("/attestedAt", "/detectedAt"),
    "failure.held": ("/ingestedAt",),
    "failure.recorded": ("/ingestedAt",),
    "response_gap.recorded": (
        "/firstSeenAt",
        "/observationDetectedAt",
        "/remediatedAt",
        "/windowClosedAt",
    ),
    "response_gap.plan_lapsed": ("/estimatedAt",),
    "response_gap.reporting_lapsed": ("/anchorAt", "/dueAt"),
    # The two `observation.recorded` timestamps are read back through
    # `Observation.from_canonical_dict`, which is stricter than parsing, so they are
    # deliberately absent from the parsed set.
    "observation.recorded": (),
}

#: Text that matches every timestamp pattern in the registry and names no instant. The
#: last one is the quiet case: Python reads hour 24 as midnight the next day, so an
#: August deadline spelled this way silently becomes a September one.
IMPOSSIBLE_INSTANTS: tuple[str, ...] = (
    "2026-02-30T12:00:00Z",
    "2026-08-01T25:00:00Z",
    "2026-08-31T24:00:00Z",
)

#: Run identifiers the metadata rules refuse, one per way of being wrong: a word, a
#: missing prefix, an empty identifier, a version-1 UUID, a variant outside RFC 4122, and
#: three spellings `uuid.UUID` accepts that are not the canonical text.
INVALID_RUN_IDS: tuple[str, ...] = (
    "run-fixed",
    "00000000-0000-4000-8000-000000000001",
    "run-",
    "run-00000000-0000-1000-8000-000000000001",
    "run-00000000-0000-4000-0000-000000000001",
    "run-00000000-0000-4000-8000-00000000000A",
    "run-{00000000-0000-4000-8000-000000000001}",
    "run-00000000000040008000000000000001",
)


def metadata(actor: str = "test-user") -> EventMetadata:
    return EventMetadata(actor=actor, run_id=RUN_ID)


def with_value(payload: dict[str, Any], pointer: str, value: Any) -> dict[str, Any]:
    """Return a copy of one payload with the value at a JSON pointer replaced."""

    updated = deepcopy(payload)
    target: Any = updated
    parts = pointer.split("/")[1:]
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = value
    return updated


def cut_quote(text: str) -> str:
    """Return how an identity message quotes a long string with no quote or escape in it."""

    return f"'{text[:199]}... ({len(text) + 2} characters)"


#: The name every synthetic failed reading below carries.
FAILED_NAME = "failed-truncated.sarif"


def failed_reading(
    digest: str = DIGEST,
    *,
    parser_name: str = "complyroll.sarif",
    parser_version: str = "1",
) -> IngestResult:
    """Build one failed reading of `digest`: a SARIF log that is not valid JSON."""

    artifact = ArtifactProvenance(
        artifact_id=f"artifact-sha256-{digest}",
        name=FAILED_NAME,
        source_path=f"/synthetic/{FAILED_NAME}",
        digest_sha256=digest,
        size_bytes=486,
        media_type="application/sarif+json",
        parser_name=parser_name,
        parser_version=parser_version,
        ingested_at=NOW,
    )
    diagnostic = IngestDiagnostic(
        DiagnosticLevel.ERROR, "artifact_parse_failed", "SARIF log is not valid JSON", FAILED_NAME
    )
    return IngestResult(artifact, (), (diagnostic,))


def system_record(
    digest: str = DIGEST,
    *,
    observed_at: datetime = NOW,
    parser_name: str = "complyroll.sarif",
    parser_version: str = "1",
) -> Observation:
    """Build the system record one failed reading of `digest` mints, under its derived id."""

    result = failed_reading(digest, parser_name=parser_name, parser_version=parser_version)
    classification = classify_ingest(result)
    assert classification is not None
    return system_observation_for(result, classification, name=FAILED_NAME, observed_at=observed_at)


def failure_head(
    digest: str = DIGEST,
    *,
    parser_name: str = "complyroll.sarif",
    parser_version: str = "1",
) -> dict[str, Any]:
    """Return a `failure.recorded` payload naming one failed reading."""

    return {
        **GOOD_PAYLOADS["failure.recorded"],
        "sha256": digest,
        "parserName": parser_name,
        "parserVersion": parser_version,
    }


def pending_event(event_type: str, payload: dict[str, Any]) -> PendingEvent:
    return PendingEvent(
        event_type=event_type, payload=payload, occurred_at=NOW, metadata=metadata()
    )


def failure_batch(
    head: dict[str, Any], record: Observation, *, head_type: str = "failure.recorded"
) -> tuple[PendingEvent, ...]:
    """Return the two events one failure stream holds: its head, then its system record."""

    return (
        pending_event(head_type, head),
        pending_event("observation.recorded", record.to_canonical_dict()),
    )


#: Every `integer` property of every contract. `_PAIN` is three of them and `_COUNT` the rest.
INTEGER_FIELDS: dict[str, tuple[str, ...]] = {
    "artifact.ingested": ("/sizeBytes", "/observationCount"),
    "case.evaluated": ("/pain", "/projectedNextReduction/targetRating"),
    "case.pain_reduced": ("/rating",),
    "failure.recorded": ("/sizeBytes",),
    "failure.held": ("/sizeBytes",),
    "response_gap.plan_lapsed": ("/targetRating",),
}


def object_subschemas(schema: dict[str, Any], pointer: str) -> list[tuple[str, dict[str, Any]]]:
    """Return every object subschema inside one contract, with a readable pointer."""

    found: list[tuple[str, dict[str, Any]]] = []
    if schema.get("type") == "object":
        found.append((pointer, schema))
    for key, value in schema.get("properties", {}).items():
        found.extend(object_subschemas(value, f"{pointer}/properties/{key}"))
    items = schema.get("items")
    if isinstance(items, dict):
        found.extend(object_subschemas(items, f"{pointer}/items"))
    return found


class ContractRegistryTests(unittest.TestCase):
    def test_every_contract_is_a_valid_draft_2020_12_schema(self) -> None:
        for (event_type, version), schema in EVENT_CONTRACTS.items():
            with self.subTest(event_type=event_type, version=version):
                Draft202012Validator.check_schema(schema)

    def test_every_contract_is_closed_and_requires_every_property(self) -> None:
        for (event_type, version), schema in EVENT_CONTRACTS.items():
            with self.subTest(event_type=event_type, version=version):
                self.assertEqual(schema["type"], "object")
                self.assertIs(schema["additionalProperties"], False)
                self.assertEqual(sorted(schema["required"]), sorted(schema["properties"]))

    def test_nested_objects_are_closed_apart_from_the_documented_open_map(self) -> None:
        for (event_type, _), schema in EVENT_CONTRACTS.items():
            for pointer, subschema in object_subschemas(schema, event_type):
                with self.subTest(pointer=pointer):
                    if pointer in OPEN_MAP_POINTERS:
                        self.assertEqual(subschema["additionalProperties"], {"type": "string"})
                        continue
                    self.assertIs(subschema["additionalProperties"], False)
                    self.assertLessEqual(
                        set(subschema.get("required", ())), set(subschema["properties"])
                    )
                    if pointer not in OPTIONAL_FIELD_POINTERS:
                        self.assertEqual(
                            sorted(subschema["required"]), sorted(subschema["properties"])
                        )

    def test_registry_covers_exactly_the_published_event_types(self) -> None:
        self.assertEqual(set(EVENT_TYPES), {name for name, _ in EVENT_CONTRACTS})
        self.assertEqual(sorted(GOOD_PAYLOADS), sorted(EVENT_TYPES))
        for event_type in EVENT_TYPES:
            self.assertEqual(schema_for(event_type, 1), EVENT_CONTRACTS[(event_type, 1)])

    def test_schema_for_returns_none_for_an_unpublished_version(self) -> None:
        self.assertIsNone(schema_for("case.evaluated", 2))
        self.assertIsNone(schema_for("case.retracted", 1))


class PayloadValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def test_every_contract_accepts_its_known_good_payload(self) -> None:
        for event_type, payload in GOOD_PAYLOADS.items():
            with self.subTest(event_type=event_type):
                self.repository.validate_payload(event_type, payload)

    def test_an_observation_payload_the_reader_refuses_is_refused(self) -> None:
        # The pattern over timestamp text admits four spellings the writer never produces
        # and the reader will not read back: a whole second with six zero digits, a
        # negative zero offset, an impossible offset, and an impossible date. The
        # repository reads every observation payload back through the reader itself,
        # so none of them can reach the log.
        for text in (
            "2026-08-21T12:00:00.000000+00:00",
            "2026-08-21T12:00:00-00:00",
            "2026-08-21T12:00:00+24:00",
            "2026-02-30T12:00:00+00:00",
        ):
            with self.subTest(timestamp=text):
                payload = observation().to_canonical_dict()
                payload["ingested_at"] = text
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload("observation.recorded", payload)
                self.assertIn("is not readable", str(caught.exception))
                self.assertEqual(caught.exception.issues[0].validator, "reader")

    def test_the_writer_text_always_satisfies_the_reader_round_trip(self) -> None:
        for offset_hours in (0, -7, 5.5):
            with self.subTest(offset_hours=offset_hours):
                zone = timezone(timedelta(hours=offset_hours))
                payload = observation(
                    ingested_at=datetime(2026, 8, 21, 12, 0, 0, 250000, tzinfo=zone)
                ).to_canonical_dict()
                self.repository.validate_payload("observation.recorded", payload)

    def test_every_contract_rejects_a_missing_field(self) -> None:
        for event_type, payload in GOOD_PAYLOADS.items():
            for dropped in payload:
                with self.subTest(event_type=event_type, dropped=dropped):
                    broken = {k: v for k, v in payload.items() if k != dropped}
                    with self.assertRaises(EventContractError) as caught:
                        self.repository.validate_payload(event_type, broken)
                    self.assertIn("required", str(caught.exception))

    def test_every_contract_rejects_an_extra_field(self) -> None:
        for event_type, payload in GOOD_PAYLOADS.items():
            with self.subTest(event_type=event_type):
                broken = {**payload, "retractedBy": "someone"}
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload(event_type, broken)
                self.assertIn("retractedBy", str(caught.exception))

    def test_every_contract_rejects_a_wrong_typed_field(self) -> None:
        # No contract field accepts a fractional number, so one value probes them all.
        for event_type, payload in GOOD_PAYLOADS.items():
            for field_name in payload:
                with self.subTest(event_type=event_type, field=field_name):
                    broken = {**payload, field_name: 12.5}
                    with self.assertRaises(EventContractError) as caught:
                        self.repository.validate_payload(event_type, broken)
                    self.assertIn(f"/{field_name}", str(caught.exception))

    def test_enum_fields_reject_a_value_outside_the_enum(self) -> None:
        for event_type, (field_name, bad) in BAD_ENUM_VALUES.items():
            with self.subTest(event_type=event_type, field=field_name):
                broken = {**GOOD_PAYLOADS[event_type], field_name: bad}
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload(event_type, broken)
                self.assertIn(f"/{field_name}", str(caught.exception))

    def test_diagnostic_level_rejects_a_value_outside_the_enum(self) -> None:
        payload = deepcopy(GOOD_PAYLOADS["artifact.ingested"])
        payload["diagnostics"][0]["level"] = "fatal"
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("artifact.ingested", payload)
        self.assertIn("/diagnostics/0/level", str(caught.exception))

    def test_a_head_never_stores_an_error_diagnostic(self) -> None:
        # An ERROR stops a reading before anything is stored: `record_ingest` refuses one
        # and a failure head carries each one demoted. One found in a stored head is a
        # damaged log that every report refuses, so the contract refuses it too and
        # `store verify`, which checks every payload against it, names the damage.
        for event_type in ("artifact.ingested", "failure.recorded", "failure.held"):
            for level in ("info", "warning"):
                with self.subTest(event_type=event_type, level=level):
                    payload = deepcopy(GOOD_PAYLOADS[event_type])
                    payload["diagnostics"][0]["level"] = level
                    self.repository.validate_payload(event_type, payload)
            with self.subTest(event_type=event_type, level="error"):
                payload = deepcopy(GOOD_PAYLOADS[event_type])
                payload["diagnostics"][0]["level"] = "error"
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload(event_type, payload)
                issues = caught.exception.issues
                self.assertEqual(
                    [(issue.instance_pointer, issue.validator) for issue in issues],
                    [("/diagnostics/0/level", "enum")],
                )

    def test_disposition_refuses_every_status_that_is_not_a_disposition(self) -> None:
        for status in UNDISPOSED_STATUSES:
            with self.subTest(status=status.value):
                broken = {
                    **GOOD_PAYLOADS["case.disposition_recorded"],
                    "status": status.value,
                    "closedDisposition": None,
                }
                with self.assertRaises(EventContractError):
                    self.repository.validate_payload("case.disposition_recorded", broken)

    def test_utc_only_fields_reject_a_source_offset(self) -> None:
        for event_type, field_name in UTC_ONLY_FIELDS.items():
            with self.subTest(event_type=event_type, field=field_name):
                broken = {**GOOD_PAYLOADS[event_type], field_name: "2026-08-01T00:00:00+02:00"}
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload(event_type, broken)
                self.assertIn(f"/{field_name}", str(caught.exception))

    def test_observation_timestamps_keep_their_source_offset(self) -> None:
        offset = timezone(timedelta(hours=-7))
        payload = observation(observed_at=datetime(2026, 8, 3, 2, 0, tzinfo=offset))
        canonical = payload.to_canonical_dict()
        self.assertEqual(canonical["observed_at"], "2026-08-03T02:00:00-07:00")
        self.repository.validate_payload("observation.recorded", canonical)

    def test_linked_observation_keeps_its_source_offset(self) -> None:
        payload = {
            **GOOD_PAYLOADS["case.observation_linked"],
            "observedAt": "2026-08-03T02:00:00-07:00",
        }
        self.repository.validate_payload("case.observation_linked", payload)

    def test_no_contract_accepts_an_offset_carrying_seconds(self) -> None:
        # RFC 3339 offsets are hours and minutes. Python parses '+01:02:03' and
        # re-serializes it unchanged, so a contract that allowed it would store text
        # every reader downstream would then have to keep accepting.
        payload = {
            **GOOD_PAYLOADS["case.observation_linked"],
            "observedAt": "2026-08-03T02:00:00+01:02:03",
        }
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("case.observation_linked", payload)
        self.assertIn("/observedAt", str(caught.exception))

    def test_the_observation_contract_refuses_a_spelling_the_reader_refuses(self) -> None:
        for field_name in OBSERVATION_TIMESTAMP_FIELDS:
            for text in UNCANONICAL_TIMESTAMPS:
                with self.subTest(field=field_name, timestamp=text):
                    broken = {**GOOD_PAYLOADS["observation.recorded"], field_name: text}
                    with self.assertRaises(EventContractError) as caught:
                        self.repository.validate_payload("observation.recorded", broken)
                    self.assertIn(f"/{field_name}", str(caught.exception))

    def test_the_observation_contract_accepts_what_the_writer_spells(self) -> None:
        for field_name in OBSERVATION_TIMESTAMP_FIELDS:
            for text in CANONICAL_TIMESTAMPS:
                with self.subTest(field=field_name, timestamp=text):
                    payload = {**GOOD_PAYLOADS["observation.recorded"], field_name: text}
                    self.repository.validate_payload("observation.recorded", payload)

    def test_an_absent_source_timestamp_is_still_accepted(self) -> None:
        payload = {**GOOD_PAYLOADS["observation.recorded"], "observed_at": None}
        self.repository.validate_payload("observation.recorded", payload)

    def test_every_timestamp_the_writer_produces_satisfies_the_contract(self) -> None:
        # The property the two sides have to share: whatever `to_canonical_dict`
        # spells, the contract accepts and `from_canonical_dict` reads back. Anything
        # the repository can store, the replay reader must be able to read.
        for offset in SOURCE_OFFSETS:
            for microsecond in (0, 1, 123_456, 999_999):
                with self.subTest(offset=str(offset), microsecond=microsecond):
                    moment = datetime(2026, 8, 1, 3, 4, 5, microsecond, tzinfo=offset)
                    payload = observation(
                        observed_at=moment, ingested_at=moment
                    ).to_canonical_dict()

                    self.repository.validate_payload("observation.recorded", payload)

                    rebuilt = Observation.from_canonical_dict(payload)
                    self.assertEqual(rebuilt.ingested_at, moment)
                    self.assertEqual(rebuilt.observed_at, moment)
                    self.assertEqual(rebuilt.to_canonical_dict(), payload)

    def test_a_coherent_disposition_is_accepted(self) -> None:
        for label, fields in COHERENT_DISPOSITIONS:
            with self.subTest(shape=label):
                payload = {**GOOD_PAYLOADS["case.disposition_recorded"], **fields}
                self.repository.validate_payload("case.disposition_recorded", payload)

    def test_a_disposition_the_evaluations_parser_refuses_is_refused_here_too(self) -> None:
        for label, field_name, fields in INCOHERENT_DISPOSITIONS:
            with self.subTest(shape=label):
                payload = {**GOOD_PAYLOADS["case.disposition_recorded"], **fields}
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload("case.disposition_recorded", payload)
                pointers = [issue.instance_pointer for issue in caught.exception.issues]
                self.assertIn(f"/{field_name}", pointers)

    def test_a_rationale_of_whitespace_is_refused_at_append(self) -> None:
        # The rule the fold used to keep to itself. `minLength: 1` admits three spaces,
        # which routes a vulnerability out of the detail report as accepted while saying
        # nothing about why, so the property requires a character that is not whitespace.
        for blank in ("", " ", "   ", "\t", "\n"):
            with self.subTest(rationale=repr(blank)):
                payload = {
                    **GOOD_PAYLOADS["case.disposition_recorded"],
                    "status": "accepted",
                    "closedDisposition": None,
                    "acceptanceRationale": blank,
                }

                with self.assertRaises(EventContractError) as caught:
                    self.repository.append(
                        STREAM_ID,
                        "case.disposition_recorded",
                        payload,
                        occurred_at=NOW,
                        metadata=metadata(),
                        expected_version=0,
                    )

                self.assertIn("/acceptanceRationale", str(caught.exception))
        self.assertEqual(self.repository.read_stream(STREAM_ID), ())

    def test_a_real_rationale_is_appended(self) -> None:
        # The other half: text with something in it stores, surrounding spaces and all.
        payload = {
            **GOOD_PAYLOADS["case.disposition_recorded"],
            "status": "accepted",
            "closedDisposition": None,
            "acceptanceRationale": " The agency accepts the residual risk. ",
        }

        record = self.repository.append(
            STREAM_ID,
            "case.disposition_recorded",
            payload,
            occurred_at=NOW,
            metadata=metadata(),
            expected_version=0,
        )

        self.assertEqual(
            record.payload["acceptanceRationale"],
            " The agency accepts the residual risk. ",
        )

    def test_an_incoherent_disposition_appends_nothing(self) -> None:
        _, field_name, fields = INCOHERENT_DISPOSITIONS[0]
        payload = {**GOOD_PAYLOADS["case.disposition_recorded"], **fields}

        with self.assertRaises(EventContractError) as caught:
            self.repository.append(
                STREAM_ID,
                "case.disposition_recorded",
                payload,
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=0,
            )

        self.assertIn(f"/{field_name}", str(caught.exception))
        self.assertEqual(self.repository.read_stream(STREAM_ID), ())

    def test_pain_ratings_outside_one_through_five_are_refused(self) -> None:
        for event_type, field_name in PAIN_FIELDS.items():
            for rating in (0, 6):
                with self.subTest(event_type=event_type, rating=rating):
                    broken = {**GOOD_PAYLOADS[event_type], field_name: rating}
                    with self.assertRaises(EventContractError) as caught:
                        self.repository.validate_payload(event_type, broken)
                    self.assertIn(f"/{field_name}", str(caught.exception))

    def integer_pointers(self, schema: dict[str, Any], prefix: str = "") -> list[str]:
        """Return the JSON pointer of every `integer` property in one contract."""

        found: list[str] = []
        for name, subschema in schema.get("properties", {}).items():
            pointer = f"{prefix}/{name}"
            if subschema.get("type") == "integer":
                found.append(pointer)
            found.extend(self.integer_pointers(subschema, pointer))
        return found

    def test_the_integer_fields_are_the_ones_the_next_tests_name(self) -> None:
        found = {
            event_type: self.integer_pointers(schema)
            for (event_type, _), schema in EVENT_CONTRACTS.items()
        }
        self.assertEqual(
            {event_type: tuple(fields) for event_type, fields in found.items() if fields},
            INTEGER_FIELDS,
        )

    def test_a_number_with_a_fraction_part_is_not_a_contract_integer(self) -> None:
        # JSON Schema's `integer` admits 1.0 and every fold refuses it, so such a store passed
        # the contract and then stopped `store verify` outside its audit (CL6A-D-02).
        for event_type, pointers in INTEGER_FIELDS.items():
            for pointer in pointers:
                for value in (1.0, 3.0, 5.0):
                    with self.subTest(event_type=event_type, pointer=pointer, value=value):
                        broken = with_value(GOOD_PAYLOADS[event_type], pointer, value)
                        with self.assertRaises(EventContractError) as caught:
                            self.repository.validate_payload(event_type, broken)
                        self.assertEqual(
                            [
                                (issue.instance_pointer, issue.validator, issue.message)
                                for issue in caught.exception.issues
                            ],
                            [(pointer, "type", f"{value} is not of type 'integer'")],
                        )

    def test_a_boolean_is_still_not_a_contract_integer(self) -> None:
        # `_count` refuses a boolean, so the contract keeps refusing it too.
        for event_type, pointers in INTEGER_FIELDS.items():
            for pointer in pointers:
                for value in (True, False):
                    with self.subTest(event_type=event_type, pointer=pointer, value=value):
                        broken = with_value(GOOD_PAYLOADS[event_type], pointer, value)
                        with self.assertRaises(EventContractError):
                            self.repository.validate_payload(event_type, broken)

    def test_a_json_integer_still_passes_every_integer_field(self) -> None:
        for event_type, pointers in INTEGER_FIELDS.items():
            for pointer in pointers:
                for value in (1, 5):
                    with self.subTest(event_type=event_type, pointer=pointer, value=value):
                        self.repository.validate_payload(
                            event_type, with_value(GOOD_PAYLOADS[event_type], pointer, value)
                        )

    def test_a_count_of_zero_stays_a_count_and_zero_point_zero_does_not(self) -> None:
        payload = GOOD_PAYLOADS["artifact.ingested"]
        self.repository.validate_payload(
            "artifact.ingested", with_value(payload, "/observationCount", 0)
        )
        with self.assertRaises(EventContractError):
            self.repository.validate_payload(
                "artifact.ingested", with_value(payload, "/observationCount", 0.0)
            )

    def test_projected_reduction_rating_is_bounded_too(self) -> None:
        for rating in (0, 6):
            with self.subTest(rating=rating):
                payload = deepcopy(GOOD_PAYLOADS["case.evaluated"])
                payload["projectedNextReduction"]["targetRating"] = rating
                with self.assertRaises(EventContractError):
                    self.repository.validate_payload("case.evaluated", payload)

    def test_unknown_event_type_names_the_published_contracts(self) -> None:
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("case.retracted", {})
        message = str(caught.exception)
        self.assertIn("no published contract for event 'case.retracted' version 1", message)
        for event_type in EVENT_TYPES:
            self.assertIn(f"{event_type} v1", message)

    def test_unknown_event_version_names_the_published_contracts(self) -> None:
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload(
                "case.evaluated", GOOD_PAYLOADS["case.evaluated"], event_version=2
            )
        self.assertIn("version 2", str(caught.exception))
        self.assertIn("case.evaluated v1", str(caught.exception))

    def test_a_non_object_payload_is_refused(self) -> None:
        with self.assertRaises(EventContractError):
            self.repository.validate_payload("case.identified", ["not", "an", "object"])  # type: ignore[arg-type]

    def test_issues_carry_sorted_instance_pointers(self) -> None:
        payload = {**GOOD_PAYLOADS["case.evaluated"], "pain": 9, "evaluator": ""}
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("case.evaluated", payload)
        pointers = [issue.instance_pointer for issue in caught.exception.issues]
        self.assertEqual(pointers, sorted(pointers))
        self.assertIn("/pain", pointers)
        self.assertIn("/evaluator", pointers)


class FailureRecordedContractTests(unittest.TestCase):
    """The head of a failure stream: bounded, closed over the vocabulary, untracked."""

    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def payload(self, **overrides: Any) -> dict[str, Any]:
        return {**deepcopy(GOOD_PAYLOADS["failure.recorded"]), **overrides}

    def diagnostics(self, count: int) -> list[dict[str, str]]:
        return [
            {
                "level": "warning",
                "code": "invalid_rule",
                "message": f"rule {index} is not an object",
                "location": "failed-invalid-rules.cklb",
            }
            for index in range(count)
        ]

    def test_the_diagnostics_hold_at_most_the_cap_plus_two(self) -> None:
        schema = schema_for("failure.recorded")
        assert schema is not None
        self.assertEqual(
            schema["properties"]["diagnostics"]["maxItems"], FAILURE_DIAGNOSTIC_CAP + 2
        )
        self.repository.validate_payload(
            "failure.recorded", self.payload(diagnostics=self.diagnostics(64))
        )
        self.repository.validate_payload(
            "failure.recorded", self.payload(diagnostics=self.diagnostics(0))
        )

        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload(
                "failure.recorded", self.payload(diagnostics=self.diagnostics(65))
            )

        self.assertIn("/diagnostics", [issue.instance_pointer for issue in caught.exception.issues])
        self.assertIn("maxItems", [issue.validator for issue in caught.exception.issues])

    def test_the_codes_are_the_class_vocabulary_and_the_execution_warning(self) -> None:
        self.assertEqual(set(FAILURE_CODE_VALUES), set(CLASS_CODES) | {"execution_unsuccessful"})
        self.assertEqual(list(FAILURE_CODE_VALUES), sorted(FAILURE_CODE_VALUES))
        schema = schema_for("failure.recorded")
        assert schema is not None
        self.assertEqual(schema["properties"]["failureCodes"]["maxItems"], len(FAILURE_CODE_VALUES))
        self.repository.validate_payload(
            "failure.recorded", self.payload(failureCodes=list(FAILURE_CODE_VALUES))
        )

    def test_a_code_outside_the_vocabulary_is_refused(self) -> None:
        for label, codes in (
            ("an unmintable code", ["artifact_read_failed"]),
            ("a code no adapter emits", ["artifact_parse_failed", "made_up"]),
            ("no code at all", []),
            ("one code twice", ["artifact_parse_failed", "artifact_parse_failed"]),
        ):
            with self.subTest(shape=label):
                with self.assertRaises(EventContractError) as caught:
                    self.repository.validate_payload(
                        "failure.recorded", self.payload(failureCodes=codes)
                    )
                self.assertTrue(
                    any(
                        issue.instance_pointer.startswith("/failureCodes")
                        for issue in caught.exception.issues
                    )
                )

    def test_the_clock_and_the_class_are_closed(self) -> None:
        for clock in ("invocation", "as-of"):
            with self.subTest(clock=clock):
                self.repository.validate_payload("failure.recorded", self.payload(clock=clock))
        for failure_class in ("execution", "parse", "content"):
            with self.subTest(failure_class=failure_class):
                self.repository.validate_payload(
                    "failure.recorded", self.payload(failureClass=failure_class)
                )
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("failure.recorded", self.payload(clock="scanner"))
        self.assertIn("/clock", str(caught.exception))

    def test_blank_text_is_refused_where_the_contract_wants_text(self) -> None:
        for field_name in ("name", "mediaType", "parserName", "parserVersion"):
            for blank in ("", "   "):
                with self.subTest(field=field_name, value=blank):
                    with self.assertRaises(EventContractError) as caught:
                        self.repository.validate_payload(
                            "failure.recorded", self.payload(**{field_name: blank})
                        )
                    self.assertIn(f"/{field_name}", str(caught.exception))

    def test_the_head_carries_no_tracking_id(self) -> None:
        # The tracking id is a pure function of the system observation that follows the
        # head, so storing it would be a second copy that could disagree.
        schema = schema_for("failure.recorded")
        assert schema is not None
        self.assertNotIn("trackingId", schema["properties"])
        with self.assertRaises(EventContractError):
            self.repository.validate_payload(
                "failure.recorded", self.payload(trackingId=TRACKING_ID)
            )


class TimestampSemanticsTests(unittest.TestCase):
    """A contract's timestamp pattern proves a shape; the repository proves an instant.

    `2026-02-30T12:00:00Z` used to append cleanly, pass `store verify`, and then be refused
    by the fold, which put the refusal in the one place that cannot help whoever wrote it.
    """

    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def test_the_parsed_pointers_are_exactly_the_published_instants(self) -> None:
        derived = {event_type: timestamp_pointers_for(event_type) for event_type in EVENT_TYPES}

        self.assertEqual(derived, EXPECTED_TIMESTAMP_POINTERS)

    def test_every_parsed_pointer_names_a_field_the_known_good_payload_carries(self) -> None:
        for event_type, pointers in EXPECTED_TIMESTAMP_POINTERS.items():
            for pointer in pointers:
                with self.subTest(event_type=event_type, pointer=pointer):
                    target: Any = GOOD_PAYLOADS[event_type]
                    for part in pointer.split("/")[1:]:
                        self.assertIsInstance(target, dict)
                        self.assertIn(part, target)
                        target = target[part]

    def test_an_impossible_instant_is_refused_at_every_pointer(self) -> None:
        for event_type, pointers in EXPECTED_TIMESTAMP_POINTERS.items():
            for pointer in pointers:
                for text in IMPOSSIBLE_INSTANTS:
                    with self.subTest(event_type=event_type, pointer=pointer, value=text):
                        payload = with_value(GOOD_PAYLOADS[event_type], pointer, text)

                        with self.assertRaises(EventContractError) as caught:
                            self.repository.validate_payload(event_type, payload)

                        self.assertIn(pointer, str(caught.exception))
                        self.assertIn(
                            pointer,
                            [issue.instance_pointer for issue in caught.exception.issues],
                        )

    def test_an_impossible_instant_appends_nothing(self) -> None:
        payload = with_value(
            GOOD_PAYLOADS["detection.attested"], "/detectedAt", IMPOSSIBLE_INSTANTS[0]
        )

        with self.assertRaises(EventContractError):
            self.repository.append(
                STREAM_ID,
                "detection.attested",
                payload,
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=0,
            )

        self.assertEqual(self.store.latest_sequence, 0)

    def test_a_nested_instant_is_parsed_too(self) -> None:
        payload = with_value(
            GOOD_PAYLOADS["case.evaluated"],
            "/projectedNextReduction/estimatedAt",
            "2026-02-30T16:00:00Z",
        )

        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("case.evaluated", payload)

        self.assertIn("/projectedNextReduction/estimatedAt", str(caught.exception))

    def test_a_null_nullable_instant_is_still_accepted(self) -> None:
        for event_type, pointer, value in (
            ("case.observation_linked", "/observedAt", None),
            ("case.evaluated", "/projectedNextReduction", None),
        ):
            with self.subTest(event_type=event_type, pointer=pointer):
                payload = with_value(GOOD_PAYLOADS[event_type], pointer, value)

                self.repository.validate_payload(event_type, payload)

    def test_a_real_instant_at_every_pointer_still_passes(self) -> None:
        for event_type, pointers in EXPECTED_TIMESTAMP_POINTERS.items():
            for pointer in pointers:
                with self.subTest(event_type=event_type, pointer=pointer):
                    good = POINTER_PAYLOADS.get((event_type, pointer), GOOD_PAYLOADS[event_type])
                    payload = with_value(good, pointer, "2026-08-29T23:59:59Z")

                    self.repository.validate_payload(event_type, payload)


def branching_schema() -> dict[str, Any]:
    """Return one synthetic contract hiding a timestamp under every branch keyword.

    No published contract looks like this yet. The walk has to handle the shape before one
    does, because a timestamp a branch introduces is a field of the payload like any other
    and a walk that skipped it would take that field out of the parsed set in silence.
    """

    return {
        "type": "object",
        "properties": {"plain": _UTC_TIMESTAMP},
        "oneOf": [{"properties": {"underOneOf": _UTC_TIMESTAMP}}],
        "anyOf": [{"properties": {"underAnyOf": _UTC_TIMESTAMP}}],
        "allOf": [{"properties": {"underAllOf": _UTC_TIMESTAMP}}],
        "if": {"properties": {"underIf": _UTC_TIMESTAMP}},
        "then": {"properties": {"underThen": _UTC_TIMESTAMP}},
        "else": {"properties": {"underElse": _UTC_TIMESTAMP}},
    }


class TimestampPointerWalkTests(unittest.TestCase):
    """The walk that decides which fields the repository parses as instants.

    It used to read `properties` alone, so a timestamp a `oneOf`, `anyOf`, `allOf`, `if`,
    `then`, or `else` branch introduced was never parsed: the field kept its regular
    expression and lost its calendar, which is exactly the gap `_require_real_instants`
    exists to close.
    """

    def test_a_timestamp_under_every_branch_keyword_is_found(self) -> None:
        self.assertEqual(
            _timestamp_pointers(branching_schema()),
            (
                "/plain",
                "/underAllOf",
                "/underAnyOf",
                "/underElse",
                "/underIf",
                "/underOneOf",
                "/underThen",
            ),
        )

    def test_each_keyword_carries_its_own_pointer(self) -> None:
        for keyword in ("oneOf", "anyOf", "allOf"):
            with self.subTest(keyword=keyword):
                schema = {"type": "object", keyword: [{"properties": {"at": _UTC_TIMESTAMP}}]}

                self.assertEqual(_timestamp_pointers(schema), ("/at",))
        for keyword in ("if", "then", "else"):
            with self.subTest(keyword=keyword):
                schema = {"type": "object", keyword: {"properties": {"at": _UTC_TIMESTAMP}}}

                self.assertEqual(_timestamp_pointers(schema), ("/at",))

    def test_a_branch_constrains_the_instance_its_parent_does(self) -> None:
        # The branch is walked at the parent's pointer, not one level deeper, because it
        # applies to the same instance rather than to a child of it.
        schema = {
            "type": "object",
            "properties": {
                "nested": {
                    "type": "object",
                    "allOf": [{"properties": {"at": _UTC_TIMESTAMP}}],
                }
            },
        }

        self.assertEqual(_timestamp_pointers(schema), ("/nested/at",))

    def test_branches_nest_inside_one_another(self) -> None:
        schema = {
            "type": "object",
            "allOf": [
                {
                    "if": {"properties": {"shallow": _UTC_TIMESTAMP}},
                    "then": {"anyOf": [{"properties": {"deep": _UTC_TIMESTAMP}}]},
                }
            ],
        }

        self.assertEqual(_timestamp_pointers(schema), ("/deep", "/shallow"))

    def test_a_field_two_branches_mention_is_parsed_once(self) -> None:
        schema = {
            "type": "object",
            "properties": {"at": _UTC_TIMESTAMP},
            "oneOf": [
                {"properties": {"at": _UTC_TIMESTAMP}},
                {"properties": {"at": _UTC_TIMESTAMP}},
            ],
        }

        self.assertEqual(_timestamp_pointers(schema), ("/at",))

    def test_the_pointers_are_sorted_whatever_order_the_keywords_arrive_in(self) -> None:
        schema = {
            "type": "object",
            "then": {"properties": {"zulu": _UTC_TIMESTAMP}},
            "if": {"properties": {"alpha": _UTC_TIMESTAMP}},
            "properties": {"mike": _UTC_TIMESTAMP},
        }

        pointers = _timestamp_pointers(schema)

        self.assertEqual(pointers, ("/alpha", "/mike", "/zulu"))
        self.assertEqual(pointers, tuple(sorted(pointers)))

    def test_a_ref_raises_rather_than_going_unwalked(self) -> None:
        # A `$ref` names a subschema this walk does not resolve, so a contract that grew
        # one would quietly stop parsing whatever the reference carried.
        with self.assertRaises(ValueError) as caught:
            _timestamp_pointers({"$ref": "#/$defs/stamp"})

        self.assertIn("<root>", str(caught.exception))
        self.assertIn("$ref", str(caught.exception))

    def test_a_nested_ref_names_the_pointer_that_carries_it(self) -> None:
        for schema, pointer in (
            ({"type": "object", "properties": {"at": {"$ref": "#/$defs/stamp"}}}, "/at"),
            ({"type": "object", "allOf": [{"$ref": "#/$defs/stamp"}]}, "<root>"),
            ({"type": "object", "if": {"$ref": "#/$defs/stamp"}}, "<root>"),
        ):
            with self.subTest(pointer=pointer):
                with self.assertRaises(ValueError) as caught:
                    _timestamp_pointers(schema)

                self.assertIn(pointer, str(caught.exception))

    def test_a_timestamp_inside_an_array_raises(self) -> None:
        # An array's items have no single value for a pointer to name.
        with self.assertRaises(ValueError) as caught:
            _timestamp_pointers(
                {"type": "object", "properties": {"stamps": {"items": _UTC_TIMESTAMP}}}
            )

        self.assertIn("/stamps", str(caught.exception))
        self.assertIn("array", str(caught.exception))

    def test_dependent_schemas_are_walked_like_a_then_branch(self) -> None:
        # A `dependentSchemas` entry is a `then` that fires on a property being present,
        # so it constrains the same instance and its timestamps are the payload's.
        schema = {
            "type": "object",
            "dependentSchemas": {"trigger": {"properties": {"at": _UTC_TIMESTAMP}}},
        }

        self.assertEqual(_timestamp_pointers(schema), ("/at",))
        self.assertEqual(_contract_timestamp_pointers(schema), ("/at",))

    def test_a_timestamp_under_every_array_keyword_raises(self) -> None:
        # `items` in object form already raised. The list form, `prefixItems`, and
        # `contains` all name array positions the same way and had gone unchecked.
        for label, node in (
            ("list-form items", {"items": [_UTC_TIMESTAMP]}),
            ("prefixItems", {"prefixItems": [_UTC_TIMESTAMP]}),
            ("contains", {"contains": _UTC_TIMESTAMP}),
            ("nested under prefixItems", {"prefixItems": [{"properties": {"at": _UTC_TIMESTAMP}}]}),
        ):
            with self.subTest(keyword=label):
                schema = {"type": "object", "properties": {"stamps": {"type": "array", **node}}}

                with self.assertRaises(ValueError) as caught:
                    _timestamp_pointers(schema)

                self.assertIn("/stamps", str(caught.exception))
                self.assertIn("array", str(caught.exception))

    def test_a_ref_under_a_keyword_the_walk_never_visits_is_refused(self) -> None:
        # The walk visits the keywords the published contracts use, so a `$ref` under one
        # it does not visit used to import clean and take whatever the reference carried
        # out of the parsed set in silence. Registry construction scans the whole document.
        stamp = {"$ref": "#/$defs/stamp"}
        for schema, pointer in (
            ({"type": "object", "additionalProperties": stamp}, "/additionalProperties"),
            ({"type": "object", "patternProperties": {"^at$": stamp}}, "/patternProperties/^at$"),
            ({"type": "object", "not": stamp}, "/not"),
            ({"type": "object", "$defs": {"stamp": stamp}}, "/$defs/stamp"),
            ({"type": "object", "dependentSchemas": {"a": stamp}}, "/dependentSchemas/a"),
            ({"type": "array", "prefixItems": [stamp]}, "/prefixItems/0"),
            ({"type": "array", "contains": stamp}, "/contains"),
            ({"type": "object", "propertyNames": stamp}, "/propertyNames"),
            ({"type": "object", "unevaluatedProperties": stamp}, "/unevaluatedProperties"),
            ({"type": "array", "items": [stamp]}, "/items/0"),
        ):
            with self.subTest(pointer=pointer):
                with self.assertRaises(ValueError) as caught:
                    _contract_timestamp_pointers(schema)

                self.assertIn(pointer, str(caught.exception))
                self.assertIn("$ref", str(caught.exception))

    def test_a_document_with_no_ref_is_walked_rather_than_refused(self) -> None:
        # The scan looks for the `$ref` keyword, not for the characters: a contract that
        # merely stores the text somewhere is walked like any other.
        schema = {
            "type": "object",
            "properties": {"at": _UTC_TIMESTAMP, "note": {"const": "$ref"}},
            "$defs": {"unused": {"type": "string"}},
        }

        self.assertEqual(_contract_timestamp_pointers(schema), ("/at",))

    def test_no_published_contract_uses_a_ref(self) -> None:
        # The walk raises at import if one ever does; this says so in one place rather
        # than leaving the guarantee to a stack trace nobody would read.
        for key, schema in EVENT_CONTRACTS.items():
            with self.subTest(event_type=key[0], version=key[1]):
                self.assertNotIn('"$ref"', json.dumps(schema))

    def test_the_real_contracts_are_walked_the_same_way_after_the_change(self) -> None:
        # The published table is the regression guard: widening the walk must not have
        # added or moved a pointer for any contract that ships today.
        self.assertEqual(
            {event_type: timestamp_pointers_for(event_type) for event_type in EVENT_TYPES},
            EXPECTED_TIMESTAMP_POINTERS,
        )
        for (event_type, _), schema in EVENT_CONTRACTS.items():
            with self.subTest(event_type=event_type):
                self.assertEqual(
                    _timestamp_pointers(schema),
                    EXPECTED_TIMESTAMP_POINTERS[event_type],
                )
                self.assertEqual(
                    _contract_timestamp_pointers(schema),
                    EXPECTED_TIMESTAMP_POINTERS[event_type],
                )


class DuplicateObservationTests(unittest.TestCase):
    """One observation identifier is one finding, and one stream carries it once.

    A second copy of an observation on its own stream passes every other check there is:
    it names exactly the artifact the stream names, so the identity check is satisfied,
    and a head declaring the larger count adds up, so the count check is satisfied too.
    It still rehydrates one finding twice, so the repository refuses it at append.
    """

    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)
        self.observation = observation()

    def pending(self, item: Observation) -> PendingEvent:
        return PendingEvent(
            event_type="observation.recorded",
            payload=item.to_canonical_dict(),
            occurred_at=NOW,
            metadata=metadata(),
        )

    def append(self, item: Observation) -> None:
        self.repository.append(
            ARTIFACT_STREAM_ID,
            "observation.recorded",
            item.to_canonical_dict(),
            occurred_at=NOW,
            metadata=metadata(),
            expected_version=self.repository.current_version(ARTIFACT_STREAM_ID),
        )

    def other_finding(self) -> Observation:
        """Return a different finding on the same artifact, with its derived identifier."""

        moved = replace(self.observation, source_record_id="V-999999")
        return replace(moved, observation_id=moved.derived_observation_id)

    def test_one_batch_holding_the_same_observation_twice_is_refused(self) -> None:
        pending = (self.pending(self.observation), self.pending(self.observation))

        with self.assertRaises(EventContractError) as caught:
            self.repository.append_batch(ARTIFACT_STREAM_ID, pending, expected_version=0)

        message = str(caught.exception)
        self.assertIn("records observation", message)
        self.assertIn(self.observation.observation_id, message)
        self.assertIn(ARTIFACT_STREAM_ID, message)
        self.assertEqual(self.store.latest_sequence, 0)

    def test_an_observation_the_stream_already_holds_is_refused(self) -> None:
        self.append(self.observation)

        with self.assertRaises(EventContractError) as caught:
            self.append(self.observation)

        self.assertIn("more than once", str(caught.exception))
        self.assertEqual(self.repository.current_version(ARTIFACT_STREAM_ID), 1)

    def test_a_different_finding_on_the_same_stream_is_accepted(self) -> None:
        # The resume path: `record_ingest` finishes a half-written stream by appending
        # the tail it declared, and a legitimate tail is findings the stream does not
        # already hold. Only a repeat is refused.
        self.append(self.observation)
        self.append(self.other_finding())

        self.assertEqual(self.repository.current_version(ARTIFACT_STREAM_ID), 2)

    def test_the_same_finding_on_its_own_other_stream_is_accepted(self) -> None:
        # The rule is per stream, not global. The same source record read by a different
        # parser version is a different observation on a different stream (ADR 0002).
        self.append(self.observation)
        moved = replace(self.observation, parser_version="2")
        moved = replace(moved, observation_id=moved.derived_observation_id)
        other_stream = artifact_stream_id(DIGEST, "complyroll.cklb", "2")
        self.repository.append(
            other_stream,
            "observation.recorded",
            moved.to_canonical_dict(),
            occurred_at=NOW,
            metadata=metadata(),
            expected_version=0,
        )

        self.assertEqual(self.repository.current_version(other_stream), 1)

    def test_an_artifact_head_beside_the_observations_does_not_confuse_the_check(self) -> None:
        # The head is not an observation, so it neither counts as one nor blocks one.
        pending = (
            PendingEvent(
                event_type="artifact.ingested",
                payload=GOOD_PAYLOADS["artifact.ingested"],
                occurred_at=NOW,
                metadata=metadata(),
            ),
            self.pending(self.observation),
            self.pending(self.other_finding()),
        )

        self.repository.append_batch(ARTIFACT_STREAM_ID, pending, expected_version=0)

        self.assertEqual(self.repository.current_version(ARTIFACT_STREAM_ID), 3)


class StreamCompatibilityTests(unittest.TestCase):
    """An event on the wrong kind of stream is read by nobody and reported by nothing.

    A `case.created` on an artifact stream used to append cleanly: replay ignored it, and
    `store verify` said the log was healthy. Refusing the combination at append is what
    keeps "stored" and "read back" the same set of events.
    """

    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def append(self, stream_id: str, event_type: str, **overrides: Any) -> None:
        payload = {**GOOD_PAYLOADS[event_type], **overrides}
        self.repository.append(
            stream_id,
            event_type,
            payload,
            occurred_at=NOW,
            metadata=metadata(),
            expected_version=self.repository.current_version(stream_id),
        )

    def test_the_seven_stream_kinds_place_every_published_type(self) -> None:
        readings = (
            ARTIFACT_STREAM_EVENT_TYPES,
            FAILURE_STREAM_EVENT_TYPES,
            COVERAGE_STREAM_EVENT_TYPES,
            CHANGE_STREAM_EVENT_TYPES,
            CHANGE_GAP_STREAM_EVENT_TYPES,
            RESPONSE_GAP_STREAM_EVENT_TYPES,
        )
        self.assertEqual(
            CASE_STREAM_EVENT_TYPES.union(*readings),
            set(EVENT_TYPES),
        )
        self.assertEqual(CASE_STREAM_EVENT_TYPES & frozenset().union(*readings), set())
        for first, second in (
            (ARTIFACT_STREAM_EVENT_TYPES, FAILURE_STREAM_EVENT_TYPES),
            (ARTIFACT_STREAM_EVENT_TYPES, COVERAGE_STREAM_EVENT_TYPES),
            (FAILURE_STREAM_EVENT_TYPES, COVERAGE_STREAM_EVENT_TYPES),
        ):
            self.assertEqual(first & second, {"observation.recorded"})
        self.assertEqual(ARTIFACT_STREAM_EVENT_TYPES, {"artifact.ingested", "observation.recorded"})
        self.assertEqual(
            FAILURE_STREAM_EVENT_TYPES, {"failure.held", "failure.recorded", "observation.recorded"}
        )
        self.assertEqual(COVERAGE_STREAM_EVENT_TYPES, {"coverage.recorded", "observation.recorded"})
        self.assertEqual(
            STREAM_EVENT_TYPES,
            {
                "artifact": ARTIFACT_STREAM_EVENT_TYPES,
                "case": CASE_STREAM_EVENT_TYPES,
                "failure": FAILURE_STREAM_EVENT_TYPES,
                "coverage": COVERAGE_STREAM_EVENT_TYPES,
                "change": CHANGE_STREAM_EVENT_TYPES,
                "changegap": CHANGE_GAP_STREAM_EVENT_TYPES,
                "response-gap": RESPONSE_GAP_STREAM_EVENT_TYPES,
            },
        )

    def test_the_placement_guard_names_each_unsound_table(self) -> None:
        # The import guard runs once, on the real table, where it can never fire. The
        # function behind it is checked here against each way a table can be wrong.
        artifact = frozenset(ARTIFACT_STREAM_EVENT_TYPES)
        case = frozenset(CASE_STREAM_EVENT_TYPES)
        failure = frozenset(FAILURE_STREAM_EVENT_TYPES)
        coverage = frozenset(COVERAGE_STREAM_EVENT_TYPES)
        change = frozenset(CHANGE_STREAM_EVENT_TYPES)
        change_gap = frozenset(CHANGE_GAP_STREAM_EVENT_TYPES)
        response_gap = frozenset(RESPONSE_GAP_STREAM_EVENT_TYPES)
        published = frozenset(EVENT_TYPES)
        self.assertIsNone(
            _placement_problem(
                artifact, case, failure, coverage, change, change_gap, response_gap, published
            )
        )
        for label, tables, expected in (
            (
                "an unplaced type",
                (artifact, case, failure - {"failure.recorded"}, coverage),
                "must belong to a stream kind",
            ),
            (
                "an unplaced coverage head",
                (artifact, case, failure, coverage - {"coverage.recorded"}),
                "must belong to a stream kind",
            ),
            (
                "a case type on an artifact stream",
                (artifact | {"case.created"}, case, failure, coverage),
                "case stream kind alone",
            ),
            (
                "a case type on a failure stream",
                (artifact, case, failure | {"case.identified"}, coverage),
                "case stream kind alone",
            ),
            (
                "a case type on a coverage stream",
                (artifact, case, failure, coverage | {"case.evaluated"}),
                "case stream kind alone",
            ),
            (
                "a head shared by artifact and failure streams",
                (artifact | {"failure.recorded"}, case, failure, coverage),
                "may share observation.recorded and nothing else",
            ),
            (
                "a head shared by failure and coverage streams",
                (artifact, case, failure | {"coverage.recorded"}, coverage),
                "may share observation.recorded and nothing else",
            ),
            (
                "a head shared by artifact and coverage streams",
                (artifact, case, failure, coverage | {"artifact.ingested"}),
                "may share observation.recorded and nothing else",
            ),
            (
                "an observation on one reading kind only",
                (artifact, case, failure - {"observation.recorded"}, coverage),
                "may share observation.recorded and nothing else",
            ),
            (
                "an observation off the coverage kind",
                (artifact, case, failure, coverage - {"observation.recorded"}),
                "may share observation.recorded and nothing else",
            ),
        ):
            with self.subTest(shape=label):
                problem = _placement_problem(*tables, change, change_gap, response_gap, published)
                self.assertIsNotNone(problem)
                self.assertIn(expected, str(problem))

    def test_every_type_is_accepted_on_the_stream_it_belongs_on(self) -> None:
        for event_type in sorted(ARTIFACT_STREAM_EVENT_TYPES):
            with self.subTest(event_type=event_type):
                self.append(ARTIFACT_STREAM_ID, event_type)
        for event_type in sorted(CASE_STREAM_EVENT_TYPES):
            with self.subTest(event_type=event_type):
                self.append(STREAM_ID, event_type)

        self.assertEqual(
            self.repository.current_version(ARTIFACT_STREAM_ID),
            len(ARTIFACT_STREAM_EVENT_TYPES),
        )
        self.assertEqual(self.repository.current_version(STREAM_ID), len(CASE_STREAM_EVENT_TYPES))

    def test_a_case_event_on_an_artifact_stream_is_refused(self) -> None:
        for event_type in sorted(CASE_STREAM_EVENT_TYPES):
            with self.subTest(event_type=event_type):
                with self.assertRaises(EventContractError) as caught:
                    self.append(ARTIFACT_STREAM_ID, event_type)

                self.assertIn(event_type, str(caught.exception))
                self.assertIn("artifact stream", str(caught.exception))
        self.assertEqual(self.store.latest_sequence, 0)

    def test_an_artifact_event_on_a_case_stream_is_refused(self) -> None:
        for event_type in sorted(ARTIFACT_STREAM_EVENT_TYPES):
            with self.subTest(event_type=event_type):
                with self.assertRaises(EventContractError) as caught:
                    self.append(STREAM_ID, event_type)

                self.assertIn(event_type, str(caught.exception))
                self.assertIn("case stream", str(caught.exception))
        self.assertEqual(self.store.latest_sequence, 0)

    def test_a_stream_of_neither_kind_carries_nothing(self) -> None:
        for event_type in sorted(EVENT_TYPES):
            with self.subTest(event_type=event_type):
                self.assertFalse(event_belongs_on_stream(event_type, "projection/case-list"))
                with self.assertRaises(EventContractError) as caught:
                    self.append("projection/case-list", event_type)

                self.assertIn(
                    "not an artifact, case, failure, coverage, change, change gap, or response gap "
                    "stream",
                    str(caught.exception),
                )

    def test_a_case_created_naming_another_case_is_refused(self) -> None:
        other = "case-ffffffffffffffff"

        with self.assertRaises(EventContractError) as caught:
            self.append(STREAM_ID, "case.created", trackingId=other)

        self.assertIn(other, str(caught.exception))
        self.assertIn(TRACKING_ID, str(caught.exception))
        self.assertEqual(self.store.latest_sequence, 0)

    def test_a_case_created_naming_its_own_stream_is_accepted(self) -> None:
        self.append(STREAM_ID, "case.created")

        self.assertEqual(self.repository.current_version(STREAM_ID), 1)

    def test_a_case_created_on_a_stream_that_names_no_tracking_id_is_refused(self) -> None:
        with self.assertRaises(EventContractError) as caught:
            self.append("case/not-a-tracking-id", "case.created")

        self.assertIn("case/not-a-tracking-id", str(caught.exception))

    def test_the_identity_keys_are_the_ones_the_canonical_dictionary_emits(self) -> None:
        # The identity check reads three keys out of a payload by name. A key that is not
        # in the dictionary reads back None, which equals nothing a stream names, so a
        # renamed canonical field would turn the check into a blanket refusal rather than
        # a comparison. Pin the names to a real observation's own dictionary.
        payload = observation().to_canonical_dict()
        keys = ARTIFACT_IDENTITY_KEYS["observation.recorded"]

        self.assertEqual(keys, ("source_artifact_digest", "parser_name", "parser_version"))
        for key in keys:
            with self.subTest(key=key):
                self.assertIn(key, payload)
        self.assertEqual(
            tuple(payload[key] for key in keys),
            (DIGEST, "complyroll.cklb", "1"),
        )
        for key in ARTIFACT_IDENTITY_KEYS["artifact.ingested"]:
            with self.subTest(key=key):
                self.assertIn(key, GOOD_PAYLOADS["artifact.ingested"])

    def test_an_artifact_ingested_naming_another_artifact_is_refused(self) -> None:
        # An artifact stream id is the artifact's identity: the digest of the bytes, the
        # parser, and the parser version. An event that names a different one is not this
        # stream's history, so it is refused rather than stored where nothing checks it.
        for label, overrides in (
            ("another digest", {"sha256": "b" * 64}),
            ("another parser", {"parserName": "complyroll.ckl"}),
            ("another parser version", {"parserVersion": "2"}),
        ):
            with self.subTest(shape=label):
                with self.assertRaises(EventContractError) as caught:
                    self.append(ARTIFACT_STREAM_ID, "artifact.ingested", **overrides)

                message = str(caught.exception)
                self.assertIn("artifact.ingested records digest", message)
                self.assertIn(ARTIFACT_STREAM_ID, message)
        self.assertEqual(self.store.latest_sequence, 0)

    def test_an_observation_naming_another_artifact_is_refused(self) -> None:
        # The one that mattered: a payload copied verbatim onto another artifact's stream
        # is internally consistent and is the right event type for the stream, so every
        # check there was let it through and its finding was counted twice.
        for label, overrides in (
            ("another digest", {"source_artifact_digest": "b" * 64}),
            ("another parser", {"parser_name": "complyroll.ckl"}),
            ("another parser version", {"parser_version": "2"}),
        ):
            with self.subTest(shape=label):
                payload = observation(**overrides).to_canonical_dict()

                with self.assertRaises(EventContractError) as caught:
                    self.repository.append(
                        ARTIFACT_STREAM_ID,
                        "observation.recorded",
                        payload,
                        occurred_at=NOW,
                        metadata=metadata(),
                        expected_version=0,
                    )

                message = str(caught.exception)
                self.assertIn("observation.recorded records digest", message)
                self.assertIn(ARTIFACT_STREAM_ID, message)
        self.assertEqual(self.store.latest_sequence, 0)

    def test_a_long_recorded_identity_is_cut_short_in_the_message(self) -> None:
        # The payload digest proves a payload is the one recorded, not that its values are
        # short, so a payload edited in the store with its digest recomputed reaches this
        # message from the fold and the audit at any length.
        value = "9" * 5000
        for key in ("sha256", "parserName", "parserVersion"):
            with self.subTest(key=key):
                payload = {**GOOD_PAYLOADS["artifact.ingested"], key: value}

                breach = artifact_identity_breach(ARTIFACT_STREAM_ID, "artifact.ingested", payload)

                self.assertIsNotNone(breach)
                self.assertIn(cut_quote(value), str(breach))
                self.assertNotIn(value, str(breach))
                self.assertLessEqual(len(str(breach).encode()), IDENTITY_MESSAGE_BOUND)

    def test_a_short_recorded_identity_is_quoted_whole(self) -> None:
        payload = {**GOOD_PAYLOADS["artifact.ingested"], "parserVersion": "2"}

        self.assertEqual(
            artifact_identity_breach(ARTIFACT_STREAM_ID, "artifact.ingested", payload),
            f"artifact.ingested records digest {DIGEST!r} read by 'complyroll.cklb' version "
            f"'2' on stream {ARTIFACT_STREAM_ID!r}, which names digest {DIGEST!r} read by "
            "'complyroll.cklb' version '1'",
        )

    def test_a_quote_of_exactly_the_limit_is_shown_whole(self) -> None:
        # The cut is past `SHOWN_LIMIT` characters of the quoted form, not at it: 198 nines
        # quote to exactly 200 characters and are shown unchanged, and one more nine is cut
        # just before its closing quote and counted.
        fits, over = "9" * 198, "9" * 199
        self.assertEqual(len(repr(fits)), SHOWN_LIMIT)

        self.assertEqual(shown(fits), repr(fits))
        self.assertEqual(shown(over), "'" + over + "... (201 characters)")

    def test_the_same_identity_on_its_own_stream_is_accepted(self) -> None:
        # The check is about agreement between the payload and the stream, not about one
        # blessed stream: the same events land cleanly on the stream they name.
        for parser_version in ("2", "10", "2.0-rc1"):
            with self.subTest(parser_version=parser_version):
                stream_id = artifact_stream_id("b" * 64, "complyroll.ckl", parser_version)
                self.append(
                    stream_id,
                    "artifact.ingested",
                    sha256="b" * 64,
                    parserName="complyroll.ckl",
                    parserVersion=parser_version,
                )
                moved = observation(
                    source_artifact_digest="b" * 64,
                    parser_name="complyroll.ckl",
                    parser_version=parser_version,
                )
                self.repository.append(
                    stream_id,
                    "observation.recorded",
                    moved.to_canonical_dict(),
                    occurred_at=NOW,
                    metadata=metadata(),
                    expected_version=1,
                )

                self.assertEqual(self.repository.current_version(stream_id), 2)

    def test_a_batch_is_refused_whole_when_one_event_names_another_artifact(self) -> None:
        pending = (
            PendingEvent(
                event_type="artifact.ingested",
                payload=GOOD_PAYLOADS["artifact.ingested"],
                occurred_at=NOW,
                metadata=metadata(),
            ),
            PendingEvent(
                event_type="observation.recorded",
                payload=observation(parser_version="2").to_canonical_dict(),
                occurred_at=NOW,
                metadata=metadata(),
            ),
        )

        with self.assertRaises(EventContractError):
            self.repository.append_batch(ARTIFACT_STREAM_ID, pending, expected_version=0)

        self.assertEqual(self.store.latest_sequence, 0)

    def test_one_misplaced_event_refuses_the_whole_batch(self) -> None:
        pending = (
            PendingEvent(
                event_type="case.created",
                payload=GOOD_PAYLOADS["case.created"],
                occurred_at=NOW,
                metadata=metadata(),
            ),
            PendingEvent(
                event_type="artifact.ingested",
                payload=GOOD_PAYLOADS["artifact.ingested"],
                occurred_at=NOW,
                metadata=metadata(),
            ),
        )

        with self.assertRaises(EventContractError):
            self.repository.append_batch(STREAM_ID, pending, expected_version=0)

        self.assertEqual(self.store.latest_sequence, 0)


class MetadataInvariantTests(unittest.TestCase):
    """Metadata was described and not enforced: `run-not-a-uuid4` stored happily."""

    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def test_the_command_line_default_is_valid(self) -> None:
        stored = EventMetadata(actor="kyle").to_dict()

        self.assertEqual(metadata_breaches(stored), ())

    def test_every_invalid_run_identifier_is_refused(self) -> None:
        for value in INVALID_RUN_IDS:
            with self.subTest(run_id=value):
                with self.assertRaises(ValueError) as caught:
                    EventMetadata(actor="kyle", run_id=value)

                self.assertIn("version-4 UUID", str(caught.exception))

    def test_a_method_outside_the_published_set_is_refused(self) -> None:
        for value in ("not-cli", "CLI", "api", ""):
            with self.subTest(method=value):
                with self.assertRaises(ValueError) as caught:
                    EventMetadata(actor="kyle", method=value)

                self.assertIn("method must be one of", str(caught.exception))

    def test_every_published_method_is_accepted(self) -> None:
        for value in METHOD_VALUES:
            with self.subTest(method=value):
                self.assertEqual(EventMetadata(actor="kyle", method=value).method, value)

    def test_a_blank_tool_or_version_is_refused(self) -> None:
        # `tool` is no longer merely non-blank. It names this tool or the envelope is not
        # this tool's history, so whitespace fails the constant rather than the blank rule
        # while `actor` and `toolVersion` still fail the blank one.
        for field_name, expected in (
            ("actor", "non-blank"),
            ("tool", f"tool must be {TOOL_NAME!r}"),
            ("tool_version", "non-blank"),
        ):
            with self.subTest(field=field_name):
                with self.assertRaises(ValueError) as caught:
                    EventMetadata(**{"actor": "kyle", field_name: "  "})  # type: ignore[arg-type]

                self.assertIn(expected, str(caught.exception))

    def test_the_default_tool_is_the_published_constant(self) -> None:
        self.assertEqual(TOOL_NAME, "complyroll")
        self.assertEqual(EventMetadata(actor="kyle").tool, TOOL_NAME)
        self.assertEqual(EventMetadata(actor="kyle").to_dict()["tool"], TOOL_NAME)

    def test_a_tool_other_than_complyroll_is_refused(self) -> None:
        # `toolVersion` moves with each release; the name does not. An envelope naming
        # another generator used to be stored verbatim and verify clean afterwards.
        for value in ("not-complyroll", "stigroll", "ComplyRoll", "complyroll ", ""):
            with self.subTest(tool=value):
                with self.assertRaises(ValueError) as caught:
                    EventMetadata(actor="kyle", tool=value)

                self.assertIn(f"tool must be {TOOL_NAME!r}", str(caught.exception))
                self.assertIn(repr(value), str(caught.exception))

    def test_an_envelope_naming_another_tool_is_a_breach(self) -> None:
        stored = {**EventMetadata(actor="kyle", run_id=RUN_ID).to_dict(), "tool": "stigroll"}

        self.assertEqual(metadata_breaches(stored), (f"tool must be {TOOL_NAME!r}",))

    def test_the_repository_refuses_an_envelope_naming_another_tool(self) -> None:
        # The constructor cannot produce this, so the fixture writes past it the way an
        # older version or another writer would. The repository is the second gate.
        forged = metadata()
        object.__setattr__(forged, "tool", "stigroll")

        with self.assertRaises(EventContractError) as caught:
            self.repository.append(
                STREAM_ID,
                "case.created",
                GOOD_PAYLOADS["case.created"],
                occurred_at=NOW,
                metadata=forged,
                expected_version=0,
            )

        self.assertIn("event metadata is invalid", str(caught.exception))
        self.assertIn(f"tool must be {TOOL_NAME!r}", str(caught.exception))
        self.assertEqual(self.store.latest_sequence, 0)

    def test_breaches_name_every_problem_in_one_stored_envelope(self) -> None:
        problems = metadata_breaches(
            {
                "actor": " ",
                "method": "not-cli",
                "tool": "",
                "toolVersion": "  ",
                "runId": "run-not-a-uuid4",
            }
        )

        self.assertEqual(len(problems), 5)
        self.assertTrue(any("actor" in problem for problem in problems))
        self.assertTrue(any("method" in problem for problem in problems))
        self.assertTrue(any("runId" in problem for problem in problems))

    def test_an_envelope_with_the_wrong_keys_is_a_breach(self) -> None:
        for envelope in (
            {},
            {"actor": "kyle"},
            {**EventMetadata(actor="kyle").to_dict(), "extra": "value"},
        ):
            with self.subTest(keys=sorted(envelope)):
                problems = metadata_breaches(envelope)

                self.assertTrue(problems)
                self.assertIn("exactly", problems[0])

    def test_a_non_object_envelope_is_a_breach(self) -> None:
        self.assertEqual(
            metadata_breaches(["actor", "kyle"]),  # type: ignore[arg-type]
            ("metadata must be a JSON object",),
        )

    def test_the_repository_refuses_a_forged_envelope_at_append(self) -> None:
        # The constructor cannot produce this, so the fixture writes past it the way an
        # older version or another writer would: the frozen field is set directly. The
        # second gate, in the repository, is what has to catch it.
        forged = metadata()
        object.__setattr__(forged, "run_id", "run-fixed")

        with self.assertRaises(EventContractError) as caught:
            self.repository.append(
                STREAM_ID,
                "case.created",
                GOOD_PAYLOADS["case.created"],
                occurred_at=NOW,
                metadata=forged,
                expected_version=0,
            )

        self.assertIn("event metadata is invalid", str(caught.exception))
        self.assertEqual(self.store.latest_sequence, 0)


class ContractIssueTests(unittest.TestCase):
    def test_render_names_the_pointer_validator_and_message(self) -> None:
        issue = ContractIssue("/pain", "maximum", "9 is greater than the maximum of 5")
        self.assertEqual(issue.render(), "/pain: maximum: 9 is greater than the maximum of 5")

    def test_render_calls_the_document_root_root(self) -> None:
        issue = ContractIssue("", "required", "'pain' is a required property")
        self.assertEqual(issue.render(), "<root>: required: 'pain' is a required property")


class EventMetadataTests(unittest.TestCase):
    def test_to_dict_has_the_stored_shape(self) -> None:
        stored = EventMetadata(actor="kyle", run_id=RUN_ID).to_dict()
        self.assertEqual(sorted(stored), ["actor", "method", "runId", "tool", "toolVersion"])
        self.assertEqual(stored["actor"], "kyle")
        self.assertEqual(stored["method"], "cli")
        self.assertEqual(stored["tool"], "complyroll")
        self.assertEqual(stored["toolVersion"], __version__)
        self.assertEqual(stored["runId"], RUN_ID)

    def test_each_run_gets_its_own_identifier_by_default(self) -> None:
        first = EventMetadata(actor="kyle")
        second = EventMetadata(actor="kyle")
        self.assertTrue(first.run_id.startswith("run-"))
        self.assertNotEqual(first.run_id, second.run_id)

    def test_the_run_identifier_is_run_dash_uuid4(self) -> None:
        # ADR 0008 Decision 1 spells the stored identifier `run-<uuid4>`; anything
        # reading a run out of the log matches on that shape.
        stored = EventMetadata(actor="kyle").to_dict()["runId"]

        self.assertRegex(stored, r"^run-[0-9a-f-]{36}$")
        parsed = uuid.UUID(stored.removeprefix("run-"))
        self.assertEqual(parsed.version, 4)
        self.assertEqual(str(parsed), stored.removeprefix("run-"))

    def test_blank_fields_are_refused(self) -> None:
        for field_name in ("actor", "method", "tool", "tool_version", "run_id"):
            with self.subTest(field=field_name):
                with self.assertRaises(ValueError):
                    EventMetadata(**{"actor": "kyle", field_name: "  "})  # type: ignore[arg-type]


class StreamIdentifierTests(unittest.TestCase):
    def test_artifact_stream_id_names_the_digest_and_the_parser(self) -> None:
        stream_id = artifact_stream_id(DIGEST, "complyroll.cklb", "1")
        self.assertEqual(stream_id, f"artifact/{DIGEST}/complyroll.cklb/1")
        self.assertTrue(is_artifact_stream(stream_id))
        self.assertFalse(is_case_stream(stream_id))

    def test_a_new_parser_version_is_a_new_stream(self) -> None:
        self.assertNotEqual(
            artifact_stream_id(DIGEST, "complyroll.cklb", "1"),
            artifact_stream_id(DIGEST, "complyroll.cklb", "2"),
        )

    def test_artifact_stream_id_rejects_a_bad_digest(self) -> None:
        for bad in ("", "A" * 64, "a" * 63, "zz" + "a" * 62):
            with self.subTest(digest=bad):
                with self.assertRaises(ValueError):
                    artifact_stream_id(bad, "complyroll.cklb", "1")

    def test_artifact_stream_id_rejects_a_separator_inside_a_component(self) -> None:
        for name, version in (("complyroll/cklb", "1"), ("complyroll.cklb", "1/2")):
            with self.subTest(parser_name=name, parser_version=version):
                with self.assertRaises(ValueError):
                    artifact_stream_id(DIGEST, name, version)

    def test_artifact_stream_id_rejects_an_over_long_identifier(self) -> None:
        with self.assertRaises(ValueError) as caught:
            artifact_stream_id(DIGEST, "complyroll.cklb", "v" * _MAX_STREAM_ID_LENGTH)
        self.assertIn(str(_MAX_STREAM_ID_LENGTH), str(caught.exception))

    def test_case_stream_id_round_trips_through_tracking_id_from_stream(self) -> None:
        stream_id = case_stream_id(TRACKING_ID)
        self.assertEqual(stream_id, STREAM_ID)
        self.assertTrue(is_case_stream(stream_id))
        self.assertEqual(tracking_id_from_stream(stream_id), TRACKING_ID)

    def test_case_stream_id_rejects_a_malformed_tracking_id(self) -> None:
        for bad in ("case-0123", "case-0123456789ABCDEF", "0123456789abcdef", "case/x"):
            with self.subTest(tracking_id=bad):
                with self.assertRaises(ValueError):
                    case_stream_id(bad)

    def test_tracking_id_from_stream_rejects_a_stream_of_another_kind(self) -> None:
        with self.assertRaises(ValueError):
            tracking_id_from_stream(artifact_stream_id(DIGEST, "complyroll.cklb", "1"))

    def test_require_tracking_id_returns_the_value_it_accepts(self) -> None:
        self.assertEqual(require_tracking_id(TRACKING_ID), TRACKING_ID)

    def test_failure_stream_id_round_trips_through_its_components(self) -> None:
        stream_id = failure_stream_id(DIGEST, "complyroll.sarif", "1")

        self.assertEqual(stream_id, FAILURE_STREAM_ID)
        self.assertTrue(is_failure_stream(stream_id))
        self.assertFalse(is_artifact_stream(stream_id))
        self.assertFalse(is_case_stream(stream_id))
        self.assertEqual(stream_kind(stream_id), "failure")
        self.assertEqual(failure_stream_components(stream_id), (DIGEST, "complyroll.sarif", "1"))

    def test_each_kind_answers_only_to_its_own_prefix(self) -> None:
        for stream_id, kind in (
            (ARTIFACT_STREAM_ID, "artifact"),
            (STREAM_ID, "case"),
            (FAILURE_STREAM_ID, "failure"),
            (COVERAGE_STREAM_ID, "coverage"),
            ("projection/case-list", None),
            (f"failures/{DIGEST}/complyroll.sarif/1", None),
            (f"coverages/{DIGEST}", None),
        ):
            with self.subTest(stream_id=stream_id):
                self.assertEqual(stream_kind(stream_id), kind)
                self.assertEqual(is_failure_stream(stream_id), kind == "failure")
                self.assertEqual(is_coverage_stream(stream_id), kind == "coverage")
        self.assertEqual(coverage_stream_id(DIGEST), COVERAGE_STREAM_ID)

    def test_failure_stream_id_rejects_what_an_artifact_stream_id_rejects(self) -> None:
        for digest, name, version in (
            ("A" * 64, "complyroll.sarif", "1"),
            (DIGEST, "complyroll/sarif", "1"),
            (DIGEST, "complyroll.sarif", "1/2"),
            (DIGEST, "complyroll.sarif", "v" * _MAX_STREAM_ID_LENGTH),
        ):
            with self.subTest(digest=digest[:4], parser_name=name, parser_version=version[:8]):
                with self.assertRaises(ValueError):
                    failure_stream_id(digest, name, version)

    def test_failure_stream_components_refuse_a_stream_of_another_shape(self) -> None:
        for stream_id, expected in (
            (ARTIFACT_STREAM_ID, "must start with 'failure/'"),
            (f"failure/{DIGEST}/complyroll.sarif", "a failure stream id names a digest"),
            (f"failure/{DIGEST}/complyroll.sarif/1/2", "a failure stream id names a digest"),
            ("failure/" + "A" * 64 + "/complyroll.sarif/1", "SHA-256"),
        ):
            with self.subTest(stream_id=stream_id):
                with self.assertRaises(ValueError) as caught:
                    failure_stream_components(stream_id)
                self.assertIn(expected, str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            artifact_stream_components(f"artifact/{DIGEST}/complyroll.cklb")
        self.assertIn("an artifact stream id names a digest", str(caught.exception))


class TimestampTests(unittest.TestCase):
    def test_iso_utc_normalizes_an_offset_to_the_z_form(self) -> None:
        offset = timezone(timedelta(hours=-7))
        self.assertEqual(iso_utc(datetime(2026, 8, 3, 2, 0, tzinfo=offset)), "2026-08-03T09:00:00Z")

    def test_parse_utc_inverts_iso_utc(self) -> None:
        offset = timezone(timedelta(hours=5, minutes=30))
        value = datetime(2026, 8, 3, 2, 0, tzinfo=offset)
        self.assertEqual(parse_utc(iso_utc(value)), value.astimezone(UTC))

    def test_iso_utc_refuses_a_naive_timestamp(self) -> None:
        with self.assertRaises(ValueError):
            iso_utc(datetime(2026, 8, 3, 2, 0))

    def test_parse_utc_refuses_text_without_an_offset(self) -> None:
        for bad in ("", "   ", "2026-08-03T02:00:00", "not a timestamp"):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    parse_utc(bad)

    def test_parse_utc_refuses_an_instant_with_no_utc_value_as_a_value_error(self) -> None:
        # The pattern accepts these offsets, and the UTC conversion leaves years 1 to 9999,
        # which raised OverflowError past every reader's ValueError handling (CL5B-D-01).
        for bad in ("0001-01-01T00:30:00+01:00", "9999-12-31T23:30:00-01:00"):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError) as caught:
                    parse_utc(bad)
                self.assertNotIsInstance(caught.exception, OverflowError)
                self.assertEqual(str(caught.exception), f"timestamp is out of range, got {bad!r}")
        self.assertEqual(parse_utc("0001-01-01T01:00:00+01:00").year, 1)


class CanonicalDigestTests(unittest.TestCase):
    def test_digest_is_key_order_independent(self) -> None:
        payload = GOOD_PAYLOADS["case.evaluated"]
        reversed_payload = dict(reversed(list(payload.items())))
        self.assertNotEqual(list(payload), list(reversed_payload))
        self.assertEqual(
            canonical_payload_digest(payload), canonical_payload_digest(reversed_payload)
        )

    def test_a_changed_value_changes_the_digest(self) -> None:
        payload = GOOD_PAYLOADS["case.evaluated"]
        self.assertNotEqual(
            canonical_payload_digest(payload),
            canonical_payload_digest({**payload, "pain": 5}),
        )

    def test_a_non_object_payload_is_refused(self) -> None:
        with self.assertRaises(TypeError):
            canonical_payload_digest(["not", "an", "object"])  # type: ignore[arg-type]


class RepositoryAppendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def test_append_stores_the_payload_and_the_metadata(self) -> None:
        record = self.repository.append(
            STREAM_ID,
            "case.created",
            GOOD_PAYLOADS["case.created"],
            occurred_at=NOW,
            metadata=metadata(),
            expected_version=0,
        )
        self.assertEqual(record.stream_version, 1)
        self.assertEqual(record.payload, GOOD_PAYLOADS["case.created"])
        self.assertEqual(record.metadata, metadata().to_dict())
        self.assertEqual(record.payload_sha256, canonical_payload_digest(record.payload))

    def test_an_invalid_payload_appends_nothing(self) -> None:
        with self.assertRaises(EventContractError):
            self.repository.append(
                STREAM_ID,
                "case.created",
                {**GOOD_PAYLOADS["case.created"], "trackingId": "nope"},
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=0,
            )
        self.assertEqual(self.store.latest_sequence, 0)

    def test_an_unknown_event_type_appends_nothing(self) -> None:
        with self.assertRaises(EventContractError):
            self.repository.append(
                STREAM_ID,
                "case.retracted",
                {},
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=0,
            )
        self.assertEqual(self.store.latest_sequence, 0)

    def test_append_batch_writes_every_event_in_one_transaction(self) -> None:
        pending = (
            PendingEvent(
                event_type="case.created",
                payload=GOOD_PAYLOADS["case.created"],
                occurred_at=NOW,
                metadata=metadata(),
            ),
            PendingEvent(
                event_type="case.identified",
                payload=GOOD_PAYLOADS["case.identified"],
                occurred_at=NOW,
                metadata=metadata(),
            ),
        )
        records = self.repository.append_batch(STREAM_ID, pending, expected_version=0)
        self.assertEqual([record.stream_version for record in records], [1, 2])
        self.assertEqual(self.repository.current_version(STREAM_ID), 2)

    def test_one_bad_payload_refuses_the_whole_batch(self) -> None:
        pending = (
            PendingEvent(
                event_type="case.created",
                payload=GOOD_PAYLOADS["case.created"],
                occurred_at=NOW,
                metadata=metadata(),
            ),
            PendingEvent(
                event_type="case.identified",
                payload={"providerTrackingId": ""},
                occurred_at=NOW,
                metadata=metadata(),
            ),
        )
        with self.assertRaises(EventContractError):
            self.repository.append_batch(STREAM_ID, pending, expected_version=0)
        self.assertEqual(self.store.latest_sequence, 0)

    def test_an_empty_batch_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.repository.append_batch(STREAM_ID, (), expected_version=0)

    def test_a_stale_expected_version_raises_a_concurrency_error(self) -> None:
        self.repository.append(
            STREAM_ID,
            "case.created",
            GOOD_PAYLOADS["case.created"],
            occurred_at=NOW,
            metadata=metadata(),
            expected_version=0,
        )
        with self.assertRaises(EventConcurrencyError):
            self.repository.append(
                STREAM_ID,
                "case.identified",
                GOOD_PAYLOADS["case.identified"],
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=0,
            )
        self.assertEqual(self.store.latest_sequence, 1)

    def test_latest_payload_returns_the_newest_event_of_one_type(self) -> None:
        for suffix in ("0001", "0002"):
            self.repository.append(
                STREAM_ID,
                "case.identified",
                {"providerTrackingId": f"PROV-{suffix}"},
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=self.repository.current_version(STREAM_ID),
            )
        latest = self.repository.latest_payload(STREAM_ID, "case.identified")
        self.assertEqual(latest, {"providerTrackingId": "PROV-0002"})
        self.assertIsNone(self.repository.latest_payload(STREAM_ID, "case.evaluated"))

    def test_current_version_of_an_unwritten_stream_is_zero(self) -> None:
        self.assertEqual(self.repository.current_version("case/case-ffffffffffffffff"), 0)

    def test_reads_page_past_the_page_size(self) -> None:
        count = READ_PAGE_SIZE + 1
        pending = tuple(
            PendingEvent(
                event_type="case.identified",
                payload={"providerTrackingId": f"PROV-{index:05d}"},
                occurred_at=NOW,
                metadata=metadata(),
            )
            for index in range(count)
        )
        self.repository.append_batch(STREAM_ID, pending, expected_version=0)

        stream = self.repository.read_stream(STREAM_ID)
        self.assertEqual(len(stream), count)
        self.assertEqual([record.stream_version for record in stream], list(range(1, count + 1)))
        self.assertEqual(stream[-1].payload["providerTrackingId"], f"PROV-{count - 1:05d}")

        everything = self.repository.read_all()
        self.assertEqual(len(everything), count)
        self.assertEqual([record.sequence for record in everything], list(range(1, count + 1)))

    def test_reads_of_an_empty_log_are_empty(self) -> None:
        self.assertEqual(self.repository.read_all(), ())
        self.assertEqual(self.repository.read_stream(STREAM_ID), ())

    def test_the_repository_refuses_something_that_is_not_a_store(self) -> None:
        with self.assertRaises(TypeError):
            EventRepository(object())  # type: ignore[arg-type]


class FailureStreamIdentityTests(unittest.TestCase):
    """A failure stream holds the failed reading its id names and nothing else (ADR 0014).

    Its head names the digest, the parser, and the parser version, like an artifact
    stream's head, and comes first. Its one observation is the system record that failure
    mints, and the reader accepts a system observation under any identifier, so the
    repository is the one place the derived id is held. The fingerprint covers none of the
    record's metadata, so the repository holds that too.
    """

    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def test_a_failed_reading_lands_on_the_stream_it_names(self) -> None:
        records = self.repository.append_batch(
            FAILURE_STREAM_ID, failure_batch(failure_head(), system_record()), expected_version=0
        )

        self.assertEqual(
            [record.event_type for record in records],
            ["failure.recorded", "observation.recorded"],
        )

    def test_a_failure_head_naming_another_reading_is_refused(self) -> None:
        for label, overrides in (
            ("another digest", {"sha256": "b" * 64}),
            ("another parser", {"parserName": "complyroll.cklb"}),
            ("another parser version", {"parserVersion": "2"}),
        ):
            with self.subTest(shape=label):
                with self.assertRaises(EventContractError) as caught:
                    self.repository.append(
                        FAILURE_STREAM_ID,
                        "failure.recorded",
                        {**failure_head(), **overrides},
                        occurred_at=NOW,
                        metadata=metadata(),
                        expected_version=0,
                    )

                message = str(caught.exception)
                self.assertIn("failure.recorded records digest", message)
                self.assertIn(FAILURE_STREAM_ID, message)
        self.assertEqual(self.store.latest_sequence, 0)

    def test_a_long_head_identity_is_cut_short_in_the_message(self) -> None:
        value = "9" * 5000
        for key in ("sha256", "parserName", "parserVersion"):
            with self.subTest(key=key):
                payload = {**failure_head(), key: value}

                breach = failure_identity_breach(FAILURE_STREAM_ID, "failure.recorded", payload)

                self.assertIsNotNone(breach)
                self.assertIn(cut_quote(value), str(breach))
                self.assertNotIn(value, str(breach))
                self.assertLessEqual(len(str(breach).encode()), IDENTITY_MESSAGE_BOUND)

    def test_a_short_head_identity_is_quoted_whole(self) -> None:
        payload = failure_head(parser_version="2")

        self.assertEqual(
            failure_identity_breach(FAILURE_STREAM_ID, "failure.recorded", payload),
            f"failure.recorded records digest {DIGEST!r} read by 'complyroll.sarif' version "
            f"'2' on stream {FAILURE_STREAM_ID!r}, which names digest {DIGEST!r} read by "
            "'complyroll.sarif' version '1'",
        )

    def test_each_clause_of_the_system_record_is_held(self) -> None:
        # Each shape changes exactly one field of a good record, so dropping any one
        # clause lets exactly one of them through.
        good = system_record().to_canonical_dict()
        other = f"sha256:{'b' * 64}"
        self.assertIsNone(failure_identity_breach(FAILURE_STREAM_ID, "observation.recorded", good))
        for label, pointer, value, expected in (
            ("an artifact origin", "/origin", "artifact", "its origin is 'artifact'"),
            ("another source type", "/source_type", "sarif", "its source type is 'sarif'"),
            ("another context key", "/context_key", other, "its context key is"),
            ("another resource id", "/resource/resource_id", other, "its resource id is"),
            (
                "an id that is not the derived one",
                "/observation_id",
                "obs-chosen",
                "its id is 'obs-chosen', not its derived id",
            ),
        ):
            with self.subTest(shape=label):
                breach = failure_identity_breach(
                    FAILURE_STREAM_ID, "observation.recorded", with_value(good, pointer, value)
                )

                self.assertIsNotNone(breach)
                self.assertIn(f"is not the system record of digest {DIGEST!r}", str(breach))
                self.assertIn(expected, str(breach))

    def test_each_field_the_failure_builder_fixes_is_held(self) -> None:
        # The derived id is read from the stored fingerprint, and replay reads each of these
        # back from the record, so a record edited to `pass` used to verify and then drop out
        # of `detectionFailures`. Each shape changes one field of a good record.
        good = system_record().to_canonical_dict()
        other = f"sha256:{'b' * 64}"
        for label, pointer, value, expected in (
            ("another record id", "/source_record_id", "x", "its source record id is 'x'"),
            ("another tool", "/source_tool", "scanner", "its source tool is 'scanner'"),
            ("another parser", "/parser_name", "x", "its parser is 'x' version '1'"),
            ("another parser version", "/parser_version", "2", "its parser is"),
            ("a passing disposition", "/disposition", "pass", "its disposition is 'pass'"),
            ("a severity", "/source_severity", "high", "its source severity is 'high'"),
            (
                "an identifier",
                "/source_identifiers",
                ["CVE-2099-0001"],
                "its source identifiers are ['CVE-2099-0001']",
            ),
            ("another evidence id", "/evidence_ids", [other], f"its evidence ids are [{other!r}]"),
            ("no evidence id", "/evidence_ids", [], "its evidence ids are []"),
            ("another title", "/title", "FORGED", "its title is 'FORGED'"),
            ("a description", "/description", "x", "its description is 'x'"),
            (
                "a second evidence id",
                "/evidence_ids",
                [f"sha256:{DIGEST}", other],
                f"its evidence ids are ['sha256:{DIGEST}', {other!r}]",
            ),
            # The observation contract refuses either artifact field on a system record
            # first, so on a store path these two answer only a direct call.
            ("an artifact digest", "/source_artifact_digest", "c" * 64, "its source artifact"),
            ("an artifact name", "/source_artifact_name", "scan.sarif", "its source artifact"),
        ):
            with self.subTest(shape=label):
                breach = failure_identity_breach(
                    FAILURE_STREAM_ID, "observation.recorded", with_value(good, pointer, value)
                )

                self.assertIsNotNone(breach)
                self.assertIn(f"is not the system record of digest {DIGEST!r}", str(breach))
                self.assertIn(expected, str(breach))
        self.assertEqual(good["evidence_ids"], [f"sha256:{DIGEST}"])

    def test_a_failure_class_whose_codes_name_another_class_is_refused(self) -> None:
        # The class decides supersession, and the classifier derives it from the codes, so
        # a class the codes do not name is one no reading was minted under.
        good = system_record().to_canonical_dict()
        stored = good["source_metadata"]
        self.assertEqual(
            (stored["failure.class"], stored["failure.codes"]),
            ("parse", '["artifact_parse_failed"]'),
        )
        for failure_class, codes, named in (
            ("content", '["artifact_parse_failed"]', "parse"),
            ("execution", '["artifact_parse_failed"]', "parse"),
            ("parse", '["no_observations"]', "content"),
            ("execution", '["no_observations"]', "content"),
            ("parse", '["artifact_parse_failed","execution_unsuccessful"]', "execution"),
            ("content", '["execution_unsuccessful"]', "execution"),
        ):
            with self.subTest(failure_class=failure_class, codes=codes):
                payload = {
                    **good,
                    "source_metadata": {
                        **stored,
                        "failure.class": failure_class,
                        "failure.codes": codes,
                    },
                }

                self.assertEqual(
                    failure_identity_breach(FAILURE_STREAM_ID, "observation.recorded", payload),
                    f"observation.recorded on failure stream {FAILURE_STREAM_ID!r} is not the "
                    f"system record of digest {DIGEST!r}: its metadata failure.class is "
                    f"{failure_class!r}, and its failure.codes {codes!r} are those of class "
                    f"{named!r}",
                )
        for failure_class, codes in (
            ("execution", '["execution_unsuccessful"]'),
            ("execution", '["artifact_parse_failed","execution_unsuccessful"]'),
            ("parse", '["artifact_parse_failed","no_observations"]'),
            ("content", '["invalid_rule","no_observations"]'),
        ):
            with self.subTest(failure_class=failure_class, codes=codes, minted=True):
                payload = {
                    **good,
                    "source_metadata": {
                        **stored,
                        "failure.class": failure_class,
                        "failure.codes": codes,
                    },
                }

                self.assertIsNone(
                    failure_identity_breach(FAILURE_STREAM_ID, "observation.recorded", payload)
                )

    def test_a_long_system_record_value_is_cut_short_in_the_message(self) -> None:
        good = system_record().to_canonical_dict()
        value = "c" * 5000
        quoted = cut_quote(value)
        for label, pointer, expected in (
            ("an origin", "/origin", f"its origin is {quoted}"),
            ("a source type", "/source_type", f"its source type is {quoted}"),
            ("a context key", "/context_key", f"its context key is {quoted}"),
            ("a resource id", "/resource/resource_id", f"its resource id is {quoted}"),
            ("an id", "/observation_id", f"its id is {quoted}, not its derived id"),
            # The derived id is built from the payload's fingerprint, so it is a payload value.
            ("a fingerprint", "/fingerprint", f"not its derived id {cut_quote('obs-' + value)}"),
        ):
            with self.subTest(shape=label):
                breach = failure_identity_breach(
                    FAILURE_STREAM_ID, "observation.recorded", with_value(good, pointer, value)
                )

                self.assertIsNotNone(breach)
                self.assertIn(expected, str(breach))
                self.assertNotIn(value, str(breach))
                self.assertLessEqual(len(str(breach).encode()), IDENTITY_MESSAGE_BOUND)

    def test_a_short_system_record_value_is_quoted_whole(self) -> None:
        good = system_record().to_canonical_dict()
        chosen = with_value(good, "/observation_id", "obs-chosen")

        self.assertEqual(
            failure_identity_breach(FAILURE_STREAM_ID, "observation.recorded", chosen),
            f"observation.recorded on failure stream {FAILURE_STREAM_ID!r} is not the system "
            f"record of digest {DIGEST!r}: its id is 'obs-chosen', not its derived id "
            f"{good['observation_id']!r}",
        )

    def test_an_observation_that_is_not_the_digest_system_record_is_refused(self) -> None:
        chosen = with_value(system_record().to_canonical_dict(), "/observation_id", "obs-chosen")
        for label, payload, expected in (
            ("an artifact finding", observation().to_canonical_dict(), "its origin is"),
            (
                "the record of another digest",
                system_record("b" * 64).to_canonical_dict(),
                "its context key is",
            ),
            ("the record under a chosen id", chosen, "not its derived id"),
        ):
            with self.subTest(shape=label):
                with self.assertRaises(EventContractError) as caught:
                    self.repository.append(
                        FAILURE_STREAM_ID,
                        "observation.recorded",
                        payload,
                        occurred_at=NOW,
                        metadata=metadata(),
                        expected_version=0,
                    )

                self.assertIn(expected, str(caught.exception))
        self.assertEqual(self.store.latest_sequence, 0)

    def test_the_check_answers_only_for_failure_stream_events(self) -> None:
        self.assertIsNone(
            failure_identity_breach(
                ARTIFACT_STREAM_ID, "observation.recorded", observation().to_canonical_dict()
            )
        )
        self.assertIsNone(
            failure_identity_breach(
                FAILURE_STREAM_ID, "case.created", GOOD_PAYLOADS["case.created"]
            )
        )
        breach = failure_identity_breach(
            "failure/not-a-digest/complyroll.sarif/1", "failure.recorded", failure_head()
        )
        self.assertIn("names no failed reading", str(breach))

    def test_the_metadata_keys_are_exactly_the_ones_the_writer_stores(self) -> None:
        self.assertEqual(
            tuple(sorted(dict(system_record().source_metadata))), FAILURE_METADATA_KEYS
        )

    def test_each_clause_of_the_record_metadata_is_held(self) -> None:
        # The fingerprint covers none of the metadata, so every shape below keeps its derived
        # id and only the metadata clause can refuse it.
        good = system_record().to_canonical_dict()
        stored = good["source_metadata"]
        missing = {key: value for key, value in stored.items() if key != "failure.clock"}
        not_codes = "not the compact JSON array of sorted, distinct failure codes its writer stores"
        for label, value, expected in (
            ("no object", "artifact.name=x", "its metadata is not an object"),
            ("a missing key", missing, "its metadata has no 'failure.clock'"),
            (
                "a key no writer stores",
                {**stored, "failure.note": "x"},
                "its metadata carries 'failure.note', which a system record does not",
            ),
            (
                "another digest",
                {**stored, "artifact.sha256": "b" * 64},
                f"its metadata artifact.sha256 is {'b' * 64!r}, where the stream names {DIGEST!r}",
            ),
            (
                "another parser",
                {**stored, "artifact.parser": "complyroll.cklb"},
                "artifact.parser is 'complyroll.cklb', where the stream names 'complyroll.sarif'",
            ),
            (
                "another version",
                {**stored, "artifact.parserVersion": "2"},
                "artifact.parserVersion is '2', where the stream names '1'",
            ),
            ("a signed size", {**stored, "artifact.sizeBytes": "-1"}, "is '-1', not a count"),
            ("a padded size", {**stored, "artifact.sizeBytes": "0486"}, "is '0486', not a count"),
            ("a wide digit", {**stored, "artifact.sizeBytes": "\u0664"}, "not a count"),
            ("a class", {**stored, "failure.class": "fatal"}, "'fatal', not a failure class"),
            ("codes not JSON", {**stored, "failure.codes": "no_observations"}, not_codes),
            ("codes not a list", {**stored, "failure.codes": '"no_observations"'}, not_codes),
            ("no codes", {**stored, "failure.codes": "[]"}, not_codes),
            ("an unknown code", {**stored, "failure.codes": '["no_such_code"]'}, not_codes),
            ("a code not text", {**stored, "failure.codes": "[1]"}, not_codes),
            (
                "a code twice",
                {**stored, "failure.codes": '["no_observations","no_observations"]'},
                not_codes,
            ),
            ("codes nested deep", {**stored, "failure.codes": "[" * 100_000}, not_codes),
            # The same list in a spelling the writer never emits: `encode_list` is compact,
            # writes no escape for an ASCII code, and the classification sorts its codes.
            ("codes padded", {**stored, "failure.codes": '[ "no_observations" ]'}, not_codes),
            ("codes escaped", {**stored, "failure.codes": '["no_observ\\u0061tions"]'}, not_codes),
            (
                "codes out of order",
                {**stored, "failure.codes": '["no_observations","execution_unsuccessful"]'},
                not_codes,
            ),
            ("a clock", {**stored, "failure.clock": "later"}, "'later', not a failure clock"),
            (
                "another rule",
                {**stored, "failure.rule": "VDR-TFR-OTHER"},
                "failure.rule is 'VDR-TFR-OTHER', not 'VDR-CSO-FAV'",
            ),
        ):
            with self.subTest(shape=label):
                payload = {**good, "source_metadata": value}
                breach = failure_identity_breach(FAILURE_STREAM_ID, "observation.recorded", payload)

                self.assertIsNotNone(breach)
                self.assertIn(f"is not the system record of digest {DIGEST!r}", str(breach))
                self.assertIn(expected, str(breach))
                self.assertEqual(payload["observation_id"], good["observation_id"])

    def test_a_long_metadata_value_is_cut_short_in_the_message(self) -> None:
        good = system_record().to_canonical_dict()
        stored = good["source_metadata"]
        value = "x" * 5000
        quoted = cut_quote(value)
        for label, metadata_value, expected in (
            (
                "a key no writer stores",
                {**stored, value: "x"},
                f"its metadata carries {quoted}, which a system record does not",
            ),
            (
                "another version",
                {**stored, "artifact.parserVersion": value},
                f"its metadata artifact.parserVersion is {quoted}, where the stream names '1'",
            ),
            (
                "a size",
                {**stored, "artifact.sizeBytes": value},
                f"its metadata artifact.sizeBytes is {quoted}, not a count",
            ),
            (
                "a class",
                {**stored, "failure.class": value},
                f"its metadata failure.class is {quoted}, not a failure class",
            ),
            (
                "codes",
                {**stored, "failure.codes": value},
                f"its metadata failure.codes is {quoted}, not the compact JSON array",
            ),
            (
                "a clock",
                {**stored, "failure.clock": value},
                f"its metadata failure.clock is {quoted}, not a failure clock",
            ),
            (
                "a rule",
                {**stored, "failure.rule": value},
                f"its metadata failure.rule is {quoted}, not 'VDR-CSO-FAV'",
            ),
        ):
            with self.subTest(shape=label):
                payload = {**good, "source_metadata": metadata_value}

                breach = failure_identity_breach(FAILURE_STREAM_ID, "observation.recorded", payload)

                self.assertIsNotNone(breach)
                self.assertIn(expected, str(breach))
                self.assertNotIn(value, str(breach))
                self.assertLessEqual(len(str(breach).encode()), IDENTITY_MESSAGE_BOUND)

    def test_a_short_metadata_value_is_quoted_whole(self) -> None:
        good = system_record().to_canonical_dict()
        stored = good["source_metadata"]
        payload = {**good, "source_metadata": {**stored, "artifact.parserVersion": "2"}}

        self.assertEqual(
            failure_identity_breach(FAILURE_STREAM_ID, "observation.recorded", payload),
            f"observation.recorded on failure stream {FAILURE_STREAM_ID!r} is not the system "
            f"record of digest {DIGEST!r}: its metadata artifact.parserVersion is '2', where "
            "the stream names '1'",
        )

    def test_a_record_naming_another_reading_in_its_metadata_is_refused(self) -> None:
        good = system_record().to_canonical_dict()
        stored = good["source_metadata"]
        moved = {**good, "source_metadata": {**stored, "artifact.parserVersion": "2"}}

        with self.assertRaises(EventContractError) as caught:
            self.repository.append_batch(
                FAILURE_STREAM_ID,
                (
                    pending_event("failure.recorded", failure_head()),
                    pending_event("observation.recorded", moved),
                ),
                expected_version=0,
            )

        self.assertIn("artifact.parserVersion is '2'", str(caught.exception))
        self.assertEqual(self.store.latest_sequence, 0)

    def test_a_head_and_its_record_agree_on_the_failure_they_describe(self) -> None:
        head = failure_head()
        good = system_record().to_canonical_dict()
        stored = good["source_metadata"]
        self.assertIsNone(failure_record_disagreement(FAILURE_STREAM_ID, head, good))
        for key, value, head_key in (
            ("artifact.name", "other.sarif", "name"),
            ("artifact.sizeBytes", "487", "sizeBytes"),
            ("artifact.mediaType", "application/json", "mediaType"),
            ("failure.class", "content", "failureClass"),
            ("failure.codes", '["no_observations"]', "failureCodes"),
            ("failure.clock", "invocation", "clock"),
        ):
            with self.subTest(key=key):
                record = {**good, "source_metadata": {**stored, key: value}}
                disagreement = failure_record_disagreement(FAILURE_STREAM_ID, head, record)

                self.assertEqual(
                    disagreement,
                    f"failure stream {FAILURE_STREAM_ID!r} records {head_key} "
                    f"{head[head_key]!r} in its failure.recorded and {key} {value!r} in its "
                    "system record; the two describe one failure",
                )

    def test_a_long_disagreeing_value_is_cut_short_in_the_message(self) -> None:
        # The test above is the short control: it pins whole messages for short values.
        head = failure_head()
        good = system_record().to_canonical_dict()
        stored = good["source_metadata"]
        value = "x" * 5000
        for label, head_name, record_name, shown_head, shown_record in (
            ("in the head", value, FAILED_NAME, cut_quote(value), repr(FAILED_NAME)),
            ("in the record", FAILED_NAME, value, repr(FAILED_NAME), cut_quote(value)),
        ):
            with self.subTest(shape=label):
                disagreement = failure_record_disagreement(
                    FAILURE_STREAM_ID,
                    {**head, "name": head_name},
                    {**good, "source_metadata": {**stored, "artifact.name": record_name}},
                )

                self.assertEqual(
                    disagreement,
                    f"failure stream {FAILURE_STREAM_ID!r} records name {shown_head} in its "
                    f"failure.recorded and artifact.name {shown_record} in its system record; "
                    "the two describe one failure",
                )
                self.assertLessEqual(len(str(disagreement).encode()), IDENTITY_MESSAGE_BOUND)

    def test_a_failure_stream_is_opened_by_its_head(self) -> None:
        head = pending_event("failure.recorded", failure_head())
        record = pending_event("observation.recorded", system_record().to_canonical_dict())
        for label, batch in (
            ("the record alone", (record,)),
            ("the record before its head", (record, head)),
        ):
            with self.subTest(shape=label):
                with self.assertRaises(EventContractError) as caught:
                    self.repository.append_batch(FAILURE_STREAM_ID, batch, expected_version=0)

                self.assertEqual(
                    str(caught.exception), failure_head_order_message(FAILURE_STREAM_ID)
                )
        self.assertEqual(self.store.latest_sequence, 0)
        # The writer's order, head first, still appends.
        self.repository.append_batch(FAILURE_STREAM_ID, (head, record), expected_version=0)
        self.assertEqual(self.store.latest_sequence, 2)


class FailureDuplicateObservationTests(unittest.TestCase):
    """One failure is one system record, held once per digest across failure streams.

    A system record's identity is the digest and the instant, never the parser, so the same
    bytes failing under two parsers at one instant mint one record. Storing it on both
    streams would rehydrate one failure twice, so the second append is refused.
    """

    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def record(self, stream_id: str, head: dict[str, Any], record: Observation) -> None:
        self.repository.append_batch(
            stream_id,
            failure_batch(head, record),
            expected_version=self.repository.current_version(stream_id),
        )

    def test_a_batch_holding_its_record_twice_is_refused(self) -> None:
        record = system_record()
        batch = (
            *failure_batch(failure_head(), record),
            pending_event("observation.recorded", record.to_canonical_dict()),
        )

        with self.assertRaises(EventContractError) as caught:
            self.repository.append_batch(FAILURE_STREAM_ID, batch, expected_version=0)

        message = str(caught.exception)
        self.assertIn(f"failure stream {FAILURE_STREAM_ID!r} records observation", message)
        self.assertIn("more than once", message)
        self.assertEqual(self.store.latest_sequence, 0)

    def test_a_record_the_stream_already_holds_is_refused(self) -> None:
        record = system_record()
        self.record(FAILURE_STREAM_ID, failure_head(), record)

        with self.assertRaises(EventContractError) as caught:
            self.repository.append(
                FAILURE_STREAM_ID,
                "observation.recorded",
                record.to_canonical_dict(),
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=2,
            )

        self.assertIn("more than once", str(caught.exception))
        self.assertEqual(self.repository.current_version(FAILURE_STREAM_ID), 2)

    def test_one_record_per_digest_across_failure_streams(self) -> None:
        first = system_record()
        second = system_record(parser_name="complyroll.cklb")
        other_stream = failure_stream_id(DIGEST, "complyroll.cklb", "1")
        self.assertEqual(first.observation_id, second.observation_id)
        self.record(FAILURE_STREAM_ID, failure_head(), first)

        with self.assertRaises(EventContractError) as caught:
            self.record(other_stream, failure_head(parser_name="complyroll.cklb"), second)

        self.assertEqual(
            str(caught.exception),
            failure_duplicate_observation_message(
                other_stream, first.observation_id, FAILURE_STREAM_ID
            ),
        )
        self.assertEqual(self.store.latest_sequence, 2)
        self.assertEqual(self.repository.current_version(other_stream), 0)

    def test_another_instant_or_another_digest_is_another_record(self) -> None:
        first = system_record()
        later = system_record(parser_version="2", observed_at=NOW + timedelta(hours=1))
        later_stream = failure_stream_id(DIGEST, "complyroll.sarif", "2")
        elsewhere = failure_stream_id("b" * 64, "complyroll.sarif", "1")
        self.record(FAILURE_STREAM_ID, failure_head(), first)
        self.record(later_stream, failure_head(parser_version="2"), later)
        self.record(elsewhere, failure_head("b" * 64), system_record("b" * 64))

        self.assertEqual(self.store.latest_sequence, 6)
        self.assertEqual(
            self.repository.failure_observations_of_digest(FAILURE_STREAM_ID),
            {later.observation_id: later_stream},
        )
        self.assertEqual(
            self.repository.failure_observations_of_digest(later_stream),
            {first.observation_id: FAILURE_STREAM_ID},
        )
        self.assertEqual(self.repository.failure_observations_of_digest(elsewhere), {})


class FailureHoldTests(unittest.TestCase):
    """A failure another stream already holds is stored as a hold beneath it (ADR 0014).

    A system record's identity is the digest and the instant, never the parser, so the same
    bytes failing under a second parser or version at one instant mint the record a failure
    stream already holds. The second reading keeps its own stream, opened by a
    `failure.held` head and carrying its own copy of that record. The repository accepts it
    only beneath a stream that opens with `failure.recorded`, so holds are one level deep and
    the first stream to hold any record is a recorded failure.
    """

    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def record(
        self, version: str = "1", *, head_type: str = "failure.recorded"
    ) -> tuple[EventRecord, ...]:
        """Append one failed reading of `DIGEST` by `complyroll.sarif` at `version`."""

        stream_id = failure_stream_id(DIGEST, "complyroll.sarif", version)
        return self.repository.append_batch(
            stream_id,
            failure_batch(
                failure_head(parser_version=version),
                system_record(parser_version=version),
                head_type=head_type,
            ),
            expected_version=self.repository.current_version(stream_id),
        )

    def hold(self, version: str = "2") -> tuple[EventRecord, ...]:
        return self.record(version, head_type=FAILURE_HELD)

    def smuggle(self, version: str, head_type: str) -> None:
        """Store one failed reading past the repository, as history no writer makes."""

        self.store.append(
            failure_stream_id(DIGEST, "complyroll.sarif", version),
            (
                NewEvent(head_type, NOW, failure_head(parser_version=version)),
                NewEvent(
                    "observation.recorded",
                    NOW,
                    system_record(parser_version=version).to_canonical_dict(),
                ),
            ),
            expected_version=0,
            requires_schema=HELD_FAILURE_SCHEMA_VERSION,
        )

    def test_a_hold_is_stored_beneath_the_recorded_failure_holding_its_record(self) -> None:
        holder = self.record()

        held = self.hold()

        observation_id = holder[1].payload["observation_id"]
        self.assertEqual(
            [record.event_type for record in held], ["failure.held", "observation.recorded"]
        )
        self.assertEqual({record.stream_id for record in held}, {HELD_STREAM_ID})
        self.assertEqual(held[1].payload["observation_id"], observation_id)
        self.assertEqual(held[1].payload["source_metadata"]["artifact.parserVersion"], "2")
        self.assertEqual(
            self.repository.failure_observations_of_digest(HELD_STREAM_ID),
            {observation_id: FAILURE_STREAM_ID},
        )

    def test_every_hold_of_one_record_sits_beneath_the_same_recorded_failure(self) -> None:
        holder = self.record()
        self.hold("2")
        self.hold("3")

        observation_id = holder[1].payload["observation_id"]
        third = failure_stream_id(DIGEST, "complyroll.sarif", "3")
        self.assertEqual(self.store.latest_sequence, 6)
        self.assertEqual(
            self.repository.failure_observations_of_digest(third),
            {observation_id: FAILURE_STREAM_ID},
        )

    def test_a_hold_whose_record_no_other_failure_stream_holds_is_refused(self) -> None:
        observation_id = system_record(parser_version="2").observation_id

        with self.assertRaises(EventContractError) as caught:
            self.hold()

        self.assertEqual(
            str(caught.exception),
            failure_hold_orphan_message(HELD_STREAM_ID, observation_id, None),
        )
        self.assertEqual(self.store.latest_sequence, 0)
        self.assertEqual(self.store.schema_version, 1)

    def test_a_hold_beneath_a_hold_is_refused(self) -> None:
        # Written past the repository, a hold can be the first stream to hold a record. A
        # hold beneath it would be two levels deep. The rule reads the first holder only, so
        # a recorded failure that holds the same record later does not rescue it.
        observation_id = system_record().observation_id
        third = failure_stream_id(DIGEST, "complyroll.sarif", "3")
        for label, smuggled in (
            ("a hold alone", (("2", FAILURE_HELD),)),
            ("a hold, then a recorded failure", (("2", FAILURE_HELD), ("4", "failure.recorded"))),
        ):
            with self.subTest(shape=label):
                self.setUp()
                for version, head_type in smuggled:
                    self.smuggle(version, head_type)
                before = self.store.latest_sequence

                with self.assertRaises(EventContractError) as caught:
                    self.hold("3")

                self.assertEqual(
                    str(caught.exception),
                    failure_hold_orphan_message(third, observation_id, HELD_STREAM_ID),
                )
                self.assertEqual(self.store.latest_sequence, before)

    def test_a_hold_that_carries_no_record_is_refused(self) -> None:
        # The hold rule is about the record a hold shares with its holder, so a hold head
        # alone names no holder and cannot meet it.
        self.record()

        with self.assertRaises(EventContractError) as caught:
            self.repository.append(
                HELD_STREAM_ID,
                FAILURE_HELD,
                failure_head(parser_version="2"),
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=0,
            )

        self.assertEqual(
            str(caught.exception), failure_hold_orphan_message(HELD_STREAM_ID, None, None)
        )
        self.assertEqual(self.store.latest_sequence, 2)

    def test_a_written_hold_takes_no_record_its_holder_lacks(self) -> None:
        # An append past the head reads the stored one, so a later record on a hold still
        # needs a recorded failure holding it first.
        self.record()
        self.hold()
        later = system_record(parser_version="2", observed_at=NOW + timedelta(hours=1))

        with self.assertRaises(EventContractError) as caught:
            self.repository.append(
                HELD_STREAM_ID,
                "observation.recorded",
                later.to_canonical_dict(),
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=2,
            )

        self.assertEqual(
            str(caught.exception),
            failure_hold_orphan_message(HELD_STREAM_ID, later.observation_id, None),
        )
        self.assertEqual(self.store.latest_sequence, 4)

    def test_a_recorded_failure_on_a_held_record_is_still_refused(self) -> None:
        holder = self.record()
        self.hold()
        third = failure_stream_id(DIGEST, "complyroll.sarif", "3")

        with self.assertRaises(EventContractError) as caught:
            self.record("3")

        self.assertEqual(
            str(caught.exception),
            failure_duplicate_observation_message(
                third, holder[1].payload["observation_id"], FAILURE_STREAM_ID
            ),
        )
        self.assertEqual(self.store.latest_sequence, 4)

    def test_a_hold_stream_is_opened_by_its_head(self) -> None:
        self.record()
        head = pending_event(FAILURE_HELD, failure_head(parser_version="2"))
        record = pending_event(
            "observation.recorded", system_record(parser_version="2").to_canonical_dict()
        )
        for label, batch in (
            ("the record alone", (record,)),
            ("the record before its head", (record, head)),
        ):
            with self.subTest(shape=label):
                with self.assertRaises(EventContractError) as caught:
                    self.repository.append_batch(HELD_STREAM_ID, batch, expected_version=0)

                self.assertEqual(str(caught.exception), failure_head_order_message(HELD_STREAM_ID))
        self.assertEqual(self.store.latest_sequence, 2)
        self.repository.append_batch(HELD_STREAM_ID, (head, record), expected_version=0)
        self.assertEqual(self.store.latest_sequence, 4)

    def test_the_head_order_message_names_both_heads(self) -> None:
        self.assertEqual(FAILURE_HEAD_TYPES, ("failure.recorded", "failure.held"))
        self.assertEqual(
            failure_head_order_message(HELD_STREAM_ID),
            f"failure stream {HELD_STREAM_ID!r} does not open with its failure.recorded or "
            "failure.held head; a failure stream is written head first",
        )

    def test_a_hold_head_naming_another_reading_is_refused(self) -> None:
        # The fold reads a hold's parser and version from its head, so the head is held to
        # its stream id as a recorded head is: a version the id does not carry, however
        # long, never reaches the fold's comparison of versions.
        self.record()
        record = pending_event(
            "observation.recorded", system_record(parser_version="2").to_canonical_dict()
        )
        for label, overrides in (
            ("another digest", {"sha256": "b" * 64}),
            ("another parser", {"parserName": "complyroll.cklb"}),
            ("another parser version", {"parserVersion": "3"}),
            ("a version no stream id can carry", {"parserVersion": "9" * 5000}),
        ):
            with self.subTest(shape=label):
                head = pending_event(
                    FAILURE_HELD, {**failure_head(parser_version="2"), **overrides}
                )
                with self.assertRaises(EventContractError) as caught:
                    self.repository.append_batch(HELD_STREAM_ID, (head, record), expected_version=0)

                message = str(caught.exception)
                self.assertTrue(message.startswith("failure.held records digest "), message)
                self.assertIn(HELD_STREAM_ID, message)
                self.assertLessEqual(len(message.encode()), IDENTITY_MESSAGE_BOUND)
        self.assertEqual(self.store.latest_sequence, 2)

    def test_a_short_hold_identity_is_quoted_whole(self) -> None:
        self.assertIsNone(
            failure_identity_breach(HELD_STREAM_ID, FAILURE_HELD, failure_head(parser_version="2"))
        )
        self.assertEqual(
            failure_identity_breach(HELD_STREAM_ID, FAILURE_HELD, failure_head(parser_version="3")),
            f"failure.held records digest {DIGEST!r} read by 'complyroll.sarif' version "
            f"'3' on stream {HELD_STREAM_ID!r}, which names digest {DIGEST!r} read by "
            "'complyroll.sarif' version '2'",
        )

    def test_a_long_hold_identity_is_cut_short_in_the_message(self) -> None:
        value = "9" * 5000
        for key in ("sha256", "parserName", "parserVersion"):
            with self.subTest(key=key):
                payload = {**failure_head(parser_version="2"), key: value}

                breach = failure_identity_breach(HELD_STREAM_ID, FAILURE_HELD, payload)

                self.assertIsNotNone(breach)
                self.assertIn(cut_quote(value), str(breach))
                self.assertNotIn(value, str(breach))
                self.assertLessEqual(len(str(breach).encode()), IDENTITY_MESSAGE_BOUND)

    def test_a_hold_and_its_record_that_disagree_name_the_hold(self) -> None:
        head = failure_head(parser_version="2")
        good = system_record(parser_version="2").to_canonical_dict()
        renamed = {
            **good,
            "source_metadata": {**good["source_metadata"], "artifact.name": "other.sarif"},
        }

        self.assertIsNone(
            failure_record_disagreement(HELD_STREAM_ID, head, good, head_type=FAILURE_HELD)
        )
        self.assertEqual(
            failure_record_disagreement(HELD_STREAM_ID, head, renamed, head_type=FAILURE_HELD),
            f"failure stream {HELD_STREAM_ID!r} records name {FAILED_NAME!r} in its "
            "failure.held and artifact.name 'other.sarif' in its system record; the two "
            "describe one failure",
        )

    def test_the_two_heads_publish_one_set_of_properties(self) -> None:
        # One property map builds both contracts, so a field added to one is added to both.
        self.assertEqual(FAILURE_HELD, "failure.held")
        self.assertEqual(schema_for(FAILURE_HELD), FAILURE_HELD_V1)
        self.assertEqual(FAILURE_HELD_V1["title"], "failure.held")
        self.assertEqual(FAILURE_HELD_V1["$id"], "https://complyroll.invalid/events/failure.held/1")
        self.assertEqual(
            {key: value for key, value in FAILURE_HELD_V1.items() if key not in ("$id", "title")},
            {
                key: value
                for key, value in FAILURE_RECORDED_V1.items()
                if key not in ("$id", "title")
            },
        )


class FailureSchemaMarkingTests(unittest.TestCase):
    """A store holding a failure stream is marked schema 2 in the same transaction.

    A build that knows only schema 1 reads a failure stream as a stream of no kind, so a
    store holding one says so before such a build can open it. A store that never holds one
    stays at schema 1 and stays readable by that build (ADR 0014). A store holding a hold is
    marked schema 3 the same way, and one with failure streams and no hold stays at 2.
    """

    FIRST = (1, "append-only event history and projection checkpoints")
    SECOND = (2, "failure streams, ADR 0014")
    THIRD = (3, "held failures, ADR 0014 amendment 2026-10-13")

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "history.sqlite"
        self.store = SQLiteEventStore(self.path)
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def migrations(self) -> list[tuple[int, str]]:
        with closing(sqlite3.connect(self.path)) as connection:
            rows = connection.execute(
                "SELECT version, description FROM complyroll_schema_migrations ORDER BY version"
            ).fetchall()
        return [(int(version), str(description)) for version, description in rows]

    def record_failure(self, digest: str = DIGEST) -> None:
        self.repository.append_batch(
            failure_stream_id(digest, "complyroll.sarif", "1"),
            failure_batch(failure_head(digest), system_record(digest)),
            expected_version=0,
        )

    def record_hold(self, version: str = "2") -> None:
        """Hold the failure `record_failure` recorded, read again under another version."""

        self.repository.append_batch(
            failure_stream_id(DIGEST, "complyroll.sarif", version),
            failure_batch(
                failure_head(parser_version=version),
                system_record(parser_version=version),
                head_type=FAILURE_HELD,
            ),
            expected_version=0,
        )

    def damage(self, statement: str) -> None:
        self.store.close()
        with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute(statement)

    def test_a_new_store_is_created_at_schema_1(self) -> None:
        self.assertEqual(SUPPORTED_SCHEMA_VERSION, 9)
        self.assertEqual(HELD_FAILURE_SCHEMA_VERSION, 3)
        self.assertEqual(self.store.schema_version, 1)
        self.assertEqual(self.migrations(), [self.FIRST])

    def test_artifact_and_case_appends_leave_the_store_at_schema_1(self) -> None:
        for stream_id, event_type in (
            (STREAM_ID, "case.created"),
            (ARTIFACT_STREAM_ID, "artifact.ingested"),
            (ARTIFACT_STREAM_ID, "observation.recorded"),
        ):
            self.repository.append(
                stream_id,
                event_type,
                GOOD_PAYLOADS[event_type],
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=self.repository.current_version(stream_id),
            )

        self.assertEqual(self.store.schema_version, 1)
        self.assertEqual(self.migrations(), [self.FIRST])

    def test_the_first_failure_append_marks_schema_2_with_its_record(self) -> None:
        self.record_failure()

        self.assertEqual(self.store.schema_version, 2)
        self.assertEqual(self.migrations(), [self.FIRST, self.SECOND])
        self.store.close()
        reopened = SQLiteEventStore(self.path)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.schema_version, 2)
        self.assertTrue(reopened.verify_history().ok)

    def test_a_later_failure_append_marks_nothing_again(self) -> None:
        self.record_failure()
        self.record_failure("b" * 64)

        self.assertEqual(self.store.schema_version, 2)
        self.assertEqual(self.migrations(), [self.FIRST, self.SECOND])

    def test_a_rolled_back_failure_append_leaves_the_store_unmarked(self) -> None:
        with self.assertRaises(RuntimeError):
            with self.repository.transaction():
                self.record_failure()
                self.assertEqual(self.store.schema_version, 2)
                raise RuntimeError("abandon the batch")

        self.assertEqual(self.store.schema_version, 1)
        self.assertEqual(self.migrations(), [self.FIRST])
        self.assertEqual(self.store.latest_sequence, 0)

    def test_an_append_refused_after_the_marking_undoes_it(self) -> None:
        # The marking runs after the concurrency check and before the inserts, so an
        # insert refused on its own is the case that proves the two share a transaction.
        self.store.append(
            STREAM_ID,
            (NewEvent("case.created", NOW, GOOD_PAYLOADS["case.created"], event_id="evt-taken"),),
            expected_version=0,
        )

        with self.assertRaises(EventConflictError):
            self.store.append(
                FAILURE_STREAM_ID,
                (NewEvent("failure.recorded", NOW, failure_head(), event_id="evt-taken"),),
                expected_version=0,
                requires_schema=2,
            )

        self.assertEqual(self.store.schema_version, 1)
        self.assertEqual(self.migrations(), [self.FIRST])

    def test_a_failure_append_refused_at_the_concurrency_check_marks_nothing(self) -> None:
        with self.assertRaises(EventConcurrencyError):
            self.repository.append_batch(
                FAILURE_STREAM_ID,
                failure_batch(failure_head(), system_record()),
                expected_version=1,
            )

        self.assertEqual(self.store.schema_version, 1)
        self.assertEqual(self.migrations(), [self.FIRST])

    def test_schema_2_needs_both_migration_records(self) -> None:
        for missing in (1, 2):
            with self.subTest(missing=missing):
                self.setUp()
                self.record_failure()
                self.damage(f"DELETE FROM complyroll_schema_migrations WHERE version = {missing}")

                with self.assertRaises(UnsupportedSchemaError) as caught:
                    SQLiteEventStore(self.path)

                self.assertIn(f"missing migration record {missing}", str(caught.exception))
                verifier = SQLiteEventStore.open_for_verification(self.path)
                self.addCleanup(verifier.close)
                faults = verifier.verify_history().faults
                self.assertEqual(
                    [(fault.code, fault.message) for fault in faults],
                    [("migration_missing", f"database is missing migration record {missing}")],
                )

    def test_one_transaction_recording_a_holder_and_its_hold_marks_schemas_2_and_3(
        self,
    ) -> None:
        with self.repository.transaction():
            self.record_failure()
            self.assertEqual(self.store.schema_version, 2)
            self.record_hold()

        self.assertEqual(self.store.schema_version, 3)
        self.assertEqual(self.migrations(), [self.FIRST, self.SECOND, self.THIRD])
        self.store.close()
        reopened = SQLiteEventStore(self.path)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.schema_version, 3)
        self.assertTrue(reopened.verify_history().ok)

    def test_an_append_needing_schema_3_marks_a_schema_1_store_through_both_records(
        self,
    ) -> None:
        # Through the repository a hold never meets a schema 1 store, since its holder's
        # append marked 2 first, so the store's own loop is what inserts both records here.
        self.store.append(
            STREAM_ID,
            (NewEvent("case.created", NOW, GOOD_PAYLOADS["case.created"]),),
            expected_version=0,
            requires_schema=3,
        )

        self.assertEqual(self.store.schema_version, 3)
        self.assertEqual(self.migrations(), [self.FIRST, self.SECOND, self.THIRD])

    def test_a_hold_on_a_schema_2_store_marks_schema_3_alone(self) -> None:
        self.record_failure()
        self.assertEqual(self.migrations(), [self.FIRST, self.SECOND])

        self.record_hold()

        self.assertEqual(self.store.schema_version, 3)
        self.assertEqual(self.migrations(), [self.FIRST, self.SECOND, self.THIRD])

    def test_neither_marking_changes_a_schema_object(self) -> None:
        # Schemas 2 and 3 only mark the store, so a build that opens them needs no object a
        # schema 1 store lacks; the marker and its migration row are all that change.
        def objects() -> list[tuple[str, str, str, str | None]]:
            with closing(sqlite3.connect(self.path)) as connection:
                rows = connection.execute(
                    "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
                ).fetchall()
            return [(str(kind), str(name), str(table), sql) for kind, name, table, sql in rows]

        at_1 = objects()
        self.record_failure()
        self.assertEqual(self.store.schema_version, 2)
        at_2 = objects()
        self.record_hold()
        self.assertEqual(self.store.schema_version, 3)

        self.assertEqual(at_2, at_1)
        self.assertEqual(objects(), at_1)

    def test_later_failures_and_holds_mark_nothing_again(self) -> None:
        self.record_failure()
        self.record_hold("2")
        self.record_hold("3")
        self.record_failure("b" * 64)

        self.assertEqual(self.store.schema_version, 3)
        self.assertEqual(self.migrations(), [self.FIRST, self.SECOND, self.THIRD])

    def test_a_rolled_back_hold_leaves_the_store_at_schema_2(self) -> None:
        self.record_failure()

        with self.assertRaises(RuntimeError):
            with self.repository.transaction():
                self.record_hold()
                self.assertEqual(self.store.schema_version, 3)
                raise RuntimeError("abandon the hold")

        self.assertEqual(self.store.schema_version, 2)
        self.assertEqual(self.migrations(), [self.FIRST, self.SECOND])
        self.assertEqual(self.store.latest_sequence, 2)

    def test_schema_3_needs_all_three_migration_records(self) -> None:
        for missing in (1, 2, 3):
            with self.subTest(missing=missing):
                self.setUp()
                self.record_failure()
                self.record_hold()
                self.damage(f"DELETE FROM complyroll_schema_migrations WHERE version = {missing}")

                with self.assertRaises(UnsupportedSchemaError) as caught:
                    SQLiteEventStore(self.path)

                self.assertIn(f"missing migration record {missing}", str(caught.exception))
                verifier = SQLiteEventStore.open_for_verification(self.path)
                self.addCleanup(verifier.close)
                faults = verifier.verify_history().faults
                self.assertEqual(
                    [(fault.code, fault.message) for fault in faults],
                    [("migration_missing", f"database is missing migration record {missing}")],
                )

    def test_schema_1_needs_only_its_own_record(self) -> None:
        self.store.close()
        reopened = SQLiteEventStore(self.path)
        self.addCleanup(reopened.close)

        self.assertEqual(reopened.schema_version, 1)
        self.assertTrue(reopened.verify_history().ok)

    def test_a_store_newer_than_the_supported_schema_is_refused(self) -> None:
        self.record_failure()
        self.damage("PRAGMA user_version = 10")

        with self.assertRaises(UnsupportedSchemaError) as caught:
            SQLiteEventStore(self.path)

        self.assertIn("database schema 10 is newer than supported schema 9", str(caught.exception))

    def test_the_required_schema_must_be_one_this_build_knows(self) -> None:
        event = NewEvent("failure.recorded", NOW, failure_head())
        for value in (0, 10, True, "2"):
            with self.subTest(requires_schema=value):
                with self.assertRaises(ValueError) as caught:
                    self.store.append(
                        FAILURE_STREAM_ID,
                        (event,),
                        expected_version=0,
                        requires_schema=value,  # type: ignore[arg-type]
                    )

                self.assertIn("requires_schema must be between 1 and 9", str(caught.exception))
        self.assertEqual(self.store.latest_sequence, 0)


class StreamIdCapTests(unittest.TestCase):
    """H3 (a): a reading's stream id past the store's name cap is refused by its parser too."""

    def test_component_parsers_refuse_an_id_one_past_the_cap(self) -> None:
        parsers = (
            ("artifact", artifact_stream_components),
            ("failure", failure_stream_components),
        )
        for prefix, parse in parsers:
            head = f"{prefix}/{'a' * 64}/complyroll.sarif/"
            at_cap = head + "1" * (_MAX_STREAM_ID_LENGTH - len(head))
            with self.subTest(prefix=prefix):
                self.assertEqual(len(at_cap), _MAX_STREAM_ID_LENGTH)
                self.assertEqual(parse(at_cap)[2], at_cap[len(head) :])
                past = at_cap + "1"
                with self.assertRaises(ValueError) as caught:
                    parse(past)
                self.assertIn(f"at most {_MAX_STREAM_ID_LENGTH} characters", str(caught.exception))
                self.assertNotIn(past, str(caught.exception))


class StoredValueEchoTests(unittest.TestCase):
    """CL-41: a message quoting a stored value shows at most `SHOWN_LIMIT` characters of it.

    On ed9fcf4 a 5155-character trackingId made `store verify` print 10,667 bytes: the contract
    issue and the placement fault each quoted it whole.
    """

    LONG = "x" * 5155
    BOUND = 1024

    def setUp(self) -> None:
        self.store = SQLiteEventStore(":memory:")
        self.addCleanup(self.store.close)
        self.repository = EventRepository(self.store)

    def assert_cut(self, message: str, value: str) -> None:
        self.assertIn(cut_quote(value), message)
        self.assertNotIn(value, message)
        self.assertLessEqual(len(message.encode()), self.BOUND)

    def contract_error(self, payload: dict[str, Any]) -> str:
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("case.created", payload)
        return str(caught.exception)

    def test_a_contract_issue_quotes_a_long_instance_within_the_bound(self) -> None:
        message = self.contract_error({**GOOD_PAYLOADS["case.created"], "trackingId": self.LONG})

        self.assert_cut(message, self.LONG)
        self.assertIn(f"/trackingId: pattern: {cut_quote(self.LONG)} does not match", message)

    def test_a_contract_issue_quotes_a_long_unexpected_key_within_the_bound(self) -> None:
        message = self.contract_error({**GOOD_PAYLOADS["case.created"], self.LONG: 1})

        self.assert_cut(message, self.LONG)
        self.assertIn("additionalProperties", message)

    def test_a_contract_issue_cuts_a_long_pointer(self) -> None:
        payload = observation().to_canonical_dict()
        payload["source_metadata"] = {self.LONG: 1}
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("observation.recorded", payload)

        message = str(caught.exception)
        self.assertNotIn(self.LONG, message)
        self.assertLessEqual(len(message.encode()), self.BOUND)

    def test_a_short_instance_is_quoted_as_jsonschema_words_it(self) -> None:
        message = self.contract_error({**GOOD_PAYLOADS["case.created"], "trackingId": "nope"})

        self.assertIn("/trackingId: pattern: 'nope' does not match", message)

    def test_a_contract_error_renders_its_first_issues_and_counts_the_rest(self) -> None:
        # On ed9fcf4, 20,000 non-strings in one list gave a 1,257,829-character message: every
        # issue was rendered. The issues themselves stay on the error, all of them.
        payload = observation().to_canonical_dict()
        payload["source_identifiers"] = list(range(20_000))
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("observation.recorded", payload)

        message = str(caught.exception)
        self.assertEqual(len(caught.exception.issues), 20_000)
        shown_issues = caught.exception.issues[:MAX_RENDERED_ISSUES]
        self.assertEqual(
            message,
            "observation.recorded version 1 payload is invalid: "
            + "; ".join(issue.render() for issue in shown_issues)
            + f"; and {20_000 - MAX_RENDERED_ISSUES} more",
        )
        self.assertLessEqual(len(message.encode()), 1024)

    def test_a_contract_error_at_the_issue_cap_renders_every_issue(self) -> None:
        payload = observation().to_canonical_dict()
        payload["source_identifiers"] = list(range(MAX_RENDERED_ISSUES))
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("observation.recorded", payload)

        self.assertEqual(len(caught.exception.issues), MAX_RENDERED_ISSUES)
        self.assertNotIn("more", str(caught.exception))
        self.assertTrue(
            str(caught.exception).endswith(caught.exception.issues[-1].render()),
            str(caught.exception)[-120:],
        )

    def test_the_instant_check_joins_its_issues_at_the_same_point(self) -> None:
        payload = {
            **GOOD_PAYLOADS["detection.attested"],
            "detectedAt": "2026-08-31T24:00:00Z",
            "attestedAt": "2026-08-31T24:00:00Z",
        }
        with self.assertRaises(EventContractError) as caught:
            self.repository.validate_payload("detection.attested", payload)

        issues = caught.exception.issues
        self.assertEqual(len(issues), 2)
        self.assertEqual(
            str(caught.exception),
            "detection.attested version 1 payload is invalid: "
            + "; ".join(issue.render() for issue in issues),
        )

    def test_many_unexpected_keys_are_listed_first_ten_and_counted(self) -> None:
        # CL4B-02: jsonschema lists every unexpected key in one issue, so the issue cap did not
        # reach it: 30,000 short keys made a 300,173-character verify line on 6327fa78.
        payload: dict[str, Any] = dict(GOOD_PAYLOADS["case.created"])
        payload.update({f"k{index:05d}": 1 for index in range(30_000)})

        message = self.contract_error(payload)

        listed = ", ".join(f"'k{index:05d}'" for index in range(MAX_RENDERED_ISSUES))
        self.assertEqual(
            message,
            "case.created version 1 payload is invalid: <root>: additionalProperties: "
            f"Additional properties are not allowed ({listed}, and 29990 more were unexpected)",
        )
        self.assertLessEqual(len(message.encode()), 1024)

    def test_unexpected_keys_in_any_order_are_listed_as_jsonschema_sorts_them(self) -> None:
        # CL4B-D-02: jsonschema sorts the keys it lists. Rebuilt in the payload's order, an
        # unsorted payload fell back to the whole-message cut.
        payload: dict[str, Any] = dict(GOOD_PAYLOADS["case.created"])
        payload.update({f"k{index:05d}": 1 for index in reversed(range(30_000))})

        message = self.contract_error(payload)

        listed = ", ".join(f"'k{index:05d}'" for index in range(MAX_RENDERED_ISSUES))
        self.assertTrue(
            message.endswith(
                f"Additional properties are not allowed ({listed}, and 29990 more were unexpected)"
            ),
            message[-160:],
        )

    def test_a_few_unexpected_keys_are_listed_as_jsonschema_words_them(self) -> None:
        for extras, verb in ((["extra"], "was"), (["a", "b"], "were"), (["z", "y"], "were")):
            with self.subTest(extras=extras):
                payload: dict[str, Any] = dict(GOOD_PAYLOADS["case.created"])
                payload.update({key: 1 for key in extras})
                listed = ", ".join(repr(key) for key in sorted(extras))

                self.assertTrue(
                    self.contract_error(payload).endswith(
                        f"Additional properties are not allowed ({listed} {verb} unexpected)"
                    )
                )

    def test_unexpected_keys_in_other_words_are_cut_whole(self) -> None:
        # A jsonschema that words the message differently gets the plain cut, never a full echo.
        message = "Unexpected keys: " + ", ".join(f"k{index}" for index in range(5000))

        cut = _unexpected_keys_message(message, {"k0": 1}, {"properties": {}})

        self.assertEqual(cut, bounded(message))

    def test_metadata_breaches_list_long_keys_within_the_bound(self) -> None:
        stored = {**metadata().to_dict(), self.LONG: "x"}

        (problem,) = metadata_breaches(stored)

        self.assertNotIn(self.LONG, problem)
        self.assertIn("got actor, method, runId, tool, toolVersion, xxx", problem)
        self.assertTrue(problem.endswith(f"... ({41 + len(self.LONG)} characters)"), problem[-60:])
        self.assertLessEqual(len(problem.encode()), self.BOUND)

    def test_duplicate_observation_messages_quote_a_long_id_within_the_bound(self) -> None:
        self.assert_cut(duplicate_observation_message(ARTIFACT_STREAM_ID, self.LONG), self.LONG)
        self.assert_cut(
            failure_duplicate_observation_message(FAILURE_STREAM_ID, self.LONG, HELD_STREAM_ID),
            self.LONG,
        )

    def test_stream_id_parsers_quote_a_long_value_within_the_bound(self) -> None:
        many_parts = f"artifact/{DIGEST}/x/y/" + "1" * 300
        failures = (
            ("case prefix", tracking_id_from_stream, "bogus/" + self.LONG, "bogus/" + self.LONG),
            ("case tracking id", tracking_id_from_stream, "case/" + self.LONG, self.LONG),
            ("artifact prefix", artifact_stream_components, "bogus/" + self.LONG, None),
            ("failure prefix", failure_stream_components, "bogus/" + self.LONG, None),
            ("coverage prefix", coverage_stream_fingerprint, "bogus/" + self.LONG, None),
            ("artifact parts", artifact_stream_components, many_parts, many_parts),
            ("tracking id", require_tracking_id, self.LONG, self.LONG),
            ("timestamp", parse_utc, self.LONG, self.LONG),
        )
        for label, parse, value, quoted in failures:
            with self.subTest(label):
                with self.assertRaises(ValueError) as caught:
                    parse(value)
                self.assert_cut(str(caught.exception), value if quoted is None else quoted)

    def test_a_case_created_on_an_untracked_stream_quotes_it_within_the_bound(self) -> None:
        stream_id = "case/" + "y" * 495
        with self.assertRaises(EventContractError) as caught:
            self.repository.append(
                stream_id,
                "case.created",
                GOOD_PAYLOADS["case.created"],
                occurred_at=NOW,
                metadata=metadata(),
                expected_version=0,
            )

        message = str(caught.exception)
        self.assertTrue(
            message.startswith(f"case.created cannot be stored on stream {cut_quote(stream_id)}: ")
        )
        self.assert_cut(message, "y" * 495)

    def test_a_long_parser_component_is_quoted_within_the_bound(self) -> None:
        with self.assertRaises(ValueError) as caught:
            artifact_stream_id(DIGEST, self.LONG + "/", "1")

        self.assert_cut(str(caught.exception), self.LONG + "/")


if __name__ == "__main__":
    unittest.main()
