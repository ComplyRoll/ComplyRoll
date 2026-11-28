"""Published payload contracts for ComplyRoll domain events (ADR 0008 Decisions 1 and 2).

Every event a writer appends has a version-1 JSON Schema in `EVENT_CONTRACTS`. The
schemas are Draft 2020-12 documents with `additionalProperties: false` and exact
`required` lists, so an event that gains or loses a field needs a new event version
and a reader for both. The store stays a generic envelope log; this module is where
an event's meaning is written down.

Timestamps are RFC 3339. Everything a writer generates is normalized to UTC `Z` form
by `iso_utc`; `observation.recorded` is the one exception, because it stores exactly
`Observation.to_canonical_dict()` and that dictionary preserves each source offset.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from itertools import combinations
from typing import Any, Final

from complyroll.adapters.common import MAX_IDENTITY_CHARS
from complyroll.adapters.failures import (
    CLASS_CODES,
    EXECUTION_UNSUCCESSFUL,
    FAILURE_DIAGNOSTIC_CAP,
    FailureClass,
)
from complyroll.models import (
    CaseStatus,
    ObservationDisposition,
    ObservationOrigin,
    SourceSeverity,
)
from complyroll.policy import COVERAGE_RULE_IDS, REPORTING_RULE_IDS
from complyroll.store.sqlite import shown

#: Statuses that record a disposition. `new`, `evaluating`, and `active` are not
#: dispositions, so `case.disposition_recorded` refuses them (ADR 0008 Decision 2).
UNDISPOSED_STATUSES: Final = frozenset({CaseStatus.NEW, CaseStatus.EVALUATING, CaseStatus.ACTIVE})

DISPOSITION_STATUS_VALUES: Final[tuple[str, ...]] = tuple(
    status.value for status in CaseStatus if status not in UNDISPOSED_STATUSES
)

#: The statuses a `closed` case may close as. Mirrors `reports.evaluations`
#: `CLOSED_DISPOSITIONS` without importing the report layer into the event layer.
CLOSED_DISPOSITION_VALUES: Final[tuple[str, ...]] = (
    "fully_mitigated",
    "partially_mitigated",
    "false_positive",
    "remediated",
    "accepted",
)

ARTIFACT_STREAM_PREFIX: Final = "artifact"
CASE_STREAM_PREFIX: Final = "case"
FAILURE_STREAM_PREFIX: Final = "failure"
COVERAGE_STREAM_PREFIX: Final = "coverage"
CHANGE_STREAM_PREFIX: Final = "change"
CHANGE_GAP_STREAM_PREFIX: Final = "changegap"
RESPONSE_GAP_STREAM_PREFIX: Final = "response-gap"
#: The store schema a failure stream needs (ADR 0014). A store is created at schema 1 and
#: marked 2 by the transaction that first writes a failure stream, so a store that never
#: records a failure stays readable by a build that knows only schema 1.
FAILURE_STREAM_SCHEMA_VERSION: Final = 2
#: The store schema a held failure needs (ADR 0014, amendment 2026-10-13). A store is marked
#: 3 by the transaction that first writes a `failure.held` stream, so a store that holds
#: failure streams and no hold stays at 2 and readable by a build that knows only schema 2.
HELD_FAILURE_SCHEMA_VERSION: Final = 3
#: The store schema a coverage stream needs (ADR 0015). A store is marked 4 by the
#: transaction that first writes a `coverage.recorded` stream, so a store that never records
#: a gap stays at its version and readable by a build that knows only schema 3.
COVERAGE_STREAM_SCHEMA_VERSION: Final = 4
#: The store schema a change stream needs (ADR 0018). A store is marked 5 by the transaction
#: that first writes a `change.recorded` stream, so a store that never records a change stays
#: at its version and readable by a build that knows only schema 4.
CHANGE_STREAM_SCHEMA_VERSION: Final = 5
#: The store schema a change gap stream needs (ADR 0018). A store is marked 6 by the transaction
#: that first writes a `change.gap_recorded` stream, so a store that never records a change gap
#: stays at its version and readable by a build that knows only schema 5.
CHANGE_GAP_STREAM_SCHEMA_VERSION: Final = 6
#: The store schema a response gap stream needs (ADR 0019). A store is marked 7 by the
#: transaction that first writes a `response_gap.recorded` stream, so a store that never records
#: a response gap stays at its version and readable by a build that knows only schema 6.
RESPONSE_GAP_STREAM_SCHEMA_VERSION: Final = 7
#: The store schema a planned response gap head needs (ADR 0019, section of 2026-11-27). A store
#: is marked 8 by the transaction that first writes a `response_gap.plan_lapsed` stream, so a
#: store that records only the two earlier kinds stays at 7 and readable by a build that knows
#: only schema 7, as a failure stream marks 2 and a hold 3.
RESPONSE_GAP_PLAN_SCHEMA_VERSION: Final = 8
#: The store schema a reporting lapse head needs (ADR 0020, section of 2026-11-28). A store is
#: marked 9 by the transaction that first writes a `response_gap.reporting_lapsed` stream, so a
#: store that records only the three earlier kinds stays at its version and readable by a build
#: that knows only schema 8.
RESPONSE_GAP_REPORTING_SCHEMA_VERSION: Final = 9
TRACKING_ID_PATTERN: Final = re.compile(r"^case-[0-9a-f]{16}$")

#: Stream-id components may not contain the separator, so a stream id parses back.
_COMPONENT_PATTERN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_SHA256_PATTERN: Final = re.compile(r"^[0-9a-f]{64}$")
_MAX_STREAM_ID_LENGTH: Final = 500
#: The change file's name rule (ADR 0018): 1 to 128 printable ASCII characters with no space at
#: either edge. Spelled here because the event layer cannot import the report layer that reads
#: the file; a test holds it equal to that reader's rule.
_CHANGE_NAME_REGEX: Final = r"[\x21-\x7e]([\x20-\x7e]{0,126}[\x21-\x7e])?"
_CHANGE_NAME_PATTERN: Final = re.compile(_CHANGE_NAME_REGEX)

#: Every anchored schema pattern below ends on `(?!\n)$`. JSON Schema runs `pattern` as a search,
#: and a Python `$` also matches just before a final newline, so `^...$` passed a digest, a tracking
#: id or an instant with one after it. The lookahead keeps it out and means the same in ECMA-262.
_UTC_TIMESTAMP_REGEX: Final = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z(?!\n)$"
#: RFC 3339 offsets are hours and minutes. Python parses an offset carrying seconds
#: and re-serializes it unchanged, so nothing downstream would catch one that got in.
_RFC3339_REGEX: Final = (
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})(?!\n)$"
)
#: Exactly what `datetime.isoformat()` writes for an aware datetime, which is exactly
#: what `Observation.to_canonical_dict` stores and `from_canonical_dict` will read
#: back: no `Z` suffix, a fraction of exactly six digits or none at all, and an offset
#: of whole minutes. A looser pattern would let the repository store history the
#: replay reader refuses (ADR 0008, "stored text is canonical or rejected").
_CANONICAL_TIMESTAMP_REGEX: Final = (
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{6})?[+-]\d{2}:\d{2}(?!\n)$"
)

_UTC_TIMESTAMP: Final[dict[str, Any]] = {"type": "string", "pattern": _UTC_TIMESTAMP_REGEX}
_NULLABLE_RFC3339: Final[dict[str, Any]] = {
    "type": ["string", "null"],
    "pattern": _RFC3339_REGEX,
}
_NULLABLE_UTC_TIMESTAMP: Final[dict[str, Any]] = {
    "type": ["string", "null"],
    "pattern": _UTC_TIMESTAMP_REGEX,
}
_CANONICAL_TIMESTAMP: Final[dict[str, Any]] = {
    "type": "string",
    "pattern": _CANONICAL_TIMESTAMP_REGEX,
}
_NULLABLE_CANONICAL_TIMESTAMP: Final[dict[str, Any]] = {
    "type": ["string", "null"],
    "pattern": _CANONICAL_TIMESTAMP_REGEX,
}
_TEXT: Final[dict[str, Any]] = {"type": "string"}
_NON_EMPTY_TEXT: Final[dict[str, Any]] = {"type": "string", "minLength": 1}
_NULLABLE_NON_EMPTY_TEXT: Final[dict[str, Any]] = {"type": ["string", "null"], "minLength": 1}
#: At least one character that is not whitespace. `minLength: 1` counts three spaces as
#: text, and a rationale of three spaces is no rationale: the vulnerability it routes out
#: of the detail report still says nothing about why the risk was accepted. JSON Schema
#: `pattern` is a search rather than an anchored match, and it ignores a null, so this
#: constrains a string without disturbing the nullable half of the type.
_NON_BLANK_PATTERN: Final = r"\S"
_NULLABLE_NON_BLANK_TEXT: Final[dict[str, Any]] = {
    "type": ["string", "null"],
    "minLength": 1,
    "pattern": _NON_BLANK_PATTERN,
}
_NON_BLANK_TEXT: Final[dict[str, Any]] = {
    "type": "string",
    "minLength": 1,
    "pattern": _NON_BLANK_PATTERN,
}
_SHA256: Final[dict[str, Any]] = {"type": "string", "pattern": r"^[0-9a-f]{64}(?!\n)$"}
#: System observations carry no artifact, so their digest field is the empty string.
_OPTIONAL_SHA256: Final[dict[str, Any]] = {
    "type": "string",
    "pattern": r"^([0-9a-f]{64})?(?!\n)$",
}
#: The repository checks `integer` as a JSON integer, where JSON Schema alone admits 1.0, so a
#: validator reading these documents by themselves passes what `store verify` refuses.
_PAIN: Final[dict[str, Any]] = {"type": "integer", "minimum": 1, "maximum": 5}
_COUNT: Final[dict[str, Any]] = {"type": "integer", "minimum": 0}
_TRACKING_ID: Final[dict[str, Any]] = {
    "type": "string",
    "pattern": r"^case-[0-9a-f]{16}(?!\n)$",
}
_STRING_ARRAY: Final[dict[str, Any]] = {"type": "array", "items": _NON_EMPTY_TEXT}

#: A stored diagnostic is never an ERROR. An ERROR stops a reading before anything is
#: stored: `record_ingest` refuses one, and a failure head carries each one demoted. One
#: found in a head is a damaged log that every report refuses, so the contract refuses it
#: too and `store verify`, which checks every payload against it, names it.
_DIAGNOSTIC: Final[dict[str, Any]] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["level", "code", "message"],
    "properties": {
        "level": {"enum": ["info", "warning"]},
        "code": _NON_EMPTY_TEXT,
        "message": _NON_EMPTY_TEXT,
        "location": _NON_EMPTY_TEXT,
    },
}


def _schema(name: str, properties: dict[str, Any]) -> dict[str, Any]:
    """Build one strict version-1 contract whose required list is every property."""

    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://complyroll.invalid/events/{name}/1",
        "title": name,
        "type": "object",
        "additionalProperties": False,
        "required": list(properties),
        "properties": properties,
    }


ARTIFACT_INGESTED_V1: Final[dict[str, Any]] = _schema(
    "artifact.ingested",
    {
        "name": _NON_EMPTY_TEXT,
        "sha256": _SHA256,
        "sizeBytes": _COUNT,
        "mediaType": _NON_EMPTY_TEXT,
        "parserName": _NON_EMPTY_TEXT,
        "parserVersion": _NON_EMPTY_TEXT,
        "ingestedAt": _UTC_TIMESTAMP,
        "observationCount": _COUNT,
        "diagnostics": {"type": "array", "items": _DIAGNOSTIC},
    },
)

#: Exactly `Observation.to_canonical_dict()` (ADR 0002), frozen as a stored contract.
#: Keys stay snake_case because the dictionary is the observation's canonical form,
#: not a report projection.
OBSERVATION_RECORDED_V1: Final[dict[str, Any]] = _schema(
    "observation.recorded",
    {
        "observation_id": _NON_EMPTY_TEXT,
        "fingerprint": _SHA256,
        "source_type": _NON_EMPTY_TEXT,
        "source_tool": _NON_EMPTY_TEXT,
        "parser_name": _NON_EMPTY_TEXT,
        "parser_version": _NON_EMPTY_TEXT,
        "source_record_id": _NON_EMPTY_TEXT,
        "resource": {
            "type": "object",
            "additionalProperties": False,
            "required": ["resource_id", "resource_type"],
            "properties": {
                "resource_id": _NON_EMPTY_TEXT,
                "resource_type": _NON_EMPTY_TEXT,
            },
        },
        "observed_at": _NULLABLE_CANONICAL_TIMESTAMP,
        "ingested_at": _CANONICAL_TIMESTAMP,
        "disposition": {"enum": [member.value for member in ObservationDisposition]},
        "source_severity": {"enum": [member.value for member in SourceSeverity]},
        "title": _TEXT,
        "description": _TEXT,
        "source_artifact_digest": _OPTIONAL_SHA256,
        "source_artifact_name": _TEXT,
        "source_identifiers": {**_STRING_ARRAY, "uniqueItems": True},
        "source_metadata": {"type": "object", "additionalProperties": _TEXT},
        "evidence_ids": _STRING_ARRAY,
        "context_key": _TEXT,
        "origin": {"enum": [member.value for member in ObservationOrigin]},
    },
)

CASE_CREATED_V1: Final[dict[str, Any]] = _schema(
    "case.created",
    {
        "trackingId": _TRACKING_ID,
        "sourceType": _NON_EMPTY_TEXT,
        "sourceRecordId": _NON_EMPTY_TEXT,
        "contextKey": _TEXT,
        "title": _NON_EMPTY_TEXT,
        "description": _NON_EMPTY_TEXT,
        "createdAt": _UTC_TIMESTAMP,
    },
)

CASE_OBSERVATION_LINKED_V1: Final[dict[str, Any]] = _schema(
    "case.observation_linked",
    {
        "observationId": _NON_EMPTY_TEXT,
        "resourceId": _NON_EMPTY_TEXT,
        "resourceType": _NON_EMPTY_TEXT,
        "observedAt": _NULLABLE_RFC3339,
        "sourceTool": _NON_EMPTY_TEXT,
        "sourceArtifactSha256": _OPTIONAL_SHA256,
        "sourceIdentifiers": _STRING_ARRAY,
    },
)

DETECTION_ATTESTED_V1: Final[dict[str, Any]] = _schema(
    "detection.attested",
    {
        "detectedAt": _UTC_TIMESTAMP,
        "rationale": _NON_EMPTY_TEXT,
        "attestedAt": _UTC_TIMESTAMP,
    },
)

CASE_EVALUATED_V1: Final[dict[str, Any]] = _schema(
    "case.evaluated",
    {
        "completedAt": _UTC_TIMESTAMP,
        "isInternetReachable": {"type": "boolean"},
        "isLikelyExploitable": {"type": "boolean"},
        "pain": _PAIN,
        "potentialAgencyImpact": _NON_EMPTY_TEXT,
        "rationale": _NON_EMPTY_TEXT,
        "evaluator": _NON_EMPTY_TEXT,
        "isFalsePositive": {"type": "boolean"},
        "supplementaryRiskInformation": _NULLABLE_NON_EMPTY_TEXT,
        "projectedNextReduction": {
            "type": ["object", "null"],
            "additionalProperties": False,
            "required": ["estimatedAt", "targetRating"],
            "properties": {"estimatedAt": _UTC_TIMESTAMP, "targetRating": _PAIN},
        },
    },
)

CASE_PAIN_REDUCED_V1: Final[dict[str, Any]] = _schema(
    "case.pain_reduced",
    {"reducedAt": _UTC_TIMESTAMP, "rating": _PAIN},
)

#: The consistency `reports.evaluations` requires of an evaluations entry, written as
#: schema so the repository refuses at append what no evaluations file could have
#: produced. Without these the log could hold a `closed` case that names nothing it
#: closed as, or a vulnerability routed out of the detail report as accepted with no
#: rationale for accepting it. The `acceptanceRationale` property itself carries
#: `_NON_BLANK_PATTERN`, so "a rationale" here means text with something in it: the pair
#: of rules is what the fold used to re-check on the way back out.
_DISPOSITION_CONSISTENCY: Final[tuple[dict[str, Any], ...]] = (
    {
        "if": {"required": ["status"], "properties": {"status": {"const": "closed"}}},
        "then": {"properties": {"closedDisposition": {"type": "string"}}},
        "else": {"properties": {"closedDisposition": {"type": "null"}}},
    },
    {
        "if": {
            "anyOf": [
                {
                    "required": ["status"],
                    "properties": {"status": {"const": "accepted"}},
                },
                {
                    "required": ["status", "closedDisposition"],
                    "properties": {
                        "status": {"const": "closed"},
                        "closedDisposition": {"const": "accepted"},
                    },
                },
            ]
        },
        "then": {"properties": {"acceptanceRationale": {"type": "string"}}},
        "else": {"properties": {"acceptanceRationale": {"type": "null"}}},
    },
)

CASE_DISPOSITION_RECORDED_V1: Final[dict[str, Any]] = {
    **_schema(
        "case.disposition_recorded",
        {
            "status": {"enum": list(DISPOSITION_STATUS_VALUES)},
            "closedDisposition": {"enum": [*CLOSED_DISPOSITION_VALUES, None]},
            "acceptanceRationale": _NULLABLE_NON_BLANK_TEXT,
            "recordedAt": _UTC_TIMESTAMP,
        },
    ),
    "allOf": list(_DISPOSITION_CONSISTENCY),
}

CASE_IDENTIFIED_V1: Final[dict[str, Any]] = _schema(
    "case.identified",
    {"providerTrackingId": _NON_EMPTY_TEXT},
)

#: The codes a recorded failure may name: every class code, plus the execution WARNING
#: that alone decides the execution class (ADR 0014). A classification's codes are sorted
#: and distinct, so the array is too and can never be longer than the vocabulary.
FAILURE_CODE_VALUES: Final[tuple[str, ...]] = tuple(sorted(CLASS_CODES | {EXECUTION_UNSUCCESSFUL}))

#: Which instant a recorded failure is observed at: the clock its scanner declared, or the
#: caller's as-of fallback (ADR 0014).
FAILURE_CLOCK_VALUES: Final[tuple[str, ...]] = ("invocation", "as-of")

#: The event type of a hold's head (ADR 0014, amendment 2026-10-13).
FAILURE_HELD: Final = "failure.held"

#: The properties of a failure stream's head, whichever head it is (ADR 0014). It carries no
#: tracking id: that is a pure function of the system observation that follows it, and is
#: derived at replay. Its diagnostics are what the failed reading contributes to a report,
#: at most the cap plus the truncation notice and the recorded notice. Both heads are built
#: from this one map, so the two cannot drift apart.
_FAILURE_HEAD_PROPERTIES: Final[dict[str, Any]] = {
    "name": _NON_BLANK_TEXT,
    "sha256": _SHA256,
    "sizeBytes": _COUNT,
    "mediaType": _NON_BLANK_TEXT,
    "parserName": _NON_BLANK_TEXT,
    "parserVersion": _NON_BLANK_TEXT,
    "ingestedAt": _UTC_TIMESTAMP,
    "failureClass": {"enum": [member.value for member in FailureClass]},
    "failureCodes": {
        "type": "array",
        "items": {"enum": list(FAILURE_CODE_VALUES)},
        "minItems": 1,
        "uniqueItems": True,
        "maxItems": len(FAILURE_CODE_VALUES),
    },
    "clock": {"enum": list(FAILURE_CLOCK_VALUES)},
    "diagnostics": {
        "type": "array",
        "items": _DIAGNOSTIC,
        "maxItems": FAILURE_DIAGNOSTIC_CAP + 2,
    },
}

#: The head of a failure stream that records a failure (ADR 0014).
FAILURE_RECORDED_V1: Final[dict[str, Any]] = _schema("failure.recorded", _FAILURE_HEAD_PROPERTIES)

#: The head of a failure stream that holds a failure another failure stream of the same
#: digest already records: the same bytes failing under another parser or version at the
#: same instant (ADR 0014, amendment 2026-10-13). The failed reading is its own, so its head
#: has exactly a recorded head's properties; what differs is that another stream records its
#: system observation first.
FAILURE_HELD_V1: Final[dict[str, Any]] = _schema(FAILURE_HELD, _FAILURE_HEAD_PROPERTIES)

#: The event type of a coverage stream's head (ADR 0015).
COVERAGE_RECORDED: Final = "coverage.recorded"

#: Which instant a coverage window ran from: an operator-declared start, or the last
#: verification. Mirrors `reports.coverage.AnchorKind` without importing the report layer
#: into the event layer.
COVERAGE_ANCHOR_VALUES: Final[tuple[str, ...]] = ("declared", "verification")

#: The properties of a coverage stream's head (ADR 0015): the window that closed with no
#: verification, named as its gap record's metadata names it. Like a failure head it carries
#: no tracking id, and it carries no stream id either: both are pure functions of the gap
#: record that follows it, derived at replay.
_COVERAGE_HEAD_PROPERTIES: Final[dict[str, Any]] = {
    "rule": {"enum": list(COVERAGE_RULE_IDS)},
    "contextKey": _NON_BLANK_TEXT,
    "windowClosedAt": _UTC_TIMESTAMP,
    "anchor": {"enum": list(COVERAGE_ANCHOR_VALUES)},
    "anchorAt": _UTC_TIMESTAMP,
    "inventorySha256": _SHA256,
}

#: The head of a coverage stream, followed by exactly one `observation.recorded`: the gap
#: record (ADR 0015).
COVERAGE_RECORDED_V1: Final[dict[str, Any]] = _schema(COVERAGE_RECORDED, _COVERAGE_HEAD_PROPERTIES)

#: The one event a change stream holds (ADR 0018).
CHANGE_RECORDED: Final = "change.recorded"

#: The two change kinds. Mirrors `reports.changes_input.ChangeKind` without importing the
#: report layer into the event layer; a test holds the two equal.
CHANGE_KIND_VALUES: Final[tuple[str, ...]] = ("created", "modified")

#: The change file's bounds, spelled here for the reason `_CHANGE_NAME_REGEX` is.
_MAX_CHANGE_REFERENCE_CHARS: Final = 512
_MAX_CHANGE_RESOURCES: Final = 1_000
_MAX_CHANGE_RATIONALE_CHARS: Final = 512
#: A name or digest holding a final newline is neither, so these two end on the lookahead every
#: anchored pattern above ends on.
_CHANGE_NAME: Final[dict[str, Any]] = {
    "type": "string",
    "pattern": f"^{_CHANGE_NAME_REGEX}(?!\\n)$",
}
_NULLABLE_CHANGE_NAME: Final[dict[str, Any]] = {**_CHANGE_NAME, "type": ["string", "null"]}
_CHANGE_SHA256: Final[dict[str, Any]] = {"type": "string", "pattern": r"^[0-9a-f]{64}(?!\n)$"}
_CHANGE_IDENTITY_TEXT: Final[dict[str, Any]] = {
    **_NON_BLANK_TEXT,
    "maxLength": MAX_IDENTITY_CHARS,
}

#: One declared change as the bounded reader read it (ADR 0018), and what the record came
#: from. `changeId` to `job` are the contract fields a re-run compares; `changesName`,
#: `changesSha256` and `recordedAt` are provenance and never move idempotence. `detectBy` and
#: `job` are null when the file left them out. What a schema cannot say is held at validation
#: by `repository._change_readability_issue`: each instant spelled exactly as `iso_utc` writes
#: it, the resources sorted, `detectBy` not before `occurredAt`, and identity text the rule
#: the adapters apply. A payload the repository admits is one the replay reader can read.
CHANGE_RECORDED_V1: Final[dict[str, Any]] = _schema(
    CHANGE_RECORDED,
    {
        "changeId": _CHANGE_NAME,
        "kind": {"enum": list(CHANGE_KIND_VALUES)},
        "occurredAt": _UTC_TIMESTAMP,
        "source": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tool", "reference"],
            "properties": {
                "tool": _CHANGE_NAME,
                "reference": {**_NON_BLANK_TEXT, "maxLength": _MAX_CHANGE_REFERENCE_CHARS},
            },
        },
        "resources": {
            "type": "array",
            "minItems": 1,
            "maxItems": _MAX_CHANGE_RESOURCES,
            "uniqueItems": True,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["resourceType", "resourceId"],
                "properties": {
                    # NOTE: A colon would make a context key split two ways, and a CycloneDX
                    # package is never an information resource (the inventory's own rules).
                    "resourceType": {
                        **_CHANGE_IDENTITY_TEXT,
                        "not": {"anyOf": [{"const": "package"}, {"pattern": ":"}]},
                    },
                    "resourceId": _CHANGE_IDENTITY_TEXT,
                },
            },
        },
        "significant": {"type": "boolean"},
        "rationale": {**_NON_BLANK_TEXT, "maxLength": _MAX_CHANGE_RATIONALE_CHARS},
        "detectBy": _NULLABLE_UTC_TIMESTAMP,
        "job": _NULLABLE_CHANGE_NAME,
        "changesName": _CHANGE_NAME,
        "changesSha256": _CHANGE_SHA256,
        "recordedAt": _UTC_TIMESTAMP,
    },
)

#: The event type of a change gap stream's head (ADR 0018).
CHANGE_GAP_RECORDED: Final = "change.gap_recorded"

#: The head of a change gap stream, followed by exactly one `observation.recorded`: the gap
#: record of one change window that closed with no verification (ADR 0018). It names the window
#: as its gap record's metadata names it, and the change as that change's own stream records it,
#: so the repository holds a head to both at append. Like a coverage head it carries no tracking
#: id and no stream id: both are pure functions of the gap record that follows it.
CHANGE_GAP_RECORDED_V1: Final[dict[str, Any]] = _schema(
    CHANGE_GAP_RECORDED,
    {
        "changeId": _CHANGE_NAME,
        "contextKey": _NON_BLANK_TEXT,
        "windowClosedAt": _UTC_TIMESTAMP,
        "occurredAt": _UTC_TIMESTAMP,
        "changesSha256": _CHANGE_SHA256,
        "inventorySha256": _CHANGE_SHA256,
    },
)

#: The event type of a response gap stream's head (ADR 0019).
RESPONSE_GAP_RECORDED: Final = "response_gap.recorded"

#: The two kinds of response gap: a remediation that did not hold, and a lapsed attestation.
RESPONSE_GAP_KIND_VALUES: Final[tuple[str, ...]] = ("recurrence", "attestation")

#: The rule a lapsed attestation's window is read from, `reports.response_gaps`'
#: `ATTESTATION_LAPSE_RULE`, spelled here because the event layer cannot import the report layer;
#: a test holds the two equal.
RESPONSE_GAP_ATTESTATION_RULE: Final = "VER-TFR-EVU"

#: The head fields only a recurrence fills: the remediation instant, and the recurring
#: observation and its detection time.
_RECURRENCE_HEAD_FIELDS: Final[tuple[str, ...]] = (
    "remediatedAt",
    "observationId",
    "observationDetectedAt",
)
#: The head fields only a lapsed attestation fills: the case's first sighting, its window
#: close, and the rule the window is read from.
_ATTESTATION_HEAD_FIELDS: Final[tuple[str, ...]] = ("firstSeenAt", "windowClosedAt", "rule")


def _response_gap_kind_rule(
    kind: str, own: tuple[str, ...], other: tuple[str, ...]
) -> dict[str, Any]:
    """Hold one kind's own fields to strings and every field of the other kind to null."""

    return {
        "if": {"required": ["kind"], "properties": {"kind": {"const": kind}}},
        "then": {
            "properties": {
                **{name: {"type": "string"} for name in own},
                **{name: {"type": "null"} for name in other},
            }
        },
    }


#: The head of a response gap stream, followed by exactly one `observation.recorded`: the record
#: of one remediation that did not hold on one resource, or of one lapsed attestation (ADR 0019).
#: Every field is required, as in every contract; the fields of the kind the head is not are
#: null, which the two rules below hold, as `case.disposition_recorded` holds its pair. Each
#: field restates a field of the record, so the repository holds a head to its record at append.
#: It names no other stream: a case's current state moves, and a response gap is a fact about
#: the run that recorded it, so the head is held to its own record alone.
RESPONSE_GAP_RECORDED_V1: Final[dict[str, Any]] = {
    **_schema(
        RESPONSE_GAP_RECORDED,
        {
            "kind": {"enum": list(RESPONSE_GAP_KIND_VALUES)},
            "caseTrackingId": _TRACKING_ID,
            "contextKey": _NON_BLANK_TEXT,
            "remediatedAt": _NULLABLE_UTC_TIMESTAMP,
            "observationId": _NULLABLE_NON_BLANK_TEXT,
            "observationDetectedAt": _NULLABLE_UTC_TIMESTAMP,
            "firstSeenAt": _NULLABLE_UTC_TIMESTAMP,
            "windowClosedAt": _NULLABLE_UTC_TIMESTAMP,
            "rule": {"enum": [RESPONSE_GAP_ATTESTATION_RULE, None]},
        },
    ),
    "allOf": [
        _response_gap_kind_rule("recurrence", _RECURRENCE_HEAD_FIELDS, _ATTESTATION_HEAD_FIELDS),
        _response_gap_kind_rule("attestation", _ATTESTATION_HEAD_FIELDS, _RECURRENCE_HEAD_FIELDS),
    ],
}

#: The event type of a lapsed planned response's head (ADR 0019, section of 2026-11-27).
RESPONSE_GAP_PLAN_LAPSED: Final = "response_gap.plan_lapsed"

#: The head of a lapsed planned response's stream, followed by exactly one
#: `observation.recorded`: the record of one case's planned reduction that passed unrecorded. A
#: second head type on the same stream kind, as `failure.held` is beside `failure.recorded`, so
#: `response_gap.recorded` keeps its bytes. Every field is required and restates a field of the
#: record: the target as an integer, as `case.evaluated` holds a rating, where the record's
#: metadata spells it as text.
RESPONSE_GAP_PLAN_LAPSED_V1: Final[dict[str, Any]] = _schema(
    RESPONSE_GAP_PLAN_LAPSED,
    {
        "caseTrackingId": _TRACKING_ID,
        "contextKey": _NON_BLANK_TEXT,
        "estimatedAt": _UTC_TIMESTAMP,
        "targetRating": _PAIN,
    },
)

#: The event type of a lapsed reporting cycle's head (ADR 0020, section of 2026-11-28).
RESPONSE_GAP_REPORTING_LAPSED: Final = "response_gap.reporting_lapsed"
#: The anchors a reporting cycle runs from: the obligation's declared start, or a delivery.
REPORTING_ANCHOR_VALUES: Final[tuple[str, ...]] = ("declared", "delivery")

#: The head of a lapsed reporting cycle's stream, followed by exactly one
#: `observation.recorded`: the record of one cycle that fell due with no delivery declared by
#: then. A third head type on the same stream kind, so the two earlier heads keep their bytes.
#: Every field is required and restates a field of the record, the shape of `coverage.recorded`.
RESPONSE_GAP_REPORTING_LAPSED_V1: Final[dict[str, Any]] = _schema(
    RESPONSE_GAP_REPORTING_LAPSED,
    {
        "rule": {"enum": list(REPORTING_RULE_IDS)},
        "contextKey": _NON_BLANK_TEXT,
        "dueAt": _UTC_TIMESTAMP,
        "anchor": {"enum": list(REPORTING_ANCHOR_VALUES)},
        "anchorAt": _UTC_TIMESTAMP,
        "logSha256": _SHA256,
    },
)

#: The heads a response gap stream may open with; each names the kinds of record it carries.
RESPONSE_GAP_HEAD_TYPES: Final[tuple[str, ...]] = (
    RESPONSE_GAP_RECORDED,
    RESPONSE_GAP_PLAN_LAPSED,
    RESPONSE_GAP_REPORTING_LAPSED,
)

#: The one registry every writer validates against (ADR 0008 Decision 1).
EVENT_CONTRACTS: Final[dict[tuple[str, int], dict[str, Any]]] = {
    ("artifact.ingested", 1): ARTIFACT_INGESTED_V1,
    ("observation.recorded", 1): OBSERVATION_RECORDED_V1,
    ("case.created", 1): CASE_CREATED_V1,
    ("case.observation_linked", 1): CASE_OBSERVATION_LINKED_V1,
    ("detection.attested", 1): DETECTION_ATTESTED_V1,
    ("case.evaluated", 1): CASE_EVALUATED_V1,
    ("case.pain_reduced", 1): CASE_PAIN_REDUCED_V1,
    ("case.disposition_recorded", 1): CASE_DISPOSITION_RECORDED_V1,
    ("case.identified", 1): CASE_IDENTIFIED_V1,
    ("failure.recorded", 1): FAILURE_RECORDED_V1,
    (FAILURE_HELD, 1): FAILURE_HELD_V1,
    (COVERAGE_RECORDED, 1): COVERAGE_RECORDED_V1,
    (CHANGE_RECORDED, 1): CHANGE_RECORDED_V1,
    (CHANGE_GAP_RECORDED, 1): CHANGE_GAP_RECORDED_V1,
    (RESPONSE_GAP_RECORDED, 1): RESPONSE_GAP_RECORDED_V1,
    (RESPONSE_GAP_PLAN_LAPSED, 1): RESPONSE_GAP_PLAN_LAPSED_V1,
    (RESPONSE_GAP_REPORTING_LAPSED, 1): RESPONSE_GAP_REPORTING_LAPSED_V1,
}

EVENT_TYPES: Final[tuple[str, ...]] = tuple(
    sorted({event_type for event_type, _ in EVENT_CONTRACTS})
)

#: The event types each stream kind may carry (ADR 0008 Decision 2, ADR 0014, ADR 0015, ADR
#: 0018, ADR 0019). An event stored on the wrong kind of stream is not history the replay can
#: read: it would be silently ignored there while `store verify` called the log healthy, so the
#: repository refuses the combination at append. `observation.recorded` is the one type the five
#: reading kinds share: an artifact stream records what a reading found, a failure stream the
#: one system observation a failed reading mints, a coverage stream the one gap record a closed
#: window mints, a change gap stream the one gap record a closed change window mints, and a
#: response gap stream the one record a failed response mints. A failure stream opens with
#: either head.
ARTIFACT_STREAM_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    {"artifact.ingested", "observation.recorded"}
)
CASE_STREAM_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    name for name in EVENT_TYPES if name.startswith("case.") or name == "detection.attested"
)
FAILURE_STREAM_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    {"failure.recorded", FAILURE_HELD, "observation.recorded"}
)
COVERAGE_STREAM_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    {COVERAGE_RECORDED, "observation.recorded"}
)
CHANGE_STREAM_EVENT_TYPES: Final[frozenset[str]] = frozenset({CHANGE_RECORDED})
CHANGE_GAP_STREAM_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    {CHANGE_GAP_RECORDED, "observation.recorded"}
)
RESPONSE_GAP_STREAM_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    {*RESPONSE_GAP_HEAD_TYPES, "observation.recorded"}
)
STREAM_EVENT_TYPES: Final[Mapping[str, frozenset[str]]] = {
    ARTIFACT_STREAM_PREFIX: ARTIFACT_STREAM_EVENT_TYPES,
    CASE_STREAM_PREFIX: CASE_STREAM_EVENT_TYPES,
    FAILURE_STREAM_PREFIX: FAILURE_STREAM_EVENT_TYPES,
    COVERAGE_STREAM_PREFIX: COVERAGE_STREAM_EVENT_TYPES,
    CHANGE_STREAM_PREFIX: CHANGE_STREAM_EVENT_TYPES,
    CHANGE_GAP_STREAM_PREFIX: CHANGE_GAP_STREAM_EVENT_TYPES,
    RESPONSE_GAP_STREAM_PREFIX: RESPONSE_GAP_STREAM_EVENT_TYPES,
}


def _placement_problem(
    artifact: frozenset[str],
    case: frozenset[str],
    failure: frozenset[str],
    coverage: frozenset[str],
    change: frozenset[str],
    change_gap: frozenset[str],
    response_gap: frozenset[str],
    event_types: frozenset[str],
) -> str | None:
    """Return why a placement table is unsound, or None when every type has its place.

    Every published type must be on some kind, a case type on no other kind, a change type on
    no other kind, and any two of the artifact, failure, coverage, change gap and response gap
    kinds may share `observation.recorded` and nothing else.
    """

    readings = (artifact, failure, coverage, change_gap, response_gap)
    if artifact | case | failure | coverage | change | change_gap | response_gap != event_types:
        return "every published event type must belong to a stream kind"
    if case & (artifact | failure | coverage | change_gap | response_gap):
        return "a case event type must belong to the case stream kind alone"
    if change & (artifact | case | failure | coverage | change_gap | response_gap):
        return "a change event type must belong to the change stream kind alone"
    for first, second in combinations(readings, 2):
        if first & second != {"observation.recorded"}:
            return (
                "artifact, failure, coverage, change gap, and response gap streams may share "
                "observation.recorded and nothing else"
            )
    return None


_PLACEMENT_PROBLEM: Final = _placement_problem(
    ARTIFACT_STREAM_EVENT_TYPES,
    CASE_STREAM_EVENT_TYPES,
    FAILURE_STREAM_EVENT_TYPES,
    COVERAGE_STREAM_EVENT_TYPES,
    CHANGE_STREAM_EVENT_TYPES,
    CHANGE_GAP_STREAM_EVENT_TYPES,
    RESPONSE_GAP_STREAM_EVENT_TYPES,
    frozenset(EVENT_TYPES),
)
if _PLACEMENT_PROBLEM is not None:  # pragma: no cover - a new event type nobody placed
    raise ValueError(_PLACEMENT_PROBLEM)

#: The patterns that mark a property as an instant the repository parses semantically.
#: A regular expression proves a shape, not a date: `2026-02-30T12:00:00Z` and
#: `2026-08-01T25:00:00Z` both match and neither exists. `observation.recorded` is
#: deliberately absent, because its two timestamps carry the canonical pattern and are read
#: back through `Observation.from_canonical_dict`, which is stricter than parsing.
_SEMANTIC_TIMESTAMP_PATTERNS: Final[frozenset[str]] = frozenset(
    {_UTC_TIMESTAMP_REGEX, _RFC3339_REGEX}
)

#: Keywords whose value is a list of subschemas applied to the same instance.
_BRANCH_LIST_KEYWORDS: Final[tuple[str, ...]] = ("oneOf", "anyOf", "allOf")
#: Keywords whose value is one subschema applied to the same instance.
_BRANCH_KEYWORDS: Final[tuple[str, ...]] = ("if", "then", "else")
#: Keywords whose value maps a name to a subschema applied to the same instance. A
#: `dependentSchemas` entry is a `then` that fires on a property being present.
_BRANCH_MAP_KEYWORDS: Final[tuple[str, ...]] = ("dependentSchemas",)
#: Keywords whose value constrains the items of an array rather than one named value.
#: `items` and `prefixItems` may each hold a list of subschemas as well as one.
_ARRAY_KEYWORDS: Final[tuple[str, ...]] = ("contains", "items", "prefixItems")


def _reference_location(node: Any, pointer: str = "") -> str | None:
    """Return where a `$ref` sits anywhere in one schema document, or None when none does.

    The walk below visits the keywords the published contracts use. A `$ref` under a
    keyword it does not visit (`additionalProperties`, `patternProperties`, `not`, `$defs`,
    and the rest) would therefore import clean and take whatever the reference carried out
    of the parsed set in silence, so the whole document is scanned for one first rather
    than only the parts the walk happens to reach.
    """

    if isinstance(node, Mapping):
        if "$ref" in node:
            return pointer or "<root>"
        for name, value in node.items():
            found = _reference_location(value, f"{pointer}/{name}")
            if found is not None:
                return found
    elif isinstance(node, (list, tuple)):
        for index, value in enumerate(node):
            found = _reference_location(value, f"{pointer}/{index}")
            if found is not None:
                return found
    return None


def _contract_timestamp_pointers(schema: Mapping[str, Any]) -> tuple[str, ...]:
    """Return one published contract's instant-valued pointers, refusing any `$ref`.

    Registry construction goes through here rather than calling the walk directly, so the
    whole document is checked for references it cannot resolve before any of it is read.
    """

    location = _reference_location(schema)
    if location is not None:
        raise ValueError(f"{location} carries a $ref this walk cannot resolve")
    return _timestamp_pointers(schema)


def _timestamp_pointers(schema: Mapping[str, Any], pointer: str = "") -> tuple[str, ...]:
    """Return the JSON pointer of every instant-valued property inside one contract.

    Nested objects are walked, so `projectedNextReduction/estimatedAt` is found, and a
    nullable field is found like any other: whether a value is present is the payload's
    business rather than the schema's.

    The `oneOf`, `anyOf`, `allOf`, `if`, `then`, `else`, and `dependentSchemas` branches are
    walked too, at the same pointer, because a branch constrains the same instance its
    parent does: a timestamp a branch introduces is a field of the payload like any other,
    and skipping it would take that field out of the parsed set in silence. Pointers are
    deduplicated and sorted, so a field two branches mention is parsed once and the order
    never depends on keyword order.

    Two shapes raise instead of being walked past. An array whose items carry a timestamp
    has no single value for a pointer to name, whether the array is spelled with `items`,
    `prefixItems`, or `contains` and whether the keyword holds one subschema or a list of
    them; and a `$ref` names a subschema this walk does not resolve. No contract has either,
    and a future one has to be handled deliberately rather than going quietly unchecked.
    `_contract_timestamp_pointers` catches a `$ref` under a keyword this walk never reaches.
    """

    if "$ref" in schema:
        raise ValueError(f"{pointer or '<root>'} carries a $ref this walk cannot resolve")
    found: set[str] = set()
    if schema.get("pattern") in _SEMANTIC_TIMESTAMP_PATTERNS:
        found.add(pointer)
    for name, subschema in schema.get("properties", {}).items():
        found.update(_timestamp_pointers(subschema, f"{pointer}/{name}"))
    for keyword in _BRANCH_LIST_KEYWORDS:
        for branch in schema.get(keyword, ()):
            if isinstance(branch, Mapping):
                found.update(_timestamp_pointers(branch, pointer))
    for keyword in _BRANCH_KEYWORDS:
        branch = schema.get(keyword)
        if isinstance(branch, Mapping):
            found.update(_timestamp_pointers(branch, pointer))
    for keyword in _BRANCH_MAP_KEYWORDS:
        entries = schema.get(keyword)
        if isinstance(entries, Mapping):
            for branch in entries.values():
                if isinstance(branch, Mapping):
                    found.update(_timestamp_pointers(branch, pointer))
    for keyword, subschema in _array_subschemas(schema):
        if _timestamp_pointers(subschema, f"{pointer}/{keyword}"):
            raise ValueError(f"{pointer or '<root>'} carries a timestamp inside an array")
    return tuple(sorted(found))


def _array_subschemas(schema: Mapping[str, Any]) -> tuple[tuple[str, Mapping[str, Any]], ...]:
    """Return every subschema one node applies to array items, with the keyword it is under."""

    subschemas: list[tuple[str, Mapping[str, Any]]] = []
    for keyword in _ARRAY_KEYWORDS:
        node = schema.get(keyword)
        if isinstance(node, Mapping):
            subschemas.append((keyword, node))
        elif isinstance(node, list):
            subschemas.extend((keyword, item) for item in node if isinstance(item, Mapping))
    return tuple(subschemas)


#: Every contract's instant-valued fields, derived from the schemas themselves so a new
#: timestamp field is parsed the day it is published rather than the day it is remembered.
EVENT_TIMESTAMP_POINTERS: Final[dict[tuple[str, int], tuple[str, ...]]] = {
    key: _contract_timestamp_pointers(schema) for key, schema in EVENT_CONTRACTS.items()
}


def schema_for(event_type: str, event_version: int = 1) -> dict[str, Any] | None:
    """Return the published contract for one event type and version, or None."""

    return EVENT_CONTRACTS.get((event_type, event_version))


def timestamp_pointers_for(event_type: str, event_version: int = 1) -> tuple[str, ...]:
    """Return the instant-valued JSON pointers of one contract, empty when it has none."""

    return EVENT_TIMESTAMP_POINTERS.get((event_type, event_version), ())


def stream_kind(stream_id: str) -> str | None:
    """Return the aggregate kind one stream id names, or None when it names none."""

    if is_artifact_stream(stream_id):
        return ARTIFACT_STREAM_PREFIX
    if is_case_stream(stream_id):
        return CASE_STREAM_PREFIX
    if is_failure_stream(stream_id):
        return FAILURE_STREAM_PREFIX
    if is_coverage_stream(stream_id):
        return COVERAGE_STREAM_PREFIX
    if is_change_stream(stream_id):
        return CHANGE_STREAM_PREFIX
    if is_change_gap_stream(stream_id):
        return CHANGE_GAP_STREAM_PREFIX
    if is_response_gap_stream(stream_id):
        return RESPONSE_GAP_STREAM_PREFIX
    return None


def event_belongs_on_stream(event_type: str, stream_id: str) -> bool:
    """Return True when one event type may be stored on one stream (ADR 0008 Decision 2).

    A stream that names none of the seven aggregate kinds carries nothing: every published
    event type belongs to at least one of them.
    """

    kind = stream_kind(stream_id)
    if kind is None:
        return False
    return event_type in STREAM_EVENT_TYPES[kind]


def artifact_stream_id(sha256: str, parser_name: str, parser_version: str) -> str:
    """Return `artifact/<sha256>/<parser_name>/<parser_version>` (ADR 0008 Decision 2).

    A different parser version is a different stream, which is ADR 0002's identity
    rule: the same bytes read by a changed parser are new observations.
    """

    return _reading_stream_id(ARTIFACT_STREAM_PREFIX, sha256, parser_name, parser_version)


def artifact_stream_components(stream_id: str) -> tuple[str, str, str]:
    """Return the digest, parser name, and parser version one artifact stream id names.

    The inverse of `artifact_stream_id`, so an event stored on an artifact stream can be
    checked against the artifact that stream is about rather than trusted to be on the
    right one.
    """

    return _reading_stream_components(ARTIFACT_STREAM_PREFIX, "an artifact", stream_id)


def failure_stream_id(sha256: str, parser_name: str, parser_version: str) -> str:
    """Return `failure/<sha256>/<parser_name>/<parser_version>` (ADR 0014).

    The stream is named for the parser whose reading failed, so the same bytes failing
    under a changed parser are a separate stream, exactly as an artifact stream is.
    """

    return _reading_stream_id(FAILURE_STREAM_PREFIX, sha256, parser_name, parser_version)


def failure_stream_components(stream_id: str) -> tuple[str, str, str]:
    """Return the digest, parser name, and parser version one failure stream id names."""

    return _reading_stream_components(FAILURE_STREAM_PREFIX, "a failure", stream_id)


def coverage_stream_id(fingerprint: str) -> str:
    """Return `coverage/<fingerprint>` for one gap record's SYSTEM identity hash (ADR 0015).

    One stream per gap record. Gaps under one job share a context key and never-scanned
    entries close at one instant, so neither names a gap alone; the record's own identity
    does, and it keeps every inventory identifier out of the stream id.
    """

    return _require_stream_id(
        f"{COVERAGE_STREAM_PREFIX}/{_require_digest(fingerprint, 'fingerprint')}"
    )


def coverage_stream_fingerprint(stream_id: str) -> str:
    """Return the gap record fingerprint one coverage stream id names, the inverse of the above."""

    start = f"{COVERAGE_STREAM_PREFIX}/"
    if not isinstance(stream_id, str) or not stream_id.startswith(start):
        raise ValueError(f"stream_id must start with {start!r}, got {shown(stream_id)}")
    _require_stream_id(stream_id)
    return _require_digest(stream_id[len(start) :], "fingerprint")


def change_stream_id(change_id: str) -> str:
    """Return `change/<sha256 of change_id>` for one declared change (ADR 0018 Decision 10).

    The digest keeps a provider's identifiers out of stream ids, as the coverage fingerprint
    does, and the change id follows the name rule, so a stream id parses back to one change.
    """

    if not isinstance(change_id, str) or _CHANGE_NAME_PATTERN.fullmatch(change_id) is None:
        raise ValueError(
            "change_id must be 1 to 128 printable ASCII characters with no space at either "
            f"edge, got {shown(change_id)}"
        )
    digest = hashlib.sha256(change_id.encode("utf-8")).hexdigest()
    return _require_stream_id(f"{CHANGE_STREAM_PREFIX}/{digest}")


def change_gap_stream_id(fingerprint: str) -> str:
    """Return `changegap/<fingerprint>` for one change gap record's identity hash (ADR 0018).

    One stream per gap record, formed as a coverage stream is: every resource of one change
    shares its context key and its window close, so neither names a gap alone, and the record's
    own identity keeps the change id and every inventory identifier out of the stream id.
    """

    return _require_stream_id(
        f"{CHANGE_GAP_STREAM_PREFIX}/{_require_digest(fingerprint, 'fingerprint')}"
    )


def change_gap_stream_fingerprint(stream_id: str) -> str:
    """Return the gap record fingerprint a change gap stream id names, the inverse of the above."""

    start = f"{CHANGE_GAP_STREAM_PREFIX}/"
    if not isinstance(stream_id, str) or not stream_id.startswith(start):
        raise ValueError(f"stream_id must start with {start!r}, got {shown(stream_id)}")
    _require_stream_id(stream_id)
    return _require_digest(stream_id[len(start) :], "fingerprint")


def response_gap_stream_id(fingerprint: str) -> str:
    """Return `response-gap/<fingerprint>` for one response gap record's identity (ADR 0019).

    One stream per record, formed as a coverage stream is: every resource that came back after
    one remediation shares its context key, so neither names a record alone, and the record's
    own identity keeps every case and resource identifier out of the stream id.
    """

    return _require_stream_id(
        f"{RESPONSE_GAP_STREAM_PREFIX}/{_require_digest(fingerprint, 'fingerprint')}"
    )


def response_gap_stream_fingerprint(stream_id: str) -> str:
    """Return the record fingerprint a response gap stream id names, the inverse of the above."""

    start = f"{RESPONSE_GAP_STREAM_PREFIX}/"
    if not isinstance(stream_id, str) or not stream_id.startswith(start):
        raise ValueError(f"stream_id must start with {start!r}, got {shown(stream_id)}")
    _require_stream_id(stream_id)
    return _require_digest(stream_id[len(start) :], "fingerprint")


def _reading_stream_id(prefix: str, sha256: str, parser_name: str, parser_version: str) -> str:
    """Return `<prefix>/<sha256>/<parser_name>/<parser_version>` for one reading's stream."""

    digest = _require_digest(sha256, "sha256")
    name = _require_component(parser_name, "parser_name")
    version = _require_component(parser_version, "parser_version")
    return _require_stream_id(f"{prefix}/{digest}/{name}/{version}")


def _reading_stream_components(prefix: str, described: str, stream_id: str) -> tuple[str, str, str]:
    """Return the digest, parser name, and parser version of one reading's stream id."""

    start = f"{prefix}/"
    if not isinstance(stream_id, str) or not stream_id.startswith(start):
        raise ValueError(f"stream_id must start with {start!r}, got {shown(stream_id)}")
    _require_stream_id(stream_id)
    parts = stream_id[len(start) :].split("/")
    if len(parts) != 3:
        raise ValueError(
            f"{described} stream id names a digest, a parser name, and a parser version, "
            f"got {shown(stream_id)}"
        )
    digest, parser_name, parser_version = parts
    return (
        _require_digest(digest, "sha256"),
        _require_component(parser_name, "parser_name"),
        _require_component(parser_version, "parser_version"),
    )


def case_stream_id(tracking_id: str) -> str:
    """Return `case/<tracking_id>` for a correlation v0 identifier (ADR 0007 Decision 3)."""

    return _require_stream_id(f"{CASE_STREAM_PREFIX}/{require_tracking_id(tracking_id)}")


def tracking_id_from_stream(stream_id: str) -> str:
    """Return the tracking identifier a case stream id carries."""

    prefix = f"{CASE_STREAM_PREFIX}/"
    if not isinstance(stream_id, str) or not stream_id.startswith(prefix):
        raise ValueError(f"stream_id must start with {prefix!r}, got {shown(stream_id)}")
    return require_tracking_id(stream_id[len(prefix) :])


def is_case_stream(stream_id: str) -> bool:
    """Return True when a stream id names a case aggregate."""

    return isinstance(stream_id, str) and stream_id.startswith(f"{CASE_STREAM_PREFIX}/")


def is_artifact_stream(stream_id: str) -> bool:
    """Return True when a stream id names an artifact ingestion aggregate."""

    return isinstance(stream_id, str) and stream_id.startswith(f"{ARTIFACT_STREAM_PREFIX}/")


def is_failure_stream(stream_id: str) -> bool:
    """Return True when a stream id names a recorded detection process failure."""

    return isinstance(stream_id, str) and stream_id.startswith(f"{FAILURE_STREAM_PREFIX}/")


def is_coverage_stream(stream_id: str) -> bool:
    """Return True when a stream id names a recorded coverage gap (ADR 0015)."""

    return isinstance(stream_id, str) and stream_id.startswith(f"{COVERAGE_STREAM_PREFIX}/")


def is_change_stream(stream_id: str) -> bool:
    """Return True when a stream id names a recorded declared change (ADR 0018)."""

    return isinstance(stream_id, str) and stream_id.startswith(f"{CHANGE_STREAM_PREFIX}/")


# NOTE: `changegap/` never starts with `change/`, and sorts after the whole `change/` range, so
# neither predicate nor a store prefix scan ever reads one kind as the other.
def is_change_gap_stream(stream_id: str) -> bool:
    """Return True when a stream id names a recorded change gap (ADR 0018)."""

    return isinstance(stream_id, str) and stream_id.startswith(f"{CHANGE_GAP_STREAM_PREFIX}/")


# NOTE: No other kind's prefix starts with `response`, so neither a predicate nor a store prefix
# scan ever reads another kind as this one.
def is_response_gap_stream(stream_id: str) -> bool:
    """Return True when a stream id names a recorded response gap (ADR 0019)."""

    return isinstance(stream_id, str) and stream_id.startswith(f"{RESPONSE_GAP_STREAM_PREFIX}/")


def require_tracking_id(value: str) -> str:
    """Validate a correlation v0 tracking identifier, `case-` plus sixteen hex digits."""

    if not isinstance(value, str) or TRACKING_ID_PATTERN.fullmatch(value) is None:
        raise ValueError(f"tracking_id must match 'case-<16 hex characters>', got {shown(value)}")
    return value


def iso_utc(value: datetime) -> str:
    """Render one aware timestamp in UTC `Z` form, the on-write normal form."""

    if not isinstance(value, datetime):
        raise TypeError(f"timestamp must be a datetime, got {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_utc(value: str) -> datetime:
    """Parse an RFC 3339 timestamp into an aware UTC datetime."""

    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be non-blank RFC 3339 text")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"timestamp must be RFC 3339, got {shown(value)}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"timestamp must include a UTC offset, got {shown(value)}")
    # An offset can carry a year-1 or year-9999 instant out of the years `datetime` holds,
    # whose OverflowError is not a ValueError and passed every reader's refusal.
    try:
        return parsed.astimezone(UTC)
    except OverflowError as exc:
        raise ValueError(f"timestamp is out of range, got {shown(value)}") from exc


def _require_digest(value: str, field_name: str) -> str:
    if not isinstance(value, str) or _SHA256_PATTERN.fullmatch(value) is None:
        raise ValueError(f"{field_name} must be a lowercase 64-character SHA-256 digest")
    return value


def _require_component(value: str, field_name: str) -> str:
    if not isinstance(value, str) or _COMPONENT_PATTERN.fullmatch(value) is None:
        raise ValueError(
            f"{field_name} must be letters, digits, '.', '_', ':', or '-' and must not "
            f"contain the stream separator, got {shown(value)}"
        )
    return value


def _require_stream_id(value: str) -> str:
    if len(value) > _MAX_STREAM_ID_LENGTH:
        raise ValueError(f"stream_id must be at most {_MAX_STREAM_ID_LENGTH} characters")
    return value


__all__ = [
    "ARTIFACT_INGESTED_V1",
    "ARTIFACT_STREAM_EVENT_TYPES",
    "ARTIFACT_STREAM_PREFIX",
    "CASE_CREATED_V1",
    "CASE_DISPOSITION_RECORDED_V1",
    "CASE_EVALUATED_V1",
    "CASE_IDENTIFIED_V1",
    "CASE_OBSERVATION_LINKED_V1",
    "CASE_PAIN_REDUCED_V1",
    "CASE_STREAM_EVENT_TYPES",
    "CASE_STREAM_PREFIX",
    "CHANGE_GAP_RECORDED",
    "CHANGE_GAP_RECORDED_V1",
    "CHANGE_GAP_STREAM_EVENT_TYPES",
    "CHANGE_GAP_STREAM_PREFIX",
    "CHANGE_GAP_STREAM_SCHEMA_VERSION",
    "CHANGE_KIND_VALUES",
    "CHANGE_RECORDED",
    "CHANGE_RECORDED_V1",
    "CHANGE_STREAM_EVENT_TYPES",
    "CHANGE_STREAM_PREFIX",
    "CHANGE_STREAM_SCHEMA_VERSION",
    "CLOSED_DISPOSITION_VALUES",
    "COVERAGE_ANCHOR_VALUES",
    "COVERAGE_RECORDED",
    "COVERAGE_RECORDED_V1",
    "COVERAGE_STREAM_EVENT_TYPES",
    "COVERAGE_STREAM_PREFIX",
    "COVERAGE_STREAM_SCHEMA_VERSION",
    "DETECTION_ATTESTED_V1",
    "DISPOSITION_STATUS_VALUES",
    "EVENT_CONTRACTS",
    "EVENT_TIMESTAMP_POINTERS",
    "EVENT_TYPES",
    "FAILURE_CODE_VALUES",
    "FAILURE_HELD",
    "FAILURE_HELD_V1",
    "FAILURE_RECORDED_V1",
    "FAILURE_STREAM_EVENT_TYPES",
    "FAILURE_STREAM_PREFIX",
    "FAILURE_STREAM_SCHEMA_VERSION",
    "HELD_FAILURE_SCHEMA_VERSION",
    "OBSERVATION_RECORDED_V1",
    "REPORTING_ANCHOR_VALUES",
    "RESPONSE_GAP_ATTESTATION_RULE",
    "RESPONSE_GAP_HEAD_TYPES",
    "RESPONSE_GAP_KIND_VALUES",
    "RESPONSE_GAP_PLAN_LAPSED",
    "RESPONSE_GAP_PLAN_LAPSED_V1",
    "RESPONSE_GAP_PLAN_SCHEMA_VERSION",
    "RESPONSE_GAP_RECORDED",
    "RESPONSE_GAP_RECORDED_V1",
    "RESPONSE_GAP_REPORTING_LAPSED",
    "RESPONSE_GAP_REPORTING_LAPSED_V1",
    "RESPONSE_GAP_REPORTING_SCHEMA_VERSION",
    "RESPONSE_GAP_STREAM_EVENT_TYPES",
    "RESPONSE_GAP_STREAM_PREFIX",
    "RESPONSE_GAP_STREAM_SCHEMA_VERSION",
    "STREAM_EVENT_TYPES",
    "TRACKING_ID_PATTERN",
    "UNDISPOSED_STATUSES",
    "artifact_stream_components",
    "artifact_stream_id",
    "case_stream_id",
    "change_gap_stream_fingerprint",
    "change_gap_stream_id",
    "change_stream_id",
    "coverage_stream_fingerprint",
    "coverage_stream_id",
    "event_belongs_on_stream",
    "failure_stream_components",
    "failure_stream_id",
    "is_artifact_stream",
    "is_case_stream",
    "is_change_gap_stream",
    "is_change_stream",
    "is_coverage_stream",
    "is_failure_stream",
    "is_response_gap_stream",
    "iso_utc",
    "parse_utc",
    "require_tracking_id",
    "response_gap_stream_fingerprint",
    "response_gap_stream_id",
    "schema_for",
    "stream_kind",
    "timestamp_pointers_for",
    "tracking_id_from_stream",
]
