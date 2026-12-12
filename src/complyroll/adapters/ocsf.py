# ******************************************************************************
# *Title: Prowler OCSF Adapter*
# *Author: Kyle Versluis*
# *Description: Prowler OCSF Detection Finding adapter for AWS, Azure and GCP.*
# ******************************************************************************
"""Prowler OCSF Detection Finding source adapter (ADR 0021, rulings A to S)."""

# *--- Imports ---*

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any, NoReturn

from complyroll.models import Observation, ObservationDisposition, SourceSeverity

from .base import (
    AdapterOutput,
    AdapterParseError,
    ArtifactProvenance,
    DiagnosticLevel,
    IngestDiagnostic,
    ParsedDocument,
)
from .common import (
    EVIDENCE_TRUNCATED_SUMMARY,
    MAX_CLOCK_YEAR,
    MAX_DESCRIPTION_CHARS,
    MAX_IDENTITY_CHARS,
    MAX_METADATA_VALUE_CHARS,
    MAX_OBSERVATION_JSON_BYTES,
    MAX_TITLE_CHARS,
    MIN_CLOCK_YEAR,
    SEVERITY_RANK,
    EvidenceParse,
    IdentityRefused,
    clean,
    diagnostic_text,
    encode_list,
    make_observation,
    observation_bytes,
    quoted,
    text_of,
)
from .safeio import DEFAULT_LIMITS, IngestLimits, InputLimitError

# *--- Configuration ---*

# The parser name carries the producer, so a later reader for another OCSF producer owns its
# own name and version and never supersedes a stored Prowler reading (ruling S).
OCSF_PARSER_NAME = "complyroll.ocsf.prowler"
OCSF_PARSER_VERSION = "1"
# NOTE: OCSF registers no media type; it is recorded in provenance only and never dispatched on.
OCSF_MEDIA_TYPE = "application/json"
OCSF_SOURCE_TYPE = "ocsf"
PROWLER_SOURCE_TOOL = "prowler"
PROWLER_PRODUCT_NAME = "Prowler"
DETECTION_FINDING_CLASS = 2004
COMPLIANCE_FINDING_CLASS = 2003

# Only these providers carry an account to scope an id by; Kubernetes, IaC, image, LLM and
# plug-in providers are refused by name (ruling B). None holds ":" or "/", so each names its own
# segment of a resource id with no escaping.
READ_PROVIDERS = frozenset({"aws", "azure", "gcp"})
CLOUD_RESOURCE_TYPE = "cloud"
# The kind tag keeps the uid and name forms from ever colliding (ruling C); the provider follows
# it, so one account and uid under two providers are two resources (ruled 2026-12-11), and the
# name form carries the region and the type, so same-named resources in two regions or of two
# types are two resources (ruled 2026-12-11).
ACCOUNT_UID_PREFIX = "acct:"
ACCOUNT_NAME_PREFIX = "acct-name:"
# The resource members a fold compares, by label, before any text is sanitized or cut.
_COMPARED_MEMBERS = (
    ("region", "region"),
    ("resource name", "name"),
    ("resource type", "type"),
)

# Prowler's status_id encodes muting only: 1 New, or 3 Suppressed for a muted finding.
MUTED_STATUS_ID = 3
# An integer time below this is epoch seconds, from it up milliseconds; 10**11 ms is
# 1973-03-03 and 10**11 s is the year 5138 (ruling E).
SECONDS_CEILING = 10**11
TIME_UNIT_SECONDS = "seconds"
TIME_UNIT_MILLISECONDS = "milliseconds"

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_SECOND = timedelta(seconds=1)
# The shared clock's years as whole epoch seconds, so every bound check is integer arithmetic.
_FIRST_SECOND = (datetime(MIN_CLOCK_YEAR, 1, 1, tzinfo=UTC) - _EPOCH) // _SECOND
_END_SECOND = (datetime(MAX_CLOCK_YEAR + 1, 1, 1, tzinfo=UTC) - _EPOCH) // _SECOND

# Prowler's three check results; any other status_code is unknown (ruling J).
STATUS_CODES: Mapping[str, ObservationDisposition] = MappingProxyType(
    {
        "FAIL": ObservationDisposition.OPEN,
        "PASS": ObservationDisposition.PASS,
        "MANUAL": ObservationDisposition.NOT_REVIEWED,
    }
)
# OCSF severity_id 1 to 5, and 6 Fatal as critical; evidence only, never PAIN (ruling K).
SEVERITY_IDS: Mapping[int, SourceSeverity] = MappingProxyType(
    {
        1: SourceSeverity.INFORMATIONAL,
        2: SourceSeverity.LOW,
        3: SourceSeverity.MEDIUM,
        4: SourceSeverity.HIGH,
        5: SourceSeverity.CRITICAL,
        6: SourceSeverity.CRITICAL,
    }
)
# A fold keeps the worst result, as SARIF's worst-wins table ranks the four reachable values.
DISPOSITION_RANK: Mapping[ObservationDisposition, int] = MappingProxyType(
    {
        ObservationDisposition.OPEN: 3,
        ObservationDisposition.UNKNOWN: 2,
        ObservationDisposition.NOT_REVIEWED: 1,
        ObservationDisposition.PASS: 0,
    }
)

# The fixed metadata vocabulary: a producer can never mint a key.
OCSF_METADATA_KEYS = frozenset(
    {
        "provider",
        "account",
        "region",
        "resource_name",
        "resource_type",
        "service",
        "partition",
        "finding_uid",
        "ocsf_version",
        "prowler_version",
        "status_code",
        "suppressed",
        "time",
        "time_dt",
        "time_unit",
        "occurrence_count",
        "truncated",
    }
)
# A fold takes these from the record whose clock it keeps, which always has the kept result,
# and the status code from the record whose disposition it keeps, so a kept value always names
# the record that set it.
_CLOCK_KEYS = frozenset({"time", "time_dt", "time_unit"})
_STATUS_KEYS = frozenset({"status_code"})

ROOT_REFUSAL = "Prowler OCSF file must be a JSON array of findings"
NOT_PROWLER_REFUSAL = (
    "first record is not an OCSF Detection Finding (class_uid 2004) written by Prowler; this "
    "build reads Prowler findings files only"
)
# A compliance file repeats each finding once per requirement, so it is refused (ruling R).
COMPLIANCE_REFUSAL = (
    "first record is a Prowler OCSF Compliance Finding (class_uid 2003); pass the Prowler "
    "findings file, not a file from its compliance folder"
)
NO_PROVIDER_REFUSAL = (
    "first record names no cloud.provider, as a Prowler Kubernetes finding does; this build "
    "reads aws, azure and gcp findings"
)
PROVIDER_REFUSAL = (
    "Prowler provider {provider} is not read; this build reads aws, azure and gcp findings"
)
TIME_REFUSAL = (
    "first record has no integer time; Prowler releases before 4.5.0 write none and are not read"
)
# A Prowler file has no artifact-level clock: each observation is timed by its own records, so
# the warning names the untimed observations, never the file (audit round 5, Sol G2). The code
# is the shared one; every other adapter keeps the shared message.
MISSING_CLOCK_MESSAGE = (
    "one or more observations have no usable time on any record with the kept result; their "
    "observed_at is unknown"
)
# The coalescer keeps one summary per code and prints every path under it, so this one is true of
# each record check, and the first failure's own reason follows as the detail, after "first:"
# (audit round 7, Sol CR-01).
INVALID_FINDING_SUMMARY = "finding fails a check every record must pass"
INVALID_TIME_SUMMARY = (
    "time is not an integer count of epoch seconds or milliseconds in the years "
    f"{MIN_CLOCK_YEAR} to {MAX_CLOCK_YEAR} UTC; ignored"
)

# *--- Types ---*

_FoldKey = tuple[str, str]


@dataclass(slots=True)
class _Candidate:
    """One record's contribution to one observation before folding."""

    order: tuple[Any, ...]
    path: str
    disposition: ObservationDisposition
    severity: SourceSeverity
    suppressed: bool
    observed_at: datetime | None
    title: str
    description: str
    scalars: dict[str, str]
    truncated: set[str]
    # Each compared member's stripped text before sanitizing or the cap, by label.
    compared: dict[str, str]


# *--- Helper Functions ---*


def _mapping(value: object) -> Mapping[str, Any]:
    """Return an object member, or an empty mapping for anything else."""
    return value if isinstance(value, Mapping) else {}


def _integer(value: object) -> int | None:
    """Return a JSON integer; a boolean, a float, or anything else is None."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _product_name(record: Mapping[str, Any]) -> object:
    return _mapping(_mapping(record.get("metadata")).get("product")).get("name")


def _provider(record: Mapping[str, Any]) -> object:
    return _mapping(record.get("cloud")).get("provider")


def escape_segment(text: str) -> str:
    """Percent-escape % and then / so an account, region, or type never splits a resource id."""
    return text.replace("%", "%25").replace("/", "%2F")


def _escaped_length(text: str) -> int:
    """Return the length `escape_segment` would give, two more per escape, without escaping."""
    return len(text) + 2 * (text.count("%") + text.count("/"))


def cloud_resource_id_length(
    provider: str, account: str, uid: str, name: str, resource_type: str, region: str
) -> int:
    """Return the length of the id `cloud_resource_id` composes, without composing it."""
    # One for the ":" after the provider and one for the "/" after the account.
    scope = len(provider) + _escaped_length(account) + 2
    if uid:
        return len(ACCOUNT_UID_PREFIX) + scope + len(uid)
    segments = _escaped_length(region) + _escaped_length(resource_type) + 2
    return len(ACCOUNT_NAME_PREFIX) + scope + segments + len(name)


# NOTE: The provider holds no ":" and an escaped segment no "/", so the first ":" after the kind
# tag ends the provider, each "/" before the last member ends a segment (the account, then in
# the name form the region and the type, each empty when blank), and the uid or name follows as
# written: each form reads back to exactly one set of parts (ruling C, 2026-12-11). The region
# is in the name form only: a resource reporting it inconsistently gets two ids (ruled
# 2026-12-11).
# SECURITY: An id over the cap is never built: escaping can triple a text, so its length is
# counted first and a refused id is never allocated (audit round 7, Sol CR-06).
def cloud_resource_id(
    provider: str, account: str, uid: str, name: str, resource_type: str, region: str
) -> tuple[str | None, bool] | None:
    """Return the id, None when over the cap, and whether it fell back, or None with neither."""
    if provider not in READ_PROVIDERS:
        raise ValueError(f"provider {provider!r} is not one this adapter reads")
    if not uid and not name:
        return None
    length = cloud_resource_id_length(provider, account, uid, name, resource_type, region)
    if length > MAX_IDENTITY_CHARS:
        return None, not uid
    scope = f"{provider}:{escape_segment(account)}"
    if uid:
        return f"{ACCOUNT_UID_PREFIX}{scope}/{uid}", False
    segments = f"{escape_segment(region)}/{escape_segment(resource_type)}"
    return f"{ACCOUNT_NAME_PREFIX}{scope}/{segments}/{name}", True


# NOTE: Prowler writes epoch seconds where the schema says milliseconds, so the unit is read
# from the magnitude, and the bound is checked on whole seconds before any datetime exists.
def epoch_clock(value: object) -> tuple[datetime, str] | None:
    """Read an integer epoch time in seconds or milliseconds, or None when unusable."""
    number = _integer(value)
    if number is None:
        return None
    if number < SECONDS_CEILING:
        seconds, millis, unit = number, 0, TIME_UNIT_SECONDS
    else:
        seconds, millis = divmod(number, 1000)
        unit = TIME_UNIT_MILLISECONDS
    if not _FIRST_SECOND <= seconds < _END_SECOND:
        return None
    return _EPOCH + timedelta(seconds=seconds, milliseconds=millis), unit


def _first_provider(first: object) -> str:
    """Return the provider of a readable first record, or refuse the file as a format."""
    record = _mapping(first)
    class_uid = _integer(record.get("class_uid"))
    product = _product_name(record)
    if class_uid == COMPLIANCE_FINDING_CLASS and product == PROWLER_PRODUCT_NAME:
        raise AdapterParseError(COMPLIANCE_REFUSAL)
    if class_uid != DETECTION_FINDING_CLASS or product != PROWLER_PRODUCT_NAME:
        raise AdapterParseError(NOT_PROWLER_REFUSAL)
    provider = _provider(record)
    # An empty provider names none, as an absent one does; any other value is refused by name.
    if provider is None or provider == "":
        raise AdapterParseError(NO_PROVIDER_REFUSAL)
    if not isinstance(provider, str) or provider not in READ_PROVIDERS:
        # SECURITY: The provider is untrusted text bound for a terminal, so it is quoted,
        # sanitized and cut before the refusal carries it.
        raise AdapterParseError(PROVIDER_REFUSAL.format(provider=diagnostic_text(quoted(provider))))
    if _integer(record.get("time")) is None:
        raise AdapterParseError(TIME_REFUSAL)
    return provider


# *--- Core Logic ---*


class _ProwlerParse(EvidenceParse):
    """One file's parse state: the identity folds and the coalesced diagnostics."""

    def __init__(
        self,
        artifact: ArtifactProvenance,
        ingested_at: datetime,
        limits: IngestLimits,
        provider: str,
    ) -> None:
        super().__init__(artifact, ingested_at, limits)
        self.provider = provider
        # A check id is unique only within a provider, so the provider is the case's space
        # (ruling D).
        self.context_key = f"{PROWLER_SOURCE_TOOL}|{provider}"
        self.folds: dict[_FoldKey, list[_Candidate]] = {}
        # A check id is checked at MAX_IDENTITY_CHARS, so its text alone keys its check.
        self.id_problems: dict[str, str | None] = {}

    def run(self, records: list[Any]) -> AdapterOutput:
        """Scan every record, fold by identity, and fail closed on any error."""
        for index, record in enumerate(records):
            try:
                self._scan(index, record)
            except IdentityRefused:
                continue
        if not self.folds:
            # Prowler writes PASS records too, so a file with none checked nothing (ruling M).
            self.diagnostics.add_fixed(
                IngestDiagnostic(
                    DiagnosticLevel.ERROR,
                    "no_observations",
                    "Prowler OCSF file contains no usable findings",
                    self.artifact.name,
                )
            )
        observations: list[Observation] = []
        # SECURITY: An ERROR anywhere withholds every observation, so a file is never read in
        # part (ruling P).
        if not self.diagnostics.has_errors:
            observations = [self._assemble(key, self.folds[key]) for key in sorted(self.folds)]
        return AdapterOutput(
            tuple(observations),
            self.diagnostics.emit(self.artifact.name),
            withheld=self.diagnostics.has_errors and bool(self.folds),
        )

    def _invalid(self, reason: str, path: str) -> None:
        """Record one broken record; only the first one's reason is printed, labelled as such."""
        self.diagnostics.add(
            DiagnosticLevel.ERROR, "invalid_finding", INVALID_FINDING_SUMMARY, path, detail=reason
        )

    # NOTE: The shared check measures a built text, so an id that is never built is refused here in
    # the same words; a test holds the two messages equal.
    def _refuse_long_id(self, length: int, path: str) -> NoReturn:
        """Record identity_input_invalid for a resource id over the cap and stop the record."""
        self.diagnostics.add(
            DiagnosticLevel.ERROR,
            "identity_input_invalid",
            "an identity input cannot be used as written",
            path,
            detail=f"resource id is {length} characters; maximum is {MAX_IDENTITY_CHARS}",
        )
        raise IdentityRefused("resource id")

    # NOTE: json's default ensure_ascii escapes every character outside printable ASCII, DEL
    # and the C0 controls included, so the text needs no sanitizing and decodes back to exactly
    # the parsed value. Text over the metadata cap is never cut, since a cut would no longer be
    # JSON: it is not kept, and the cut list names it (ADR 0021 Decision 5). A string's JSON is at
    # least its length and two quotes, so one past the cap by that count alone is never encoded,
    # and any string that is encoded has a bounded size (audit round 6, Sol B-01).
    def _keep_time(
        self, scalars: dict[str, str], raw_time: object, path: str, truncated: set[str]
    ) -> None:
        """Store a present scalar time as JSON text, or name it as cut when over the cap."""
        if not isinstance(raw_time, str) or len(raw_time) + 2 <= MAX_METADATA_VALUE_CHARS:
            encoded = json.dumps(raw_time, ensure_ascii=True)
            if len(encoded) <= MAX_METADATA_VALUE_CHARS:
                scalars["time"] = encoded
                return
        self.diagnostics.add(
            DiagnosticLevel.WARNING, "evidence_truncated", EVIDENCE_TRUNCATED_SUMMARY, path
        )
        truncated.add("time")

    # Each record is checked against the first one's class, product and provider, so one file
    # never mixes producers or providers under one context key.
    def _scan(self, index: int, record: object) -> None:
        """Check one record and add it as a candidate under its fold key."""
        path = f"[{index}]"
        if not isinstance(record, Mapping):
            self._invalid("finding is not an object", path)
            return
        if _integer(record.get("class_uid")) != DETECTION_FINDING_CLASS:
            self._invalid("class_uid is not 2004, the first record's class", f"{path}.class_uid")
            return
        if _product_name(record) != PROWLER_PRODUCT_NAME:
            self._invalid(
                "metadata.product.name is not Prowler, the first record's product",
                f"{path}.metadata.product.name",
            )
            return
        if _provider(record) != self.provider:
            self._invalid(
                "cloud.provider is not the first record's provider", f"{path}.cloud.provider"
            )
            return
        metadata = _mapping(record.get("metadata"))
        record_id = text_of(metadata.get("event_code"))
        if not record_id:
            self.diagnostics.add(
                DiagnosticLevel.ERROR,
                "check_id_missing",
                "metadata.event_code, the check id, is missing, not a string, or empty",
                f"{path}.metadata.event_code",
            )
            return
        # SECURITY: The check id and the resource id are identity inputs, refused whole and
        # never repaired.
        self._require_identity(
            record_id,
            MAX_IDENTITY_CHARS,
            "check id",
            f"{path}.metadata.event_code",
            self.id_problems,
        )
        resources = record.get("resources")
        if (
            not isinstance(resources, list)
            or len(resources) != 1
            or not isinstance(resources[0], Mapping)
        ):
            self._invalid("resources is not an array of exactly one object", f"{path}.resources")
            return
        resource: Mapping[str, Any] = resources[0]
        cloud = _mapping(record.get("cloud"))
        account = text_of(_mapping(cloud.get("account")).get("uid"))
        if not account:
            self._invalid(
                "cloud.account.uid is missing, not a string, or empty",
                f"{path}.cloud.account.uid",
            )
            return
        members = (
            self.provider,
            account,
            text_of(resource.get("uid")),
            text_of(resource.get("name")),
            text_of(resource.get("type")),
            text_of(resource.get("region")),
        )
        identity = cloud_resource_id(*members)
        if identity is None:
            self._invalid("the resource has neither a uid nor a name", f"{path}.resources[0]")
            return
        resource_id, fell_back = identity
        if fell_back:
            self.diagnostics.add(
                DiagnosticLevel.WARNING,
                "resource_identity_fallback",
                "resource uid is absent, blank, or not a string; the region, resource type, and "
                "name are its identity under acct-name:",
                f"{path}.resources[0].uid",
            )
        if resource_id is None:
            self._refuse_long_id(cloud_resource_id_length(*members), f"{path}.resources[0]")
        self._require_identity(
            resource_id, MAX_IDENTITY_CHARS, "resource id", f"{path}.resources[0]"
        )
        self._add(path, record, metadata, resource, account, record_id, resource_id)

    def _add(
        self,
        path: str,
        record: Mapping[str, Any],
        metadata: Mapping[str, Any],
        resource: Mapping[str, Any],
        account: str,
        record_id: str,
        resource_id: str,
    ) -> None:
        """Read one checked record's evidence into a candidate under its fold key."""
        truncated: set[str] = set()
        scalars: dict[str, str] = {"provider": self.provider}
        finding_info = _mapping(record.get("finding_info"))
        for key, value in (
            ("account", account),
            ("region", resource.get("region")),
            ("resource_name", resource.get("name")),
            ("resource_type", resource.get("type")),
            ("service", _mapping(resource.get("group")).get("name")),
            ("partition", resource.get("cloud_partition")),
            ("finding_uid", finding_info.get("uid")),
            ("ocsf_version", metadata.get("version")),
            ("prowler_version", _mapping(metadata.get("product")).get("version")),
            ("time_dt", record.get("time_dt")),
        ):
            self._scalar(scalars, key, value, path, truncated)

        status = record.get("status_code")
        # The cleaned text both decides the disposition and is stored, so the metadata never
        # contradicts it: " FAIL " is FAIL, and "fail" stays unknown (ADR 0021 Decision 6).
        status_text = clean((status,), MAX_METADATA_VALUE_CHARS)
        disposition = STATUS_CODES.get(status_text.text)
        if disposition is None:
            self.diagnostics.add(
                DiagnosticLevel.WARNING,
                "invalid_status_code",
                "status_code is not FAIL, PASS, or MANUAL; the finding is unknown",
                f"{path}.status_code",
                detail=quoted(status),
            )
            disposition = ObservationDisposition.UNKNOWN
        self._keep_scalar(scalars, "status_code", status_text, path, truncated)
        # A muted FAIL stays open: a tool-side mute never closes a finding the evaluator has
        # not seen, so status_id never moves the disposition (rulings F and J).
        suppressed = _integer(record.get("status_id")) == MUTED_STATUS_ID
        if suppressed:
            self.diagnostics.add(
                DiagnosticLevel.WARNING,
                "results_suppressed",
                "finding is muted in Prowler (status_id 3); its disposition is unchanged",
                f"{path}.status_id",
            )
        severity_id = _integer(record.get("severity_id"))
        severity = SourceSeverity.UNKNOWN
        if severity_id is not None:
            severity = SEVERITY_IDS.get(severity_id, SourceSeverity.UNKNOWN)

        raw_time = record.get("time")
        clock = epoch_clock(raw_time)
        # A present time that is null or any other non-integer is invalid; only an absent one
        # is missing. Only a JSON string, number, or boolean is re-encoded into the metadata,
        # and never a number too large for a float: json reads 1e309 as infinity, which has no
        # JSON spelling, so it is warned about and not kept.
        if "time" in record:
            if isinstance(raw_time, (str, int)) or (
                isinstance(raw_time, float) and math.isfinite(raw_time)
            ):
                self._keep_time(scalars, raw_time, path, truncated)
            if clock is None:
                self.diagnostics.add(
                    DiagnosticLevel.WARNING,
                    "source_timestamp_invalid",
                    INVALID_TIME_SUMMARY,
                    f"{path}.time",
                )
        if clock is not None:
            scalars["time_unit"] = clock[1]

        title = self._evidence(finding_info.get("title"), MAX_TITLE_CHARS, "title", path, truncated)
        # The choice is made on the cleaned text, so a status detail that cleans to nothing
        # never leaves the description empty while the check description has text.
        detail = clean((record.get("status_detail"),), MAX_DESCRIPTION_CHARS)
        if detail.text:
            self._replay(detail, "description", path, truncated)
            description = detail.text
        else:
            description = self._evidence(
                finding_info.get("desc"), MAX_DESCRIPTION_CHARS, "description", path, truncated
            )
        # The order is a function of content alone, so the fold ignores record order. The cut
        # keys come last, so a text that spells the cut marker never ties with one that was cut.
        candidate = _Candidate(
            order=(
                title,
                description,
                tuple(sorted(scalars.items())),
                disposition.value,
                severity.value,
                suppressed,
                tuple(sorted(truncated)),
            ),
            path=path,
            disposition=disposition,
            severity=severity,
            suppressed=suppressed,
            observed_at=clock[0] if clock is not None else None,
            title=title,
            description=description,
            scalars=scalars,
            truncated=truncated,
            compared={label: text_of(resource.get(member)) for label, member in _COMPARED_MEMBERS},
        )
        fold_key = (record_id, resource_id)
        bucket = self.folds.get(fold_key)
        if bucket is None:
            if len(self.folds) >= self.limits.max_observations_per_artifact:
                raise InputLimitError(
                    f"artifact yields more than "
                    f"{self.limits.max_observations_per_artifact} observations"
                )
            bucket = self.folds[fold_key] = []
        bucket.append(candidate)

    # The fold is a pure function of the candidate set: every choice is a max, a min, or a
    # sort over content order, so record order never reaches the folded content or the
    # resource id (ruling L). The artifact digest, and so the observation id, is of the bytes.
    def _assemble(self, key: _FoldKey, candidates: list[_Candidate]) -> Observation:
        """Fold every record of one check on one resource into one bounded observation."""
        record_id, resource_id = key
        ordered = sorted(candidates, key=lambda candidate: candidate.order)
        primary = ordered[0]
        path = primary.path
        # max and min keep the first of equal values in content order, so each kept record is
        # a function of the candidate set alone.
        worst = max(ordered, key=lambda candidate: DISPOSITION_RANK[candidate.disposition])
        strongest = max(ordered, key=lambda candidate: SEVERITY_RANK[candidate.severity])
        # The clock comes only from a record with the kept result, so a result is never dated
        # by a record that did not report it; with none of them timed there is no clock, and
        # the clock keys come from the worst record itself (ruling L, amended 2026-12-11).
        timed = [
            (c.observed_at, c)
            for c in ordered
            if c.disposition is worst.disposition and c.observed_at is not None
        ]
        observed_at, clock_source = min(timed, key=lambda pair: pair[0]) if timed else (None, worst)
        if observed_at is None:
            self.diagnostics.add_fixed(
                IngestDiagnostic(
                    DiagnosticLevel.WARNING,
                    "source_timestamp_missing",
                    MISSING_CLOCK_MESSAGE,
                    self.artifact.name,
                )
            )

        held = _CLOCK_KEYS | _STATUS_KEYS
        metadata = {name: value for name, value in primary.scalars.items() if name not in held}
        metadata.update({n: v for n, v in clock_source.scalars.items() if n in _CLOCK_KEYS})
        metadata.update({n: v for n, v in worst.scalars.items() if n in _STATUS_KEYS})
        metadata["suppressed"] = (
            "true" if any(candidate.suppressed for candidate in ordered) else "false"
        )
        metadata["occurrence_count"] = str(len(ordered))
        truncated = (primary.truncated - held) | (clock_source.truncated & _CLOCK_KEYS)
        truncated |= worst.truncated & _STATUS_KEYS
        if truncated:
            metadata["truncated"] = encode_list(sorted(truncated))

        # The texts are compared before sanitizing and the cap, so two values that differ only
        # in what cleaning removes or cuts still warn.
        differing = [
            label
            for label, _member in _COMPARED_MEMBERS
            if len({candidate.compared[label] for candidate in ordered}) > 1
        ]
        if differing:
            self.diagnostics.add(
                DiagnosticLevel.WARNING,
                "folded_records_differ",
                "records of one check on one resource name different regions, resource names, "
                "or resource types; the first by content is kept",
                path,
                detail=", ".join(differing),
            )
        for candidate in ordered[1:]:
            self.diagnostics.add(
                DiagnosticLevel.INFO,
                "results_collapsed",
                "result folded into an observation that shares its identity",
                candidate.path,
            )
        foreign = sorted(set(metadata) - OCSF_METADATA_KEYS)
        if foreign:
            raise RuntimeError(f"metadata keys outside the fixed vocabulary: {foreign}")

        observation = make_observation(
            artifact=self.artifact,
            source_type=OCSF_SOURCE_TYPE,
            source_tool=PROWLER_SOURCE_TOOL,
            source_record_id=record_id,
            resource_id=resource_id,
            resource_type=CLOUD_RESOURCE_TYPE,
            observed_at=observed_at,
            ingested_at=self.ingested_at,
            disposition=worst.disposition,
            severity=strongest.severity,
            title=primary.title,
            description=primary.description,
            identifiers=(),
            context_key=self.context_key,
            metadata=metadata,
        )
        # SECURITY: Every observation passes the per-observation ceiling and the artifact's
        # byte budget before it is kept, as a SARIF or HDF observation does.
        size = observation_bytes(
            observation,
            ceiling=MAX_OBSERVATION_JSON_BYTES,
            budget=self.limits.max_observation_bytes_per_artifact,
            spent=self.observation_bytes,
        )
        self.observation_bytes += size
        return observation


# *--- Entry Point ---*


# SECURITY: The adapter reads only the already-parsed document. It opens no path, fetches
# nothing, and never reads unmapped, remediation, or a resource's data member.
class ProwlerOcsfAdapter:
    """Parse one bounded Prowler OCSF Detection Finding file into observations."""

    name = OCSF_PARSER_NAME
    version = OCSF_PARSER_VERSION
    media_type = OCSF_MEDIA_TYPE

    # The limits reach the adapter through its constructor, as they reach SARIF's, so the
    # parse signature the STIG adapters share stays as base.py defines it.
    def __init__(self, limits: IngestLimits = DEFAULT_LIMITS) -> None:
        self.limits = limits

    def parse(
        self,
        document: ParsedDocument,
        artifact: ArtifactProvenance,
        *,
        ingested_at: datetime,
    ) -> AdapterOutput:
        data = document.value
        # A single object and newline-delimited input are not read (ruling I).
        if not isinstance(data, list):
            raise AdapterParseError(ROOT_REFUSAL)
        # The first record decides the producer, the provider and the release floor; an empty
        # array has none and reads as no observations (ruling M). The format gate runs before
        # the record bound, so a compliance file within the parse bounds is refused by name
        # (ruling R). The shared reader's byte and node bounds run first for every format, so a
        # large file of any kind fails there, unnamed (ADR 0021 Decision 9).
        provider = _first_provider(data[0]) if data else ""
        if len(data) > self.limits.max_results_per_run:
            raise InputLimitError(
                f"Prowler OCSF file contains {len(data)} findings; "
                f"maximum is {self.limits.max_results_per_run}"
            )
        return _ProwlerParse(artifact, ingested_at, self.limits, provider).run(data)
