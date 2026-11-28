# ******************************************************************************
# *Title: Reporting Log Input*
# *Author: Kyle Versluis*
# *Description: Bounded reader for the provider-declared reporting log.*
# ******************************************************************************
"""The provider's declared reporting deliveries as a per-run report input (ADR 0020)."""

# *--- Imports ---*

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from complyroll.adapters.safeio import (
    IngestLimits,
    InputLimitError,
    parse_json_bounded,
    read_bounded,
)
from complyroll.policy import REPORTING_RULE_IDS

from .evaluations import ReportInputError

# NOTE: The inventory's field rules, imported so every per-run input refuses alike, as the
# change file does. Each raises through the inventory's `_refusal`, so `parse_reporting_log`
# renames the refusal once, at the boundary.
from .inventory import (
    _ABSENT,
    MAX_REFERENCE_CHARS,
    _instant,
    _label,
    _optional,
    _refusal,
    _reject_unknown_keys,
    _require_utc_aware,
    _required,
    _string,
    _text,
)
from .kev import detail, excerpt, json_type, utc_text

# *--- Configuration ---*

REPORTING_SCHEMA = "complyroll.reporting"
REPORTING_SCHEMA_VERSION = 1
# A valid log nests five levels deep and states at most two rules; the depth bound is the
# inventory's, so every per-run input holds one rule for nesting.
MAX_REPORTING_BYTES = 1024 * 1024
MAX_REPORTING_DELIVERIES = 10_000
REPORTING_LIMITS = IngestLimits(max_artifact_bytes=MAX_REPORTING_BYTES, max_json_depth=16)

_ROOT_KEYS = frozenset({"schema", "schemaVersion", "name", "rules"})
_RULE_KEYS = frozenset({"ruleId", "since", "deliveries"})
_DELIVERY_KEYS = frozenset({"deliveredAt", "reference"})
_INVENTORY_PREFIX = "inventory"
_REPORTING_PREFIX = "reporting log"
_RULE_CHOICES = " or ".join(REPORTING_RULE_IDS)


# *--- Types ---*


@dataclass(frozen=True, slots=True)
class Delivery:
    """One delivery of a report the operator declares, with an optional pointer to its evidence."""

    delivered_at: datetime
    reference: str | None = None

    def __post_init__(self) -> None:
        _require_utc_aware(self.delivered_at, "delivered_at")
        if self.reference is not None and not isinstance(self.reference, str):
            raise TypeError("reference must be a string or None")
        # Held in UTC: two aware times that share a zone compare by wall time and ignore fold,
        # so a repeated hour would order wrongly. The reader already hands over UTC.
        object.__setattr__(self, "delivered_at", _in_utc(self.delivered_at, "delivered_at"))

    def to_dict(self) -> dict[str, Any]:
        """Return the delivery in the input form, with a reference only when one is declared."""
        value: dict[str, Any] = {"deliveredAt": utc_text(self.delivered_at)}
        if self.reference is not None:
            value["reference"] = self.reference
        return value


@dataclass(frozen=True, slots=True)
class ReportingRule:
    """One reporting obligation: its rule, when it began, and each delivery since, in time order."""

    rule_id: str
    since: datetime
    deliveries: tuple[Delivery, ...] = ()

    def __post_init__(self) -> None:
        if self.rule_id not in REPORTING_RULE_IDS:
            raise ValueError(f"{self.rule_id!r} is not a reporting rule")
        _require_utc_aware(self.since, "since")
        # Held in UTC for the reason a delivery is; each delivery is already UTC.
        object.__setattr__(self, "since", _in_utc(self.since, "since"))
        instants = [item.delivered_at for item in self.deliveries]
        if instants != sorted(set(instants)):
            raise ValueError("deliveries must be in time order with no two at one instant")
        if instants and instants[0] < self.since:
            raise ValueError("no delivery may precede since")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ruleId": self.rule_id,
            "since": utc_text(self.since),
            "deliveries": [item.to_dict() for item in self.deliveries],
        }


@dataclass(frozen=True, slots=True)
class ReportingLog:
    """One validated reporting log, identified by the SHA-256 of its raw bytes, never stored."""

    name: str
    sha256: str
    size_bytes: int
    rules: tuple[ReportingRule, ...]

    def __post_init__(self) -> None:
        rule_ids = [rule.rule_id for rule in self.rules]
        if rule_ids != sorted(set(rule_ids)):
            raise ValueError("reporting log rules must be sorted by rule id with no repeats")

    def rule_for(self, rule_id: str) -> ReportingRule | None:
        """Return the obligation the log declares for one rule, or None when it declares none."""
        for rule in self.rules:
            if rule.rule_id == rule_id:
                return rule
        return None

    def to_document(self) -> dict[str, Any]:
        """Return the log in its canonical input form, which reads back to equal rules."""
        return {
            "schema": REPORTING_SCHEMA,
            "schemaVersion": REPORTING_SCHEMA_VERSION,
            "name": self.name,
            "rules": [rule.to_dict() for rule in self.rules],
        }


# *--- Loader ---*


def load_reporting_log(path: Path) -> ReportingLog:
    """Read one reporting log from disk and validate it; nothing is ever fetched or stored."""
    location = Path(path)
    # NOTE: read_bounded refuses a non-regular file with a plain ValueError, so it is wrapped
    # beside OSError; InputLimitError is a ValueError too.
    try:
        content = read_bounded(location, REPORTING_LIMITS)
    except InputLimitError as exc:
        raise ReportInputError(f"{_REPORTING_PREFIX} exceeds a limit: {detail(exc)}") from exc
    except (OSError, ValueError) as exc:
        raise ReportInputError(f"{_REPORTING_PREFIX} cannot be read: {detail(exc)}") from exc
    return parse_reporting_log(content)


def parse_reporting_log(content: bytes) -> ReportingLog:
    """Validate the bytes of one reporting log into an immutable log.

    Exported, so it bounds itself: `safeio.parse_json_bounded` never checks size.
    """
    if not isinstance(content, bytes):
        raise TypeError("content must be bytes")
    if len(content) > MAX_REPORTING_BYTES:
        raise ReportInputError(
            f"{_REPORTING_PREFIX} is {len(content)} bytes; maximum is {MAX_REPORTING_BYTES} bytes"
        )
    # Identity is the raw bytes, taken before safeio strips a BOM, as the inventory's is.
    digest = hashlib.sha256(content).hexdigest()
    try:
        value = parse_json_bounded(content, REPORTING_LIMITS)
    except InputLimitError as exc:
        raise ReportInputError(f"{_REPORTING_PREFIX} exceeds a limit: {detail(exc)}") from exc
    except (ValueError, RecursionError) as exc:
        raise ReportInputError(
            f"{_REPORTING_PREFIX} must be a JSON document: {detail(exc)}"
        ) from exc
    # NOTE: The year window keeps every instant clear of overflow; this block is the backstop,
    # since OverflowError is not a ValueError and would otherwise escape as a traceback.
    try:
        return _parse_log(value, sha256=digest, size_bytes=len(content))
    except ReportInputError as exc:
        raise ReportInputError(_renamed(str(exc))) from None
    except (ValueError, RecursionError, OverflowError) as exc:
        raise ReportInputError(f"{_REPORTING_PREFIX} is invalid: {detail(exc)}") from exc


def _parse_log(value: Any, *, sha256: str, size_bytes: int) -> ReportingLog:
    if not isinstance(value, dict):
        raise _refusal("", f"the top level is {json_type(value)}, not an object")
    # The schema is read first, so another document, an inventory say, is named as one.
    schema = _string(value, "schema", "")
    if schema != REPORTING_SCHEMA:
        raise _refusal("", f"schema must be {REPORTING_SCHEMA!r}, got {excerpt(schema)}")
    _schema_version(value)
    _reject_unknown_keys(value, _ROOT_KEYS, "")
    name = _label(_string(value, "name", ""), "name", "")

    raw_rules = _required(value, "rules", "")
    if not isinstance(raw_rules, list):
        raise _refusal("", f"rules must be an array, got {json_type(raw_rules)}")

    # Each rule appears once, so a third entry always repeats one; the list needs no bound.
    owners: dict[str, str] = {}
    rules: list[ReportingRule] = []
    for index, raw_rule in enumerate(raw_rules):
        where = f"rules[{index}]"
        rule = _parse_rule(raw_rule, where)
        if rule.rule_id in owners:
            raise _refusal(where, f"ruleId repeats {owners[rule.rule_id]}")
        owners[rule.rule_id] = where
        rules.append(rule)
    return ReportingLog(
        name=name,
        sha256=sha256,
        size_bytes=size_bytes,
        rules=tuple(sorted(rules, key=lambda rule: rule.rule_id)),
    )


def _parse_rule(raw: Any, where: str) -> ReportingRule:
    if not isinstance(raw, dict):
        raise _refusal(where, f"the rule must be an object, got {json_type(raw)}")
    _reject_unknown_keys(raw, _RULE_KEYS, where)
    rule_id = _string(raw, "ruleId", where)
    if rule_id not in REPORTING_RULE_IDS:
        raise _refusal(where, f"ruleId must be {_RULE_CHOICES}, got {excerpt(rule_id)}")
    # Required (plan D3 3a): a listed rule always has a clock running from its start.
    since = _instant(_string(raw, "since", where), "since", where)
    deliveries = _deliveries(raw, where, since=since)
    return ReportingRule(rule_id=rule_id, since=since, deliveries=deliveries)


def _deliveries(
    raw_rule: Mapping[str, Any], where: str, *, since: datetime
) -> tuple[Delivery, ...]:
    # Absent and null read alike, as an inventory's optional arrays do.
    raw = _optional(raw_rule, "deliveries")
    if raw is _ABSENT:
        return ()
    if not isinstance(raw, list):
        raise _refusal(where, f"deliveries must be an array, got {json_type(raw)}")
    if len(raw) > MAX_REPORTING_DELIVERIES:
        raise _refusal(
            where,
            f"deliveries holds {len(raw)} entries; maximum is {MAX_REPORTING_DELIVERIES}",
        )
    owners: dict[datetime, str] = {}
    deliveries: list[Delivery] = []
    for position, item in enumerate(raw):
        at = f"{where}.deliveries[{position}]"
        if not isinstance(item, dict):
            raise _refusal(at, f"the delivery must be an object, got {json_type(item)}")
        _reject_unknown_keys(item, _DELIVERY_KEYS, at)
        # Read in UTC, so two offsets of one instant are one instant here.
        delivered_at = _instant(_string(item, "deliveredAt", at), "deliveredAt", at)
        # The obligation, and so its first cycle, begins at since (plan D5).
        if delivered_at < since:
            raise _refusal(
                at,
                f"deliveredAt {utc_text(delivered_at)} is before the rule's since "
                f"{utc_text(since)}; a delivery before the obligation began is not a cycle of it",
            )
        if delivered_at in owners:
            raise _refusal(at, f"deliveredAt is the same instant as {owners[delivered_at]}")
        owners[delivered_at] = at
        reference = _optional(item, "reference")
        if reference is _ABSENT:
            text = None
        elif not isinstance(reference, str):
            raise _refusal(at, f"reference must be a JSON string, got {json_type(reference)}")
        else:
            text = _text(reference, "reference", at, MAX_REFERENCE_CHARS)
        deliveries.append(Delivery(delivered_at=delivered_at, reference=text))
    return tuple(sorted(deliveries, key=lambda item: item.delivered_at))


# *--- Field Rules ---*


def _schema_version(raw: Mapping[str, Any]) -> None:
    value = _required(raw, "schemaVersion", "")
    if isinstance(value, bool) or not isinstance(value, int):
        raise _refusal("", f"schemaVersion must be a JSON integer, got {json_type(value)}")
    # NOTE: A JSON integer has no size limit, so the value is never echoed.
    if value != REPORTING_SCHEMA_VERSION:
        raise _refusal(
            "",
            f"schemaVersion must be {REPORTING_SCHEMA_VERSION}; this build reads no other version",
        )


# *--- Helper Functions ---*


def _in_utc(value: datetime, name: str) -> datetime:
    """Return an aware instant in UTC, refused when datetime cannot hold it there."""
    # NOTE: Year 1 east of UTC and year 9999 west of it have no UTC datetime; OverflowError is
    # not a ValueError, so it is refused here by name. The reader's year window never reaches it.
    try:
        return value.astimezone(UTC)
    except OverflowError:
        raise ValueError(f"{name} has no UTC instant inside the datetime range") from None


def _renamed(message: str) -> str:
    """Return a refusal raised through the inventory's rules, named as the reporting log's."""
    return _REPORTING_PREFIX + message.removeprefix(_INVENTORY_PREFIX)


__all__ = [
    "MAX_REPORTING_BYTES",
    "MAX_REPORTING_DELIVERIES",
    "REPORTING_LIMITS",
    "REPORTING_SCHEMA",
    "REPORTING_SCHEMA_VERSION",
    "Delivery",
    "ReportingLog",
    "ReportingRule",
    "load_reporting_log",
    "parse_reporting_log",
]
