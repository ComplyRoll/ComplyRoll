# ******************************************************************************
# *Title: Reporting Clocks*
# *Author: Kyle Versluis*
# *Description: Reporting recurrence clocks and lapsed windows from the log.*
# ******************************************************************************
"""Reporting recurrence clocks from the provider's declared reporting log (ADR 0020)."""

# *--- Imports ---*

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from complyroll.policy import (
    REPORTING_RULE_IDS,
    CertificationProfile,
    PolicyDeadline,
    PolicyProvenance,
    RuleForce,
    SelectedPolicy,
)

from .reporting_input import Delivery, ReportingLog, ReportingRule

# *--- Types ---*


class ReportingAnchor(str, Enum):
    DECLARED = "declared"
    DELIVERY = "delivery"


class ReportingStatus(str, Enum):
    CURRENT = "current"
    LAPSED = "lapsed"
    UNANCHORED = "unanchored"
    UNDECLARED = "undeclared"


@dataclass(frozen=True, slots=True)
class ReportingWindow:
    """One reporting cycle that passed its due instant with no delivery: a single lapse."""

    rule_id: str
    anchor: ReportingAnchor
    # The deadline run from the anchor; the cycle lapsed at its due instant.
    deadline: PolicyDeadline
    # The anchoring delivery's reference; a declared start has none.
    reference: str | None = None
    # The delivery that closed the lapsed cycle, or None while it is still open.
    resumed_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.deadline.rule_id != self.rule_id:
            raise ValueError("the deadline must be the window's own rule")
        if self.anchor is ReportingAnchor.DECLARED and self.reference is not None:
            raise ValueError("a declared start carries no delivery reference")
        if self.resumed_at is not None and self.resumed_at <= self.deadline.due_at:
            raise ValueError("a window resumes only after its cycle fell due")

    @property
    def anchor_at(self) -> datetime:
        return self.deadline.start_at

    @property
    def due_at(self) -> datetime:
        return self.deadline.due_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "anchor": self.anchor.value,
            "anchorAt": _instant_text(self.anchor_at),
            "dueAt": _instant_text(self.due_at),
            "reference": self.reference,
            "resumedAt": _instant_text(self.resumed_at),
        }


@dataclass(frozen=True, slots=True)
class ReportingClock:
    """One reporting rule at as-of: what anchors its open cycle, when it falls due, its status."""

    rule_id: str
    force: RuleForce
    status: ReportingStatus
    # The declared start of the obligation; None only when the log does not list the rule.
    since: datetime | None = None
    anchor: ReportingAnchor | None = None
    # The open cycle's deadline; None while the clock is undeclared or unanchored.
    deadline: PolicyDeadline | None = None
    reference: str | None = None
    windows: tuple[ReportingWindow, ...] = ()
    # Deliveries after as-of: listed, never used.
    later: tuple[Delivery, ...] = ()

    def __post_init__(self) -> None:
        undeclared = self.status is ReportingStatus.UNDECLARED
        if undeclared != (self.since is None):
            raise ValueError("a clock has no declared start exactly when it is undeclared")
        unrun = undeclared or self.status is ReportingStatus.UNANCHORED
        if unrun != (self.anchor is None) or (self.anchor is None) != (self.deadline is None):
            raise ValueError("a clock carries an anchor and a deadline exactly when it runs")
        if unrun and (self.windows or self.reference is not None):
            raise ValueError("a clock that does not run has no windows and no reference")
        if undeclared and self.later:
            raise ValueError("an undeclared clock lists no delivery")
        if self.deadline is not None and (
            self.deadline.rule_id != self.rule_id or self.deadline.force is not self.force
        ):
            raise ValueError("the deadline must be the clock's own rule and force")
        if self.anchor is ReportingAnchor.DECLARED and self.reference is not None:
            raise ValueError("a declared start carries no delivery reference")
        open_window = bool(self.windows) and self.windows[-1].resumed_at is None
        if open_window != (self.status is ReportingStatus.LAPSED):
            raise ValueError("a clock is lapsed exactly when its last window is still open")

    @property
    def anchor_at(self) -> datetime | None:
        return None if self.deadline is None else self.deadline.start_at

    @property
    def due_at(self) -> datetime | None:
        return None if self.deadline is None else self.deadline.due_at

    def to_dict(
        self, *, gap_records: Mapping[ReportingWindow, str | None] | None = None
    ) -> dict[str, Any]:
        """Return the clock; with `gap_records`, each window also says whether it is recorded."""
        windows = [item.to_dict() for item in self.windows]
        if gap_records is not None:
            for value, window in zip(windows, self.windows, strict=True):
                tracking_id = gap_records[window]
                value["recorded"] = tracking_id is not None
                value["trackingId"] = tracking_id
        return {
            "ruleId": self.rule_id,
            "force": self.force.value,
            "since": _instant_text(self.since),
            "status": self.status.value,
            "anchor": None if self.anchor is None else self.anchor.value,
            "anchorAt": _instant_text(self.anchor_at),
            "dueAt": _instant_text(self.due_at),
            "reference": self.reference,
            "windows": windows,
            "later": [_delivery_dict(item) for item in self.later],
        }


@dataclass(frozen=True, slots=True)
class ReportingResult:
    """The reporting projection of one run, a pure function of the log, the policy and as-of."""

    log: ReportingLog
    as_of: datetime
    profile: CertificationProfile
    provenance: PolicyProvenance
    # One clock per reporting rule, in rule id order, whether or not the log lists it.
    clocks: tuple[ReportingClock, ...]

    def __post_init__(self) -> None:
        if tuple(clock.rule_id for clock in self.clocks) != REPORTING_RULE_IDS:
            raise ValueError("a reporting result carries one clock per reporting rule, in order")

    @property
    def windows(self) -> tuple[ReportingWindow, ...]:
        """Every lapsed window of the result, by rule and then by due instant."""
        return tuple(window for clock in self.clocks for window in clock.windows)

    def to_dict(
        self, *, gap_records: Mapping[ReportingWindow, str | None] | None = None
    ) -> dict[str, Any]:
        """Return the `x-complyroll.reporting` block; keys are sorted when the JSON is written.

        `gap_records` makes the block reporting-gap aware (ADR 0020, section of 2026-11-28): each
        window also says whether it is a record of the run and names that record's tracking id,
        or None when there is none. Without it the windows carry neither key, as before.
        """
        if gap_records is not None and set(gap_records) != set(self.windows):
            raise ValueError("gap_records must name every window of the result and no other")
        log = self.log
        return {
            "log": {"name": log.name, "sha256": log.sha256, "sizeBytes": log.size_bytes},
            "asOf": _instant_text(self.as_of),
            "clocks": [clock.to_dict(gap_records=gap_records) for clock in self.clocks],
        }


@dataclass(frozen=True, slots=True)
class _Anchor:
    kind: ReportingAnchor
    at: datetime
    reference: str | None = None


# *--- Derivation ---*


def derive_reporting(log: ReportingLog, policy: SelectedPolicy, as_of: datetime) -> ReportingResult:
    """Derive both reporting clocks and every lapsed window at as-of.

    Month clocks run in the policy profile's calendar zone, the one `--calendar-tz` sets, and
    every due instant comes from the pinned dataset through `reporting_deadline`.
    """
    cutoff = _utc(as_of)
    # Both rules resolve before anything is derived, listed or not, so a pinned dataset that
    # lacks one refuses the run instead of thinning the block.
    forces = {rule_id: policy.rule(rule_id).force for rule_id in REPORTING_RULE_IDS}
    return ReportingResult(
        log=log,
        as_of=cutoff,
        profile=policy.profile,
        provenance=policy.provenance,
        clocks=tuple(
            _walk(rule_id, forces[rule_id], log.rule_for(rule_id), policy, cutoff)
            for rule_id in REPORTING_RULE_IDS
        ),
    )


def _walk(
    rule_id: str,
    force: RuleForce,
    declared: ReportingRule | None,
    policy: SelectedPolicy,
    as_of: datetime,
) -> ReportingClock:
    """Walk one rule's deliveries to as-of: its open cycle then, and every cycle that lapsed.

    It follows the same rule as coverage's walk and is written apart from it (ADR 0020): each
    cycle anchors on the actual delivery that closed the one before, never on a missed due date
    (ADR 0007 Decision 6), so a long lapse is one window.
    """
    if declared is None:
        return ReportingClock(rule_id=rule_id, force=force, status=ReportingStatus.UNDECLARED)
    used = tuple(item for item in declared.deliveries if item.delivered_at <= as_of)
    later = tuple(item for item in declared.deliveries if item.delivered_at > as_of)
    if declared.since > as_of:
        return ReportingClock(
            rule_id=rule_id,
            force=force,
            status=ReportingStatus.UNANCHORED,
            since=declared.since,
            later=later,
        )

    def deadline_from(start: datetime) -> PolicyDeadline:
        return policy.reporting_deadline(rule_id, start)

    current = _Anchor(ReportingAnchor.DECLARED, declared.since)
    deadline = deadline_from(current.at)
    windows = []
    for item in used:
        # Strictly after: a delivery exactly at the due instant closes its cycle on time.
        if item.delivered_at > deadline.due_at:
            windows.append(_window(rule_id, current, deadline, resumed_at=item.delivered_at))
        current = _Anchor(ReportingAnchor.DELIVERY, item.delivered_at, item.reference)
        deadline = deadline_from(current.at)
    lapsed = as_of > deadline.due_at
    if lapsed:
        windows.append(_window(rule_id, current, deadline, resumed_at=None))
    return ReportingClock(
        rule_id=rule_id,
        force=force,
        status=ReportingStatus.LAPSED if lapsed else ReportingStatus.CURRENT,
        since=declared.since,
        anchor=current.kind,
        deadline=deadline,
        reference=current.reference,
        windows=tuple(windows),
        later=later,
    )


def _window(
    rule_id: str, anchor: _Anchor, deadline: PolicyDeadline, *, resumed_at: datetime | None
) -> ReportingWindow:
    return ReportingWindow(
        rule_id=rule_id,
        anchor=anchor.kind,
        deadline=deadline,
        reference=anchor.reference,
        resumed_at=resumed_at,
    )


# *--- Helper Functions ---*


def _delivery_dict(item: Delivery) -> dict[str, Any]:
    """Return a listed delivery with its reference, null when it declares none."""
    return {"deliveredAt": _instant_text(item.delivered_at), "reference": item.reference}


def _instant_text(value: datetime | None) -> str | None:
    return None if value is None else value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        raise TypeError("an instant must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("an instant must include a timezone")
    return value.astimezone(UTC)


__all__ = [
    "ReportingAnchor",
    "ReportingClock",
    "ReportingResult",
    "ReportingStatus",
    "ReportingWindow",
    "derive_reporting",
]
