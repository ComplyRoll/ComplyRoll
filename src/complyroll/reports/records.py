# ******************************************************************************
# *Title: Record Compiler*
# *Author: Kyle Versluis*
# *Description: Compile source artifacts into the period-agnostic record set.*
# ******************************************************************************
"""Compile source artifacts into the record set every report reads from (ADR 0010).

`compile_record_set` turns normalized inputs into the period-agnostic record set, so one
vulnerability is compiled once however many reports describe it.
`compile_record_set_from_artifacts` is the stateless path, and it fails closed: an artifact
that does not ingest, a vulnerability with no detection time, or an evaluation that matches
nothing stops the run with diagnostics and no output.
"""

# *--- Imports ---*

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, TypeVar

from complyroll import __version__
from complyroll.adapters import (
    DETECTION_FAILURE_SOURCE_TYPE,
    ArtifactProvenance,
    DiagnosticLevel,
    FailureClassification,
    IngestResult,
    classify_ingest,
    failure_diagnostics,
    ingest_stig_artifact,
    system_observation_for,
)
from complyroll.adapters.common import diagnostic_text
from complyroll.correlation import (
    VulnerabilityGroup,
    correlate_observations,
    group_open_observations,
)
from complyroll.models import (
    RESERVED_SOURCE_TYPE_PREFIX,
    CaseStatus,
    Observation,
    ObservationOrigin,
)
from complyroll.policy import (
    COVERAGE_RULE_IDS,
    REPORTING_RULE_IDS,
    CertificationProfile,
    PolicyDeadline,
    PolicyRuleNotFoundError,
    SelectedPolicy,
    SelectedRule,
    load_bundled_rule_source_snapshot,
    select_policy,
)
from complyroll.policy.source import RuleSourceSnapshot

from .change_gaps import CHANGE_GAP_SOURCE_TYPE, change_gap_change_id, change_gap_observations

# NOTE: The change block's own lookup of each change's file name, shared so a change gap note
# is located exactly as a change warning is.
from .changes import (
    DAC_RULE,
    ChangeObligation,
    ChangeProjection,
    StoredChangeSet,
    _names_of,
    derive_changes,
)
from .changes_input import ChangeSet
from .checks import (
    CLOCK_OUT_OF_RANGE,
    TRACKING_ID_COLLISION,
    clock_problem,
    detection_clock,
    detection_clock_message,
    evaluation_clock_message,
    evaluation_order_diagnostic,
    first_sighting_clock_message,
    observation_clock_message,
    published_tracking_id,
    resolve_detection_time,
    system_record_kind,
    tracking_id_collision_message,
    tracking_id_collisions,
)
from .coverage import (
    DRIFT_LIKELIHOOD_UNKNOWN,
    PDD_RULE,
    PSD_RULE,
    SAMPLE_GROUP_PREFIX,
    SAMPLE_GROUP_TYPE,
    CoverageEvidence,
    CoverageResult,
    CoverageWindow,
    FiledEvidence,
    coverage_label,
    derive_coverage,
    file_evidence,
)
from .evaluations import EvaluationInput, EvaluationSet, record_label
from .gaps import COVERAGE_GAP_SOURCE_TYPE, coverage_gap_observation, coverage_gap_observations
from .inventory import Inventory
from .kev import KEV_STALE_AFTER, KevCatalog, KevClock, cve_may_be_missing, kev_clock
from .model import (
    ACTIVE_STATUSES,
    FINAL_DISPOSITIONS,
    CompiledArtifact,
    CompiledDeadline,
    CompiledDetectionFailure,
    CompiledRecordSet,
    CompiledVulnerability,
    DetectionAttestation,
    ReportCompileError,
    ReportDiagnostic,
    ReportOptions,
    iso,
    require_aware,
)
from .reporting import (
    ReportingAnchor,
    ReportingResult,
    ReportingStatus,
    ReportingWindow,
    derive_reporting,
)
from .reporting_input import Delivery, ReportingLog
from .response_gaps import (
    ATTESTATION_LAPSE_RECORD_ID,
    ATTESTATION_LAPSE_SOURCE_TYPE,
    PLAN_LAPSE_SOURCE_TYPE,
    RECURRENCE_SOURCE_TYPE,
    REPORTING_LAPSE_SOURCE_TYPE,
    LapseClockError,
    PlanLapse,
    RemediationRecurrence,
    ResponseGapHistory,
    derive_response_gaps,
    lapse_disproof,
    plan_lapse_disproof,
    planned_reduction_lapse,
    rebuilt_lapse,
    rebuilt_recurrence,
    recurrence_slot,
    remediation_recurrence,
    reporting_lapse_observation,
)

# *--- Configuration ---*

_KEV_RULE = "VDR-TFR-KEV"
_T = TypeVar("_T")
_CVE_PREFIX = "CVE-"
#: The reserved source types a response gap stream records (ADR 0019, ADR 0020); each record of
#: one maps to the published id of the record that carries it.
_RESPONSE_GAP_SOURCE_TYPES = frozenset(
    {
        RECURRENCE_SOURCE_TYPE,
        ATTESTATION_LAPSE_SOURCE_TYPE,
        PLAN_LAPSE_SOURCE_TYPE,
        REPORTING_LAPSE_SOURCE_TYPE,
    }
)
#: The three kinds the family's divergence pass reads. A lapsed reporting cycle is read only on
#: a reporting-gap-aware run, against the run's own log (PR 4 plan D9, delta G3).
_FAMILY_RESPONSE_GAP_SOURCE_TYPES = frozenset(
    {RECURRENCE_SOURCE_TYPE, ATTESTATION_LAPSE_SOURCE_TYPE, PLAN_LAPSE_SOURCE_TYPE}
)


# *--- Core Logic ---*


def compile_record_set_from_artifacts(
    artifact_paths: Sequence[Path],
    *,
    options: ReportOptions,
    evaluations: EvaluationSet | None = None,
    record_failed_imports: bool = False,
) -> CompiledRecordSet:
    """Ingest artifacts, match evaluations, and compile the record set they describe.

    This is the stateless path's front half. Every report the package projects from
    the same artifacts starts here, so ingest happens once per run rather than once
    per report. With `record_failed_imports`, an artifact whose failure is mintable
    becomes a system observation instead of stopping the run (ADR 0014); without it
    every failure stops the run exactly as before. With `options.record_coverage_gaps`,
    each coverage window that closed with no verification becomes a coverage gap system
    observation, added before grouping so an evaluation finds its record (ADR 0015). With
    `options.record_change_gaps`, each change window that closed with no verification
    becomes a change gap system observation the same way, read after the coverage gaps
    joined, which never verify a change (ADR 0018).
    """

    if not isinstance(options, ReportOptions):
        raise TypeError("options must be a ReportOptions")
    if evaluations is not None and not isinstance(evaluations, EvaluationSet):
        raise TypeError("evaluations must be an EvaluationSet")

    ingest_diagnostics: list[ReportDiagnostic] = []
    artifacts, observations = _ingest_all(
        artifact_paths,
        options,
        ingest_diagnostics,
        record_failed_imports=record_failed_imports,
    )
    # Derived once, from the evidence alone, before its gaps join the list; each gap is
    # ingested at the run's as-of, as every artifact and failure of this path is.
    coverage = None
    changes = None
    inventory = options.inventory
    change_set = options.changes
    if options.record_change_gaps and inventory is not None and change_set is not None:
        policy = select_policy(load_bundled_rule_source_snapshot(), options.profile)
        # The back half's refusals in its order: the catalog, then coverage, whose derivation
        # refuses an unusable clock after its own rule, then the changes (ADR 0018).
        if options.kev_catalog is not None:
            _require_kev_catalog_by_as_of(options.kev_catalog, options)
            _kev_rule(policy, options.kev_catalog)
        coverage = _coverage(observations, inventory, policy, options.as_of)
        if options.record_coverage_gaps:
            observations.extend(coverage_gap_observations(coverage, ingested_at=options.as_of))
        # A coverage gap is a system record, so it never satisfies a change.
        changes = _changes(
            observations, change_set, inventory, policy, options.as_of, options.kev_catalog
        )
        observations.extend(change_gap_observations(changes, ingested_at=options.as_of))
    elif options.record_coverage_gaps and inventory is not None:
        policy = select_policy(load_bundled_rule_source_snapshot(), options.profile)
        coverage = _coverage(observations, inventory, policy, options.as_of)
        observations.extend(coverage_gap_observations(coverage, ingested_at=options.as_of))
    groups = group_open_observations(observations)
    matches = _match_evaluations(groups, evaluations)
    return compile_record_set(
        artifacts=artifacts,
        observations=observations,
        ingest_diagnostics=ingest_diagnostics,
        evaluations_by_tracking_id=matches,
        attestation=DetectionAttestation(default=options.detected_at_attestation),
        options=options,
        coverage=coverage,
        gap_aware=options.record_coverage_gaps,
        changes=changes,
        change_gap_aware=options.record_change_gaps,
    )


def derive_changes_from_artifacts(
    artifact_paths: Sequence[Path],
    *,
    options: ReportOptions,
    record_failed_imports: bool = False,
) -> tuple[ChangeProjection, tuple[ReportDiagnostic, ...]]:
    """Ingest artifacts and project the options' change file, with no report around it.

    The request document's front half: the same reading of the artifacts, the same refusals
    about reading them, and the same projection as a report with the same flags, so a request
    and a report's block cannot disagree (ADR 0018). It builds no record, so a refusal about
    one, such as `detection_time_missing`, does not apply. The diagnostics are the ingest's,
    in the report's order, then the projection's warnings.
    """

    if not isinstance(options, ReportOptions):
        raise TypeError("options must be a ReportOptions")
    change_set = options.changes
    if change_set is None or options.inventory is None:
        raise ValueError("deriving a change projection needs a change set and an inventory")

    ingest_diagnostics: list[ReportDiagnostic] = []
    _, observations = _ingest_all(
        artifact_paths,
        options,
        ingest_diagnostics,
        record_failed_imports=record_failed_imports,
    )
    return derive_request_changes(observations, ingest_diagnostics, change_set, options=options)


def derive_request_changes(
    observations: Sequence[Observation],
    ingest_diagnostics: Sequence[ReportDiagnostic],
    change_input: ChangeSet | StoredChangeSet,
    *,
    options: ReportOptions,
) -> tuple[ChangeProjection, tuple[ReportDiagnostic, ...]]:
    """Project changes over evidence already read: both paths of a detection request."""

    inventory = options.inventory
    if inventory is None:
        raise ValueError("deriving a change projection needs an inventory")
    # The report path meets these two refusals on its way to the projection. Without them a
    # late catalog is applied and an unusable clock ends the run in the derivation.
    if options.kev_catalog is not None:
        _require_kev_catalog_by_as_of(options.kev_catalog, options)
    _refuse_unusable_clocks(observations)
    policy = select_policy(load_bundled_rule_source_snapshot(), options.profile)
    projection = _changes(
        observations, change_input, inventory, policy, options.as_of, options.kev_catalog
    )
    return projection, (
        *sorted(ingest_diagnostics, key=_diagnostic_order),
        *projection.warnings,
    )


def compile_record_set(
    *,
    artifacts: Sequence[CompiledArtifact],
    observations: Sequence[Observation],
    ingest_diagnostics: Sequence[ReportDiagnostic],
    evaluations_by_tracking_id: Mapping[str, EvaluationInput],
    attestation: DetectionAttestation,
    options: ReportOptions,
    coverage: CoverageResult | None = None,
    gap_aware: bool = False,
    stored_changes: StoredChangeSet | None = None,
    changes: ChangeProjection | None = None,
    change_gap_aware: bool = False,
    remediated_at: Mapping[str, datetime] | None = None,
    response_gap_history: ResponseGapHistory | None = None,
    reporting_gap_aware: bool = False,
) -> CompiledRecordSet:
    """Compile the period-agnostic record set from already-normalized inputs.

    This is where the ordering guarantees `compile_records` documents are made: the
    artifact manifest and the ingest diagnostics are put in their total order here,
    on the one path both the stateless compile and the event-sourced rebuild share.
    Every report projection reads the set this returns, so a record is compiled once
    and selected many times.

    `coverage` is a projection the caller already derived from these observations, so it
    is not derived twice; it must belong to the options. With `gap_aware`, every coverage
    window is mapped to the record that carries its gap, or to None when none does, and
    each window no record carries and each gap record no window derives is named in an
    INFO note, which only a compile from history can meet (ADR 0015, divergences 1 and 2).
    `stored_changes` is what a store recorded, the persisted twin of `options.changes` (ADR 0018).
    `changes` is a change projection the caller already derived from these observations and
    that input, which must belong to the options as `coverage` must. With `change_gap_aware`,
    every row whose change window closed is mapped to the record that carries its gap, or to
    None when none does, and each closed window no record carries and each change gap record no
    window derives is named in an INFO note, which only a compile from history can meet (ADR
    0018 Decision 13).
    `remediated_at` is each remediated case's remediation instant by correlation tracking id,
    which history reads from the evaluation in force when the disposition was first recorded;
    without it, as on the stateless path, a remediated evaluation's `completedAt` is the
    instant (ADR 0019). With `response_gap_history`, which only a compile from a store that
    recorded a response gap passes, each response gap this run derives that no record carries,
    and each recorded one this run derives no gap for, is named in an INFO note (ADR 0019).
    With `reporting_gap_aware`, which only a compile from a store that recorded a lapsed
    reporting cycle passes and which needs the options' reporting log, every lapsed window is
    mapped to the record that carries it, or to None, and each window no record carries and each
    recorded lapse this run derives no window for is named in an INFO note (ADR 0020, section of
    2026-11-28).
    """

    if not isinstance(options, ReportOptions):
        raise TypeError("options must be a ReportOptions")
    if not isinstance(attestation, DetectionAttestation):
        raise TypeError("attestation must be a DetectionAttestation")
    if stored_changes is not None and options.changes is not None:
        raise ValueError("a compile reads changes from a file or from a store, never both")

    diagnostics: list[ReportDiagnostic] = sorted(ingest_diagnostics, key=_diagnostic_order)
    correlation = correlate_observations(observations)
    # Excluded observations are kept in the order they were read, so this block echoed
    # the caller's artifact order too. Only this list is ordered here; the diagnostics
    # raised below it follow the groups, which correlation already orders by group key.
    for observation in sorted(correlation.unresolved, key=_unresolved_order):
        diagnostics.append(
            ReportDiagnostic(
                level=DiagnosticLevel.WARNING,
                code="unresolved_observation",
                message=(
                    f"{observation.source_record_id} on "
                    f"{observation.resource.resource_id} has disposition "
                    f"{observation.disposition.value} and was not reported as a vulnerability"
                ),
                location=observation.source_artifact_name or observation.context_key,
            )
        )

    groups = correlation.groups
    snapshot = load_bundled_rule_source_snapshot()
    policy = select_policy(snapshot, options.profile)
    catalog = options.kev_catalog
    kev_rule: SelectedRule | None = None
    if catalog is not None:
        _require_kev_catalog_by_as_of(catalog, options)
        kev_rule = _kev_rule(policy, catalog)
    # Derived from the same observations on both paths, so the persisted report and the
    # stateless one carry the same block (ADR 0015).
    inventory = options.inventory
    if coverage is None:
        coverage = (
            None if inventory is None else _coverage(observations, inventory, policy, options.as_of)
        )
    elif not _coverage_belongs(coverage, inventory, policy, options):
        raise ValueError("coverage must be derived from these options' inventory, as-of and policy")
    if gap_aware and coverage is None:
        raise ValueError("a gap-aware compile needs an inventory")
    # After coverage, which has refused any out-of-range clock by name; a coverage gap in
    # these observations is a system record, so it never satisfies a change.
    change_input = options.changes if stored_changes is None else stored_changes
    if changes is None:
        changes = (
            None
            if change_input is None or inventory is None
            else _changes(
                observations, change_input, inventory, policy, options.as_of, options.kev_catalog
            )
        )
    elif not _changes_belongs(changes, change_input, inventory, policy, options):
        raise ValueError(
            "changes must be derived from these options' change set, inventory, as-of, policy "
            "and KEV catalog"
        )
    if change_gap_aware and changes is None:
        raise ValueError("a change-gap-aware compile needs a change set and an inventory")
    # After the changes, so a run refuses its inputs in block order. Both paths read the same
    # log through this one derivation, so their blocks cannot differ (ADR 0020).
    reporting = (
        None if options.reporting is None else _reporting(options.reporting, policy, options.as_of)
    )
    if reporting_gap_aware and reporting is None:
        raise ValueError("a reporting-gap-aware compile needs a reporting log")

    compiled: list[CompiledVulnerability] = []
    # Each record with no detection time, as (correlation id, label), named in id order.
    missing_detection: list[tuple[str, str]] = []
    errors: list[ReportDiagnostic] = []
    kev_incomplete: list[CompiledVulnerability] = []
    detection_failures: list[CompiledDetectionFailure] = []
    # Each coverage gap observation's id, to the published id of the record carrying it,
    # and to the record as a diagnostic names it.
    gap_tracking: dict[str, str] = {}
    gap_labels: dict[str, str] = {}
    # Each change gap observation's id, to the published id of the record carrying it, and to
    # the record as a diagnostic names it.
    change_gap_tracking: dict[str, str] = {}
    change_gap_labels: dict[str, str] = {}
    # Each response gap observation's id, to the published id and the label of its record.
    response_gap_tracking: dict[str, str] = {}
    response_gap_labels: dict[str, str] = {}

    for group in groups:
        evaluation = evaluations_by_tracking_id.get(group.tracking_id)
        label = record_label(
            group.tracking_id, None if evaluation is None else evaluation.tracking_id
        )
        clock = detection_clock(group, attestation)
        problem = None if clock is None else clock_problem(clock, (policy,))
        if clock is not None and problem is not None:
            errors.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code=CLOCK_OUT_OF_RANGE,
                    message=detection_clock_message(label, clock, problem),
                    location=group.source_record_id,
                )
            )
            continue
        detected_at, detected_source = resolve_detection_time(group, attestation)
        if detected_at is None:
            missing_detection.append((group.tracking_id, label))
            continue
        if detected_source == "artifact-partial":
            diagnostics.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.WARNING,
                    code="detection_time_partial",
                    message=(
                        f"{label} groups "
                        f"{len(group.untimestamped_observation_ids)} observation(s) that "
                        "declare no source timestamp; the earliest known timestamp is the "
                        "detection time"
                    ),
                    location=group.source_record_id,
                )
            )
        # The order check runs before the record is built, so a record refused for both
        # reasons names its ordering error before `closed_without_disposition`. Every
        # record's errors are collected and the loop moves on, so one run names them all.
        record_errors: list[ReportDiagnostic] = []
        if evaluation is not None:
            order = evaluation_order_diagnostic(
                tracking_id=label,
                location=group.source_record_id,
                detected_at=detected_at,
                detected_source=detected_source,
                completed_at=evaluation.completed_at,
                source_type=group.source_type,
            )
            if order is not None and order.level is DiagnosticLevel.ERROR:
                record_errors.append(order)
            elif order is not None:
                diagnostics.append(order)
            problem = clock_problem(evaluation.completed_at, (policy,), evaluation=evaluation)
            if problem is not None:
                record_errors.append(
                    ReportDiagnostic(
                        level=DiagnosticLevel.ERROR,
                        code=CLOCK_OUT_OF_RANGE,
                        message=evaluation_clock_message(label, evaluation.completed_at, problem),
                        location=group.source_record_id,
                    )
                )
        # The record's deadlines would overflow on a refused clock, so it is not built.
        if not any(item.code == CLOCK_OUT_OF_RANGE for item in record_errors):
            try:
                record = _build_record(
                    group=group,
                    detected_at=detected_at,
                    detected_at_source=detected_source,
                    evaluation=evaluation,
                    policy=policy,
                    snapshot=snapshot,
                    options=options,
                    kev_rule=kev_rule,
                )
            except ReportCompileError as exc:
                record_errors.extend(exc.diagnostics)
        if record_errors:
            errors.extend(record_errors)
            continue
        compiled.append(record)
        # A remediation the scanner contradicts keeps the operator's disposition: ComplyRoll
        # warns and never sets one (ADR 0019).
        remediation = _remediation_instant(group.tracking_id, evaluation, remediated_at)
        recurrence = None if remediation is None else remediation_recurrence(group, remediation)
        # K4: a record timed by an attestation at or before its remediation explains its own
        # untimed members, so only a timed member that came back is warned about then.
        if (
            recurrence is not None
            and remediation is not None
            and detected_source == "attestation"
            and detected_at <= remediation
        ):
            # NOTE: the `replace` arm is defensive and unreachable today: a record detected from
            # an attestation has no timed member, so nothing in it can have recurred.
            recurrence = replace(recurrence, untimed=()) if recurrence.recurring else None
        if recurrence is not None:
            diagnostics.append(_recurrence_warning(recurrence, label, group.source_record_id))
        # A provider's own plan that passed unmet keeps its published projection: ComplyRoll
        # warns on both paths and never rewrites it (plan D4).
        plan_lapse = planned_reduction_lapse(group, evaluation, options.as_of)
        if plan_lapse is not None:
            diagnostics.append(_plan_lapse_warning(plan_lapse, label, group.source_record_id))
        # Only the failure type carries the metadata `_detection_failure` reads; any other
        # reserved source type is a record like any other and is never listed (ADR 0015).
        detection_failures.extend(
            _detection_failure(item, record.tracking_id)
            for item in group.observations
            if item.origin is ObservationOrigin.SYSTEM
            and item.source_type == DETECTION_FAILURE_SOURCE_TYPE
        )
        gaps = [
            item.observation_id
            for item in group.observations
            if item.origin is ObservationOrigin.SYSTEM
            and item.source_type == COVERAGE_GAP_SOURCE_TYPE
        ]
        gap_tracking.update((gap_id, record.tracking_id) for gap_id in gaps)
        gap_labels.update((gap_id, record.label) for gap_id in gaps)
        change_gaps = [
            item.observation_id
            for item in group.observations
            if item.origin is ObservationOrigin.SYSTEM
            and item.source_type == CHANGE_GAP_SOURCE_TYPE
        ]
        change_gap_tracking.update((gap_id, record.tracking_id) for gap_id in change_gaps)
        change_gap_labels.update((gap_id, record.label) for gap_id in change_gaps)
        response_gaps = [
            item.observation_id
            for item in group.observations
            if item.origin is ObservationOrigin.SYSTEM
            and item.source_type in _RESPONSE_GAP_SOURCE_TYPES
        ]
        response_gap_tracking.update((gap_id, record.tracking_id) for gap_id in response_gaps)
        response_gap_labels.update((gap_id, record.label) for gap_id in response_gaps)
        if kev_rule is not None and any(cve_may_be_missing(item) for item in group.observations):
            kev_incomplete.append(record)

    if missing_detection:
        errors.insert(
            0,
            ReportDiagnostic(
                level=DiagnosticLevel.ERROR,
                code="detection_time_missing",
                message=(
                    "no source timestamp and no --detected-at attestation for: "
                    + ", ".join(label for _, label in sorted(missing_detection))
                ),
            ),
        )
    if errors:
        raise ReportCompileError(errors)

    _require_unique_tracking_ids(compiled)
    if changes is not None:
        # An evaluation may rename a record, and a change row names it as the record does.
        changes = changes.with_published_tracking_ids(
            {record.original_tracking_id: record.tracking_id for record in compiled}
        )
    if catalog is not None:
        diagnostics.extend(_kev_diagnostics(catalog, compiled, kev_incomplete, options))
    if coverage is not None:
        diagnostics.extend(coverage_diagnostics(coverage))
    gap_records: dict[CoverageWindow, str | None] | None = None
    if gap_aware and coverage is not None:
        window_ids = _window_gap_ids(coverage, options)
        gap_records = {window: gap_tracking.get(gap_id) for window, gap_id in window_ids.items()}
        diagnostics.extend(
            _coverage_gap_divergences(coverage, window_ids, gap_tracking, gap_labels, observations)
        )
    change_gap_records: dict[ChangeObligation, str | None] | None = None
    change_gap_notes: list[ReportDiagnostic] = []
    if change_gap_aware and changes is not None:
        # Built from the published projection, whose rows are the ones the block prints.
        change_window_ids = _change_window_gap_ids(changes, options)
        change_gap_records = {
            row: change_gap_tracking.get(gap_id) for row, gap_id in change_window_ids.items()
        }
        change_gap_notes = _change_gap_divergences(
            changes, change_window_ids, change_gap_tracking, change_gap_labels, observations
        )
    if changes is not None:
        diagnostics.extend(changes.warnings)
    # After the block's own warnings, as the coverage notes follow the coverage warnings.
    diagnostics.extend(change_gap_notes)
    # The reporting block follows the change block, and its notes follow the change notes.
    if reporting is not None:
        diagnostics.extend(reporting_diagnostics(reporting))
    # After the reporting notes and before the family's, so each kind of note stays together.
    reporting_gap_records: dict[ReportingWindow, str | None] | None = None
    if reporting_gap_aware and reporting is not None:
        reporting_window_ids = _reporting_window_gap_ids(reporting, options)
        reporting_gap_records = {
            window: response_gap_tracking.get(gap_id)
            for window, gap_id in reporting_window_ids.items()
        }
        diagnostics.extend(
            _reporting_gap_divergences(
                reporting,
                reporting_window_ids,
                response_gap_tracking,
                response_gap_labels,
                observations,
            )
        )
    if response_gap_history is not None:
        diagnostics.extend(
            _response_gap_divergences(
                groups,
                response_gap_history,
                policy,
                options.as_of,
                response_gap_tracking,
                response_gap_labels,
                observations,
                evaluations_by_tracking_id,
            )
        )
    return CompiledRecordSet(
        records=tuple(compiled),
        artifacts=tuple(sorted(artifacts, key=_artifact_order)),
        diagnostics=tuple(diagnostics),
        rules_provenance=policy.provenance,
        parser_versions=_parser_versions(observations),
        generator_version=__version__,
        options=options,
        detection_failures=_ordered_detection_failures(detection_failures),
        coverage=coverage,
        coverage_gaps=tuple(sorted(set(gap_tracking.values()))),
        coverage_gap_records=gap_records,
        changes=changes,
        change_gaps=tuple(sorted(set(change_gap_tracking.values()))),
        change_gap_records=change_gap_records,
        reporting=reporting,
        reporting_gap_records=reporting_gap_records,
    )


def _artifact_order(artifact: CompiledArtifact) -> tuple[str, str]:
    """Return the total order the artifact manifest is published in.

    `name` leads because it is already in every artifact record, so two runs have to
    agree on it for their documents to be byte-equal at all, and because the Markdown
    Inputs table is what a human scans by file name. `sha256` breaks the tie: two
    artifacts may carry the same name from different directories, and a report must
    not depend on which one the operator happened to name first.
    """

    return (artifact.name, artifact.sha256)


def _diagnostic_order(diagnostic: ReportDiagnostic) -> tuple[str, str, str, str]:
    """Return the total order ingest diagnostics are published in.

    Ingest diagnostics have no narrative order to preserve: each one is an independent
    note about one artifact, and the sequence they arrived in only records which file
    the caller read first. Code leads so a reader sees one kind of problem together,
    then location, then the message and level that distinguish two notes sharing both.
    """

    return (
        diagnostic.code,
        diagnostic.location or "",
        diagnostic.message,
        diagnostic.level.value,
    )


def _unresolved_order(observation: Observation) -> tuple[str, str, str, str, str]:
    """Return the total order unresolved observations are reported in.

    The fields are the ones the diagnostic renders (its location, then the record,
    resource, and disposition its message names), so the published order is the order
    a reader would sort the printed lines into. `observation_id` is last and is a
    content fingerprint, so the order is total even where every rendered field agrees.
    """

    return (
        observation.source_artifact_name or observation.context_key,
        observation.source_record_id,
        observation.resource.resource_id,
        observation.disposition.value,
        observation.observation_id,
    )


# *--- Ingest ---*

#: One reading of an artifact and, when failed imports are recorded, how it failed.
_Reading = tuple[IngestResult, FailureClassification | None]


def _ingest_all(
    artifact_paths: Sequence[Path],
    options: ReportOptions,
    diagnostics: list[ReportDiagnostic],
    *,
    record_failed_imports: bool = False,
) -> tuple[list[CompiledArtifact], list[Observation]]:
    if not artifact_paths:
        raise ReportCompileError(
            (
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="no_artifacts",
                    message="at least one source artifact is required",
                ),
            )
        )

    errors: list[ReportDiagnostic] = []
    by_digest: dict[str, list[_Reading]] = {}
    # Mintable failures by digest, none of whose diagnostics are appended yet: whether a
    # failure contributes its own or `failure_diagnostics` depends on whether the same
    # bytes read successfully elsewhere in the run, which is known only after the loop.
    held: dict[str, list[tuple[IngestResult, FailureClassification]]] = {}

    for raw_path in artifact_paths:
        path = Path(raw_path)
        result = ingest_stig_artifact(path, ingested_at=options.as_of)
        classification = classify_ingest(result) if record_failed_imports else None
        if result.errors and classification is not None and classification.mintable:
            held.setdefault(_require_artifact(result).digest_sha256, []).append(
                (result, classification)
            )
            continue
        _collect_diagnostics(result, path.name, diagnostics, errors)
        if result.errors or result.artifact is None:
            continue
        by_digest.setdefault(result.artifact.digest_sha256, []).append((result, classification))

    failed: dict[str, list[tuple[IngestResult, FailureClassification]]] = {}
    for digest, readings in held.items():
        for result, classification in readings:
            # Bytes that read successfully under another name are a misnamed copy, not a
            # failed detection, so the reading stops the run exactly as it always has.
            if digest in by_digest:
                classification = classification.read_elsewhere()
            if classification.mintable:
                failed.setdefault(digest, []).append((result, classification))
            else:
                _collect_diagnostics(result, _require_artifact(result).name, diagnostics, errors)

    if errors:
        # The run stops, so nothing is recorded: every held failure names itself with its
        # own ERRORs, exactly as the run would without the flag.
        for readings in failed.values():
            for result, _ in readings:
                _collect_diagnostics(result, _require_artifact(result).name, diagnostics, errors)
        raise ReportCompileError(sorted(errors, key=_diagnostic_order))

    artifacts: list[CompiledArtifact] = []
    observations: list[Observation] = []
    # By elected name, which is the order the manifest is published in. Nothing
    # downstream reads the observation list in order (correlation orders each group's
    # members and sorts what it excludes), so this loop decides no output on its own;
    # walking it in the published order keeps that true of what a reader sees here too.
    elected = sorted(
        (_elect_reading(group) for group in by_digest.values()),
        key=lambda item: (item[0].artifact.name, item[0].artifact.digest_sha256),
    )
    for read, skipped in elected:
        _warn_duplicates(read, skipped, diagnostics)
        artifacts.append(
            CompiledArtifact(
                name=read.artifact.name,
                sha256=read.artifact.digest_sha256,
                parser=read.artifact.parser_name,
                parser_version=read.artifact.parser_version,
                size_bytes=read.artifact.size_bytes,
                observation_count=len(read.observations),
            )
        )
        observations.extend(read.observations)
        # Only a side record reaches here classified: its artifact imports as it always
        # has, and the failed invocation is recorded beside it.
        _record_detection_failure(read, options, diagnostics, observations)

    # A failed artifact is not in the manifest, which lists what was read; its system
    # observation's metadata becomes its entry in `detectionFailures` instead.
    for read, skipped in sorted(
        (_elect_reading(group) for group in failed.values()),
        key=lambda item: (item[0].artifact.name, item[0].artifact.digest_sha256),
    ):
        _warn_duplicates(read, skipped, diagnostics)
        _record_detection_failure(read, options, diagnostics, observations)

    return artifacts, observations


def _collect_diagnostics(
    result: IngestResult,
    name: str,
    diagnostics: list[ReportDiagnostic],
    errors: list[ReportDiagnostic],
) -> None:
    """Append one reading's diagnostics: ERRORs to `errors`, the rest to `diagnostics`."""

    for item in result.diagnostics:
        entry = ReportDiagnostic(
            level=item.level,
            code=item.code,
            message=item.message,
            # The artifact name, never the supplied path: diagnostics are embedded in
            # the report, which must not depend on the caller's directory layout.
            location=item.location or name,
        )
        if item.level is DiagnosticLevel.ERROR:
            errors.append(entry)
        else:
            diagnostics.append(entry)


def _warn_duplicates(
    read: _ElectedReading,
    skipped: Sequence[ArtifactProvenance],
    diagnostics: list[ReportDiagnostic],
) -> None:
    """Note each reading of the elected reading's bytes that the report does not carry.

    Both names are file names the operator supplied, so they pass through `diagnostic_text`,
    as the adapters' diagnostic paths and the failure diagnostics do, before the report
    embeds them.
    """

    elected = diagnostic_text(read.artifact.name)
    for duplicate in skipped:
        diagnostics.append(
            ReportDiagnostic(
                level=DiagnosticLevel.WARNING,
                code="duplicate_artifact",
                message=(
                    "identical artifact bytes were supplied more than once; this "
                    f"report reads them as {elected}"
                ),
                location=diagnostic_text(duplicate.name),
            )
        )


def _record_detection_failure(
    read: _ElectedReading,
    options: ReportOptions,
    diagnostics: list[ReportDiagnostic],
    observations: list[Observation],
) -> None:
    """Mint the system observation of one elected reading's failure, if it has one.

    A failed reading contributes `failure_diagnostics` in place of its own diagnostics,
    with every ERROR demoted, and a side record contributes only its one
    `detection_failure_recorded` WARNING. The instant is the run's as-of, the moment
    ComplyRoll saw the failure, unless the scanner declared the failed invocation's own
    clock. It is never clamped to the report period (ADR 0014).
    """

    classification = read.classification
    if classification is None:
        return
    name = read.artifact.name
    for item in failure_diagnostics(read.result, classification, name=name):
        diagnostics.append(
            ReportDiagnostic(
                level=item.level,
                code=item.code,
                message=item.message,
                location=item.location,
            )
        )
    observations.append(
        system_observation_for(read.result, classification, name=name, observed_at=options.as_of)
    )


@dataclass(frozen=True, slots=True)
class _ElectedReading:
    """The one reading of a set of identical artifact bytes that the report carries.

    `result` and `classification` are the reading as ingested and, when failed imports
    are recorded, how it failed; a clean reading, or any reading of a run that records
    no failures, has no classification.
    """

    artifact: ArtifactProvenance
    observations: tuple[Observation, ...]
    result: IngestResult
    classification: FailureClassification | None


def _elect_reading(
    candidates: Sequence[_Reading],
) -> tuple[_ElectedReading, tuple[ArtifactProvenance, ...]]:
    """Choose which of several readings of one artifact's bytes the report carries.

    The same bytes may be supplied twice under different file names, and only one
    reading can be in the report: the observations of the second would restate every
    finding of the first under the same fingerprints. Keeping whichever arrived first
    made the manifest name, and the name every observation carries, depend on the
    order the operator listed the files in. Electing the lowest name instead makes the
    choice a property of the file set. Two candidates that share a name also share
    their bytes, so every field either could contribute is identical and which one is
    elected is not observable. Failed readings of one digest are elected the same way,
    so one failure is recorded however many names its bytes were supplied under.
    """

    readings = sorted(
        (
            _ElectedReading(_require_artifact(item), item.observations, item, classification)
            for item, classification in candidates
        ),
        key=lambda item: item.artifact.name,
    )
    read, *rest = readings
    return read, tuple(item.artifact for item in rest)


def _require_artifact(result: IngestResult) -> ArtifactProvenance:
    """Return one candidate's artifact, which `_ingest_all` has already checked for.

    A mintable failure always carries one, because a reading with no digest is refused.
    """

    artifact = result.artifact
    if artifact is None:  # pragma: no cover - candidates are filtered before election
        raise AssertionError("a candidate reading must carry an artifact")
    return artifact


# *--- Evaluation Matching ---*


def _match_evaluations(
    groups: Sequence[VulnerabilityGroup],
    evaluations: EvaluationSet | None,
) -> dict[str, EvaluationInput]:
    if evaluations is None or not evaluations.entries:
        return {}
    matched: dict[str, EvaluationInput] = {}
    claimed_by: dict[str, EvaluationInput] = {}
    errors: list[ReportDiagnostic] = []

    for entry in evaluations.entries:
        candidates = [group for group in groups if _matches(entry, group)]
        if not candidates:
            errors.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="evaluation_unmatched",
                    message=f"no vulnerability matches {entry.match.describe()}",
                    location=entry.location,
                )
            )
            continue
        if len(candidates) > 1:
            named = ", ".join(group.tracking_id for group in candidates)
            errors.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="evaluation_ambiguous",
                    message=(
                        f"{entry.match.describe()} matches {len(candidates)} vulnerabilities "
                        f"({named}); {entry.match.ambiguity_remedy(candidates)}"
                    ),
                    location=entry.location,
                )
            )
            continue
        group = candidates[0]
        # A lone system record would match an entry short of the full triple, so the next
        # record of another key, or an artifact record of the same key, would turn the same
        # file ambiguous; every reserved source type needs the triple (ADR 0014 Decision 10,
        # ADR 0015 Decision 23).
        if group.source_type.startswith(RESERVED_SOURCE_TYPE_PREFIX) and (
            entry.match.context_key is None or entry.match.source_type is None
        ):
            errors.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="evaluation_context_key_required",
                    message=entry.match.context_key_required(
                        group.tracking_id, kind=system_record_kind(group.source_type)
                    ),
                    location=entry.location,
                )
            )
            continue
        previous = claimed_by.get(group.tracking_id)
        if previous is not None:
            errors.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="evaluation_duplicate",
                    message=(
                        f"{group.tracking_id} is evaluated by both {previous.location} "
                        f"and {entry.location}"
                    ),
                    location=entry.location,
                )
            )
            continue
        claimed_by[group.tracking_id] = entry
        matched[group.tracking_id] = entry

    if errors:
        raise ReportCompileError(errors)
    return matched


def _matches(entry: EvaluationInput, group: VulnerabilityGroup) -> bool:
    if entry.match.source_record_id != group.source_record_id:
        return False
    if entry.match.context_key is not None and entry.match.context_key != group.context_key:
        return False
    return not (
        entry.match.source_type is not None and entry.match.source_type != group.source_type
    )


# *--- Detection Failures ---*


def _detection_failure(observation: Observation, tracking_id: str) -> CompiledDetectionFailure:
    """Describe one detection-process observation for `detectionFailures`, from its metadata."""

    metadata = dict(observation.source_metadata)
    observed_at = observation.observed_at
    if observed_at is None:  # pragma: no cover - a system observation is always timed
        raise AssertionError("a system observation must carry observed_at")
    return CompiledDetectionFailure(
        name=metadata["artifact.name"],
        sha256=metadata["artifact.sha256"],
        size_bytes=int(metadata["artifact.sizeBytes"]),
        parser=metadata["artifact.parser"],
        parser_version=metadata["artifact.parserVersion"],
        failure_class=metadata["failure.class"],
        failure_codes=tuple(json.loads(metadata["failure.codes"])),
        observed_at=observed_at.astimezone(UTC),
        clock=metadata["failure.clock"],
        tracking_id=tracking_id,
    )


def _ordered_detection_failures(
    failures: Sequence[CompiledDetectionFailure],
) -> tuple[CompiledDetectionFailure, ...]:
    """Put `detectionFailures` in its total order: name, sha256, parser, version, instant.

    The persisted path can hold several current failures of one digest, differing in
    parser, version or instant, so the order must reach past the digest. Parser versions
    compare by the rule `history.fold._newest_stream` applies, reproduced here because
    this module cannot import the history package: when every version of a digest is
    dot-separated ASCII digits they compare as numbers with trailing zero components
    dropped, so 10 follows 9 and 1.0 ties 1, and otherwise the digest's versions compare
    as text. The version as written breaks the last tie, so the order is total.
    """

    numeric: dict[str, bool] = {}
    for item in failures:
        numeric[item.sha256] = numeric.get(item.sha256, True) and _is_numeric_version(
            item.parser_version
        )

    def key(
        item: CompiledDetectionFailure,
    ) -> tuple[str, str, str, tuple[int, ...], str, datetime, str]:
        number: tuple[int, ...] = ()
        text = item.parser_version
        if numeric[item.sha256]:
            number, text = _numeric_version(item.parser_version), ""
        return (
            item.name,
            item.sha256,
            item.parser,
            number,
            text,
            item.observed_at,
            item.parser_version,
        )

    return tuple(sorted(failures, key=key))


def _is_numeric_version(version: str) -> bool:
    """Return True when every dot-separated component is ASCII digits `int` can read.

    The same test as `history.fold._is_numeric_version`, so U+00B2 and U+2460, which
    `str.isdigit` accepts and `int` refuses, fall to the text comparison.
    """

    parts = version.split(".")
    return bool(parts) and all(part.isascii() and part.isdigit() for part in parts)


def _numeric_version(version: str) -> tuple[int, ...]:
    """Return the tuple one numeric parser version compares as, trailing zeros dropped."""

    parts = [int(part) for part in version.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


# *--- Tracking IDs ---*


def _require_unique_tracking_ids(records: Sequence[CompiledVulnerability]) -> None:
    """Refuse a trackingId override that would merge two vulnerabilities."""

    collisions = [
        ReportDiagnostic(
            level=DiagnosticLevel.ERROR,
            code=TRACKING_ID_COLLISION,
            message=tracking_id_collision_message(previous, record),
            location=record.evaluation_location,
        )
        for previous, record in tracking_id_collisions(records)
    ]
    if collisions:
        raise ReportCompileError(collisions)


# *--- KEV ---*


def _require_kev_catalog_by_as_of(catalog: KevCatalog, options: ReportOptions) -> None:
    """Refuse a CISA KEV catalog released after `as_of` (ADR 0012 Decision 6).

    Entries change after publication, so a later catalog cannot show that the due date
    it carries was in force at `as_of`. Regenerating an old report needs the catalog
    that was current then, and the old report's `kevSource` names its digest.
    """

    if catalog.date_released <= options.as_of:
        return
    raise ReportCompileError(
        (
            ReportDiagnostic(
                level=DiagnosticLevel.ERROR,
                code="kev_catalog_after_as_of",
                message=(
                    f"the CISA KEV catalog was released {iso(catalog.date_released)}, "
                    f"after as_of {iso(options.as_of)}; a later catalog cannot show which "
                    "due dates were in force at as_of, so supply the catalog current then"
                ),
                location=_kev_location(catalog),
            ),
        )
    )


def _kev_rule(policy: SelectedPolicy, catalog: KevCatalog) -> SelectedRule:
    """Return the selected VDR-TFR-KEV rule, or stop the run when the policy lacks it.

    Only a run with a catalog asks, so a run without one never needs the rule. The
    refusal is a catalog-level note like every other one that is not per record, so it
    is located by the catalog digest rather than by a record id (ADR 0012).
    """

    try:
        return policy.rule(_KEV_RULE)
    except PolicyRuleNotFoundError as exc:
        raise ReportCompileError(
            (
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="kev_rule_unavailable",
                    message=(
                        "a CISA KEV catalog was supplied, but the Class "
                        f"{policy.profile.certification_class.value} policy selects no "
                        f"{_KEV_RULE} rule, so no KEV clock can run"
                    ),
                    location=_kev_location(catalog),
                ),
            )
        ) from exc


def _kev_diagnostics(
    catalog: KevCatalog,
    records: Sequence[CompiledVulnerability],
    incomplete: Sequence[CompiledVulnerability],
    options: ReportOptions,
) -> list[ReportDiagnostic]:
    """Return the catalog-level KEV notes, then the per-record ones, in their fixed order.

    Catalog-level notes are located by the catalog digest and never name the file, so
    the same bytes under another path raise the same notes (ADR 0012). `incomplete` is
    in record order, and so are the per-record notes.
    """

    location = _kev_location(catalog)
    as_of_date = options.as_of.astimezone(UTC).date()
    notes: list[ReportDiagnostic] = []

    if options.as_of - catalog.date_released > KEV_STALE_AFTER:
        notes.append(
            ReportDiagnostic(
                level=DiagnosticLevel.WARNING,
                code="kev_catalog_stale",
                message=(
                    f"the CISA KEV catalog was released {iso(catalog.date_released)}, more "
                    f"than {KEV_STALE_AFTER.days} days before as_of {iso(options.as_of)}; "
                    "entries CISA added since its release are not applied"
                ),
                location=location,
            )
        )

    later = frozenset(entry.cve_id for entry in catalog.entries if entry.date_added > as_of_date)
    if later:
        carrying = sum(1 for record in records if later.intersection(record.source_identifiers))
        entries = "1 catalog entry" if len(later) == 1 else f"{len(later)} catalog entries"
        verb = "was" if len(later) == 1 else "were"
        notes.append(
            ReportDiagnostic(
                level=DiagnosticLevel.INFO,
                code="kev_entries_after_as_of",
                message=(
                    f"{entries} dated after {as_of_date.isoformat()} {verb} not applied; "
                    f"{_records_carry(carrying)} {'it' if len(later) == 1 else 'one of them'}"
                ),
                location=location,
            )
        )

    with_cve = sum(
        1
        for record in records
        if any(identifier.startswith(_CVE_PREFIX) for identifier in record.source_identifiers)
    )
    if not with_cve:
        notes.append(
            ReportDiagnostic(
                level=DiagnosticLevel.INFO,
                code="kev_no_cve_identifiers",
                message=(
                    "a CISA KEV catalog was supplied, but no compiled record carries a CVE "
                    "identifier, so no entry could match"
                ),
                location=location,
            )
        )
    elif not any(record.kev is not None for record in records):
        notes.append(
            ReportDiagnostic(
                level=DiagnosticLevel.INFO,
                code="kev_no_matches",
                message=(
                    f"{_records_carry(with_cve)} CVE identifiers, and none matched a CISA "
                    f"KEV catalog entry dated on or before {as_of_date.isoformat()}"
                ),
                location=location,
            )
        )

    for record in incomplete:
        notes.append(
            ReportDiagnostic(
                level=DiagnosticLevel.WARNING,
                code="kev_match_incomplete",
                message=(
                    f"{record.label} groups an observation whose source identifiers "
                    "were cut at the adapter's limit, and a CVE may be among those dropped, "
                    "so a CISA KEV entry for it cannot be matched"
                ),
                location=record.source_record_id,
            )
        )
    return notes


def _kev_location(catalog: KevCatalog) -> str:
    return f"sha256:{catalog.sha256}"


# *--- Coverage ---*


def derive_report_coverage(
    observations: Sequence[Observation],
    inventory: Inventory,
    profile: CertificationProfile,
    as_of: datetime,
) -> CoverageResult:
    """Derive the coverage block a report of these inputs carries, as the report derives it.

    `cases coverage` records the gaps of exactly this projection (ADR 0015): the policy the
    profile selects from the pinned dataset, the same refusal when it lacks a coverage
    rule, and a derivation that never reads a system observation as evidence.
    """

    if not isinstance(inventory, Inventory):
        raise TypeError("inventory must be an Inventory")
    if not isinstance(profile, CertificationProfile):
        raise TypeError("profile must be a CertificationProfile")
    require_aware(as_of, "as_of")
    policy = select_policy(load_bundled_rule_source_snapshot(), profile)
    return _coverage(observations, inventory, policy, as_of)


def _coverage(
    observations: Sequence[Observation],
    inventory: Inventory,
    policy: SelectedPolicy,
    as_of: datetime,
) -> CoverageResult:
    """Return the coverage projection, or stop the run when the policy lacks a coverage rule.

    Only a run with an inventory asks, so a run without one never needs the five rules
    (ADR 0015). Every rule the policy lacks is named in one note, located at the
    inventory's name like every other note about the inventory as a whole.
    """

    missing = [rule_id for rule_id in COVERAGE_RULE_IDS if not _selects(policy, rule_id)]
    if missing:
        raise ReportCompileError(
            (
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="coverage_rule_unavailable",
                    message=(
                        "an information resource inventory was supplied, but the Class "
                        f"{policy.profile.certification_class.value} policy selects no "
                        f"{', '.join(missing)} rule, so no coverage clock can run"
                    ),
                    location=inventory.name,
                ),
            )
        )
    _refuse_unusable_clocks(observations)
    return derive_coverage(observations, inventory, policy, as_of)


def _refuse_unusable_clocks(observations: Sequence[Observation]) -> None:
    """Stop the run on an observation clock the projections cannot convert to UTC."""

    # Each projection converts every observation's clock to UTC, so one that cannot be is
    # refused here, named, rather than ending the run in the derivation.
    unusable = tuple(
        ReportDiagnostic(
            level=DiagnosticLevel.ERROR,
            code=CLOCK_OUT_OF_RANGE,
            message=observation_clock_message(
                observation.observation_id, observation.observed_at, problem
            ),
            location=observation.source_record_id,
        )
        for observation in observations
        if observation.observed_at is not None
        and (problem := clock_problem(observation.observed_at)) is not None
    )
    if unusable:
        raise ReportCompileError(unusable)


def derive_report_changes(
    observations: Sequence[Observation],
    change_input: ChangeSet | StoredChangeSet,
    inventory: Inventory,
    profile: CertificationProfile,
    as_of: datetime,
) -> ChangeProjection:
    """Derive the change block a report of these inputs carries, as the report derives it.

    `cases changes` records the gaps of exactly this projection (ADR 0018): the policy the
    profile selects from the pinned dataset, the same refusals of an unusable clock and of a
    dataset that lacks the rule, and a derivation that never reads a system observation as
    evidence. It reads no KEV catalog, which never moves a status or a window.
    """

    if not isinstance(change_input, ChangeSet | StoredChangeSet):
        raise TypeError("change_input must be a ChangeSet or a StoredChangeSet")
    if not isinstance(inventory, Inventory):
        raise TypeError("inventory must be an Inventory")
    if not isinstance(profile, CertificationProfile):
        raise TypeError("profile must be a CertificationProfile")
    require_aware(as_of, "as_of")
    # Refused by name before the derivation converts every clock, as a request refuses it.
    _refuse_unusable_clocks(observations)
    policy = select_policy(load_bundled_rule_source_snapshot(), profile)
    return _changes(observations, change_input, inventory, policy, as_of, None)


def _changes(
    observations: Sequence[Observation],
    change_set: ChangeSet | StoredChangeSet,
    inventory: Inventory,
    policy: SelectedPolicy,
    as_of: datetime,
    kev_catalog: KevCatalog | None,
) -> ChangeProjection:
    """Return the change projection, or stop the run when the policy lacks its rule.

    A store that holds no change has nothing to read against the rule, so only a set that
    names a change needs one, and the empty request of such a store is written (ADR 0018).
    """

    stored = isinstance(change_set, StoredChangeSet)
    if (not stored or change_set.changes) and not _selects(policy, DAC_RULE):
        supplied = "the store holds recorded changes" if stored else "a change file was supplied"
        raise ReportCompileError(
            (
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="change_rule_unavailable",
                    message=(
                        f"{supplied}, but the Class "
                        f"{policy.profile.certification_class.value} policy selects no "
                        f"{DAC_RULE} rule, so no change can be read against it"
                    ),
                    location=change_set.name or None,
                ),
            )
        )
    return derive_changes(
        observations,
        change_set,
        inventory,
        policy,
        as_of,
        kev_catalog=kev_catalog,
    )


def _selects(policy: SelectedPolicy, rule_id: str) -> bool:
    try:
        policy.rule(rule_id)
    except PolicyRuleNotFoundError:
        return False
    return True


def _coverage_belongs(
    coverage: CoverageResult,
    inventory: Inventory | None,
    policy: SelectedPolicy,
    options: ReportOptions,
) -> bool:
    """Return whether a handed projection was derived from these options and policy."""

    return (
        inventory is not None
        and coverage.inventory == inventory
        and coverage.as_of == options.as_of
        and coverage.profile == policy.profile
        and coverage.provenance == policy.provenance
    )


def _changes_belongs(
    changes: ChangeProjection,
    change_input: ChangeSet | StoredChangeSet | None,
    inventory: Inventory | None,
    policy: SelectedPolicy,
    options: ReportOptions,
) -> bool:
    """Return whether a handed change projection was derived from these inputs and policy."""

    return (
        change_input is not None
        and inventory is not None
        and changes.change_set == change_input
        and changes.inventory == inventory
        and changes.as_of == options.as_of
        and changes.profile == policy.profile
        and changes.provenance == policy.provenance
        and changes.kev_catalog == options.kev_catalog
    )


def _change_window_gap_ids(
    changes: ChangeProjection, options: ReportOptions
) -> dict[ChangeObligation, str]:
    """Return the id of each closed window's gap, rebuilt from its row alone.

    The id never depends on the ingest time or either digest, so rebuilding the gap here
    names the observation whichever path recorded it.
    """

    closed = [row for row in changes.obligations if row.window_closed_at is not None]
    gaps = change_gap_observations(changes, ingested_at=options.as_of)
    return {row: gap.observation_id for row, gap in zip(closed, gaps, strict=True)}


def _change_gap_divergences(
    changes: ChangeProjection,
    window_ids: Mapping[ChangeObligation, str],
    gap_tracking: Mapping[str, str],
    gap_labels: Mapping[str, str],
    observations: Sequence[Observation],
) -> list[ReportDiagnostic]:
    """Name each closed change window no gap record carries, then each record no window derives.

    The change twin of `_coverage_gap_divergences` (ADR 0018 Decision 13): a stateless run
    records every closed window it derives and nothing else, so only a compile from history
    meets either. A recorded gap is a permanent fact and keeps its case; the note says why this
    run derives no window for it, as `change_gap_contradicted` when a verification inside its
    window [occurredAt, detectBy] disproves it and as `change_gap_unmatched` when none does. One
    case carries every resource of a change, so each note is read against the other recorded
    gaps of its case. Every note names the change id; windows are named in obligation order and
    recorded gaps by occurrence, change id and resource, each located as a change warning is.
    """

    names = _names_of(changes.change_set)
    notes: list[ReportDiagnostic] = []
    for row, gap_id in window_ids.items():
        if gap_id in gap_tracking or row.window_closed_at is None:
            continue
        change_id = row.change.change_id
        label = coverage_label(row.resource)
        notes.append(
            ReportDiagnostic(
                level=DiagnosticLevel.INFO,
                code="change_gap_unrecorded",
                message=(
                    f"the {DAC_RULE} window for {label} after change {change_id} closed "
                    f"{iso(row.window_closed_at)} with no verification, and history records no "
                    "gap for it, so no case in this report carries it; cases changes with this "
                    "run's inventory, as-of and class records it"
                ),
                location=_change_gap_location(names, change_id, label),
            )
        )
    derived = set(window_ids.values())
    recorded = sorted(
        (
            item
            for item in observations
            if item.origin is ObservationOrigin.SYSTEM
            and item.source_type == CHANGE_GAP_SOURCE_TYPE
            and item.observation_id in gap_tracking
        ),
        key=_change_gap_order,
    )
    underived = [item for item in recorded if item.observation_id not in derived]
    disproof: dict[str, CoverageEvidence | None] = {}
    if underived:
        # One filing serves every underived gap, as it does for coverage.
        filed = file_evidence(observations, changes.inventory, changes.as_of)
        disproof = {
            item.observation_id: _change_gap_disproof(item, filed, changes.inventory)
            for item in underived
        }
    # Each case's recorded gaps, in note order, so siblings are found once per case.
    cases: dict[str, list[Observation]] = {}
    for item in recorded:
        cases.setdefault(gap_tracking[item.observation_id], []).append(item)
    for item in recorded:
        if item.observation_id not in disproof:
            continue
        siblings = [
            other for other in cases[gap_tracking[item.observation_id]] if other is not item
        ]
        # A sibling still derived, or one nothing disproves, keeps the case open.
        standing = [
            (other, other.observation_id in derived)
            for other in siblings
            if other.observation_id in derived or disproof[other.observation_id] is None
        ]
        notes.append(
            _underived_change_gap(
                item,
                gap_labels[item.observation_id],
                disproof[item.observation_id],
                standing=standing,
                shared=bool(siblings),
                location=_change_gap_location(
                    names, _change_gap_id(item), coverage_label(item.resource)
                ),
            )
        )
    return notes


def _change_gap_disproof(
    gap: Observation, filed: FiledEvidence, inventory: Inventory
) -> CoverageEvidence | None:
    """Return the earliest verification inside a recorded change gap's window, or None.

    The window is [occurredAt, detectBy], closed at both ends as the derivation reads it, unlike
    a coverage window: `change.occurredAt` from the record's metadata, which the reader holds to
    its head and its change, and the close the record is observed at. The subject is read as the
    derivation reads it too: an entry, under any spelling the inventory gives it, or else a
    sample group's members under VDR-TFR-PSD. Evidence is filed as the derivation files it, so a
    verification after as-of is not used.
    """

    closed_at = gap.observed_at
    if closed_at is None:  # pragma: no cover - a gap is always observed at its window close
        raise ValueError(f"change gap {gap.observation_id} has no window close")
    occurred_at = datetime.fromisoformat(dict(gap.source_metadata)["change.occurredAt"])
    subject = gap.resource
    rule = DAC_RULE
    if inventory.entry_for(subject.resource_type, subject.resource_id) is None and (
        subject.resource_type == SAMPLE_GROUP_TYPE
        and subject.resource_id.startswith(SAMPLE_GROUP_PREFIX)
    ):
        rule = PSD_RULE
    return next(
        (
            item
            for item in filed.verifying(rule_id=rule, subject=subject)
            if item.at is not None and occurred_at <= item.at <= closed_at
        ),
        None,
    )


def _underived_change_gap(
    gap: Observation,
    label: str,
    evidence: CoverageEvidence | None,
    *,
    standing: Sequence[tuple[Observation, bool]],
    shared: bool,
    location: str,
) -> ReportDiagnostic:
    """Name a recorded change gap this run derives no window for, and why it derives none.

    The wording of `_underived_gap`, less the calendar zone, which a change window never reads,
    and less the change set, which a store never rewrites (ADR 0018). A disposition answers the
    whole case, so a contradicted note advises a false positive only when no other recorded gap
    of its case stands; each that does is named with why it stands.
    """

    described = f"{label} carries the recorded gap of {_change_gap_window(gap)}"
    others = ", and ".join(
        f"{_change_gap_window(other)}, which this run "
        + ("still derives" if still_derived else "neither derives nor disproves")
        for other, still_derived in standing
    )
    if evidence is None or evidence.at is None:
        tail = "the gap stays recorded"
        if others:
            tail = f"{tail}, and the case also carries {others}"
        return ReportDiagnostic(
            level=DiagnosticLevel.INFO,
            code="change_gap_unmatched",
            message=(
                f"{described}, and this run derives no such window and holds no verification "
                "inside it, so its inventory, as-of or class may differ from the run that "
                f"recorded the gap; {tail}"
            ),
            location=location,
        )
    if others:
        advice = (
            f"but the case also carries {others}, so it stays open until every other gap it "
            "carries is contradicted or disposed on its own merits"
        )
    elif shared:
        advice = (
            "and every other recorded gap of the case is contradicted too, so an evaluation "
            "can dispose the case as a false positive"
        )
    else:
        advice = "and an evaluation can dispose it as a false positive"
    return ReportDiagnostic(
        level=DiagnosticLevel.INFO,
        code="change_gap_contradicted",
        message=(
            f"{described}, but {evidence.kind.value} {evidence.reference} on "
            f"{coverage_label(evidence.resource)} verified it at {iso(evidence.at)}, inside "
            f"that window, so this run derives no such window; the gap stays recorded, {advice}"
        ),
        location=location,
    )


def _change_gap_id(gap: Observation) -> str:
    """Return the change id a recorded change gap's context key names, whole, colons and all."""

    change_id = change_gap_change_id(gap.context_key)
    if change_id is None:  # pragma: no cover - the reader holds every gap's key to its change
        raise ValueError(f"change gap {gap.observation_id} names no change")
    return change_id


def _change_gap_window(gap: Observation) -> str:
    """Return a recorded change gap as its window reads: rule, resource, change and close."""

    closed = "" if gap.observed_at is None else iso(gap.observed_at)
    rule = gap.context_key.split(":", 1)[0]
    return (
        f"the {rule} window for {coverage_label(gap.resource)} after change "
        f"{_change_gap_id(gap)} that closed {closed}"
    )


def _change_gap_order(gap: Observation) -> tuple[datetime, str, str, str, str]:
    """Order recorded change gaps as obligations are ordered: occurrence, change, resource."""

    occurred_at = datetime.fromisoformat(dict(gap.source_metadata)["change.occurredAt"])
    subject = gap.resource
    return (
        occurred_at,
        _change_gap_id(gap),
        subject.resource_type,
        subject.resource_id,
        gap.observation_id,
    )


def _change_gap_location(names: Mapping[str, str], change_id: str, label: str) -> str:
    """Locate a note as a change warning is: file name, change id and resource.

    A gap whose change the set does not hold, which only a library caller can hand in, is
    located without a file name rather than refused.
    """

    name = names.get(change_id)
    return f"{change_id} {label}" if name is None else f"{name} {change_id} {label}"


def _window_gap_ids(coverage: CoverageResult, options: ReportOptions) -> dict[CoverageWindow, str]:
    """Return the id of each window's gap, rebuilt from the window alone.

    The id depends only on the window, never on the ingest time, so rebuilding the gap
    here names the observation whichever path recorded it.
    """

    return {
        window: coverage_gap_observation(
            window, inventory=coverage.inventory, ingested_at=options.as_of
        ).observation_id
        for window in coverage.windows
    }


def _coverage_gap_divergences(
    coverage: CoverageResult,
    window_ids: Mapping[CoverageWindow, str],
    gap_tracking: Mapping[str, str],
    gap_labels: Mapping[str, str],
    observations: Sequence[Observation],
) -> list[ReportDiagnostic]:
    """Name each window no gap record carries, then each gap record no window derives.

    A stateless run records every window it derives and nothing else, so only a compile
    from history meets either (ADR 0015, divergences 1 and 2). A missed window is a
    permanent fact: a gap this run no longer derives keeps its case, and the note says why,
    as `coverage_gap_contradicted` when evidence inside the window disproves it and as
    `coverage_gap_unmatched` when none does. A disposition answers a whole case, so each
    note is read against the other recorded gaps of its case as well.
    """

    notes: list[ReportDiagnostic] = []
    for window, gap_id in window_ids.items():
        if gap_id in gap_tracking:
            continue
        label = coverage_label(window.key.subject)
        notes.append(
            ReportDiagnostic(
                level=DiagnosticLevel.INFO,
                code="coverage_gap_unrecorded",
                message=(
                    f"the {window.rule_id} window for {label} closed {iso(window.closed_at)} "
                    "with no verification, and history records no gap for it, so no case in "
                    "this report carries it; cases coverage with this run's inventory, as-of, "
                    "class and calendar zone records it"
                ),
                location=f"{coverage.inventory.name} {label}",
            )
        )
    derived = set(window_ids.values())
    recorded = sorted(
        (
            item
            for item in observations
            if item.origin is ObservationOrigin.SYSTEM
            and item.source_type == COVERAGE_GAP_SOURCE_TYPE
            and item.observation_id in gap_tracking
        ),
        key=_gap_order,
    )
    underived = [item for item in recorded if item.observation_id not in derived]
    disproof: dict[str, CoverageEvidence | None] = {}
    if underived:
        # One filing serves every underived gap; refiling per gap was O(gaps x observations).
        filed = file_evidence(observations, coverage.inventory, coverage.as_of)
        disproof = {item.observation_id: _disproving_evidence(item, filed) for item in underived}
    # Each case's recorded gaps, in window order, so siblings are found once per case.
    cases: dict[str, list[Observation]] = {}
    for item in recorded:
        cases.setdefault(gap_tracking[item.observation_id], []).append(item)
    for item in recorded:
        if item.observation_id not in disproof:
            continue
        tracking_id = gap_tracking[item.observation_id]
        siblings = [other for other in cases[tracking_id] if other is not item]
        # A sibling still derived, or one nothing disproves, keeps the case open.
        standing = [
            (other, other.observation_id in derived)
            for other in siblings
            if other.observation_id in derived or disproof[other.observation_id] is None
        ]
        notes.append(
            _underived_gap(
                item,
                gap_labels[item.observation_id],
                disproof[item.observation_id],
                standing=standing,
                shared=bool(siblings),
            )
        )
    return notes


def _disproving_evidence(gap: Observation, filed: FiledEvidence) -> CoverageEvidence | None:
    """Return the earliest verification inside a recorded gap's window, or None.

    The window is (anchorAt, windowClosedAt] from the record's own metadata, which the
    reader holds to its head and its close to the instant it is observed at. Evidence is
    filed as the derivation files it, so a verification after this run's as-of is not used.
    """

    closed_at = gap.observed_at
    if closed_at is None:  # pragma: no cover - a gap is always observed at its window close
        raise ValueError(f"coverage gap {gap.observation_id} has no window close")
    rule = gap.context_key.split(":", 1)[0]
    anchor_at = datetime.fromisoformat(dict(gap.source_metadata)["coverage.anchorAt"])
    return next(
        (
            item
            for item in filed.verifying(rule_id=rule, subject=gap.resource)
            if item.at is not None and anchor_at < item.at <= closed_at
        ),
        None,
    )


def _underived_gap(
    gap: Observation,
    label: str,
    evidence: CoverageEvidence | None,
    *,
    standing: Sequence[tuple[Observation, bool]],
    shared: bool,
) -> ReportDiagnostic:
    """Name a recorded gap this run derives no window for, and why it derives none.

    With evidence inside the window the gap is contradicted and the earliest is named.
    Without it the gap is unmatched: nothing disproves it, and the inputs of this run and
    of the one that recorded it may differ, which no disposition answers. A disposition
    answers the whole case, so a contradicted note advises a false positive only when no
    other recorded gap of its case stands. Each that does is named with why it stands:
    this run still derives it (True), or neither derives nor disproves it (False).
    """

    closed_at = gap.observed_at
    if closed_at is None:  # pragma: no cover - a gap is always observed at its window close
        raise ValueError(f"coverage gap {gap.observation_id} has no window close")
    described = f"{label} carries the recorded gap of {_gap_window(gap)}"
    others = ", and ".join(
        f"{_gap_window(other)}, which this run "
        + ("still derives" if still_derived else "neither derives nor disproves")
        for other, still_derived in standing
    )
    if evidence is None or evidence.at is None:
        tail = "the gap stays recorded"
        if others:
            tail = f"{tail}, and the case also carries {others}"
        return ReportDiagnostic(
            level=DiagnosticLevel.INFO,
            code="coverage_gap_unmatched",
            message=(
                f"{described}, and this run derives no such window and holds no verification "
                "inside it, so its inventory, as-of, class or calendar zone may differ from "
                f"the run that recorded the gap; {tail}"
            ),
            location=gap.source_record_id,
        )
    if others:
        advice = (
            f"but the case also carries {others}, so it stays open until every other gap it "
            "carries is contradicted or disposed on its own merits"
        )
    elif shared:
        advice = (
            "and every other recorded gap of the case is contradicted too, so an evaluation "
            "can dispose the case as a false positive"
        )
    else:
        advice = "and an evaluation can dispose it as a false positive"
    return ReportDiagnostic(
        level=DiagnosticLevel.INFO,
        code="coverage_gap_contradicted",
        message=(
            f"{described}, but {evidence.kind.value} {evidence.reference} on "
            f"{coverage_label(evidence.resource)} verified it at {iso(evidence.at)}, inside "
            f"that window, so this run derives no such window; the gap stays recorded, {advice}"
        ),
        location=gap.source_record_id,
    )


def _gap_window(gap: Observation) -> str:
    """Return a recorded gap as its window reads: rule, context subject and close."""

    closed = "" if gap.observed_at is None else iso(gap.observed_at)
    rule = gap.context_key.split(":", 1)[0]
    return f"the {rule} window for {coverage_label(gap.resource)} that closed {closed}"


def _gap_order(gap: Observation) -> tuple[str, str, str, str, str]:
    """Order gap records as their windows are ordered: by rule, subject and close."""

    closed = "" if gap.observed_at is None else iso(gap.observed_at)
    rule = gap.context_key.split(":", 1)[0]
    subject = gap.resource
    return (rule, subject.resource_type, subject.resource_id, closed, gap.observation_id)


def coverage_diagnostics(coverage: CoverageResult) -> list[ReportDiagnostic]:
    """Return one note per warning an inventory entry raised, in entry order (type, then id).

    Each is located at the inventory's name and the entry's pair, so the same entry in the
    same inventory raises the same note whichever path or file name supplied it.
    """

    notes: list[ReportDiagnostic] = []
    for resource in coverage.resources:
        label = coverage_label(resource.entry.ref)
        for code in resource.warnings:
            if code != DRIFT_LIKELIHOOD_UNKNOWN:
                raise ValueError(f"unhandled coverage warning {code!r}")
            notes.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.WARNING,
                    code=DRIFT_LIKELIHOOD_UNKNOWN,
                    message=(
                        f'{label} declares driftLikely "unknown", so it carries {PDD_RULE}, '
                        "the shorter drift window, until the inventory says whether drift is "
                        "likely"
                    ),
                    location=f"{coverage.inventory.name} {label}",
                )
            )
    return notes


def _records_carry(count: int) -> str:
    return "1 compiled record carries" if count == 1 else f"{count} compiled records carry"


# *--- Reporting ---*


def derive_report_reporting(
    log: ReportingLog, profile: CertificationProfile, as_of: datetime
) -> ReportingResult:
    """Derive the reporting block a report of this log carries, as the report derives it.

    `cases response-gaps --reporting` records the lapsed windows of exactly this projection
    (ADR 0020, section of 2026-11-28): the policy the profile selects from the pinned dataset and
    the same `reporting_rule_unavailable` refusal when it lacks a reporting rule.
    """

    if not isinstance(log, ReportingLog):
        raise TypeError("log must be a ReportingLog")
    if not isinstance(profile, CertificationProfile):
        raise TypeError("profile must be a CertificationProfile")
    require_aware(as_of, "as_of")
    return _reporting(log, select_policy(load_bundled_rule_source_snapshot(), profile), as_of)


def _reporting(log: ReportingLog, policy: SelectedPolicy, as_of: datetime) -> ReportingResult:
    """Return the reporting projection, or stop the run when the policy lacks a reporting rule.

    Only a run with a reporting log asks, so a run without one never needs the two rules. The
    block carries both rules whether or not the log lists them, so both must resolve; the note
    is located at the log's name, as coverage's is at the inventory's (ADR 0020).
    """

    missing = [rule_id for rule_id in REPORTING_RULE_IDS if not _selects(policy, rule_id)]
    if missing:
        raise ReportCompileError(
            (
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="reporting_rule_unavailable",
                    message=(
                        "a reporting log was supplied, but the Class "
                        f"{policy.profile.certification_class.value} policy selects no "
                        f"{', '.join(missing)} rule, so no reporting clock can run"
                    ),
                    location=log.name,
                ),
            )
        )
    return derive_reporting(log, policy, as_of)


def reporting_diagnostics(reporting: ReportingResult) -> list[ReportDiagnostic]:
    """Return one note per reporting rule that needs one, in rule id order (ADR 0020).

    A rule whose open cycle is past due warns; a rule the log leaves out is named at INFO. A
    window that lapsed and was then delivered is in the block and raises nothing. Each note is
    located at the log's name and the rule id, so the same log raises the same note whichever
    path or file name supplied it. Neither changes an exit code.
    """

    notes: list[ReportDiagnostic] = []
    as_of = iso(reporting.as_of)
    for clock in reporting.clocks:
        location = f"{reporting.log.name} {clock.rule_id}"
        force = clock.force.value
        if clock.status is ReportingStatus.UNDECLARED:
            notes.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.INFO,
                    code="reporting_rule_undeclared",
                    message=(
                        f"the reporting log does not list {clock.rule_id}, so its {force} "
                        "reporting clock is not measured; list the rule with the instant its "
                        "obligation began to measure it"
                    ),
                    location=location,
                )
            )
        elif clock.status is ReportingStatus.LAPSED:
            if clock.anchor_at is None or clock.due_at is None:  # pragma: no cover
                raise AssertionError("a lapsed reporting clock is anchored")
            if clock.anchor is ReportingAnchor.DELIVERY:
                cycle = (
                    f"the {force} {clock.rule_id} reporting cycle that runs from the delivery "
                    f"at {iso(clock.anchor_at)}"
                )
            else:
                cycle = (
                    f"the first {force} {clock.rule_id} reporting cycle, which runs from the "
                    f"obligation's declared start at {iso(clock.anchor_at)},"
                )
            notes.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.WARNING,
                    code="reporting_cycle_lapsed",
                    message=(
                        f"{cycle} fell due at {iso(clock.due_at)}, and the log states no "
                        f"delivery of it by the run's as-of {as_of}"
                    ),
                    location=location,
                )
            )
    return notes


def _reporting_window_gap_ids(
    reporting: ReportingResult, options: ReportOptions
) -> dict[ReportingWindow, str]:
    """Return the id of each lapsed window's record, rebuilt from the window alone.

    The id depends only on the rule and the cycle's two instants, never on the ingest time or
    the log's digest, so rebuilding the record here names the one the store holds.
    """

    return {
        window: reporting_lapse_observation(
            window, log=reporting.log, ingested_at=options.as_of
        ).observation_id
        for window in reporting.windows
    }


def _reporting_gap_divergences(
    reporting: ReportingResult,
    window_ids: Mapping[ReportingWindow, str],
    gap_tracking: Mapping[str, str],
    gap_labels: Mapping[str, str],
    observations: Sequence[Observation],
) -> list[ReportDiagnostic]:
    """Name each lapsed window no record carries, then each recorded lapse no window matches.

    The twin of `_coverage_gap_divergences` (ADR 0020, section of 2026-11-28; PR 4 plan D9),
    with the family's three codes and none of its per-kind functions. A recorded lapse is read
    on its own window, `(anchorAt, dueAt]` from its record (ADR 0015 Decision 40): it is
    `response_gap_contradicted` when the log given to this run declares a delivery of its rule
    inside that window, else `response_gap_unmatched`. One whose due instant is at or after the
    run's as-of is not read, since no run at that as-of could derive it. One case holds one
    lapsed cycle (ruling R1 1a), so no note is read against another.
    """

    notes: list[ReportDiagnostic] = []
    for window, gap_id in window_ids.items():
        if gap_id in gap_tracking:
            continue
        notes.append(
            ReportDiagnostic(
                level=DiagnosticLevel.INFO,
                code="response_gap_unrecorded",
                message=(
                    f"the {window.rule_id} reporting cycle from {iso(window.anchor_at)} fell due "
                    f"{iso(window.due_at)} with no delivery declared by then, and history records "
                    "no response gap for it, so no case in this report carries it; cases "
                    "response-gaps with this run's reporting log, as-of, class and calendar zone "
                    "records it"
                ),
                location=f"{reporting.log.name} {window.rule_id}",
            )
        )
    derived = set(window_ids.values())
    underived = sorted(
        (
            item
            for item in observations
            if item.origin is ObservationOrigin.SYSTEM
            and item.source_type == REPORTING_LAPSE_SOURCE_TYPE
            and item.observation_id in gap_tracking
            and item.observation_id not in derived
        ),
        key=_reporting_lapse_order,
    )
    for item in underived:
        due_at = item.observed_at
        if due_at is None:  # pragma: no cover - a reporting lapse is observed at its due instant
            raise AssertionError("a reporting lapse is observed at its due instant")
        if due_at >= reporting.as_of:
            continue
        rule_id = item.metadata_value("reporting.rule")
        anchor_text = item.metadata_value("reporting.anchorAt")
        due_text = item.metadata_value("reporting.dueAt")
        described = (
            f"{gap_labels[item.observation_id]} carries the recorded response gap of the "
            f"{rule_id} reporting cycle from {anchor_text} that fell due {due_text}"
        )
        # Rule, anchor and due instant, as the record's id is: two anchors of one rule can fall
        # due at one instant (month-end clamping), so the due instant alone is not enough.
        location = f"{item.source_record_id} {rule_id} {anchor_text} {due_text}"
        delivery = _reporting_disproof(item, reporting)
        if delivery is None:
            notes.append(
                ReportDiagnostic(
                    level=DiagnosticLevel.INFO,
                    code="response_gap_unmatched",
                    message=(
                        f"{described}, and this run derives no such cycle and the reporting log "
                        f"given to it declares no delivery of {rule_id} inside it, so the log, "
                        "class or calendar zone of this run may differ from the run that "
                        "recorded it; the gap stays recorded"
                    ),
                    location=location,
                )
            )
            continue
        notes.append(
            ReportDiagnostic(
                level=DiagnosticLevel.INFO,
                code="response_gap_contradicted",
                message=(
                    f"{described}, but the reporting log given to this run declares a delivery "
                    f"of {rule_id} at {iso(delivery.delivered_at)}, inside that cycle, so this "
                    "run derives no such cycle; the store holds no record of that log or of when "
                    "the delivery was added to it, so whether it was made in time is the "
                    "operator's to state in an evaluation, and the gap stays recorded"
                ),
                location=location,
            )
        )
    return notes


def _reporting_disproof(record: Observation, reporting: ReportingResult) -> Delivery | None:
    """Return the earliest delivery the run's log declares inside a recorded lapse's window.

    The window is `(anchorAt, dueAt]` from the record's own metadata, which the reader holds to
    its head and its due instant to the instant it is observed at. Only a record due before the
    run's as-of is read, so no delivery after the as-of, which the walk never uses, is named.
    """

    due_at = record.observed_at
    declared = reporting.log.rule_for(record.metadata_value("reporting.rule"))
    if declared is None or due_at is None:
        return None
    anchor_at = datetime.fromisoformat(record.metadata_value("reporting.anchorAt"))
    inside = [item for item in declared.deliveries if anchor_at < item.delivered_at <= due_at]
    return min(inside, key=lambda item: item.delivered_at, default=None)


def _reporting_lapse_order(record: Observation) -> tuple[str, datetime, datetime, str]:
    """Order recorded reporting lapses as their windows are ordered: by rule, then due instant.

    Two anchors of one rule can fall due at one instant (month-end clamping), so the anchor
    breaks that tie before the id, and the order never rests on a hash.
    """

    due_at = record.observed_at
    if due_at is None:  # pragma: no cover - a reporting lapse is observed at its due instant
        raise AssertionError("a reporting lapse is observed at its due instant")
    anchor_at = datetime.fromisoformat(record.metadata_value("reporting.anchorAt"))
    return (
        record.metadata_value("reporting.rule"),
        due_at.astimezone(UTC),
        anchor_at,
        record.observation_id,
    )


# *--- Response Gaps ---*


def derive_report_response_gaps(
    observations: Sequence[Observation],
    history: ResponseGapHistory,
    profile: CertificationProfile,
    as_of: datetime,
    *,
    evaluations: Mapping[str, EvaluationInput],
) -> tuple[Observation, ...]:
    """Derive the response gaps a report of this store reads, as the report reads them.

    `cases response-gaps` records exactly these (ADR 0019): the report's own grouping of the
    observations, the evaluation a report reads for each case (`evaluations`, by correlation
    tracking id), the policy the profile selects from the pinned dataset, and the same refusal
    of an unusable clock. Each record is ingested at `as_of`, which reaches neither its id nor a
    report.
    """

    if not isinstance(history, ResponseGapHistory):
        raise TypeError("history must be a ResponseGapHistory")
    if not isinstance(profile, CertificationProfile):
        raise TypeError("profile must be a CertificationProfile")
    require_aware(as_of, "as_of")
    _refuse_unusable_clocks(observations)
    policy = select_policy(load_bundled_rule_source_snapshot(), profile)
    groups = group_open_observations(observations)
    return _lapse_clocked(
        lambda: derive_response_gaps(
            groups, history, policy, as_of, ingested_at=as_of, evaluations=evaluations
        ),
        policy,
    )


def _response_gap_divergences(
    groups: Sequence[VulnerabilityGroup],
    history: ResponseGapHistory,
    policy: SelectedPolicy,
    as_of: datetime,
    gap_tracking: Mapping[str, str],
    gap_labels: Mapping[str, str],
    observations: Sequence[Observation],
    evaluations: Mapping[str, EvaluationInput],
) -> list[ReportDiagnostic]:
    """Name each response gap no record carries, then each recorded one this run cannot rebuild.

    The twin of `_change_gap_divergences` (ADR 0019, F4). A recorded response gap is a
    permanent fact and keeps its case. A recurrence is held once per remediation key and
    resource (K1), so a derived recurrence whose slot a record already holds is not unrecorded,
    and a recorded one stands while its case still holds an open member on its resource after
    its own remediation instant; when that member is earlier than the recorded detection, the
    note `response_gap_earlier_detection` says so and no second record is made. A recorded lapse
    stands when rebuilt from its case's first sighting, whether or not the case is timed now.
    Otherwise the note says why: `response_gap_contradicted` when the store holds evidence
    against it, and `response_gap_unmatched` when it holds none. A recorded plan lapse is read
    for a contradiction first: the case's current evaluation still states its plan and holds a
    reduction that met it in its window. Otherwise it stands with no note, derived or not, since
    a plan revised, met late or closed does not undo the planned time passing (plan D10). A
    disposition answers a whole case, so each note is read against the other recorded gaps of
    its case, as ADR 0015 Decision 39 reads them.
    """

    derived = _lapse_clocked(
        lambda: derive_response_gaps(
            groups, history, policy, as_of, ingested_at=as_of, evaluations=evaluations
        ),
        policy,
    )
    recorded = sorted(
        (
            item
            for item in observations
            if item.origin is ObservationOrigin.SYSTEM
            and item.source_type in _FAMILY_RESPONSE_GAP_SOURCE_TYPES
            and item.observation_id in gap_tracking
        ),
        key=_response_gap_order,
    )
    held = {
        recurrence_slot(item) for item in recorded if item.source_type == RECURRENCE_SOURCE_TYPE
    }
    notes = [
        _unrecorded_response_gap(gap)
        for gap in derived
        if gap.observation_id not in gap_tracking
        and not (gap.source_type == RECURRENCE_SOURCE_TYPE and recurrence_slot(gap) in held)
    ]
    derived_ids = {gap.observation_id for gap in derived}
    # Each underived gap's standing: "stands" when rebuilt from its own record, "earlier" when
    # an earlier detection backs it now, else the evidence against it ("contradicted") or none
    # ("unmatched"), each with the text that names it.
    standing: dict[str, tuple[str, str]] = {}
    for item in recorded:
        if item.observation_id not in derived_ids:
            standing[item.observation_id] = _lapse_clocked(
                partial(_underived_standing, item, groups, history, policy, evaluations), policy
            )
    cases: dict[str, list[Observation]] = {}
    for item in recorded:
        cases.setdefault(gap_tracking[item.observation_id], []).append(item)
    for item in recorded:
        status = standing.get(item.observation_id)
        if status is None or status[0] == "stands":
            continue
        if status[0] == "earlier":
            notes.append(_earlier_detection(item, gap_labels[item.observation_id], status[1]))
            continue
        siblings = [
            other for other in cases[gap_tracking[item.observation_id]] if other is not item
        ]
        # A sibling still derived, or one that stands or that nothing disproves, keeps the case
        # open; a contradicted sibling never does.
        keeping = [
            other
            for other in siblings
            if other.observation_id in derived_ids
            or standing[other.observation_id][0] != "contradicted"
        ]
        notes.append(
            _underived_response_gap(
                item,
                gap_labels[item.observation_id],
                status,
                keeping=keeping,
                shared=bool(siblings),
            )
        )
    return notes


def _underived_standing(
    gap: Observation,
    groups: Sequence[VulnerabilityGroup],
    history: ResponseGapHistory,
    policy: SelectedPolicy,
    evaluations: Mapping[str, EvaluationInput],
) -> tuple[str, str]:
    """Return whether a recorded gap this run derives no gap for stands, and why when not."""

    if gap.source_type == PLAN_LAPSE_SOURCE_TYPE:
        met = plan_lapse_disproof(gap, evaluations)
        if met is None:
            return ("stands", "")
        return (
            "contradicted",
            f"the current evaluation of {gap.metadata_value('plan.caseTrackingId')} still "
            f"states that plan and records a reduction to PAIN {met.rating.name} at "
            f"{iso(met.reduced_at)}, inside its window, so the planned reduction happened in time",
        )
    if gap.source_type == RECURRENCE_SOURCE_TYPE:
        rebuilt = rebuilt_recurrence(gap, groups)
        if rebuilt is None:
            tracking_id = gap.metadata_value("recurrence.caseTrackingId")
            remediated = gap.metadata_value("recurrence.remediatedAt")
            return (
                "contradicted",
                f"no current open observation of {tracking_id} on "
                f"{coverage_label(gap.resource)} was detected after {remediated}, so the "
                "evidence it rests on is no longer in history",
            )
        rebuilt_at = rebuilt.observed_at
        recorded_at = gap.observed_at
        if rebuilt_at is not None and recorded_at is not None and rebuilt_at < recorded_at:
            return (
                "earlier",
                f"{rebuilt.metadata_value('recurrence.observationId')} on "
                f"{coverage_label(gap.resource)} was detected earlier, at {iso(rebuilt_at)}",
            )
        return ("stands", "")
    # The family pass reads its three kinds only, so any other type is a caller's error.
    if gap.source_type != ATTESTATION_LAPSE_SOURCE_TYPE:  # pragma: no cover
        raise AssertionError(f"the family pass reads no {gap.source_type!r} record")
    disproof = lapse_disproof(gap, history)
    if disproof is not None:
        observation_id, seen = disproof
        return (
            "contradicted",
            f"{observation_id}, linked to {gap.metadata_value('attestation.caseTrackingId')}, "
            f"declares a source timestamp and was recorded {iso(seen)}, inside that window, so "
            "the case had a detection time in time",
        )
    rebuilt = rebuilt_lapse(gap, history, policy)
    if rebuilt is not None and rebuilt.observation_id == gap.observation_id:
        return ("stands", "")
    return ("unmatched", "")


def _earlier_detection(gap: Observation, label: str, found: str) -> ReportDiagnostic:
    """Name an earlier detection of a recorded recurrence's slot, which records nothing (K1)."""

    tracking_id = gap.context_key.split(":", 1)[0]
    return ReportDiagnostic(
        level=DiagnosticLevel.INFO,
        code="response_gap_earlier_detection",
        message=(
            f"{label} carries the recorded response gap {_response_gap_text(gap)}, and {found}, "
            "after the same remediation; the first record of a failed remediation and resource "
            "stands as written, so no second record is made and its detection time is unchanged"
        ),
        location=f"{gap.source_record_id} {tracking_id}",
    )


def _lapse_clocked(work: Callable[[], _T], policy: SelectedPolicy) -> _T:
    """Run lapse work, naming a first sighting no deadline fits as `clock_out_of_range` (F06).

    The predicate and the words are the ones `store verify` names the same first sighting with.
    """

    try:
        return work()
    except LapseClockError as exc:
        problem = clock_problem(exc.first_seen_at, (policy,)) or "leaves no room for its deadline"
        raise ReportCompileError(
            (
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code=CLOCK_OUT_OF_RANGE,
                    message=first_sighting_clock_message(
                        exc.tracking_id, exc.first_seen_at, problem
                    ),
                    location=f"{ATTESTATION_LAPSE_RECORD_ID} {exc.tracking_id}",
                ),
            )
        ) from exc


def _unrecorded_response_gap(gap: Observation) -> ReportDiagnostic:
    """Name a response gap this run derives that history records no record for."""

    if gap.source_type == RECURRENCE_SOURCE_TYPE:
        tracking_id = gap.metadata_value("recurrence.caseTrackingId")
        message = (
            f"the remediation of {tracking_id} recorded "
            f"{gap.metadata_value('recurrence.remediatedAt')} did not hold on "
            f"{coverage_label(gap.resource)}, detected again "
            f"{gap.metadata_value('recurrence.observationDetectedAt')}, and history records no "
            "response gap for it, so no case in this report carries it; cases response-gaps "
            "with this run's as-of records it"
        )
    elif gap.source_type == PLAN_LAPSE_SOURCE_TYPE:
        tracking_id = gap.metadata_value("plan.caseTrackingId")
        message = (
            f"the planned reduction of {tracking_id} to PAIN "
            f"N{gap.metadata_value('plan.targetRating')} was not recorded by "
            f"{gap.metadata_value('plan.estimatedAt')}, and history records no response gap for "
            "it, so no case in this report carries it; cases response-gaps with this run's as-of "
            "records it"
        )
    elif gap.source_type == ATTESTATION_LAPSE_SOURCE_TYPE:
        tracking_id = gap.metadata_value("attestation.caseTrackingId")
        message = (
            f"{tracking_id} had no detection time from any source when its "
            f"{gap.metadata_value('attestation.rule')} window from "
            f"{gap.metadata_value('attestation.firstSeenAt')} closed "
            f"{gap.metadata_value('attestation.windowClosedAt')}, and history records no "
            "response gap for it, so no case in this report carries it; cases response-gaps "
            "with this run's as-of, class and calendar zone records it"
        )
    else:  # pragma: no cover - the family derives its three kinds only
        raise AssertionError(f"the family pass derives no {gap.source_type!r} record")
    return ReportDiagnostic(
        level=DiagnosticLevel.INFO,
        code="response_gap_unrecorded",
        message=message,
        location=f"{gap.source_record_id} {tracking_id}",
    )


def _underived_response_gap(
    gap: Observation,
    label: str,
    status: tuple[str, str],
    *,
    keeping: Sequence[Observation],
    shared: bool,
) -> ReportDiagnostic:
    """Name a recorded response gap this run derives no gap for and cannot rebuild, and why."""

    described = f"{label} carries the recorded response gap {_response_gap_text(gap)}"
    others = ", and ".join(f"the response gap {_response_gap_text(other)}" for other in keeping)
    tracking_id = gap.context_key.split(":", 1)[0]
    location = f"{gap.source_record_id} {tracking_id}"
    if status[0] == "unmatched":
        tail = "the gap stays recorded"
        if others:
            tail = f"{tail}, and the case also carries {others}"
        return ReportDiagnostic(
            level=DiagnosticLevel.INFO,
            code="response_gap_unmatched",
            message=(
                f"{described}, and this run derives no such gap and holds nothing that "
                "disproves it, so the evidence or this run's class or calendar zone may differ "
                f"from the run that recorded it; {tail}"
            ),
            location=location,
        )
    if others:
        advice = (
            f"but the case also carries {others}, so it stays open until every other gap it "
            "carries is contradicted or disposed on its own merits"
        )
    elif shared:
        advice = (
            "and every other recorded gap of the case is contradicted too, so an evaluation "
            "can dispose the case as a false positive"
        )
    else:
        advice = "and an evaluation can dispose it as a false positive"
    return ReportDiagnostic(
        level=DiagnosticLevel.INFO,
        code="response_gap_contradicted",
        message=(
            f"{described}, but {status[1]}, so this run derives no such gap; the gap stays "
            f"recorded, {advice}"
        ),
        location=location,
    )


def _response_gap_text(gap: Observation) -> str:
    """Return a recorded response gap as its title reads, less the rule."""

    if gap.source_type == RECURRENCE_SOURCE_TYPE:
        return (
            f"of the remediation of {gap.metadata_value('recurrence.caseTrackingId')} recorded "
            f"{gap.metadata_value('recurrence.remediatedAt')} on {coverage_label(gap.resource)}, "
            f"detected again {gap.metadata_value('recurrence.observationDetectedAt')}"
        )
    if gap.source_type == PLAN_LAPSE_SOURCE_TYPE:
        return (
            f"of {gap.metadata_value('plan.caseTrackingId')}'s planned reduction to PAIN "
            f"N{gap.metadata_value('plan.targetRating')} by "
            f"{gap.metadata_value('plan.estimatedAt')}"
        )
    if gap.source_type != ATTESTATION_LAPSE_SOURCE_TYPE:  # pragma: no cover
        raise AssertionError(f"the family pass names no {gap.source_type!r} record")
    return (
        f"of {gap.metadata_value('attestation.caseTrackingId')}'s "
        f"{gap.metadata_value('attestation.rule')} window from "
        f"{gap.metadata_value('attestation.firstSeenAt')} that closed "
        f"{gap.metadata_value('attestation.windowClosedAt')}"
    )


def _response_gap_order(gap: Observation) -> tuple[str, str, str, str, str, str]:
    """Order recorded response gaps by kind, case, instant, resource and id."""

    closed = "" if gap.observed_at is None else iso(gap.observed_at)
    return (
        gap.source_type,
        gap.context_key.split(":", 1)[0],
        closed,
        gap.resource.resource_type,
        gap.resource.resource_id,
        gap.observation_id,
    )


def _remediation_instant(
    tracking_id: str,
    evaluation: EvaluationInput | None,
    remediated_at: Mapping[str, datetime] | None,
) -> datetime | None:
    """Return when a remediated record was remediated, or None for any other record.

    The instant is an evaluation's `completedAt`, never a store's recording instant (ADR
    0010): the record's own on the stateless path, and on the persisted path the one in force
    when the disposition was first recorded, which `remediated_at` carries. Only a disposition
    that resolves to `remediated` counts: a mitigated weakness still exists, and a false
    positive or an accepted risk is the operator's standing ruling.
    """

    if evaluation is None or evaluation.resolved_status is not CaseStatus.REMEDIATED:
        return None
    if remediated_at is None:
        return evaluation.completed_at
    return remediated_at.get(tracking_id)


def _recurrence_warning(
    recurrence: RemediationRecurrence, label: str, location: str
) -> ReportDiagnostic:
    """Warn that open observations contradict a record's remediation (ADR 0019).

    One WARNING per record, on both paths and whatever the run records: it names the
    remediation instant and the earliest recurring detection, and counts the members whose
    time cannot be ordered against the remediation at all.
    """

    clauses = [f"{label} is recorded remediated at {iso(recurrence.remediated_at)}"]
    if recurrence.recurring:
        earliest = recurrence.recurring[0]
        detected_at = earliest.observed_at
        if detected_at is None:  # pragma: no cover - recurring members are timed
            raise AssertionError("a recurring observation is timed")
        clauses.append(
            f"{len(recurrence.recurring)} open observation(s) of it were detected after that "
            f"instant, the earliest at {iso(detected_at)} on {coverage_label(earliest.resource)}"
        )
    if recurrence.untimed:
        clauses.append(
            f"{len(recurrence.untimed)} open observation(s) of it declare no source timestamp, "
            "so they cannot be ordered against the remediation"
        )
    verdict = (
        "the remediation did not hold"
        if recurrence.recurring
        else "whether the remediation held cannot be told"
    )
    return ReportDiagnostic(
        level=DiagnosticLevel.WARNING,
        code="recurrence_after_remediation",
        message=(
            ", and ".join(clauses)
            + f"; {verdict}, and the record keeps its disposition until an evaluation changes it"
        ),
        location=location,
    )


def _plan_lapse_warning(lapse: PlanLapse, label: str, location: str) -> ReportDiagnostic:
    """Warn that a record's own planned reduction was not recorded by its planned time.

    One WARNING per record, on both paths and whether or not a store recorded the lapse
    (plan D4): it names the planned time, the target, the current rating and the evaluation
    the window opens at.
    """

    target = lapse.target_rating.name
    return ReportDiagnostic(
        level=DiagnosticLevel.WARNING,
        code="planned_reduction_lapsed",
        message=(
            f"{label} planned its next reduction to PAIN {target} by "
            f"{iso(lapse.estimated_at)}, and that time has passed with its current rating PAIN "
            f"{lapse.current_rating.name} and no reduction to {target} or below recorded from "
            f"its evaluation at {iso(lapse.completed_at)} through it; the planned reduction is "
            "not recorded, and the record keeps its plan until an evaluation changes it"
        ),
        location=location,
    )


# *--- Record Building ---*


def _build_record(
    *,
    group: VulnerabilityGroup,
    detected_at: datetime,
    detected_at_source: str,
    evaluation: EvaluationInput | None,
    policy: SelectedPolicy,
    snapshot: RuleSourceSnapshot,
    options: ReportOptions,
    kev_rule: SelectedRule | None = None,
) -> CompiledVulnerability:
    if evaluation is not None:
        evaluation = _canonical_reductions(evaluation)
    status = evaluation.resolved_status if evaluation is not None else None
    if evaluation is not None and evaluation.case_status is CaseStatus.CLOSED and status is None:
        raise ReportCompileError(
            (
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="closed_without_disposition",
                    message=(
                        f"{record_label(group.tracking_id, evaluation.tracking_id)} is closed "
                        "with no recorded disposition; supply closedDisposition"
                    ),
                    location=evaluation.location,
                ),
            )
        )

    is_accepted = status is CaseStatus.ACCEPTED
    final_disposition = None if status is None else FINAL_DISPOSITIONS.get(status)
    if status is not None and status not in ACTIVE_STATUSES and not is_accepted:
        if final_disposition is None:  # pragma: no cover - FINAL_DISPOSITIONS is exhaustive
            raise AssertionError(f"unmapped case status: {status}")
    disposition_recorded = final_disposition is not None

    deadlines, overdue_clauses = _compute_deadlines(
        detected_at=detected_at,
        evaluation=evaluation,
        policy=policy,
        options=options,
        disposition_recorded=disposition_recorded,
        acceptance_recorded=is_accepted,
    )
    # The KEV clock runs after the other three, so deadlines and clauses read EVU, PVR,
    # MAV, KEV. An accepted record keeps its clock but is never officially overdue on it.
    kev: KevClock | None = None
    catalog = options.kev_catalog
    if kev_rule is not None and catalog is not None:
        entries = catalog.matches(
            group.source_identifiers, on_or_before=options.as_of.astimezone(UTC).date()
        )
        if entries:
            kev = kev_clock(entries, status=status, as_of=options.as_of)
            deadlines += (_kev_deadline(kev, kev_rule),)
            if kev.past_due and not is_accepted:
                overdue_clauses += (
                    _kev_clause(kev, kev_rule, catalog, options, detected_at, status),
                )
    explanation = ""
    if overdue_clauses:
        explanation = _explanation(overdue_clauses, policy, snapshot, options)

    return CompiledVulnerability(
        tracking_id=published_tracking_id(group, evaluation),
        source_type=group.source_type,
        source_record_id=group.source_record_id,
        context_key=group.context_key,
        description=_describe(group),
        detected_at=detected_at,
        detected_at_source=detected_at_source,
        detection_source=group.detection_source,
        observation_ids=group.observation_ids,
        resources=group.resources,
        source_identifiers=group.source_identifiers,
        deadlines=deadlines,
        is_overdue=bool(overdue_clauses),
        overdue_explanation=explanation,
        evaluation=evaluation,
        final_disposition=final_disposition,
        remediated=status is CaseStatus.REMEDIATED,
        status=status,
        untimestamped_observation_ids=group.untimestamped_observation_ids,
        original_tracking_id=group.tracking_id,
        kev_checked=kev_rule is not None,
        kev=kev,
    )


def _canonical_reductions(evaluation: EvaluationInput) -> EvaluationInput:
    """Return the evaluation with its completed PAIN reductions in canonical order.

    Order is by instant, then by rating. The stateless path reads reductions in the
    order an evaluations file states them and the persisted path in the order they were
    appended, and neither order is a fact about the vulnerability, so ordering them
    here is what lets the two paths render the same history the same way (ADR 0008
    Decision 5). Both renderings read the record this returns, so the JSON array and
    the Markdown line can never disagree.
    """

    events = evaluation.pain_reduction_events
    ordered = tuple(sorted(events, key=lambda item: (item.reduced_at, int(item.rating))))
    if ordered == events:
        return evaluation
    return replace(evaluation, pain_reduction_events=ordered)


def _describe(group: VulnerabilityGroup) -> str:
    title = group.title.strip()
    if not title:
        return group.source_record_id
    # A title that already leads with the record id, as an HDF CVE control's does, is kept
    # as written rather than prefixed twice; the match is exact and case-sensitive.
    record_id = group.source_record_id
    if title == record_id or title.startswith(f"{record_id}: "):
        return title
    return f"{record_id}: {title}"


def _compute_deadlines(
    *,
    detected_at: datetime,
    evaluation: EvaluationInput | None,
    policy: SelectedPolicy,
    options: ReportOptions,
    disposition_recorded: bool,
    acceptance_recorded: bool,
) -> tuple[tuple[CompiledDeadline, ...], tuple[str, ...]]:
    as_of = options.as_of
    class_name = options.certification_class.value
    deadlines: list[CompiledDeadline] = []
    clauses: list[str] = []

    evaluation_deadline = policy.evaluation_deadline(detected_at)
    evaluated = evaluation is not None
    deadlines.append(_compiled(evaluation_deadline, anchor="detection", satisfied=evaluated))
    if not evaluated and as_of > evaluation_deadline.due_at:
        clauses.append(
            f"{evaluation_deadline.rule_id} ({evaluation_deadline.force.value}, "
            f"Class {class_name}): the evaluation window opened at detection "
            f"{iso(detected_at)} and closed {iso(evaluation_deadline.due_at)} "
            "with no evaluation recorded."
        )

    if evaluation is None:
        return tuple(deadlines), tuple(clauses)

    resolved = disposition_recorded or acceptance_recorded
    response = policy.response_deadline(
        evaluation.completed_at,
        pain=evaluation.pain,
        is_internet_reachable=evaluation.is_internet_reachable,
        is_likely_exploitable=evaluation.is_likely_exploitable,
    )
    if response is not None:
        deadlines.append(_compiled(response, anchor="evaluation", satisfied=resolved))
        if not resolved and as_of > response.due_at:
            clauses.append(
                f"{response.rule_id} ({response.force.value}, Class {class_name}): the "
                f"response target for PAIN {evaluation.pain.name}, "
                f"{_reachability(evaluation.is_internet_reachable)}, "
                f"{_exploitability(evaluation.is_likely_exploitable)} ran from the "
                f"completed evaluation {iso(evaluation.completed_at)} and passed "
                f"{iso(response.due_at)} with no disposition recorded."
            )

    acceptance = policy.acceptance_deadline(evaluation.completed_at)
    deadlines.append(_compiled(acceptance, anchor="evaluation", satisfied=resolved))
    if not resolved and as_of > acceptance.due_at:
        clauses.append(
            f"{acceptance.rule_id} ({acceptance.force.value}, Class {class_name}): the "
            f"{acceptance.timeframe.display_amount}-{acceptance.timeframe.unit.value} "
            f"categorization threshold ran from the completed evaluation "
            f"{iso(evaluation.completed_at)} and passed {iso(acceptance.due_at)} with "
            "no disposition and no acceptance recorded."
        )
    return tuple(deadlines), tuple(clauses)


def _compiled(deadline: PolicyDeadline, *, anchor: str, satisfied: bool) -> CompiledDeadline:
    return CompiledDeadline(
        rule_id=deadline.rule_id,
        rule_name=deadline.rule_name,
        force=deadline.force.value,
        anchor=anchor,
        start_at=deadline.start_at,
        due_at=deadline.due_at,
        timeframe_amount=deadline.timeframe.display_amount,
        timeframe_unit=deadline.timeframe.unit.value,
        satisfied=satisfied,
    )


def _kev_deadline(kev: KevClock, rule: SelectedRule) -> CompiledDeadline:
    """Return the VDR-TFR-KEV deadline, whose due date is the catalog's, not a timeframe."""

    return CompiledDeadline(
        rule_id=rule.rule_id,
        rule_name=rule.name,
        force=rule.force.value,
        anchor="catalog",
        start_at=kev.start_at,
        due_at=kev.due_at,
        timeframe_amount=None,
        timeframe_unit=None,
        satisfied=kev.satisfied,
    )


def _kev_clause(
    kev: KevClock,
    rule: SelectedRule,
    catalog: KevCatalog,
    options: ReportOptions,
    detected_at: datetime,
    status: CaseStatus | None,
) -> str:
    """Explain a past-due KEV clock; only a past-due clock is written, so "ended" is past."""

    bound = kev.bound
    clause = (
        f"{rule.rule_id} ({rule.force.value}, Class {options.certification_class.value}): "
        f"the CISA KEV catalog (version {catalog.catalog_version}, released "
        f"{iso(catalog.date_released)}) lists {bound.cve_id} with due date "
        f"{bound.due_date.isoformat()}, which ended {iso(kev.due_at)} with no "
        "remediation recorded."
    )
    if detected_at > kev.due_at:
        clause += f" The due date had passed before detection at {iso(detected_at)}."
    if status in (CaseStatus.PARTIALLY_MITIGATED, CaseStatus.FULLY_MITIGATED):
        clause += " A recorded mitigation does not stop this clock."
    return clause


def _explanation(
    clauses: Sequence[str],
    policy: SelectedPolicy,
    snapshot: RuleSourceSnapshot,
    options: ReportOptions,
) -> str:
    parts = list(clauses)
    parts.append(f"Rules dataset commit {policy.provenance.commit}.")
    obtain = _optional_adoption_notice(snapshot, options.as_of)
    if obtain:
        parts.append(obtain)
    return " ".join(parts)


def _optional_adoption_notice(snapshot: RuleSourceSnapshot, as_of: datetime) -> str:
    dates = _obtain_dates(snapshot)
    if not dates:
        return ""
    earliest = min(dates.values())
    if as_of.astimezone(UTC).date().isoformat() >= earliest:
        return ""
    if len(set(dates.values())) == 1:
        rendered = earliest
    else:
        rendered = " and ".join(
            f"{value} ({document})" for document, value in sorted(dates.items())
        )
    return f"The VDR and VER rulesets are in their optional-adoption period until {rendered}."


def _obtain_dates(snapshot: RuleSourceSnapshot) -> dict[str, str]:
    data = snapshot.data
    dates: dict[str, str] = {}
    for document_id in ("VDR", "VER"):
        node: Any = data.get("FRR", {}).get(document_id, {})
        for key in ("info", "effective", "date", "obtain"):
            if not isinstance(node, dict):
                node = None
                break
            node = node.get(key)
        if isinstance(node, str) and node:
            dates[document_id] = node
    return dates


def _reachability(value: bool) -> str:
    return "internet reachable" if value else "not internet reachable"


def _exploitability(value: bool) -> str:
    return "likely exploitable" if value else "not likely exploitable"


def _parser_versions(observations: Sequence[Observation]) -> tuple[tuple[str, str], ...]:
    pairs = {(item.parser_name, item.parser_version) for item in observations}
    return tuple(sorted(pairs))


__all__ = [
    "compile_record_set",
    "compile_record_set_from_artifacts",
    "coverage_diagnostics",
    "derive_changes_from_artifacts",
    "derive_request_changes",
    "derive_report_coverage",
    "derive_report_reporting",
]
