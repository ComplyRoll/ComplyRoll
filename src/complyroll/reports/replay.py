"""Rebuild report record sets from persisted history (ADR 0008 Decision 5).

Artifacts, observations, and ingest diagnostics are read back from `artifact.ingested`
and `observation.recorded` events in recorded order; each case stream is folded into its
current state; and the result is handed to the same record compiler the stateless path
uses. Nothing is recomputed differently and nothing is cached, so a report rebuilt from
the log is byte-identical to the stateless report compiled from the same inputs. A current
failure stream reads back as its system observation and its head's diagnostics, which are
what the stateless path compiled for that failure (ADR 0014 records where the two differ).
Current is the stream that carries the failure: a hold left dormant beneath it is named,
not read back (ADR 0014, amendment 2026-10-13). A coverage stream reads back as its gap
record, and a store holding one compiles gap aware, naming each window no recorded gap
carries and each recorded gap this run derives no window for (ADR 0015). A recorded change
feeds the change block when the run has an inventory, and a change gap stream reads back as
its gap record and makes the block change-gap aware the same way (ADR 0018). A response gap
stream reads back as its record, and a store holding one names each response gap this run
derives that no record carries and each recorded one this run cannot rebuild (ADR 0019). A
store holding a lapsed reporting cycle makes a run given a reporting log reporting-gap aware,
so its reporting block, alone among the blocks, can differ from the stateless run's (ADR 0020).

Detection-time attestations are per case here rather than one flag on the command line.
An attestation still applies only to a group where no observation declares a source
timestamp. When every attested case shares one instant the report emits the same
`detectionTimeAttestation` object the stateless path emits: that instant, the tracking
identifiers it applied to, and their count. When cases carry different attested instants
there is no single report-level instant to publish, so the block names each instant with
the records it covers instead of asserting one that would be false for some of them.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import TYPE_CHECKING

from complyroll.adapters import DiagnosticLevel
from complyroll.correlation import group_open_observations
from complyroll.events import EventRepository, is_failure_stream
from complyroll.models import Observation, ObservationOrigin

from .avi import CompiledAviReport, project_avi
from .changes import ChangeProjection, StoredChangeSet
from .evaluations import EvaluationInput, EvaluationMatch
from .historical import CompiledHistoricalReport, project_historical
from .model import (
    CompiledArtifact,
    CompiledRecordSet,
    DetectionAttestation,
    ReportCompileError,
    ReportDiagnostic,
    ReportOptions,
)
from .records import compile_record_set, derive_request_changes
from .response_gaps import REPORTING_LAPSE_SOURCE_TYPE
from .vdt import CompiledVdtReport, project_vdt

if TYPE_CHECKING:  # pragma: no cover - imported for annotations only
    from complyroll.history import ArtifactHistory, ArtifactRecord, CaseState, FailureRecord


def compile_vdt_report_from_history(
    repository: EventRepository,
    *,
    options: ReportOptions,
) -> CompiledVdtReport:
    """Compile one Vulnerability Detail Report from stored history.

    See `compile_record_set_from_history` for what is read back and for why
    `options.detected_at_attestation` is ignored on this path.
    """

    return project_vdt(compile_record_set_from_history(repository, options=options))


def compile_avi_report_from_history(
    repository: EventRepository,
    *,
    options: ReportOptions,
) -> CompiledAviReport:
    """Compile one Accepted Vulnerability Information report from stored history.

    See `compile_record_set_from_history` for what is read back and for why
    `options.detected_at_attestation` is ignored on this path.
    """

    return project_avi(compile_record_set_from_history(repository, options=options))


def compile_historical_report_from_history(
    repository: EventRepository,
    *,
    options: ReportOptions,
) -> CompiledHistoricalReport:
    """Compile one Historical VER Activity snapshot from stored history.

    See `compile_record_set_from_history` for what is read back and for why
    `options.detected_at_attestation` is ignored on this path.
    """

    return project_historical(compile_record_set_from_history(repository, options=options))


def compile_record_set_from_history(
    repository: EventRepository,
    *,
    options: ReportOptions,
) -> CompiledRecordSet:
    """Compile the record set every report projects from, out of stored history.

    `options.detected_at_attestation` is ignored on this path. Attestations are facts
    the log already holds, one `detection.attested` event per case, so a command-line
    flag has nothing to add and must not silently override what an operator filed.
    `options.record_coverage_gaps` is refused rather than ignored: a report never records a
    gap, `cases coverage` does (ADR 0015). The store decides instead: one holding a coverage
    stream has recorded gaps, so with an inventory the report is gap aware, each window naming
    the recorded gap that carries it or none. A store that never recorded a gap reads exactly
    as the stateless run without the flag, whatever the build that reads it.
    `options.record_change_gaps` is refused for the same reason: `cases changes` records a
    change gap, never a report (ADR 0018). The store decides here too: one holding a change gap
    stream has recorded change gaps, so with an inventory every obligation row says whether its
    closed window is a record and each divergence between the store's gaps and this run's
    windows is named. A store that never recorded a change gap reads exactly as before.
    `options.changes` is refused too: a store never read that file, so a block built here
    would claim an input the history does not hold. The store's own recorded changes feed the
    block instead, and with no inventory there is no block to feed (ADR 0018).
    `options.reporting` is read here as on the stateless path: no store holds a reporting log,
    so it is a per-run input on both, and the two blocks are the same bytes (ADR 0020) until the
    store holds a lapsed reporting cycle. Then the run is reporting-gap aware: every lapsed
    window names the recorded lapse that carries it or none, and each divergence between the
    store's lapses and this run's windows is named (ADR 0020, section of 2026-11-28).
    """

    if not isinstance(options, ReportOptions):
        raise TypeError("options must be a ReportOptions")
    if options.record_coverage_gaps:
        raise ValueError(
            "record_coverage_gaps applies only to a compile from artifacts; a report from "
            "history never records a coverage gap"
        )
    # Before the change file it needs, so the refusal names the flag that asked for it.
    if options.record_change_gaps:
        raise ValueError(
            "record_change_gaps applies only to a compile from artifacts; a report from "
            "history never records a change gap"
        )
    if options.changes is not None:
        raise ValueError(
            "changes applies only to a compile from artifacts; a store never read this "
            "change file, so a report from history cannot name it as its input"
        )
    # Imported here because `complyroll.history` reads the report layer's evaluation
    # shapes, so a module-level import would close a cycle whenever history is the
    # first of the two packages a caller imports.
    from complyroll.history import (
        artifact_history,
        fold_all_cases,
        read_stored_changes,
        rehydrate_observations,
        response_gap_history,
    )

    history = artifact_history(repository)
    artifacts = tuple(_compiled_artifact(record) for record in history.current)
    observations = rehydrate_observations(repository)
    cases = fold_all_cases(repository)
    # Aware only once `cases response-gaps` has recorded one, so every other store reads as
    # it did before (ADR 0019, as ADR 0015's amendment of 2026-11-12 makes a coverage stream do).
    gap_history = (
        response_gap_history(repository, cases) if repository.holds_response_gap_stream() else None
    )
    return compile_record_set(
        artifacts=artifacts,
        observations=observations,
        ingest_diagnostics=_history_diagnostics(history, cases, observations, document="report"),
        evaluations_by_tracking_id=case_evaluations(cases),
        attestation=_attestation(cases),
        options=options,
        gap_aware=options.inventory is not None and repository.holds_coverage_stream(),
        stored_changes=(None if options.inventory is None else read_stored_changes(repository)),
        # The fold has refused a gap whose change the store does not record, so a store holding
        # a change gap stream holds the changes its block is derived from.
        change_gap_aware=(options.inventory is not None and repository.holds_change_gap_stream()),
        remediated_at=remediation_instants(cases),
        response_gap_history=gap_history,
        # Aware only once the store holds a lapsed reporting cycle, read from the observations
        # already rehydrated: the reader refuses a head that disagrees with its record, so a
        # record of the type is a stream of this head (PR 4 plan D8, delta G2).
        reporting_gap_aware=(
            options.reporting is not None
            and any(
                item.origin is ObservationOrigin.SYSTEM
                and item.source_type == REPORTING_LAPSE_SOURCE_TYPE
                for item in observations
            )
        ),
    )


def derive_changes_from_history(
    repository: EventRepository,
    *,
    options: ReportOptions,
) -> tuple[ChangeProjection, tuple[ReportDiagnostic, ...]]:
    """Project a store's recorded changes, with no report around them (ADR 0018).

    The persisted twin of `derive_changes_from_artifacts`: the same refusals about reading the
    store, the same projection as a report with the same flags, and a store that recorded no
    change makes an empty request rather than a refusal. It builds no record, so a refusal
    about one does not apply. The diagnostics are the store's, in the report's order, then the
    projection's warnings.
    """

    if not isinstance(options, ReportOptions):
        raise TypeError("options must be a ReportOptions")
    if options.inventory is None:
        raise ValueError("deriving a change projection needs an inventory")
    if options.changes is not None:
        raise ValueError(
            "changes applies only to a compile from artifacts; a store never read this "
            "change file, so a request from history cannot name it as its input"
        )
    # Imported here for the reason `compile_record_set_from_history` imports them locally.
    from complyroll.history import (
        artifact_history,
        fold_all_cases,
        read_stored_changes,
        rehydrate_observations,
    )

    history = artifact_history(repository)
    observations = rehydrate_observations(repository)
    cases = fold_all_cases(repository)
    stored = read_stored_changes(repository)
    return derive_request_changes(
        observations,
        _history_diagnostics(history, cases, observations, document="request"),
        StoredChangeSet(changes=(), names=(), digests=()) if stored is None else stored,
        options=options,
    )


def _history_diagnostics(
    history: ArtifactHistory,
    cases: Sequence[CaseState],
    observations: Sequence[Observation],
    *,
    document: str,
) -> tuple[ReportDiagnostic, ...]:
    """Reproduce what a store knows about its own readings, in the order a report lists them.

    `document` is the word for what the run writes, a report or a request.
    """

    return (
        _ingest_diagnostics((*history.current, *history.current_failures))
        + _superseded_artifacts(history)
        + _superseded_failures(history)
        + _held_failures(history)
        + _stale_cases(cases, observations, document=document)
    )


def _compiled_artifact(record: ArtifactRecord) -> CompiledArtifact:
    """Read one stored artifact provenance record as the compiler's artifact."""

    return CompiledArtifact(
        name=record.name,
        sha256=record.sha256,
        parser=record.parser_name,
        parser_version=record.parser_version,
        size_bytes=record.size_bytes,
        observation_count=record.observation_count,
    )


def _ingest_diagnostics(
    records: Sequence[ArtifactRecord | FailureRecord],
) -> tuple[ReportDiagnostic, ...]:
    """Reproduce the ingest diagnostics the stateless path would have raised.

    The artifact name stands in for a diagnostic that names no location, exactly as the
    stateless compiler substitutes the artifact's file name, so a report never depends
    on the directory layout of the machine that ingested it.

    A current failure's head holds `failure_diagnostics`, every ERROR already demoted, and
    a side record's holds only its `detection_failure_recorded` notice, because the
    reading's own diagnostics are on its artifact stream (ADR 0014). Each diagnostic is
    therefore read back once, as the stateless path emits it.

    No stored diagnostic is an ERROR. `record_ingest` refuses one, a failure head carries
    each one demoted, and the contracts of `artifact.ingested`, `failure.recorded` and
    `failure.held` admit INFO and WARNING alone. The fold checks every head against its
    contract before it reads it, so an ERROR planted in a stored head stops the fold with
    `HistoryError` and never reaches here. The refusal below stays behind that check, so
    an ERROR that ever got past it would still stop the run as a failed ingest does.
    """

    diagnostics: list[ReportDiagnostic] = []
    errors: list[ReportDiagnostic] = []
    for record in records:
        for item in record.diagnostics:
            entry = ReportDiagnostic(
                level=item.level,
                code=item.code,
                message=item.message,
                location=item.location or record.name,
            )
            if item.level is DiagnosticLevel.ERROR:
                errors.append(entry)
            else:
                diagnostics.append(entry)
    if errors:
        raise ReportCompileError(errors)
    return tuple(diagnostics)


def _superseded_artifacts(history: ArtifactHistory) -> tuple[ReportDiagnostic, ...]:
    """Name every artifact stream a newer reading or a newer parser's failure replaced.

    One artifact digest read by two parser versions is two streams (ADR 0002), and the
    fold rehydrates only the newest, because reading both would report every finding
    twice under two sets of observation identifiers. Dropping the older reading in
    silence would leave the page unable to say that history holds an earlier reading of
    the same bytes, so each one is named here with the version that replaced it.

    A newer version of the parser that read every stream of the digest, failing on the
    same bytes, replaces them all with its failure (ADR 0014, R2). That reading is named
    as `artifact_superseded_by_failure`, with the failure the report carries instead. The
    fold records each replacement as it decides it, so there is always one to name.
    """

    diagnostics: list[ReportDiagnostic] = []
    for record in history.superseded:
        newest = history.replaced_by[record.stream_id]
        if is_failure_stream(newest.stream_id):
            code = "artifact_superseded_by_failure"
            message = (
                f"{record.name} was recorded by {record.parser_name} {record.parser_version} "
                f"and failed under the newer {newest.parser_name} {newest.parser_version}; "
                "this report carries the failure, so the older reading is in history but not "
                "in it"
            )
        else:
            code = "artifact_superseded"
            message = (
                f"{record.name} was recorded by {record.parser_name} "
                f"{record.parser_version} and again by {newest.parser_name} "
                f"{newest.parser_version}; this report reads the newest stream, so the "
                "older reading is in history but not in it"
            )
        diagnostics.append(
            ReportDiagnostic(
                level=DiagnosticLevel.INFO,
                code=code,
                message=message,
                location=record.stream_id or record.name,
            )
        )
    return tuple(diagnostics)


def _superseded_failures(history: ArtifactHistory) -> tuple[ReportDiagnostic, ...]:
    """Name every failure stream a reading of the same bytes resolved (ADR 0014, R3, R4).

    A resolved failure's system observation is not rehydrated, so its case reads as
    `stale_case`. This names the failure itself, so the page can say why.
    """

    return tuple(
        ReportDiagnostic(
            level=DiagnosticLevel.INFO,
            code="failure_superseded",
            message=(
                f"{record.name} failed under {record.parser_name} {record.parser_version}, "
                "and history holds a reading of the same bytes that resolves it; the failure "
                "is in history but not in this report"
            ),
            location=record.stream_id or record.name,
        )
        for record in history.superseded_failures
    )


def _held_failures(history: ArtifactHistory) -> tuple[ReportDiagnostic, ...]:
    """Name every failure stream R6 leaves dormant (ADR 0014, amendment 2026-10-13).

    A hold stores its own reading of a system observation another failure stream of the
    same bytes also holds. The report carries one record of that observation, the earliest
    no reading supersedes, so a dormant hold's head and record are in no `detectionFailures`
    entry and its diagnostics are not read back. This names the hold, at its own stream,
    with the parser and version whose record the report carries in its place.
    """

    diagnostics: list[ReportDiagnostic] = []
    for record in history.dormant_failures:
        carrier = history.carried_by[record.stream_id]
        diagnostics.append(
            ReportDiagnostic(
                level=DiagnosticLevel.INFO,
                code="failure_held",
                message=(
                    f"{record.name} failed under {record.parser_name} {record.parser_version}; "
                    f"this report carries the same failure as {carrier.parser_name} "
                    f"{carrier.parser_version} recorded it, so this reading's failure is in "
                    "history but not in it"
                ),
                location=record.stream_id or record.name,
            )
        )
    return tuple(diagnostics)


def _stale_cases(
    cases: Sequence[CaseState],
    observations: Sequence[Observation],
    *,
    document: str,
) -> tuple[ReportDiagnostic, ...]:
    """Name every stored case that no current observation group matches.

    History outlives any one ingest. A case whose artifact was never re-ingested, or
    whose observations are no longer open, has nothing to report against, and dropping
    it silently would let a report shrink with no explanation on the page.
    """

    known = {group.tracking_id for group in group_open_observations(observations)}
    return tuple(
        ReportDiagnostic(
            level=DiagnosticLevel.INFO,
            code="stale_case",
            message=(
                f"{case.label} is recorded in history but no open observation "
                f"group matches it, so it is not in this {document}"
            ),
            location=case.stream_id,
        )
        for case in cases
        if case.tracking_id not in known
    )


def _attestation(cases: Sequence[CaseState]) -> DetectionAttestation:
    """Collect every case's attested detection time, keyed by tracking identifier.

    There is no default: history attests one case at a time, never globally.
    """

    return DetectionAttestation(
        by_tracking_id={
            case.tracking_id: case.attestation.detected_at
            for case in cases
            if case.attestation is not None
        }
    )


def remediation_instants(cases: Sequence[CaseState]) -> dict[str, datetime]:
    """Map each case recorded remediated to its remediation instant (ADR 0019).

    The instant is the fold's: the `completedAt` of the evaluation in force when the current
    remediated disposition was first recorded, so a re-evaluation that keeps the disposition
    keeps the instant, and no store recording instant reaches a report.
    """

    return {
        case.tracking_id: case.remediated_at for case in cases if case.remediated_at is not None
    }


def disposition_without_evaluation_message(tracking_id: str, status: str) -> str:
    """Word a case that records a disposition and no evaluation, for the report and the audit."""

    return (
        f"{tracking_id} records disposition {status!r} with no evaluation, so the "
        "disposition cannot be reported"
    )


def case_evaluations(cases: Sequence[CaseState]) -> dict[str, EvaluationInput]:
    """Rebuild the compiler's evaluation input from each case's folded state.

    `index` is the case's position in tracking-identifier order. It only ever surfaces
    through `EvaluationInput.location`, which the compiler cites when two tracking-id
    overrides collide; on this path that citation reads as a position in the case list
    rather than a line in an evaluations file.

    A disposition rides on the evaluation the compiler reads, so a case that carries a
    disposition and no evaluation has a recorded fact with nowhere to go. Skipping it
    would drop a filed disposition off the report with nothing on the page to say so,
    which is exactly the silent shrink `stale_case` exists to prevent, so the rebuild
    stops instead. `cases evaluate` cannot produce that state; reaching it means the
    log was written by something else.
    """

    errors: list[ReportDiagnostic] = []
    evaluations: dict[str, EvaluationInput] = {}
    for index, case in enumerate(cases):
        current = case.current_evaluation
        if current is None:
            if case.disposition is not None:
                errors.append(
                    ReportDiagnostic(
                        level=DiagnosticLevel.ERROR,
                        code="disposition_without_evaluation",
                        message=disposition_without_evaluation_message(
                            case.tracking_id, case.disposition.status.value
                        ),
                        location=case.stream_id,
                    )
                )
            continue
        disposition = case.disposition
        evaluations[case.tracking_id] = EvaluationInput(
            index=index,
            match=EvaluationMatch(
                source_record_id=case.source_record_id,
                context_key=case.context_key,
                source_type=case.source_type,
            ),
            completed_at=current.completed_at,
            is_internet_reachable=current.is_internet_reachable,
            is_likely_exploitable=current.is_likely_exploitable,
            pain=current.pain,
            potential_agency_impact=current.potential_agency_impact,
            rationale=current.rationale,
            evaluator=current.evaluator,
            tracking_id=case.provider_tracking_id,
            is_false_positive=current.is_false_positive,
            disposition=None if disposition is None else disposition.status,
            closed_disposition=(None if disposition is None else disposition.closed_disposition),
            projected_next_reduction=current.projected_next_reduction,
            pain_reduction_events=tuple(item.event for item in case.pain_reductions),
            supplementary_risk_information=current.supplementary_risk_information,
            acceptance_rationale=(
                None if disposition is None else disposition.acceptance_rationale
            ),
        )
    if errors:
        raise ReportCompileError(errors)
    return evaluations


__all__ = [
    "case_evaluations",
    "compile_avi_report_from_history",
    "compile_historical_report_from_history",
    "compile_record_set_from_history",
    "compile_vdt_report_from_history",
    "derive_changes_from_history",
    "disposition_without_evaluation_message",
    "remediation_instants",
]
