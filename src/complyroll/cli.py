"""ComplyRoll command-line interface."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from . import __version__
from .adapters import (
    ArtifactProvenance,
    DiagnosticLevel,
    FailureClassification,
    IngestDiagnostic,
    IngestResult,
    classify_ingest,
    ingest_stig_artifact,
)
from .events import (
    EventContractError,
    EventMetadata,
    EventRepository,
    iso_utc,
    require_tracking_id,
)
from .history import (
    CaseNotFoundError,
    CaseState,
    ChangeConflictError,
    EvaluationMatchError,
    EvaluationOrderError,
    HistoryError,
    apply_evaluations,
    artifact_history,
    attest_detection,
    audit_history,
    case_history,
    correlate_cases,
    fold_all_cases,
    latent_pair_warnings,
    reading_elsewhere,
    record_change_gaps,
    record_changes,
    record_coverage_gaps,
    record_failure,
    record_ingest,
    record_response_gaps,
    tracking_id_refusals,
)
from .models import Observation
from .policy import CertificationClass, CertificationProfile
from .reports import (
    CompiledReport,
    ReportCompileError,
    ReportDiagnostic,
    ReportInputError,
    ReportOptions,
    compile_avi_report,
    compile_avi_report_from_history,
    compile_historical_report,
    compile_historical_report_from_history,
    compile_vdt_report,
    compile_vdt_report_from_history,
    load_changes,
    load_evaluations,
    load_inventory,
    load_kev_catalog,
    load_reporting_log,
    parse_rfc3339,
)
from .reports.change_gaps import CHANGE_GAP_SOURCE_TYPE, change_gap_change_id
from .reports.changes import ChangeProjection, detection_request
from .reports.gaps import COVERAGE_GAP_SOURCE_TYPE
from .reports.records import derive_changes_from_artifacts
from .reports.replay import derive_changes_from_history
from .reports.response_gaps import (
    ATTESTATION_LAPSE_SOURCE_TYPE,
    PLAN_LAPSE_SOURCE_TYPE,
    RECURRENCE_SOURCE_TYPE,
    REPORTING_LAPSE_SOURCE_TYPE,
    RESPONSE_GAP_RULE,
)
from .schemas import (
    MAX_REPORT_BYTES,
    ReportDocumentError,
    ReportSchema,
    validate_bundled_report_bytes,
)
from .store import (
    EventConcurrencyError,
    EventIntegrityError,
    EventPayloadLimitError,
    EventStoreError,
    IntegrityFault,
    SQLiteEventStore,
)
from .terminal import TerminalArgumentParser
from .terminal import say as _say
from .terminal import tolerate_unencodable_output as _tolerate_unencodable_output

PHASES = (
    ("0", "Harden stigroll ingestion and provenance"),
    ("1", "Build VDR cases, policy clocks, and VER exports"),
    ("2", "Add automation, coverage, and change integration"),
    ("3", "Add KSI validation and SDR evidence"),
    ("4", "Integrate trust-center and ongoing certification workflows"),
)


def _default_actor() -> str:
    """Return the operating-system user name, or a placeholder when there is none."""

    try:
        return getpass.getuser()
    except (KeyError, OSError):  # pragma: no cover - depends on the host account database
        return "unknown"


#: Resolved once, so `--help` prints the name every event of a run would carry.
DEFAULT_ACTOR = _default_actor()

#: The status of a run that recorded a system-generated VDR-CSO-FAV record and still wrote
#: its output: a detection process failure (ADR 0014), a coverage gap (ADR 0015), a change
#: gap (ADR 0018) or a response gap (ADR 0019), so a pipeline can tell it from a clean run (0)
#: and a refusal (1).
EXIT_DETECTION_FAILURES = 3

#: `ReportOptions` requires a package URI and a request document has no use for one, so this
#: fixed placeholder fills the field and reaches no output (ADR 0018).
_REQUEST_PACKAGE_URI = "https://complyroll.invalid/changes-pending"

#: The `cases list` columns, each with whether its values are right-aligned numbers.
CASE_COLUMNS: tuple[tuple[str, bool], ...] = (
    ("TRACKING ID", False),
    ("PROVIDER ID", False),
    ("SOURCE RECORD", False),
    ("RESOURCES", True),
    ("EVALUATIONS", True),
    ("PAIN", False),
    ("DISPOSITION", False),
)
#: The column a listing adds once it lists a case of any kind below: its context key,
#: which an evaluation entry must state and no report document carries ("-" for every other
#: case).
GAP_CONTEXT_COLUMN: tuple[str, bool] = ("CONTEXT KEY", False)
#: The reserved source types whose cases the listing names by context key: a coverage gap
#: (ADR 0015), a change detection gap (ADR 0018), and the four response gaps (ADR 0019, ADR
#: 0020), each matched by the full triple.
_GAP_CASE_SOURCE_TYPES = frozenset(
    {
        COVERAGE_GAP_SOURCE_TYPE,
        CHANGE_GAP_SOURCE_TYPE,
        RECURRENCE_SOURCE_TYPE,
        ATTESTATION_LAPSE_SOURCE_TYPE,
        PLAN_LAPSE_SOURCE_TYPE,
        REPORTING_LAPSE_SOURCE_TYPE,
    }
)


@dataclass(frozen=True, slots=True)
class _ReportCommand:
    """One `report` subcommand: its name, help text, and the two compilers behind it.

    `period` says whether the report is selected by a report period, so whether the
    command takes `--from` and `--to`. `stateless` compiles from artifacts and explicit
    inputs; `persisted` compiles from an open event store. The one runner reads nothing
    else about a report, which is what keeps the three commands byte-for-byte alike in
    how they refuse inputs and publish outputs.
    """

    name: str
    period: bool
    help: str
    description: str
    stateless: Callable[..., CompiledReport]
    persisted: Callable[..., CompiledReport]


_REPORT_COMMANDS: tuple[_ReportCommand, ...] = (
    _ReportCommand(
        name="vdt",
        period=True,
        help="compile a Vulnerability Detail Report (VER-RPT-VDT)",
        description=(
            "Compile a Vulnerability Detail Report from source artifacts and explicit "
            "operator inputs, or from persisted history with --db. Output is "
            "official-format JSON; it is not a FedRAMP determination."
        ),
        stateless=compile_vdt_report,
        persisted=compile_vdt_report_from_history,
    ),
    _ReportCommand(
        name="avi",
        period=True,
        help="compile an Accepted Vulnerability Information report (VER-RPT-AVI)",
        description=(
            "Compile an Accepted Vulnerability Information report: every accepted "
            "vulnerability with recorded activity in the report period, each with its "
            "acceptance rationale, from source artifacts and explicit operator inputs, or "
            "from persisted history with --db. Output is official-format JSON; it is not "
            "a FedRAMP determination."
        ),
        stateless=compile_avi_report,
        persisted=compile_avi_report_from_history,
    ),
    _ReportCommand(
        name="historical",
        period=False,
        help="compile a Historical VER Activity snapshot (VER-TFR-MRH)",
        description=(
            "Compile a Historical VER Activity snapshot as of --as-of: every active "
            "vulnerability and every accepted vulnerability, with no report period, from "
            "source artifacts and explicit operator inputs, or from persisted history "
            "with --db. Output is official-format JSON; it is not a FedRAMP determination."
        ),
        stateless=compile_historical_report,
        persisted=compile_historical_report_from_history,
    ),
)
_REPORT_COMMAND_BY_NAME = {item.name: item for item in _REPORT_COMMANDS}


def build_parser() -> argparse.ArgumentParser:
    parser = TerminalArgumentParser(
        prog="complyroll",
        description="Local-first evidence compiler for FedRAMP 20x VDR.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("version", help="show the ComplyRoll version")
    subparsers.add_parser("plan", help="show the high-level implementation phases")

    ingest = subparsers.add_parser(
        "ingest",
        help="record source artifacts and their observations as history",
        description=(
            "Parse each artifact and append it, with every observation it produced, to "
            "the event store. Recording the same artifact twice appends nothing."
        ),
    )
    ingest.add_argument(
        "artifacts",
        nargs="+",
        metavar="ARTIFACT",
        help="CKLB, CKL, XCCDF, ARF, SARIF, HDF, CycloneDX, or Prowler OCSF file",
    )
    _add_database_option(ingest, "event store to append to, created when it does not exist")
    ingest.add_argument(
        "--as-of",
        metavar="RFC3339",
        help="instant recorded as the ingestion time (default: now, UTC)",
    )
    ingest.add_argument(
        "--record-failed-imports",
        action="store_true",
        help=(
            "record a detection process failure (VDR-CSO-FAV) as a system observation "
            "instead of stopping; exits 3 when one is recorded"
        ),
    )
    _add_actor_option(ingest)

    cases = subparsers.add_parser("cases", help="work with the persisted vulnerability cases")
    case_commands = cases.add_subparsers(dest="cases_command", required=True)

    correlate = case_commands.add_parser(
        "correlate",
        help="create cases for the recorded observations and link them",
    )
    _add_database_option(correlate, "event store holding the recorded observations")
    _add_actor_option(correlate)

    attest = case_commands.add_parser(
        "attest-detection",
        help="attest a detection time for cases whose sources declare none",
    )
    _add_database_option(attest, "event store holding the cases")
    attest.add_argument(
        "--detected-at",
        required=True,
        metavar="RFC3339",
        help="attested detection time",
    )
    attest.add_argument(
        "--rationale",
        required=True,
        metavar="TEXT",
        help="why this instant is the detection time",
    )
    selection = attest.add_mutually_exclusive_group(required=True)
    selection.add_argument(
        "--case",
        action="append",
        dest="case_ids",
        metavar="ID",
        help="tracking identifier to attest; repeat for several cases",
    )
    selection.add_argument(
        "--all-missing",
        action="store_true",
        help=(
            "attest every case that carries no attestation yet and whose every "
            "observation link declares no source timestamp; a case already attested is "
            "not missing a detection time, so re-attesting it requires an explicit --case"
        ),
    )
    _add_actor_option(attest)

    evaluate = case_commands.add_parser(
        "evaluate",
        help="apply an evaluations file to the cases it selects",
    )
    _add_database_option(evaluate, "event store holding the cases")
    evaluate.add_argument(
        "--evaluations",
        required=True,
        metavar="FILE",
        help="JSON file of completed contextual evaluations",
    )
    _add_actor_option(evaluate)

    coverage_help = (
        "record each coverage window the store's evidence closed with no verification as a "
        "VDR-CSO-FAV system record; exits 3 when one is recorded"
    )
    coverage = case_commands.add_parser("coverage", help=coverage_help, description=coverage_help)
    _add_database_option(coverage, "event store holding the recorded evidence")
    # Appends for the reason `report --inventory` does: a second inventory is refused.
    coverage.add_argument(
        "--inventory",
        action="append",
        metavar="FILE",
        help=(
            "information resource inventory JSON to measure coverage against "
            "(read locally, never stored)"
        ),
    )
    coverage.add_argument(
        "--class",
        dest="certification_class",
        required=True,
        choices=[item.value for item in CertificationClass],
        help="certification class whose rules select the coverage clocks",
    )
    coverage.add_argument(
        "--as-of",
        required=True,
        metavar="RFC3339",
        help="instant the windows are closed against, and each gap's ingestion time",
    )
    coverage.add_argument(
        "--calendar-tz",
        default="UTC",
        metavar="NAME",
        help="IANA calendar used for month and year arithmetic (default: UTC)",
    )
    _add_actor_option(coverage)

    change_gaps_help = (
        "record each change window that closed with no verification as a VDR-CSO-FAV system "
        "record; exits 3 when one is recorded"
    )
    change_gaps = case_commands.add_parser(
        "changes", help=change_gaps_help, description=change_gaps_help
    )
    _add_database_option(change_gaps, "event store holding the recorded changes and evidence")
    # Appends for the reason `report --inventory` does: a second inventory is refused.
    change_gaps.add_argument(
        "--inventory",
        action="append",
        metavar="FILE",
        help=(
            "information resource inventory JSON every recorded change is read against "
            "(read locally, never stored)"
        ),
    )
    change_gaps.add_argument(
        "--class",
        dest="certification_class",
        required=True,
        choices=[item.value for item in CertificationClass],
        help="certification class whose rules are read",
    )
    change_gaps.add_argument(
        "--as-of",
        required=True,
        metavar="RFC3339",
        help="instant the windows are closed against, and each gap's ingestion time",
    )
    # NOTE: Accepted for parity with `cases coverage`; nothing a change gap holds reads it.
    change_gaps.add_argument(
        "--calendar-tz",
        default="UTC",
        metavar="NAME",
        help=(
            "IANA calendar of the profile; a change window closes at an instant, so no gap "
            "depends on it (default: UTC)"
        ),
    )
    _add_actor_option(change_gaps)

    response_gaps_help = (
        "record each remediation a later open observation contradicts, each case whose "
        "detection time was not attested within its evaluation window, each planned reduction "
        "not recorded by its planned time, and with --reporting each reporting cycle that fell "
        "due with no delivery declared, as a VDR-CSO-FAV system record; exits 3 when one is "
        "recorded"
    )
    response_gaps = case_commands.add_parser(
        "response-gaps", help=response_gaps_help, description=response_gaps_help
    )
    _add_database_option(response_gaps, "event store holding the cases and evidence")
    response_gaps.add_argument(
        "--class",
        dest="certification_class",
        required=True,
        choices=[item.value for item in CertificationClass],
        help=(
            "certification class whose VER-TFR-EVU window a lapse is read against, and whose "
            "reporting cadence a reporting cycle runs on"
        ),
    )
    response_gaps.add_argument(
        "--as-of",
        required=True,
        metavar="RFC3339",
        help=(
            "instant the windows are closed and the plans and reporting cycles are read "
            "against, and each record's ingestion time"
        ),
    )
    response_gaps.add_argument(
        "--calendar-tz",
        default="UTC",
        metavar="NAME",
        help="IANA calendar used for month and year arithmetic (default: UTC)",
    )
    # Appends for the reason a report's `--reporting` does: a second log is refused, not kept.
    response_gaps.add_argument(
        "--reporting",
        action="append",
        metavar="FILE",
        help=(
            "declared reporting log JSON whose lapsed VER-TFR-MHR and VER-TFR-MRH cycles are "
            "recorded too (read locally, never stored)"
        ),
    )
    _add_actor_option(response_gaps)

    listing = case_commands.add_parser("list", help="list every recorded case")
    _add_database_option(listing, "event store to read")

    history = case_commands.add_parser("history", help="show one case's recorded history")
    history.add_argument("tracking_id", metavar="TRACKING_ID", help="case tracking identifier")
    _add_database_option(history, "event store to read")

    report = subparsers.add_parser("report", help="compile an official-format report")
    report_commands = report.add_subparsers(dest="report_command", required=True)
    for command in _REPORT_COMMANDS:
        _add_report_arguments(
            report_commands.add_parser(
                command.name, help=command.help, description=command.description
            ),
            period=command.period,
        )

    changes = subparsers.add_parser("changes", help="work with declared changes")
    change_commands = changes.add_subparsers(dest="changes_command", required=True)
    pending_description = (
        "Write a detection request: the resources a declared change still waits on, for the "
        "pipeline that owns the scanner. Reads the same evidence as report; exits 0 whether "
        "or not anything is waiting, so read the document's summary.pending. It is not a "
        "FedRAMP determination."
    )
    _add_changes_pending_arguments(
        change_commands.add_parser(
            "pending",
            help="write the resources a declared change still waits on",
            description=pending_description,
        )
    )
    record_description = (
        "Append each declared change the store lacks, one stream per change, in one "
        "transaction. A change already recorded is left alone; one already recorded with a "
        "different value is refused as change_conflict and nothing is written. Exits 0 "
        "whether or not anything was new."
    )
    _add_changes_record_arguments(
        change_commands.add_parser(
            "record",
            help="record declared changes as history",
            description=record_description,
        )
    )

    store = subparsers.add_parser("store", help="inspect the event store")
    store_commands = store.add_subparsers(dest="store_command", required=True)
    verify = store_commands.add_parser(
        "verify",
        help="walk the whole log and report every integrity fault",
        description=(
            "Walk the whole log and report every integrity fault. Verifying a WAL-mode "
            "store may leave -shm and -wal sidecar files beside it, while the database "
            "file's own bytes stay unchanged."
        ),
    )
    _add_database_option(verify, "event store to walk")

    validate = subparsers.add_parser(
        "validate",
        help="validate a report against a bundled official schema",
    )
    validate.add_argument("report", metavar="REPORT", help="JSON report file to validate")
    validate.add_argument(
        "--schema",
        required=True,
        choices=[item.value for item in ReportSchema],
        help="official schema to validate against",
    )
    return parser


def _add_database_option(parser: argparse.ArgumentParser, help_text: str) -> None:
    """Add the required `--db` option every persisted command carries."""

    parser.add_argument("--db", required=True, metavar="PATH", help=help_text)


def _add_actor_option(parser: argparse.ArgumentParser) -> None:
    """Add the `--actor` option every writing command records in its metadata."""

    parser.add_argument(
        "--actor",
        default=DEFAULT_ACTOR,
        metavar="NAME",
        help="who is recording this work (default: %(default)s)",
    )


def _add_report_arguments(parser: argparse.ArgumentParser, *, period: bool) -> None:
    """Add the arguments every `report` subcommand shares, in one order.

    `--from` and `--to` are defined only for a report selected by a period; a snapshot
    command rejects them as unrecognized. The namespace still carries both names, set
    to None, so the one runner reads the same attributes whichever command produced it.
    """

    parser.add_argument(
        "artifacts",
        nargs="*",
        metavar="ARTIFACT",
        help="CKLB, CKL, XCCDF, ARF, SARIF, HDF, CycloneDX, or Prowler OCSF file",
    )
    parser.add_argument(
        "--db",
        metavar="PATH",
        help="compile from this event store instead of from artifacts",
    )
    parser.add_argument(
        "--class",
        dest="certification_class",
        required=True,
        choices=[item.value for item in CertificationClass],
        help="certification class whose rules select the deadlines",
    )
    parser.add_argument(
        "--package-uri",
        required=True,
        metavar="URI",
        help="absolute http or https URI of the Certification Package Overview",
    )
    if period:
        parser.add_argument(
            "--from",
            dest="period_from",
            required=True,
            metavar="RFC3339",
            help="start of the report period",
        )
        parser.add_argument(
            "--to",
            dest="period_to",
            required=True,
            metavar="RFC3339",
            help="end of the report period",
        )
    else:
        parser.set_defaults(period_from=None, period_to=None)
    parser.add_argument(
        "--evaluations",
        metavar="FILE",
        help="JSON file of completed contextual evaluations",
    )
    # `append` rather than a plain option so a second `--kev` can be refused. argparse
    # would otherwise keep the last one and apply a catalog the operator did not mean.
    parser.add_argument(
        "--kev",
        action="append",
        metavar="FILE",
        help="CISA KEV catalog JSON feed to apply (read locally, never fetched)",
    )
    # Appends for the reason `--kev` does: a second inventory is refused, not silently kept.
    parser.add_argument(
        "--inventory",
        action="append",
        metavar="FILE",
        help=(
            "information resource inventory JSON to measure coverage against "
            "(read locally, never stored)"
        ),
    )
    # Appends for the reason `--kev` does: a second change file is refused, not silently kept.
    parser.add_argument(
        "--changes",
        action="append",
        metavar="FILE",
        help=(
            "declared change file JSON to read detection obligations from; needs --inventory "
            "(read locally, never stored)"
        ),
    )
    # Appends for the reason `--kev` does: a second reporting log is refused, not silently kept.
    parser.add_argument(
        "--reporting",
        action="append",
        metavar="FILE",
        help=(
            "declared reporting log JSON to measure the VER-TFR-MHR and VER-TFR-MRH reporting "
            "clocks against (read locally, never stored)"
        ),
    )
    parser.add_argument(
        "--detected-at",
        metavar="RFC3339",
        help="attested detection time for vulnerabilities whose sources declare none",
    )
    parser.add_argument(
        "--record-failed-imports",
        action="store_true",
        help=(
            "record a detection process failure (VDR-CSO-FAV) as a system observation "
            "instead of stopping; exits 3 when one is recorded"
        ),
    )
    parser.add_argument(
        "--record-coverage-gaps",
        action="store_true",
        help=(
            "record each coverage window that closed with no verification as a VDR-CSO-FAV "
            "system record; needs --inventory; exits 3 when one is recorded"
        ),
    )
    parser.add_argument(
        "--record-change-gaps",
        action="store_true",
        help=(
            "record each change window that closed with no verification as a VDR-CSO-FAV "
            "system record; needs --changes; exits 3 when one is recorded"
        ),
    )
    parser.add_argument(
        "--as-of",
        metavar="RFC3339",
        help="instant the overdue flags are calculated against (default: now, UTC)",
    )
    parser.add_argument(
        "--calendar-tz",
        default="UTC",
        metavar="NAME",
        help="IANA calendar used for month and year arithmetic (default: UTC)",
    )
    parser.add_argument("-o", "--output", metavar="FILE", help="write JSON here instead of stdout")
    parser.add_argument("--markdown", metavar="FILE", help="also write the human-readable twin")


def _add_changes_pending_arguments(pending: argparse.ArgumentParser) -> None:
    """Add the `changes pending` arguments, whose flags mean what they mean on `report`."""

    pending.add_argument(
        "artifacts",
        nargs="*",
        metavar="ARTIFACT",
        help="CKLB, CKL, XCCDF, ARF, SARIF, HDF, CycloneDX, or Prowler OCSF file",
    )
    pending.add_argument(
        "--db",
        metavar="PATH",
        help="read the recorded changes and the evidence from this event store",
    )
    # Each input appends for the reason it does on `report`: a second file is refused.
    pending.add_argument(
        "--changes",
        action="append",
        metavar="FILE",
        help="declared change file JSON to read (read locally, never stored)",
    )
    pending.add_argument(
        "--inventory",
        action="append",
        metavar="FILE",
        help="information resource inventory JSON every change is read against",
    )
    pending.add_argument(
        "--class",
        dest="certification_class",
        required=True,
        choices=[item.value for item in CertificationClass],
        help="certification class whose rules are read",
    )
    pending.add_argument(
        "--as-of",
        required=True,
        metavar="RFC3339",
        help="instant the changes and the evidence are read at",
    )
    pending.add_argument(
        "--calendar-tz",
        default="UTC",
        metavar="NAME",
        help="IANA calendar of the profile; no request date depends on it (default: UTC)",
    )
    pending.add_argument(
        "--kev",
        action="append",
        metavar="FILE",
        help="CISA KEV catalog JSON feed to apply (read locally, never fetched)",
    )
    pending.add_argument(
        "--record-failed-imports",
        action="store_true",
        help="note a detection process failure on standard error and continue instead of stopping",
    )
    pending.add_argument("-o", "--output", metavar="FILE", help="write JSON here instead of stdout")


def _add_changes_record_arguments(record: argparse.ArgumentParser) -> None:
    """Add the `changes record` arguments, whose flags mean what they mean elsewhere."""

    _add_database_option(record, "event store to append the changes to")
    # Appends for the reason `report --changes` does: a second file is refused.
    record.add_argument(
        "--changes",
        action="append",
        metavar="FILE",
        help="declared change file JSON to record",
    )
    record.add_argument(
        "--as-of",
        metavar="RFC3339",
        help="instant recorded as when the changes were recorded (default: now, UTC)",
    )
    _add_actor_option(record)


def main(argv: Sequence[str] | None = None) -> int:
    _tolerate_unencodable_output()
    args = build_parser().parse_args(argv)

    if args.command == "version":
        _say(f"ComplyRoll {__version__}")
        return 0

    if args.command == "plan":
        for phase, outcome in PHASES:
            _say(f"Phase {phase}: {outcome}")
        return 0

    if args.command == "ingest":
        return _run_ingest(args)

    if args.command == "cases":
        return _run_cases(args)

    if args.command == "report":
        return _run_report(args, _REPORT_COMMAND_BY_NAME[args.report_command])

    if args.command == "changes":
        if args.changes_command == "pending":
            return _run_changes_pending(args)
        if args.changes_command == "record":
            return _run_changes_record(args)
        raise AssertionError(f"unhandled changes command: {args.changes_command}")

    if args.command == "store":
        if args.store_command == "verify":
            return _run_store_verify(args)
        raise AssertionError(f"unhandled store command: {args.store_command}")

    if args.command == "validate":
        return _run_validate(args)

    raise AssertionError(f"unhandled command: {args.command}")


def _run_ingest(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    artifacts = [Path(item) for item in args.artifacts]
    try:
        ingested_at = _instant(args.as_of, "--as-of")
        metadata = _metadata(args)
    except ReportInputError as exc:
        return _fail(stderr, "invalid_input", str(exc))
    except ValueError as exc:
        return _fail(stderr, "invalid_option", str(exc))
    dangling = _refuse_dangling_store_link(stderr, database)
    if dangling is not None:
        return dangling

    recorded: list[str] = []
    # The failures' diagnostics, written just before the lines above and only once the store
    # is published, so a run that exits 1 never claims a recording (ADR 0014).
    pending: list[ReportDiagnostic] = []
    # Set aside with nothing written yet: whether each writes its own ERRORs or the
    # failure's diagnostics depends on the rest of the run (ADR 0014).
    failing: list[_FailedReading] = []
    failures_seen = False

    def ingest(target: Path) -> int:
        nonlocal failures_seen
        # Every artifact is parsed before the store is opened, so a run that fails on any
        # of them records nothing at all: opening a SQLite path is what creates the file,
        # and an existing store must not gain one artifact's history from a run the next
        # artifact stopped.
        parsed: list[_ParsedReading] = []
        # Every reading in the order listed, the order the held tracking id check walks.
        listed: list[tuple[str, IngestResult, FailureClassification | None]] = []
        for path in artifacts:
            result = ingest_stig_artifact(path, ingested_at=ingested_at)
            classification = classify_ingest(result) if args.record_failed_imports else None
            listed.append((path.name, result, classification))
            if (
                result.errors
                and result.artifact is not None
                and classification is not None
                and classification.mintable
            ):
                failing.append(_FailedReading(path, result, result.artifact, classification))
                continue
            _write_diagnostics(stderr, _as_report_diagnostics(result.diagnostics, path.name))
            if result.errors or result.artifact is None:
                # Fail closed: a damaged artifact stops the run before it, or any
                # artifact after it, becomes history.
                return 1
            parsed.append(_ParsedReading(path, result, result.artifact, classification))

        # Bytes that read successfully under another name are a misnamed copy, not a failed
        # detection, so the failed reading stops the run exactly as it always has.
        read = {reading.artifact.digest_sha256 for reading in parsed}
        if any(reading.artifact.digest_sha256 in read for reading in failing):
            return 1
        # Elected by name: recording the lowest name first leaves the failure stream named
        # for it whatever order the files were listed in, and the others find it recorded.
        failed = sorted(failing, key=lambda reading: reading.artifact.name)

        # One transaction around every artifact of the run. Each `record_ingest` joins it
        # rather than opening its own, so a failure on any artifact leaves the store
        # exactly as it was and the empty summary below is the truth: nothing became
        # durable (ADR 0008, second amendment).
        with _open_repository(target) as repository, repository.transaction():
            if failed and _refuse_failures_read_elsewhere(stderr, repository, failed):
                return 1
            refusals = tracking_id_refusals(repository, listed, ingested_at=ingested_at)
            if refusals:
                _write_diagnostics(stderr, refusals)
                return 1
            # Each reading's lines and diagnostics, in the slot of its place in the list, so
            # the summary keeps listed order whatever order the side records' failures are
            # recorded in.
            slots: list[tuple[list[str], list[ReportDiagnostic]]] = []
            for reading in parsed:
                outcome = record_ingest(
                    repository, reading.result, metadata=metadata, ingested_at=ingested_at
                )
                if outcome.already_recorded:
                    line = f"{reading.path.name}: already_recorded"
                else:
                    line = (
                        f"{reading.path.name}: recorded {outcome.observation_count} observation(s)"
                    )
                slots.append(([line], []))
            # Side records' failures go in once every artifact is, in name order like the
            # pure failures, so which reading meets another's hold never depends on the order
            # the files were listed in.
            for index, reading in sorted(enumerate(parsed), key=lambda item: item[1].artifact.name):
                if reading.classification is None:
                    continue
                # A side record: the artifact imported, and its failed invocation is recorded
                # beside it.
                line, diagnostics = _record_detection_failure(
                    repository,
                    reading.path,
                    reading.result,
                    reading.classification,
                    metadata=metadata,
                    ingested_at=ingested_at,
                )
                slots[index][0].append(line)
                slots[index][1].extend(diagnostics)
                failures_seen = True
            for slot_lines, slot_diagnostics in slots:
                recorded.extend(slot_lines)
                pending.extend(slot_diagnostics)
            for failure in failed:
                line, diagnostics = _record_detection_failure(
                    repository,
                    failure.path,
                    failure.result,
                    failure.classification,
                    metadata=metadata,
                    ingested_at=ingested_at,
                )
                recorded.append(line)
                pending.extend(diagnostics)
                failures_seen = True
        return 0

    # A store that is already there is opened in place; concurrent writers contend on the
    # store's own transactions. A path with nothing behind it is built elsewhere and
    # published, because only a build that finished should ever appear at that path.
    code = (
        _persisted_run(stderr, lambda: ingest(database))
        if database.exists()
        else _build_and_publish_store(stderr, database, ingest)
    )
    if code != 0:
        # Nothing was recorded, so each pure failure writes the diagnostics it would have
        # written as the run's first failure, ERRORs included, and no failure is claimed.
        for failure in failing:
            _write_diagnostics(
                stderr, _as_report_diagnostics(failure.result.diagnostics, failure.path.name)
            )
        return code
    # Reported only once the store is published, so no run ever claims to have recorded
    # observations it then discarded.
    _write_diagnostics(stderr, pending)
    for line in recorded:
        _say(line)
    # A rerun finds its failures already recorded and still exits 3: the store holds them,
    # so the run's input still failed to read (ADR 0014).
    return EXIT_DETECTION_FAILURES if failures_seen else 0


@dataclass(frozen=True, slots=True)
class _ParsedReading:
    """One artifact `ingest` read, with its provenance and, for a side record, its failure."""

    path: Path
    result: IngestResult
    artifact: ArtifactProvenance
    classification: FailureClassification | None


@dataclass(frozen=True, slots=True)
class _FailedReading:
    """One reading `ingest` sets aside as a mintable detection failure."""

    path: Path
    result: IngestResult
    artifact: ArtifactProvenance
    classification: FailureClassification


def _refuse_failures_read_elsewhere(
    stderr: TextIO,
    repository: EventRepository,
    failed: Sequence[_FailedReading],
) -> bool:
    """Refuse every failed reading whose bytes history holds a reading that keeps it out.

    Run inside the ingest transaction before anything is appended, so a refusal leaves the
    store exactly as it was. A failure joins history only to replace an older reading by
    the same parser, which its newer version can no longer read (ADR 0014, R2); any other
    current reading means the bytes read successfully elsewhere, and a superseded reading
    that would supersede the failure at birth under R3 or R4 keeps it out too.
    """

    history = artifact_history(repository)
    refused = False
    for reading in failed:
        artifact = reading.artifact
        holder = reading_elsewhere(
            history,
            artifact.digest_sha256,
            parser_name=artifact.parser_name,
            parser_version=artifact.parser_version,
            failure_class=reading.classification.failure_class,
        )
        if holder is None:
            continue
        refused = True
        _write_diagnostics(
            stderr,
            (
                ReportDiagnostic(
                    level=DiagnosticLevel.ERROR,
                    code="failure_read_elsewhere",
                    message=(
                        f"history holds a reading of these bytes in {holder.stream_id} that "
                        f"outranks their failure under {artifact.parser_name} "
                        f"{artifact.parser_version}, so it is not a detection failure and "
                        "nothing was recorded by this run"
                    ),
                    location=reading.path.name,
                ),
            ),
        )
    return refused


def _record_detection_failure(
    repository: EventRepository,
    path: Path,
    result: IngestResult,
    classification: FailureClassification,
    *,
    metadata: EventMetadata,
    ingested_at: datetime,
) -> tuple[str, tuple[ReportDiagnostic, ...]]:
    """Record one reading's detection process failure; return its line and diagnostics.

    Nothing is written here. The caller writes the diagnostics, then the line, only once
    the store is published, so a run that rolls back or loses the race to publish never
    claims a recording. The failure's diagnostics take the place of the reading's ERRORs,
    so the ERROR lines a pipeline greps for appear only on a run that exits 1. A side
    record's are only its `detection_failure_recorded` notice, because the artifact's own
    were written already.

    A failure another failure stream of the digest already holds is recorded as a hold
    beneath it: the line names that holder after the class, and WARNING
    `failure_held_by_another_stream` joins the notice. A rerun of a hold prints
    `already_recorded` and the WARNING again (ADR 0014, amendment 2026-10-13).
    """

    outcome = record_failure(
        repository,
        result,
        classification,
        metadata=metadata,
        ingested_at=ingested_at,
    )
    diagnostics = _as_report_diagnostics(outcome.diagnostics, path.name)
    if not outcome.appended:
        return f"{path.name}: already_recorded", diagnostics
    line = f"{path.name}: recorded detection failure ({outcome.failure_class.value})"
    if outcome.held_by is not None:
        line = f"{line}, held by {outcome.held_by}"
    return line, diagnostics


def _build_and_publish_store(
    stderr: TextIO,
    database: Path,
    build: Callable[[Path], int],
) -> int:
    """Build a new store beside its destination and publish it once the run succeeded.

    An ingest into a path with no file behind it used to open that path directly and
    unlink it again when the run failed. Between the existence check and the failure a
    concurrent ingest can create and populate a real store at exactly that path, and the
    failing run would delete it. So a new store is built at a temporary path in the
    destination's own directory and published with `os.link`, which refuses to overwrite:
    a store that appeared meanwhile is reported, never clobbered (ADR 0008, second
    amendment). Nothing but the temporary file is ever removed.

    The temporary is closed before it is linked, so SQLite has removed its `-wal` and
    `-shm` sidecars and the published file is the whole store.
    """

    try:
        temporary = _reserve_store_path(database)
    except OSError as exc:
        location = getattr(exc, "filename", None)
        return _fail(stderr, "store_unavailable", str(exc), location=location)

    def publish() -> int:
        code = build(temporary)
        if code != 0:
            return code
        try:
            os.link(temporary, database)
        except FileExistsError:
            return _fail(
                stderr,
                "store_conflict",
                f"a store appeared at {str(database)!r} while this run was building "
                "one; repeat the run against it",
            )
        return 0

    try:
        return _persisted_run(stderr, publish)
    finally:
        _discard_store_path(temporary)


def _reserve_store_path(database: Path) -> Path:
    """Reserve a unique path beside the destination for the store being built.

    The file is created empty and exclusively, which is what makes the name this run's
    alone. SQLite reads a zero-length file as a new database, so the reservation costs
    nothing beyond the name.
    """

    handle, name = tempfile.mkstemp(dir=database.parent, prefix=f".{database.name}.", suffix=".tmp")
    os.close(handle)
    return Path(name)


def _discard_store_path(temporary: Path) -> None:
    """Remove the store this run built at a temporary path, and its sidecars.

    Only this run's own temporary is removed. The destination is never unlinked, whether
    it held a store when the run started or one appeared while the run was building:
    a failed ingest must leave the operator exactly what they had.
    """

    for path in (temporary, Path(f"{temporary}-wal"), Path(f"{temporary}-shm")):
        with suppress(OSError):
            path.unlink(missing_ok=True)


def _run_cases(args: argparse.Namespace) -> int:
    if args.cases_command == "correlate":
        return _run_cases_correlate(args)
    if args.cases_command == "attest-detection":
        return _run_cases_attest(args)
    if args.cases_command == "evaluate":
        return _run_cases_evaluate(args)
    if args.cases_command == "coverage":
        return _run_cases_coverage(args)
    if args.cases_command == "changes":
        return _run_cases_changes(args)
    if args.cases_command == "response-gaps":
        return _run_cases_response_gaps(args)
    if args.cases_command == "list":
        return _run_cases_list(args)
    if args.cases_command == "history":
        return _run_cases_history(args)
    raise AssertionError(f"unhandled cases command: {args.cases_command}")


def _run_cases_correlate(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    try:
        metadata = _metadata(args)
    except ValueError as exc:
        return _fail(stderr, "invalid_option", str(exc))
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing

    def correlate() -> int:
        with _open_repository(database) as repository:
            outcome = correlate_cases(repository, metadata=metadata, now=_now())
        _say(
            f"created {len(outcome.created)} case(s), "
            f"linked {outcome.linked} observation(s), "
            f"skipped {outcome.skipped_links} already-linked observation(s)"
        )
        return 0

    return _persisted_run(stderr, correlate)


def _run_cases_attest(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    try:
        detected_at = parse_rfc3339(args.detected_at, "--detected-at")
        selected = tuple(require_tracking_id(item) for item in (args.case_ids or ()))
        metadata = _metadata(args)
    except ReportInputError as exc:
        return _fail(stderr, "invalid_input", str(exc))
    except ValueError as exc:
        return _fail(stderr, "invalid_option", str(exc))
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing

    def attest() -> int:
        with _open_repository(database) as repository:
            tracking_ids = (
                _cases_missing_detection(fold_all_cases(repository))
                if args.all_missing
                else selected
            )
            outcome = attest_detection(
                repository,
                tracking_ids,
                detected_at=detected_at,
                rationale=args.rationale,
                metadata=metadata,
                now=_now(),
            )
        for label in outcome.not_applicable_labels:
            _say(
                f"warning: attestation_not_applicable: {label} carries a source timestamp",
                file=stderr,
            )
        if args.all_missing:
            # A sweep chooses its own cases, so the count it chose is the one fact the
            # operator cannot read off the command line.
            _say(
                f"selected {len(tracking_ids)} case(s) with no source timestamp on any observation"
            )
        _say(
            f"attested {len(outcome.attested)} case(s), "
            f"skipped {len(outcome.skipped)} unchanged case(s), "
            f"{len(outcome.not_applicable)} not applicable case(s)"
        )
        return 0

    return _persisted_run(stderr, attest)


def _run_cases_evaluate(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    evaluations_path = Path(args.evaluations)
    try:
        metadata = _metadata(args)
    except ValueError as exc:
        return _fail(stderr, "invalid_option", str(exc))
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing

    def evaluate() -> int:
        evaluations = load_evaluations(evaluations_path)
        with _open_repository(database) as repository:
            outcome = apply_evaluations(repository, evaluations, metadata=metadata, now=_now())
        for warning in outcome.warnings:
            _say(warning.render(), file=stderr)
        for label, appended, skipped in (
            ("evaluations", outcome.evaluations_appended, outcome.evaluations_skipped),
            ("pain reductions", outcome.reductions_appended, outcome.reductions_skipped),
            ("dispositions", outcome.dispositions_appended, outcome.dispositions_skipped),
            (
                "identifications",
                outcome.identifications_appended,
                outcome.identifications_skipped,
            ),
        ):
            _say(f"{label}: {appended} appended, {skipped} skipped")
        return 0

    return _persisted_run(stderr, evaluate)


def _run_cases_coverage(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    inventory_paths = [Path(item) for item in (args.inventory or ())]
    if not inventory_paths:
        return _fail(
            stderr,
            "invalid_option",
            "cases coverage needs --inventory: a coverage gap is a window of an inventory "
            "entry's clock",
        )
    if len(inventory_paths) > 1:
        return _fail(
            stderr,
            "invalid_option",
            f"cases coverage takes one --inventory file, not {len(inventory_paths)}",
        )
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing
    try:
        as_of = parse_rfc3339(args.as_of, "--as-of")
        profile = CertificationProfile(
            CertificationClass(args.certification_class), calendar_timezone=args.calendar_tz
        )
        inventory = load_inventory(inventory_paths[0])
        metadata = _metadata(args)
    except ReportInputError as exc:
        return _fail(stderr, "invalid_input", str(exc))
    except (TypeError, ValueError) as exc:
        return _fail(stderr, "invalid_option", str(exc))

    def record() -> int:
        with _open_repository(database) as repository:
            outcome = record_coverage_gaps(
                repository, inventory, profile=profile, as_of=as_of, metadata=metadata
            )
        _write_diagnostics(stderr, outcome.diagnostics)
        # Each list is in window order: what this run recorded, then what history held.
        for gap in outcome.recorded:
            _say(f"{gap.observation_id}: recorded {_gap_window(gap)}")
        for gap in outcome.already_recorded:
            _say(f"{gap.observation_id}: already_recorded {_gap_window(gap)}")
        _say(
            f"recorded {len(outcome.recorded)} coverage gap(s), "
            f"skipped {len(outcome.already_recorded)} already-recorded coverage gap(s)"
        )
        # A recorded gap is a system-generated VDR-CSO-FAV record, so the run says so (ADR 0015).
        return EXIT_DETECTION_FAILURES if outcome.recorded else 0

    return _persisted_run(stderr, record)


def _gap_window(gap: Observation) -> str:
    """Name the window a gap records, as its title does: rule, resource and close."""

    rule = gap.context_key.split(":", 1)[0]
    closed = "n/a" if gap.observed_at is None else iso_utc(gap.observed_at)
    resource = gap.resource
    return f"{rule} window for {resource.resource_type}:{resource.resource_id} closed {closed}"


def _run_cases_changes(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    inventory_paths = [Path(item) for item in (args.inventory or ())]
    if not inventory_paths:
        return _fail(
            stderr,
            "invalid_option",
            "cases changes needs --inventory: a change names inventory resources, so its "
            "windows are read against an inventory",
        )
    if len(inventory_paths) > 1:
        return _fail(
            stderr,
            "invalid_option",
            f"cases changes takes one --inventory file, not {len(inventory_paths)}",
        )
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing
    try:
        as_of = parse_rfc3339(args.as_of, "--as-of")
        profile = CertificationProfile(
            CertificationClass(args.certification_class), calendar_timezone=args.calendar_tz
        )
        inventory = load_inventory(inventory_paths[0])
        metadata = _metadata(args)
    except ReportInputError as exc:
        return _fail(stderr, "invalid_input", str(exc))
    except (TypeError, ValueError) as exc:
        return _fail(stderr, "invalid_option", str(exc))

    def record() -> int:
        with _open_repository(database) as repository:
            outcome = record_change_gaps(
                repository, inventory, profile=profile, as_of=as_of, metadata=metadata
            )
        _write_diagnostics(stderr, outcome.diagnostics)
        # Each list is in obligation order: what this run recorded, then what history held.
        for gap in outcome.recorded:
            _say(f"{gap.observation_id}: recorded {_change_gap_window(gap)}")
        for gap in outcome.already_recorded:
            _say(f"{gap.observation_id}: already_recorded {_change_gap_window(gap)}")
        _say(
            f"recorded {len(outcome.recorded)} change gap(s), "
            f"skipped {len(outcome.already_recorded)} already-recorded change gap(s)"
        )
        # A recorded gap is a system-generated VDR-CSO-FAV record, so the run says so (ADR 0018).
        return EXIT_DETECTION_FAILURES if outcome.recorded else 0

    return _persisted_run(stderr, record)


def _run_cases_response_gaps(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    reporting_paths = [Path(item) for item in (args.reporting or ())]
    if len(reporting_paths) > 1:
        return _fail(
            stderr,
            "invalid_option",
            f"cases response-gaps takes one --reporting file, not {len(reporting_paths)}",
        )
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing
    try:
        as_of = parse_rfc3339(args.as_of, "--as-of")
        profile = CertificationProfile(
            CertificationClass(args.certification_class), calendar_timezone=args.calendar_tz
        )
        reporting = load_reporting_log(reporting_paths[0]) if reporting_paths else None
        metadata = _metadata(args)
    except ReportInputError as exc:
        return _fail(stderr, "invalid_input", str(exc))
    except (TypeError, ValueError) as exc:
        return _fail(stderr, "invalid_option", str(exc))

    def record() -> int:
        with _open_repository(database) as repository:
            outcome = record_response_gaps(
                repository, profile=profile, as_of=as_of, metadata=metadata, reporting=reporting
            )
        # The reporting derivation's notes, as `cases coverage` prints its own (ADR 0020).
        _write_diagnostics(stderr, outcome.diagnostics)
        # Each list is in derivation order: what this run recorded, then what history held.
        for gap in outcome.recorded:
            _say(f"{gap.observation_id}: recorded {_response_gap_line(gap)}")
        for gap in outcome.already_recorded:
            _say(f"{gap.observation_id}: already_recorded {_response_gap_line(gap)}")
        _say(
            f"recorded {len(outcome.recorded)} response gap(s), "
            f"skipped {len(outcome.already_recorded)} already-recorded response gap(s)"
        )
        # A recorded gap is a system-generated VDR-CSO-FAV record, so the run says so (ADR 0019).
        return EXIT_DETECTION_FAILURES if outcome.recorded else 0

    return _persisted_run(stderr, record)


def _response_gap_line(gap: Observation) -> str:
    """Name what a response gap records, as its title does, less the rule it is recorded under."""

    return gap.title.removesuffix(f" ({RESPONSE_GAP_RULE})")


def _change_gap_window(gap: Observation) -> str:
    """Name the window a change gap records, as its title does: rule, resource, change, close."""

    rule = gap.context_key.split(":", 1)[0]
    change_id = change_gap_change_id(gap.context_key)
    closed = "n/a" if gap.observed_at is None else iso_utc(gap.observed_at)
    resource = gap.resource
    return (
        f"{rule} window for {resource.resource_type}:{resource.resource_id} after change "
        f"{change_id} closed {closed}"
    )


def _run_cases_list(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing

    def listing() -> int:
        with _open_repository(database) as repository:
            cases = fold_all_cases(repository)
        for line in _case_table(cases):
            _say(line)
        return 0

    return _persisted_run(stderr, listing)


def _run_cases_history(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    try:
        tracking_id = require_tracking_id(args.tracking_id)
    except ValueError as exc:
        return _fail(stderr, "invalid_option", str(exc))
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing

    def listing() -> int:
        with _open_repository(database) as repository:
            entries = case_history(repository, tracking_id)
        for entry in entries:
            _say(entry.render())
        return 0

    return _persisted_run(stderr, listing)


def _run_store_verify(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing

    def verify() -> int:
        # The verification path opens read-only and skips the refusals the constructor
        # applies, so a file damaged in exactly those ways can still be described.
        with SQLiteEventStore.open_for_verification(database) as store:
            report = store.verify_history()
            if not report.ok:
                for fault in report.faults:
                    _say(f"error: {fault.code}: {_fault_message(fault)}", file=stderr)
                _say(report.render(), file=stderr)
                # A log with holes in it cannot be read event by event, and a contract
                # failure read off damaged rows would describe the damage twice.
                _say(
                    "warning: payload_contracts_unchecked: the faults above were "
                    "reported instead; verify again once they are fixed",
                    file=stderr,
                )
                return 1
            # The store's walk proves the bytes are intact: nothing rewritten, no
            # sequence missing, every digest still matching. Intact is not the same as
            # meaningful, so an intact log is audited once more against the contracts,
            # stream kinds, artifact counts, and metadata rules that give its events
            # meaning (ADR 0008, second amendment).
            repository = EventRepository(store)
            faults = audit_history(repository)
            # With no fault no id has two current groups, so an id held twice is a latent pair,
            # which no reader refuses: a warning, and verify still passes (ADR 0008, 2026-11-04).
            warnings = () if faults else latent_pair_warnings(repository)

        if faults:
            for domain_fault in faults:
                _say(f"error: {domain_fault.render()}", file=stderr)
            _say(
                f"faults: {len(faults)} domain fault(s) in "
                f"{report.checked_events} verified event(s)",
                file=stderr,
            )
            return 1
        for warning in warnings:
            _say(warning.render(), file=stderr)
        _say(report.render())
        return 0

    return _persisted_run(stderr, verify)


def _run_report(args: argparse.Namespace, command: _ReportCommand) -> int:
    stderr = sys.stderr
    database = Path(args.db) if args.db else None
    artifacts = [Path(item) for item in args.artifacts]
    output = Path(args.output) if args.output else None
    markdown = Path(args.markdown) if args.markdown else None
    evaluations_path = Path(args.evaluations) if args.evaluations else None
    kev_paths = [Path(item) for item in (args.kev or ())]
    inventory_paths = [Path(item) for item in (args.inventory or ())]
    changes_paths = [Path(item) for item in (args.changes or ())]
    reporting_paths = [Path(item) for item in (args.reporting or ())]

    conflict = _report_source_conflict(args, command.name)
    if conflict is not None:
        return _fail(stderr, "invalid_option", conflict)
    if len(kev_paths) > 1:
        return _fail(
            stderr,
            "invalid_option",
            f"report {command.name} takes one --kev catalog, not {len(kev_paths)}",
        )
    if len(inventory_paths) > 1:
        return _fail(
            stderr,
            "invalid_option",
            f"report {command.name} takes one --inventory file, not {len(inventory_paths)}",
        )
    if len(changes_paths) > 1:
        return _fail(
            stderr,
            "invalid_option",
            f"report {command.name} takes one --changes file, not {len(changes_paths)}",
        )
    if len(reporting_paths) > 1:
        return _fail(
            stderr,
            "invalid_option",
            f"report {command.name} takes one --reporting file, not {len(reporting_paths)}",
        )
    if changes_paths and not inventory_paths:
        return _fail(
            stderr,
            "invalid_option",
            f"report {command.name} --changes needs --inventory: a change is read against "
            "the inventory or not at all",
        )
    if args.record_change_gaps and not changes_paths:
        return _fail(
            stderr,
            "invalid_option",
            f"report {command.name} --record-change-gaps needs --changes: a change gap is the "
            "closed window of a declared change",
        )
    if args.record_coverage_gaps and not inventory_paths:
        return _fail(
            stderr,
            "invalid_option",
            f"report {command.name} --record-coverage-gaps needs --inventory: a coverage gap "
            "is a window of an inventory entry's clock",
        )
    if database is not None:
        missing = _refuse_missing_store(stderr, database)
        if missing is not None:
            return missing

    # Both destination refusals are decided from the paths alone, so they run here rather
    # than at publication time: a run that was never going to be allowed to write its
    # outputs should not parse an artifact or open a store before it says so.
    linked = _refuse_symlink_output(stderr, (output, markdown))
    if linked is not None:
        return linked

    try:
        _refuse_input_overwrite(
            outputs=(output, markdown),
            inputs=(
                *artifacts,
                *kev_paths,
                *inventory_paths,
                *changes_paths,
                *reporting_paths,
                *(item for item in (evaluations_path, database) if item),
            ),
        )
        # Loaded before the options they belong to, so a malformed catalog or inventory is
        # refused as the input it is rather than as one more bad option.
        kev_catalog = load_kev_catalog(kev_paths[0]) if kev_paths else None
        inventory = load_inventory(inventory_paths[0]) if inventory_paths else None
        change_set = load_changes(changes_paths[0]) if changes_paths else None
        reporting_log = load_reporting_log(reporting_paths[0]) if reporting_paths else None
        options = ReportOptions(
            certification_class=CertificationClass(args.certification_class),
            package_uri=args.package_uri,
            period_from=parse_rfc3339(args.period_from, "--from") if command.period else None,
            period_to=parse_rfc3339(args.period_to, "--to") if command.period else None,
            as_of=_instant(args.as_of, "--as-of"),
            calendar_timezone=args.calendar_tz,
            detected_at_attestation=(
                parse_rfc3339(args.detected_at, "--detected-at") if args.detected_at else None
            ),
            kev_catalog=kev_catalog,
            inventory=inventory,
            record_coverage_gaps=args.record_coverage_gaps,
            changes=change_set,
            record_change_gaps=args.record_change_gaps,
            reporting=reporting_log,
        )
        evaluations = load_evaluations(evaluations_path) if evaluations_path else None
    except ReportInputError as exc:
        return _fail(stderr, "invalid_input", str(exc))
    except (TypeError, ValueError) as exc:
        return _fail(stderr, "invalid_option", str(exc))

    def compile_report() -> CompiledReport:
        if database is None:
            return command.stateless(
                artifacts,
                options=options,
                evaluations=evaluations,
                record_failed_imports=args.record_failed_imports,
            )
        with _open_repository(database) as repository:
            return command.persisted(repository, options=options)

    def compile_and_publish() -> int:
        report = compile_report()
        status = _publish(stderr, report, output=output, markdown=markdown)
        # The output is already written: a recorded failure or gap is reported, not
        # refused, and the status is how a pipeline learns one was recorded. `--db` never
        # gets here with any of the flags; each answers only for its own kind of record.
        recorded = (
            (args.record_failed_imports and report.metadata.detection_failures)
            or (args.record_coverage_gaps and report.metadata.coverage_gaps)
            or (args.record_change_gaps and report.metadata.change_gaps)
        )
        if status == 0 and recorded:
            return EXIT_DETECTION_FAILURES
        return status

    return _persisted_run(stderr, compile_and_publish)


def _run_changes_record(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db)
    changes_paths = [Path(item) for item in (args.changes or ())]
    if not changes_paths:
        return _fail(
            stderr,
            "invalid_option",
            "changes record needs --changes: a change is recorded from a change file",
        )
    if len(changes_paths) > 1:
        return _fail(
            stderr,
            "invalid_option",
            f"changes record takes one --changes file, not {len(changes_paths)}",
        )
    missing = _refuse_missing_store(stderr, database)
    if missing is not None:
        return missing
    try:
        recorded_at = _instant(args.as_of, "--as-of")
        change_set = load_changes(changes_paths[0])
        metadata = _metadata(args)
    except ReportInputError as exc:
        return _fail(stderr, "invalid_input", str(exc))
    except ValueError as exc:
        return _fail(stderr, "invalid_option", str(exc))

    def record() -> int:
        with _open_repository(database) as repository:
            outcome = record_changes(
                repository, change_set, recorded_at=recorded_at, metadata=metadata
            )
        for change_id in outcome.recorded:
            _say(f"{change_id}: recorded")
        for change_id in outcome.already_recorded:
            _say(f"{change_id}: already_recorded")
        _say(
            f"recorded {len(outcome.recorded)} change(s), "
            f"skipped {len(outcome.already_recorded)} already-recorded change(s)"
        )
        return 0

    return _persisted_run(stderr, record)


def _run_changes_pending(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    database = Path(args.db) if args.db else None
    artifacts = [Path(item) for item in args.artifacts]
    output = Path(args.output) if args.output else None
    kev_paths = [Path(item) for item in (args.kev or ())]
    inventory_paths = [Path(item) for item in (args.inventory or ())]
    changes_paths = [Path(item) for item in (args.changes or ())]

    conflict = _pending_source_conflict(args)
    if conflict is not None:
        return _fail(stderr, "invalid_option", conflict)
    refused = _pending_option_refusal(
        kev_paths, inventory_paths, changes_paths, persisted=database is not None
    )
    if refused is not None:
        return _fail(stderr, "invalid_option", refused)
    if database is not None:
        missing = _refuse_missing_store(stderr, database)
        if missing is not None:
            return missing
    # Both destination refusals need only the paths, so nothing is read before them.
    linked = _refuse_symlink_output(stderr, (output,))
    if linked is not None:
        return linked

    try:
        _refuse_input_overwrite(
            outputs=(output,),
            inputs=(
                *artifacts,
                *kev_paths,
                *inventory_paths,
                *changes_paths,
                *((database,) if database is not None else ()),
            ),
        )
        kev_catalog = load_kev_catalog(kev_paths[0]) if kev_paths else None
        inventory = load_inventory(inventory_paths[0])
        change_set = load_changes(changes_paths[0]) if changes_paths else None
        options = ReportOptions(
            certification_class=CertificationClass(args.certification_class),
            package_uri=_REQUEST_PACKAGE_URI,
            as_of=parse_rfc3339(args.as_of, "--as-of"),
            calendar_timezone=args.calendar_tz,
            kev_catalog=kev_catalog,
            inventory=inventory,
            changes=change_set,
        )
    except ReportInputError as exc:
        return _fail(stderr, "invalid_input", str(exc))
    except (TypeError, ValueError) as exc:
        return _fail(stderr, "invalid_option", str(exc))

    def derive() -> tuple[ChangeProjection, tuple[ReportDiagnostic, ...]]:
        if database is None:
            return derive_changes_from_artifacts(
                artifacts, options=options, record_failed_imports=args.record_failed_imports
            )
        with _open_repository(database) as repository:
            return derive_changes_from_history(repository, options=options)

    def derive_and_publish() -> int:
        projection, diagnostics = derive()
        # A request holds no system record, so its status never says one was recorded.
        return _publish_rendered(
            stderr,
            diagnostics,
            lambda: (
                json.dumps(
                    detection_request(projection), indent=2, sort_keys=True, ensure_ascii=False
                )
                + "\n"
            ),
            output=output,
        )

    return _persisted_run(stderr, derive_and_publish)


def _pending_source_conflict(args: argparse.Namespace) -> str | None:
    """Return why a `changes pending` run names the wrong sources, or None when it is fine.

    The twin of `_report_source_conflict`: a store holds its artifacts and its changes, so
    naming either beside `--db` asks one run to honour two sources of truth, and the store
    already recorded or refused its failures when `ingest` read them (ADR 0018).
    """

    named = [
        name
        for name, present in (
            ("artifacts", bool(args.artifacts)),
            ("--changes", bool(args.changes)),
            ("--record-failed-imports", args.record_failed_imports),
        )
        if present
    ]
    if args.db is not None and named:
        return f"changes pending takes either --db or {', '.join(named)}, never both"
    if args.db is None and not args.artifacts:
        return "changes pending needs at least one artifact, or --db"
    return None


def _pending_option_refusal(
    kev_paths: Sequence[Path],
    inventory_paths: Sequence[Path],
    changes_paths: Sequence[Path],
    *,
    persisted: bool,
) -> str | None:
    """Return why a `changes pending` run names the wrong inputs, or None when it is fine."""

    if len(kev_paths) > 1:
        return f"changes pending takes one --kev catalog, not {len(kev_paths)}"
    if len(inventory_paths) > 1:
        return f"changes pending takes one --inventory file, not {len(inventory_paths)}"
    if len(changes_paths) > 1:
        return f"changes pending takes one --changes file, not {len(changes_paths)}"
    if not persisted and not changes_paths:
        return "changes pending needs --changes: a request is read from a change file or not at all"
    if not inventory_paths:
        source = "--db" if persisted else "--changes"
        return (
            f"changes pending {source} needs --inventory: a change is read against the "
            "inventory or not at all"
        )
    return None


def _report_source_conflict(args: argparse.Namespace, command_name: str) -> str | None:
    """Return why a `report` run names the wrong sources, or None when it is fine.

    A store already holds its artifacts, its evaluations, and the detection times an
    operator attested, so naming any of them alongside `--db` asks one run to honour two
    sources of truth. Naming neither leaves nothing to compile. The message names the
    command the operator ran, so a refusal reads back as their own invocation.

    `--kev`, `--inventory` and `--reporting` are absent from this list on purpose: no store
    holds a CISA KEV catalog, an information resource inventory or a reporting log, so each is
    a per-run input on both paths and never a second source of truth (ADR 0012, ADR 0015,
    ADR 0020).
    `--record-failed-imports` is on it because a store already recorded or refused its
    failures when `ingest` read them (ADR 0014). `--record-coverage-gaps` is on it because
    a report run never records a gap into a store; what a store holds is its own record
    (ADR 0015). `--changes` is on it because a compile from a store does not read a change
    file (ADR 0018). `--record-change-gaps` is on it for the reason `--record-coverage-gaps`
    is: `cases changes` records a change gap into a store, never a report run (ADR 0018).
    """

    named = [
        name
        for name, present in (
            ("artifacts", bool(args.artifacts)),
            ("--evaluations", args.evaluations is not None),
            ("--detected-at", args.detected_at is not None),
            ("--record-failed-imports", args.record_failed_imports),
            ("--record-coverage-gaps", args.record_coverage_gaps),
            ("--changes", bool(args.changes)),
            ("--record-change-gaps", args.record_change_gaps),
        )
        if present
    ]
    if args.db is not None and named:
        return f"report {command_name} takes either --db or {', '.join(named)}, never both"
    if args.db is None and not args.artifacts:
        return f"report {command_name} needs at least one artifact, or --db"
    return None


def _publish(
    stderr: TextIO,
    report: CompiledReport,
    *,
    output: Path | None,
    markdown: Path | None,
) -> int:
    """Write one compiled report to its destinations, all of them or none."""

    return _publish_rendered(
        stderr,
        report.diagnostics,
        report.to_json,
        output=output,
        twin=None if markdown is None else (markdown, report.to_markdown),
    )


def _publish_rendered(
    stderr: TextIO,
    diagnostics: Sequence[ReportDiagnostic],
    render_json: Callable[[], str],
    *,
    output: Path | None,
    twin: tuple[Path, Callable[[], str]] | None = None,
) -> int:
    """Write one document, and its twin if it has one, all of them or none."""

    _write_diagnostics(stderr, diagnostics)

    # A written report never carries an ERROR (ADR 0017 Decision 2). Every ERROR the
    # compiler builds raises `ReportCompileError` first, so no current input gets here.
    errors = sum(1 for item in diagnostics if item.level is DiagnosticLevel.ERROR)
    if errors:
        return _fail(
            stderr,
            "error_diagnostic_unpublished",
            f"the compiled report carries {errors} ERROR diagnostic(s) and was not written",
        )

    # Render everything before writing anything, so a failed second write cannot
    # leave a half-published pair of reports behind (ADR 0007 amendment).
    json_text = render_json()
    targets: list[tuple[Path, str]] = []
    if output is not None:
        targets.append((output, json_text))
    if twin is not None:
        destination, render_twin = twin
        targets.append((destination, render_twin()))

    # A symbolic-link destination is refused before anything is parsed or opened, because
    # the paths are all that decision needs.
    try:
        _write_all_or_nothing(targets)
    except OutputRollbackError as exc:
        return _fail(stderr, "output_rollback_failed", _rollback_message(exc))
    except OSError as exc:
        location = getattr(exc, "filename", None)
        return _fail(stderr, "output_write_failed", str(exc), location=location)

    if output is None:
        sys.stdout.write(_stdout_json(json_text))
    return 0


def _run_validate(args: argparse.Namespace) -> int:
    stderr = sys.stderr
    path = Path(args.report)
    try:
        size = path.stat().st_size
        if size > MAX_REPORT_BYTES:
            raise ReportDocumentError(
                f"report is {size} bytes; maximum is {MAX_REPORT_BYTES} bytes"
            )
        content = path.read_bytes()
    except OSError as exc:
        return _fail(stderr, "report_read_failed", str(exc), location=str(path))
    except ReportDocumentError as exc:
        return _fail(stderr, "report_too_large", str(exc), location=str(path))

    try:
        result = validate_bundled_report_bytes(ReportSchema(args.schema), content)
    except ReportDocumentError as exc:
        return _fail(stderr, "report_malformed", str(exc), location=str(path))

    provenance = result.provenance
    summary = f"{provenance.schema_id} {provenance.schema_version} {provenance.schema_sha256}"
    # The verdict also depends on the Common Definitions document the report schema
    # resolves into, which can move while the schema line stays byte-identical, so it
    # gets its own line after the unchanged first one, with the bundle commit last.
    definitions = result.definitions
    definitions_line = (
        f"definitions: {definitions.schema_id} {definitions.schema_version} "
        f"{definitions.schema_sha256} {definitions.commit}"
    )
    if result.is_valid:
        _say(f"valid: {summary}")
        _say(definitions_line)
        return 0
    for issue in result.issues:
        location = issue.instance_pointer or "<root>"
        _say(f"{location}: {issue.validator}: {issue.message}", file=stderr)
    _say(f"schema: {summary}", file=stderr)
    _say(definitions_line, file=stderr)
    return 1


@contextmanager
def _open_repository(path: Path) -> Iterator[EventRepository]:
    """Open one store for the duration of a command and always close it."""

    store = SQLiteEventStore(path)
    try:
        yield EventRepository(store)
    finally:
        store.close()


def _persisted_run(stream: TextIO, action: Callable[[], int]) -> int:
    """Run one command against the store, reporting a domain failure as one error line.

    The clauses are ordered most specific first, so a missing case is reported as a
    missing case rather than as unreadable history, and a version conflict is reported
    as a conflict rather than as an unavailable store.
    """

    try:
        return action()
    except ReportCompileError as exc:
        _write_diagnostics(stream, exc.diagnostics)
        return 1
    except CaseNotFoundError as exc:
        return _fail(stream, "case_not_found", str(exc))
    except EvaluationMatchError as exc:
        return _fail(stream, "evaluation_unmatched", str(exc))
    except EvaluationOrderError as exc:
        # The writer's lines are the report's lines for the same record, byte for byte.
        _write_diagnostics(stream, exc.diagnostics)
        return 1
    except ChangeConflictError as exc:
        return _fail(stream, "change_conflict", str(exc))
    except HistoryError as exc:
        return _fail(stream, "history_invalid", str(exc))
    except EventContractError as exc:
        return _fail(stream, "event_contract_invalid", str(exc))
    except EventConcurrencyError as exc:
        return _fail(stream, "store_conflict", str(exc))
    except EventPayloadLimitError as exc:
        return _fail(stream, "event_too_large", str(exc))
    except EventIntegrityError as exc:
        return _fail(stream, "store_integrity", str(exc))
    except EventStoreError as exc:
        return _fail(stream, "store_unavailable", str(exc))
    except ReportInputError as exc:
        return _fail(stream, "invalid_input", str(exc))
    except OSError as exc:
        location = getattr(exc, "filename", None)
        return _fail(stream, "store_unavailable", str(exc), location=location)


def _refuse_missing_store(stream: TextIO, database: Path) -> int | None:
    """Refuse a command whose store must already exist, creating nothing.

    Opening a SQLite path that holds no file makes an empty database, so a typo in
    `--db` would otherwise be answered with an empty report, or with a correlation
    that found nothing to correlate, and a new file where the operator had none.
    `ingest` is the one command that may create a store.
    """

    if database.is_file():
        return None
    return _fail(
        stream,
        "store_missing",
        f"no event store at {str(database)!r}; only ingest creates one",
    )


def _refuse_dangling_store_link(stream: TextIO, database: Path) -> int | None:
    """Refuse an `ingest --db` path that is a symbolic link with nothing behind it.

    `Path.exists` follows links, so a dangling one reads as a path with no store, and the
    run builds a store beside it and then fails to publish: `os.link` refuses a name the
    link already occupies, and the operator is told a store appeared meanwhile, which is
    not what happened. A link pointing at a real store is not refused; that store is
    opened in place, through the link, as any other existing store is.
    """

    if not database.is_symlink() or database.exists():
        return None
    return _fail(
        stream,
        "store_unavailable",
        f"the store path is a symbolic link to {_link_target(database)!r}, which does not "
        "exist; point the link at a store, or name the store itself",
        location=str(database),
    )


def _link_target(link: Path) -> str:
    """Return what one symbolic link points at, or a placeholder when it cannot be read."""

    try:
        return os.readlink(link)
    except OSError:
        return "an unreadable path"


def _metadata(args: argparse.Namespace) -> EventMetadata:
    """Build the one metadata envelope every event of this invocation carries.

    `EventMetadata` mints a fresh run identifier per instance, so building it once per
    invocation is what makes a run's events findable together.
    """

    return EventMetadata(actor=args.actor)


def _now() -> datetime:
    """Return the current UTC instant at second precision."""

    return datetime.now(UTC).replace(microsecond=0)


def _instant(value: str | None, flag: str) -> datetime:
    """Return the instant a flag names, or the current UTC instant at second precision."""

    if value is None:
        return _now()
    return parse_rfc3339(value, flag)


def _cases_missing_detection(cases: Sequence[CaseState]) -> tuple[str, ...]:
    """Return the cases that carry no attestation and no source timestamp at all.

    A case with no links at all is still missing a detection time, so it is selected. A
    case that already carries an attestation is not missing one, whatever that
    attestation says, so revising it is an explicit `--case` decision rather than
    something a sweep does on the operator's behalf.
    """

    return tuple(
        case.tracking_id
        for case in cases
        if case.attestation is None and all(link.observed_at is None for link in case.links)
    )


def _case_table(cases: Sequence[CaseState]) -> tuple[str, ...]:
    """Render the case listing, header first, sized to its widest cell per column.

    A listing with no gap case keeps `CASE_COLUMNS` alone, byte for byte; one with a coverage
    or change gap case adds `GAP_CONTEXT_COLUMN` last (ADR 0015 amendment 2026-10-26, ADR
    0018).
    """

    gaps_listed = any(case.source_type in _GAP_CASE_SOURCE_TYPES for case in cases)
    columns = (*CASE_COLUMNS, GAP_CONTEXT_COLUMN) if gaps_listed else CASE_COLUMNS
    rows = [_case_row(case, gaps_listed) for case in cases]
    widths = [
        max([len(header), *(len(row[index]) for row in rows)])
        for index, (header, _) in enumerate(columns)
    ]
    headers = tuple(header for header, _ in columns)
    return tuple(_case_line(values, widths, columns) for values in (headers, *rows))


def _case_row(case: CaseState, gaps_listed: bool) -> tuple[str, ...]:
    """Return one case's cells, in `CASE_COLUMNS` order, then its gap context key if listed."""

    resources = {(link.resource_type, link.resource_id) for link in case.links}
    evaluation = case.current_evaluation
    disposition = case.disposition
    cells = (
        case.tracking_id,
        case.provider_tracking_id or "-",
        case.source_record_id,
        str(len(resources)),
        str(case.evaluation_count),
        "-" if evaluation is None else str(int(evaluation.pain)),
        "active" if disposition is None else disposition.status.value,
    )
    if not gaps_listed:
        return cells
    is_gap = case.source_type in _GAP_CASE_SOURCE_TYPES
    return (*cells, case.context_key if is_gap else "-")


def _case_line(
    values: Sequence[str], widths: Sequence[int], columns: Sequence[tuple[str, bool]]
) -> str:
    cells = [
        value.rjust(width) if numeric else value.ljust(width)
        for value, width, (_, numeric) in zip(values, widths, columns, strict=True)
    ]
    return "  ".join(cells).rstrip()


def _fault_message(fault: IntegrityFault) -> str:
    """Fold the offending sequence into a fault's message when it names one."""

    if fault.sequence is None:
        return fault.message
    return f"sequence {fault.sequence}: {fault.message}"


def _as_report_diagnostics(
    diagnostics: Sequence[IngestDiagnostic],
    location: str,
) -> tuple[ReportDiagnostic, ...]:
    """Render ingest diagnostics the way the report path renders them.

    The artifact name stands in for a diagnostic that names no location, so what an
    operator reads never depends on the directory the artifact was read from.
    """

    return tuple(
        ReportDiagnostic(
            level=item.level,
            code=item.code,
            message=item.message,
            location=item.location or location,
        )
        for item in diagnostics
    )


def _refuse_input_overwrite(
    *,
    outputs: Sequence[Path | None],
    inputs: Sequence[Path],
) -> None:
    resolved_inputs = {_resolved(item): item for item in inputs}
    written: dict[Path, Path] = {}
    for target in outputs:
        if target is None:
            continue
        resolved = _resolved(target)
        source = resolved_inputs.get(resolved)
        if source is not None:
            raise ValueError(f"refusing to overwrite the input file {source}")
        if resolved in written:
            raise ValueError(f"refusing to write two outputs to the same file {target}")
        written[resolved] = target


def _resolved(path: Path) -> Path:
    """Return a path with its links followed as far as they go, on every interpreter.

    `Path.resolve` raises `RuntimeError` on a symbolic-link loop on Python 3.11 and returns
    the path on 3.13 and later. `os.path.realpath` returns it on all of them, so a loop
    reaches the read that refuses it with a code rather than a traceback.
    """

    return Path(os.path.realpath(path))


class OutputRollbackError(Exception):
    """A failed publication could not be undone, so the destinations are left mixed.

    Carries the failure that stopped the publication and every destination still holding
    this run's content, each with the keeper that holds what it held before (or None when
    this run created the destination and could not remove it again) and the error the
    rollback itself raised for that destination. Those keepers are the only remaining copy
    of the previous reports, so they stay on disk (ADR 0007 amendment).
    """

    def __init__(
        self,
        cause: OSError,
        stranded: Sequence[tuple[Path, Path | None, OSError]],
    ) -> None:
        self.cause = cause
        self.stranded: tuple[tuple[Path, Path | None, OSError], ...] = tuple(stranded)
        super().__init__(str(cause))


def _rollback_message(failure: OutputRollbackError) -> str:
    """Word the one line an operator reads when the outputs could not be put back.

    Each destination carries the error that stopped its own restore. A permission problem
    and a full filesystem call for different remedies, and the original write failure is
    not necessarily the reason the rollback failed too, so naming only the first would
    send the operator after the wrong one.
    """

    stranded = "; ".join(
        (
            f"{destination} holds this run's content and what it held before is kept at "
            f"{keeper} (restore failed: {error})"
            if keeper is not None
            else f"{destination} holds this run's content, which this run created and "
            f"could not remove again (removal failed: {error})"
        )
        for destination, keeper, error in failure.stranded
    )
    return (
        f"{failure.cause}, and putting the outputs back failed as well: {stranded}. "
        "Restore each destination by hand from the file kept beside it."
    )


def _symlink_destination(destinations: Sequence[Path | None]) -> Path | None:
    """Return the first destination that is a symbolic link, or None when none is.

    Publishing replaces a destination and restores it from a copy of its bytes, which
    would follow the link on the way in and replace the link itself on the way back: the
    content would survive and the link would not. `Path.is_symlink` does not follow the
    link, so a dangling one is refused too (ADR 0007 amendment).

    The check runs on the paths alone, so a `report` command can make it before it
    parses an artifact or opens a store: refusing a destination the run was never going
    to be allowed to write should not cost the operator a compile first.
    """

    for destination in destinations:
        if destination is not None and destination.is_symlink():
            return destination
    return None


def _refuse_symlink_output(stream: TextIO, destinations: Sequence[Path | None]) -> int | None:
    """Refuse a run with a symbolic-link destination, or return None when it has none."""

    linked = _symlink_destination(destinations)
    if linked is None:
        return None
    return _fail(
        stream,
        "output_is_symlink",
        "the output destination is a symbolic link; publishing replaces a destination "
        "and restores it from a copy of its bytes, which would keep the content and "
        "lose the link",
        location=str(linked),
    )


def _write_all_or_nothing(targets: Sequence[tuple[Path, str]]) -> None:
    """Write every output, or none of them.

    Each destination is staged in a temporary file beside it and fsynced, and every
    destination that already exists is preserved beside itself, before any destination
    is replaced. Two renames cannot be one atomic step, so the rule is made good by
    rollback: a replace that fails restores every destination this run had already
    replaced, removes the ones this run created, and leaves no temporary behind. A
    failed Markdown write therefore leaves the previous JSON exactly as it was, and a
    failed JSON write leaves the previous Markdown (ADR 0007 amendment).

    A rollback can fail too. When it does, every destination it could not put back keeps
    the copy of its previous content beside it and `OutputRollbackError` names both, so a
    mixed pair of outputs is reported and recoverable rather than silent and lost.

    What two renames still cannot promise is power-failure atomicity across two paths;
    a crash between them leaves one destination updated, which the next run overwrites.
    """

    staged = _stage(targets)
    preserved: list[Path | None] = []
    try:
        for _, destination in staged:
            preserved.append(_preserve(destination))
    except OSError:
        _remove_preserved(preserved)
        _discard(staged)
        raise

    published = 0
    try:
        for temporary, destination in staged:
            os.replace(temporary, destination)
            published += 1
    except OSError as exc:
        stranded = _roll_back(staged[:published], preserved[:published])
        _discard(staged)
        # Every keeper but the ones still holding a destination's previous content: those
        # are what the operator recovers from, so removing them is what the message below
        # would be apologising for.
        kept = {keeper for _, keeper, _ in stranded if keeper is not None}
        _remove_preserved([keeper for keeper in preserved if keeper not in kept])
        if stranded:
            raise OutputRollbackError(exc, stranded) from exc
        raise
    _remove_preserved(preserved)


def _stage(targets: Sequence[tuple[Path, str]]) -> tuple[tuple[Path, Path], ...]:
    """Write every output to a fsynced temporary file beside its own destination."""

    staged: list[tuple[Path, Path]] = []
    try:
        for destination, content in targets:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=destination.parent,
                prefix=f".{destination.name}.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                # Recorded before the write, so a write that fails still has its file removed.
                staged.append((Path(handle.name), destination))
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
    # Any failure, not only OSError: text that cannot be encoded fails in the write.
    except BaseException:
        _discard(staged)
        raise
    return tuple(staged)


def _preserve(destination: Path) -> Path | None:
    """Copy one existing destination beside itself, or return None when it has none.

    The copy is what a failed publication is restored from. Bytes are copied rather than
    hard linked so the rollback still works on a filesystem that has no links, and a
    report is bounded by `MAX_REPORT_BYTES`, so the copy is cheap.
    """

    if not destination.exists():
        return None
    handle, name = tempfile.mkstemp(
        dir=destination.parent, prefix=f".{destination.name}.", suffix=".keep"
    )
    os.close(handle)
    keeper = Path(name)
    try:
        shutil.copyfile(destination, keeper)
    except OSError:
        keeper.unlink(missing_ok=True)
        raise
    return keeper


def _roll_back(
    published: Sequence[tuple[Path, Path]],
    preserved: Sequence[Path | None],
) -> tuple[tuple[Path, Path | None, OSError], ...]:
    """Put back every destination this run had already replaced.

    A destination that existed before the run is restored from its preserved copy; one
    that did not is removed, since this run is the only thing that created it. Whatever
    could not be put back is returned, each destination with the keeper that still holds
    its previous content and with the error that stopped its own restore, so the caller
    can keep that keeper and name all three in its error. Suppressing a failed restore and
    then deleting the keeper left the operator with new JSON beside old Markdown, no copy
    of either previous file, and not a word about it (ADR 0007 amendment).
    """

    stranded: list[tuple[Path, Path | None, OSError]] = []
    for (_, destination), keeper in zip(published, preserved, strict=True):
        try:
            if keeper is None:
                destination.unlink(missing_ok=True)
            else:
                os.replace(keeper, destination)
        except OSError as exc:
            stranded.append((destination, keeper, exc))
    return tuple(stranded)


def _remove_preserved(preserved: Sequence[Path | None]) -> None:
    """Remove every preserved copy still on disk, restored or not."""

    for keeper in preserved:
        if keeper is not None:
            with suppress(OSError):
                keeper.unlink(missing_ok=True)


def _discard(staged: Sequence[tuple[Path, Path]]) -> None:
    for temporary, _ in staged:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)


_NON_ASCII = re.compile("[^\x00-\x7f]")


def _stdout_json(text: str) -> str:
    """Return JSON text that stdout can encode, as the same document.

    JSON keeps every character outside ASCII inside a string, so one stdout cannot encode is
    written as a JSON escape instead, and an encodable document is written unchanged.
    """

    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        text.encode(encoding)
    except UnicodeEncodeError:
        return _NON_ASCII.sub(_json_escape, text)
    return text


def _json_escape(match: re.Match[str]) -> str:
    code = ord(match.group())
    if code < 0x10000:
        return f"\\u{code:04x}"
    code -= 0x10000
    return f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}"


def _write_diagnostics(stream: TextIO, diagnostics: Sequence[ReportDiagnostic]) -> None:
    for diagnostic in diagnostics:
        _say(diagnostic.render(), file=stream)


def _fail(stream: TextIO, code: str, message: str, location: str | None = None) -> int:
    diagnostic = ReportDiagnostic(
        level=DiagnosticLevel.ERROR,
        code=code,
        message=message,
        location=location,
    )
    _say(diagnostic.render(), file=stream)
    return 1
