"""SQLite-backed append-only event history for ComplyRoll.

The event store owns persistence mechanics only. Domain models and policy code do not
import SQLite types, and disposable projections are rebuilt from the ordered event log.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from typing import Any, Self
from urllib.parse import quote
from uuid import uuid4

SCHEMA_VERSION = 1
#: The newest schema this build opens. A store is still created at `SCHEMA_VERSION`, and
#: an append that needs a newer schema marks the store forward inside its own transaction,
#: so a store that never needs schema 2 stays readable by a build that knows only 1, one
#: that never needs schema 3 by a build that knows only 2, one that never needs schema 4 by a
#: build that knows only 3, one that never needs schema 5 by a build that knows only 4, one that
#: never needs schema 6 by a build that knows only 5, one that never needs schema 7 by a build
#: that knows only 6, one that never needs schema 8 by a build that knows only 7, and one that
#: never needs schema 9 by a build that knows only 8. None adds a schema object: schema 2 marks a
#: store that holds failure streams (ADR 0014), schema 3 one that holds a held failure (ADR 0014,
#: amendment 2026-10-13), schema 4 one that holds a coverage gap (ADR 0015), schema 5 one that
#: holds a change stream, schema 6 one that holds a change gap (both ADR 0018), schema 7 one that
#: holds a response gap, schema 8 one that holds a planned response gap head (both ADR 0019), and
#: schema 9 one that holds a reporting lapse head (ADR 0020).
SUPPORTED_SCHEMA_VERSION = 9
_MIGRATION_DESCRIPTIONS: Mapping[int, str] = {
    1: "append-only event history and projection checkpoints",
    2: "failure streams, ADR 0014",
    3: "held failures, ADR 0014 amendment 2026-10-13",
    4: "coverage gaps, ADR 0015",
    5: "change streams, ADR 0018",
    6: "change gap streams, ADR 0018",
    7: "response gap streams, ADR 0019",
    8: "planned response gap heads, ADR 0019",
    9: "reporting lapse heads, ADR 0020",
}
APPLICATION_ID = 0x43524F4C  # ASCII "CROL"
MAX_EVENTS_PER_APPEND = 1_000
MAX_EVENT_JSON_BYTES = 1 * 1024 * 1024
MAX_EVENT_JSON_DEPTH = 64
MAX_EVENT_JSON_VALUES = 100_000
MAX_READ_BATCH = 10_000

_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")


class EventStoreError(RuntimeError):
    """Base error for event-store failures visible to callers."""


class EventStoreBusyError(EventStoreError):
    """Raised when SQLite reports the database is locked or busy.

    Callers may retry the same operation; the store connection is left usable and
    outside any transaction.
    """


class UnsupportedSchemaError(EventStoreError):
    """Raised when a database is not a supported ComplyRoll store."""


class EventConcurrencyError(EventStoreError):
    """Raised when an append uses a stale expected stream version."""

    def __init__(self, stream_id: str, expected: int, actual: int) -> None:
        self.stream_id = stream_id
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"stream {stream_id!r} expected version {expected}, but current version is {actual}"
        )


class EventConflictError(EventStoreError):
    """Raised when an event identifier or stream version is already present."""


class EventIntegrityError(EventStoreError):
    """Raised when stored history is corrupt, tampered with, or missing rows.

    ``sequence`` carries the global sequence of the offending row when one can be
    identified, so callers can locate the damage without rescanning history.
    """

    def __init__(self, message: str, *, sequence: int | None = None) -> None:
        self.sequence = sequence
        super().__init__(message)


class EventPayloadLimitError(ValueError):
    """Raised when an event's payload or metadata passes a store cap: size, depth, or values.

    It stays a ``ValueError``, as the caps raised before it had a type of its own.
    """


class ProjectionConcurrencyError(EventStoreError):
    """Raised when a projection checkpoint compare-and-swap fails."""

    def __init__(self, name: str, expected: int, actual: int) -> None:
        self.name = name
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"projection {name!r} expected sequence {expected}, but checkpoint is {actual}"
        )


@dataclass(frozen=True, slots=True)
class NewEvent:
    """One event to append to a stream.

    Payload and metadata must be JSON objects. They are validated and copied into
    canonical JSON at append time so later caller mutation cannot alter stored history.
    """

    event_type: str
    occurred_at: datetime
    payload: Mapping[str, Any]
    metadata: Mapping[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: f"evt-{uuid4()}")
    event_version: int = 1

    def __post_init__(self) -> None:
        _require_name(self.event_id, "event_id")
        _require_name(self.event_type, "event_type")
        _require_positive_integer(self.event_version, "event_version")
        _format_timestamp(self.occurred_at, "occurred_at")


@dataclass(frozen=True, slots=True)
class EventRecord:
    """One immutable event envelope read from durable history."""

    sequence: int
    event_id: str
    stream_id: str
    stream_version: int
    event_type: str
    event_version: int
    occurred_at: datetime
    recorded_at: datetime
    payload: dict[str, Any]
    metadata: dict[str, Any]
    payload_sha256: str


@dataclass(frozen=True, slots=True)
class ProjectionCheckpoint:
    """Last global event sequence consumed by one disposable projection."""

    name: str
    last_sequence: int
    updated_at: datetime | None


@dataclass(frozen=True, slots=True)
class IntegrityFault:
    """One integrity problem found by `verify_history`.

    ``sequence`` locates the offending row when one can be identified, and is None for
    a fault that belongs to the database rather than to a single event.
    """

    sequence: int | None
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class IntegrityReport:
    """The outcome of one full walk of stored history."""

    ok: bool
    checked_events: int
    faults: tuple[IntegrityFault, ...]

    def render(self) -> str:
        """Return a single-line summary suitable for a command's output."""

        if self.ok:
            return f"ok: {self.checked_events} event(s) verified"
        return f"faults: {len(self.faults)} problem(s) in {self.checked_events} verified event(s)"


_SCHEMA_V1 = (
    """
    CREATE TABLE complyroll_schema_migrations (
        version INTEGER PRIMARY KEY,
        description TEXT NOT NULL,
        applied_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE events (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE CHECK (length(trim(event_id)) > 0),
        stream_id TEXT NOT NULL CHECK (length(trim(stream_id)) > 0),
        stream_version INTEGER NOT NULL CHECK (stream_version >= 1),
        event_type TEXT NOT NULL CHECK (length(trim(event_type)) > 0),
        event_version INTEGER NOT NULL CHECK (event_version >= 1),
        occurred_at TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
        UNIQUE (stream_id, stream_version)
    )
    """,
    "CREATE INDEX events_stream_sequence_idx ON events (stream_id, stream_version)",
    "CREATE INDEX events_type_sequence_idx ON events (event_type, sequence)",
    """
    CREATE TRIGGER events_reject_update
    BEFORE UPDATE ON events
    BEGIN
        SELECT RAISE(ABORT, 'ComplyRoll event history is append-only');
    END
    """,
    """
    CREATE TRIGGER events_reject_delete
    BEFORE DELETE ON events
    BEGIN
        SELECT RAISE(ABORT, 'ComplyRoll event history is append-only');
    END
    """,
    """
    CREATE TABLE projection_checkpoints (
        projection_name TEXT PRIMARY KEY CHECK (length(trim(projection_name)) > 0),
        last_sequence INTEGER NOT NULL CHECK (last_sequence >= 0),
        updated_at TEXT NOT NULL
    )
    """,
)

_CREATE_OBJECT_PATTERN = re.compile(
    r"CREATE\s+(TABLE|INDEX|TRIGGER)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)


_WHITESPACE_PATTERN = re.compile(r"\s+")


def _normalize_sql(sql: str) -> str:
    """Collapse whitespace and case so stored DDL can be compared with the source DDL."""

    return _WHITESPACE_PATTERN.sub(" ", sql).strip().rstrip(";").lower()


def _expected_schema() -> dict[tuple[str, str], str]:
    """Derive ``(type, name) -> normalized DDL`` for every object a healthy store must expose."""

    expected: dict[tuple[str, str], str] = {}
    for statement in _SCHEMA_V1:
        match = _CREATE_OBJECT_PATTERN.search(statement)
        if match is None:  # pragma: no cover - guards against future DDL edits
            raise EventStoreError("schema statement does not create a named object")
        expected[(match.group(1).lower(), match.group(2))] = _normalize_sql(statement)
    return expected


EXPECTED_SCHEMA = _expected_schema()
EXPECTED_SCHEMA_OBJECTS = frozenset(EXPECTED_SCHEMA)


class SQLiteEventStore:
    """Append-only SQLite event log with optimistic stream concurrency."""

    def __init__(
        self,
        database: str | Path,
        *,
        clock: Callable[[], datetime] | None = None,
        busy_timeout_ms: int = 5000,
    ) -> None:
        _require_positive_integer(busy_timeout_ms, "busy_timeout_ms")
        self.database = str(database)
        self.busy_timeout_ms = busy_timeout_ms
        self._clock = clock or (lambda: datetime.now(UTC))
        self._transaction_depth = 0
        try:
            connection = sqlite3.connect(self.database, isolation_level=None)
        except sqlite3.Error as exc:
            raise _database_open_error(exc) from exc
        self._connection: sqlite3.Connection | None = connection
        self._connection.row_factory = sqlite3.Row

        try:
            self._configure_connection()
            self._initialize_schema()
        except Exception:
            self.close()
            raise

    @classmethod
    def open_for_verification(
        cls,
        database: str | Path,
        *,
        busy_timeout_ms: int = 5000,
    ) -> Self:
        """Open an existing store read-only so `verify_history` can describe a damaged file.

        The normal constructor refuses a database whose schema objects, migration record,
        sequence counter, or history contiguity are wrong, which makes exactly those faults
        impossible to report.
        This path applies the same connection-scoped pragmas but runs no verification and
        creates no schema, and SQLite itself is opened read-only, so inspecting a file never
        changes it. A path with no file behind it is an error, never a new empty database.

        The store this returns is for reading only: every write, `append` included, is
        refused by SQLite. Use the constructor for anything that must record history.
        """

        _require_positive_integer(busy_timeout_ms, "busy_timeout_ms")
        path = Path(database)
        if not path.is_file():
            raise EventStoreError(f"could not open the database: no file at {str(database)!r}")

        store = cls.__new__(cls)
        store.database = str(database)
        store.busy_timeout_ms = busy_timeout_ms
        store._clock = lambda: datetime.now(UTC)
        store._transaction_depth = 0
        store._connection = None
        try:
            connection = sqlite3.connect(_read_only_uri(path), uri=True, isolation_level=None)
        except sqlite3.Error as exc:
            raise _database_open_error(exc) from exc
        store._connection = connection
        connection.row_factory = sqlite3.Row

        try:
            store._configure_read_only_connection()
        except Exception:
            store.close()
            raise
        return store

    def _configure_connection(self) -> None:
        """Apply the durability and safety pragmas every writable connection requires."""

        connection = self._require_open()
        try:
            self._configure_shared_pragmas(connection)
            journal_mode = self._enable_write_ahead_logging(connection)
            connection.execute("PRAGMA synchronous = FULL")
        except (sqlite3.DatabaseError, UnicodeDecodeError) as exc:
            raise _database_open_error(exc) from exc

        allowed = {"wal", "memory"} if _is_memory_database(self.database) else {"wal"}
        if journal_mode not in allowed:
            raise EventStoreError(
                f"database refused write-ahead logging and reports journal mode {journal_mode!r}"
            )

    def _configure_read_only_connection(self) -> None:
        """Apply only the pragmas that cannot write, then prove the header is readable.

        The journal-mode switch and `PRAGMA synchronous` are deliberately absent: the first
        rewrites the file header on a store that is not already in WAL mode, and the second
        only governs writes this connection cannot make.
        """

        connection = self._require_open()
        try:
            self._configure_shared_pragmas(connection)
            connection.execute("PRAGMA user_version").fetchone()
        except sqlite3.DatabaseError as exc:
            raise _database_open_error(exc) from exc

    def _configure_shared_pragmas(self, connection: sqlite3.Connection) -> None:
        """Set the connection-scoped pragmas that never touch the database file."""

        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
        connection.execute("PRAGMA trusted_schema = OFF")

    def _enable_write_ahead_logging(self, connection: sqlite3.Connection) -> str:
        """Switch the file to WAL once, retrying while another opener holds the lock.

        Changing the journal mode needs exclusive access and SQLite does not apply the
        busy handler to it, so a second process opening a brand-new store at the same
        moment would otherwise fail immediately. Reading the mode needs no lock, so an
        established WAL file never attempts the switch at all.
        """

        current = str(connection.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        if current == "wal":
            return current
        deadline = time.monotonic() + self.busy_timeout_ms / 1000
        while True:
            try:
                row = connection.execute("PRAGMA journal_mode = WAL").fetchone()
            except sqlite3.OperationalError as exc:
                if not _is_busy_error(exc) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.005)
                continue
            return "unknown" if row is None else str(row[0]).lower()

    def __enter__(self) -> Self:
        self._require_open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the database connection. Calling close more than once is safe."""

        if self._connection is not None:
            self._connection.close()
            self._connection = None

    @property
    def schema_version(self) -> int:
        """Return the initialized store schema version."""

        connection = self._require_open()
        with _sqlite_errors("could not read the schema version"):
            return int(connection.execute("PRAGMA user_version").fetchone()[0])

    @property
    def journal_mode(self) -> str:
        """Return the active SQLite journal mode, normally ``wal``."""

        connection = self._require_open()
        with _sqlite_errors("could not read the journal mode"):
            return str(connection.execute("PRAGMA journal_mode").fetchone()[0]).lower()

    @property
    def latest_sequence(self) -> int:
        """Return the most recently committed global sequence, or zero."""

        connection = self._require_open()
        with _sqlite_errors("could not read event history"):
            row = connection.execute("SELECT COALESCE(MAX(sequence), 0) FROM events").fetchone()
        return int(row[0])

    def current_stream_version(self, stream_id: str) -> int:
        """Return the current version for one stream, or zero if it is new."""

        _require_name(stream_id, "stream_id")
        connection = self._require_open()
        with _sqlite_errors("could not read event history"):
            return self._current_stream_version(connection, stream_id)

    @contextmanager
    def transaction(self) -> Iterator[Self]:
        """Hold one write transaction open across several store calls.

        ``BEGIN IMMEDIATE`` is taken once on entry, so a second writer contends here rather
        than half way through the work, and every ``append`` or projection update made inside
        the block joins this transaction instead of opening its own. They commit together
        when the block ends normally and none of them survives an exception, which is what
        keeps a check made at the top of the block true at the bottom. Reads inside the block
        run on the same connection, so they see the writes the block has already made.

        Failures are mapped exactly as they are for a single append: contention becomes
        ``EventStoreBusyError``, and a rollback that itself fails closes the connection and
        leaves the store reporting itself closed rather than trusted.

        Nesting is refused. A second ``transaction()`` on the same store raises
        ``EventStoreError`` instead of opening an inner scope whose commit would not be one.
        """

        if self._transaction_depth:
            raise EventStoreError("the store is already inside a transaction")
        connection = self._require_open()
        with _write_transaction(connection, on_unrecoverable=self._abandon_connection):
            self._transaction_depth += 1
            try:
                yield self
            finally:
                self._transaction_depth -= 1

    @property
    def in_transaction(self) -> bool:
        """Return True while a `transaction()` block is open on this store."""

        return self._transaction_depth > 0

    def append(
        self,
        stream_id: str,
        events: Sequence[NewEvent],
        *,
        expected_version: int,
        requires_schema: int = SCHEMA_VERSION,
    ) -> tuple[EventRecord, ...]:
        """Atomically append events if the stream is at ``expected_version``.

        Inside a `transaction()` block the append joins that transaction, so the records it
        returns are durable only once the block commits.

        ``requires_schema`` is the schema the caller's events need. A store below it is
        marked forward, its migration records and ``user_version`` together, in the same
        transaction as the events, so a rollback leaves the store exactly as it was. The
        store still knows nothing about what an event means; the caller says what it needs.
        """

        _require_name(stream_id, "stream_id")
        _require_nonnegative_integer(expected_version, "expected_version")
        _require_supported_schema(requires_schema)
        pending = tuple(events)
        if not pending:
            raise ValueError("events must contain at least one event")
        if len(pending) > MAX_EVENTS_PER_APPEND:
            raise ValueError(f"events must contain at most {MAX_EVENTS_PER_APPEND} events")
        if any(not isinstance(event, NewEvent) for event in pending):
            raise TypeError("events must contain only NewEvent instances")
        event_ids = [event.event_id for event in pending]
        if len(set(event_ids)) != len(event_ids):
            raise EventConflictError("one append batch cannot contain duplicate event identifiers")

        connection = self._require_open()
        with (
            _sqlite_errors("could not append to event history"),
            self._transaction(connection),
        ):
            self._require_sequence_counter_intact(connection)
            self._require_history_contiguous(connection, stream_id=stream_id)
            actual_version = self._current_stream_version(connection, stream_id)
            if actual_version != expected_version:
                raise EventConcurrencyError(stream_id, expected_version, actual_version)
            self._mark_schema(connection, requires_schema)

            recorded_text = _format_timestamp(self._clock(), "recorded_at")
            recorded_at = _parse_timestamp(recorded_text, "recorded_at")
            appended: list[EventRecord] = []

            for offset, event in enumerate(pending, start=1):
                payload_json = _canonical_json_object(event.payload, "payload")
                metadata_json = _canonical_json_object(event.metadata, "metadata")
                payload_sha256 = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
                occurred_text = _format_timestamp(event.occurred_at, "occurred_at")
                stream_version = actual_version + offset

                try:
                    cursor = connection.execute(
                        """
                        INSERT INTO events (
                            event_id,
                            stream_id,
                            stream_version,
                            event_type,
                            event_version,
                            occurred_at,
                            recorded_at,
                            payload_json,
                            metadata_json,
                            payload_sha256
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            event.event_id,
                            stream_id,
                            stream_version,
                            event.event_type,
                            event.event_version,
                            occurred_text,
                            recorded_text,
                            payload_json,
                            metadata_json,
                            payload_sha256,
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    raise _insert_refusal(event.event_id, exc) from exc
                if cursor.lastrowid is None:
                    raise EventStoreError("SQLite did not report a sequence for the event")

                appended.append(
                    EventRecord(
                        sequence=int(cursor.lastrowid),
                        event_id=event.event_id,
                        stream_id=stream_id,
                        stream_version=stream_version,
                        event_type=event.event_type,
                        event_version=event.event_version,
                        occurred_at=_parse_timestamp(occurred_text, "occurred_at"),
                        recorded_at=recorded_at,
                        payload=json.loads(payload_json),
                        metadata=json.loads(metadata_json),
                        payload_sha256=payload_sha256,
                    )
                )

        return tuple(appended)

    def read_all(
        self,
        *,
        after_sequence: int = 0,
        limit: int = 500,
    ) -> tuple[EventRecord, ...]:
        """Read one ordered page from the global event log."""

        _require_nonnegative_integer(after_sequence, "after_sequence")
        _require_read_limit(limit)
        connection = self._require_open()
        with _sqlite_errors("could not read event history"):
            rows = connection.execute(
                "SELECT * FROM events WHERE sequence > ? ORDER BY sequence LIMIT ?",
                (after_sequence, limit),
            ).fetchall()
        records = tuple(_event_from_row(row) for row in rows)
        _require_contiguous_sequences(records, after_sequence)
        return records

    def read_stream(
        self,
        stream_id: str,
        *,
        after_version: int = 0,
        limit: int = 500,
    ) -> tuple[EventRecord, ...]:
        """Read one ordered page from a single event stream."""

        _require_name(stream_id, "stream_id")
        _require_nonnegative_integer(after_version, "after_version")
        _require_read_limit(limit)
        connection = self._require_open()
        with _sqlite_errors("could not read event history"):
            rows = connection.execute(
                """
                SELECT *
                FROM events
                WHERE stream_id = ? AND stream_version > ?
                ORDER BY stream_version
                LIMIT ?
                """,
                (stream_id, after_version, limit),
            ).fetchall()
        records = tuple(_event_from_row(row) for row in rows)
        _require_contiguous_stream_versions(records, stream_id, after_version)
        return records

    def holds_stream_with_prefix(self, prefix: str) -> bool:
        """Return whether any stream id starts with `prefix`, without reading a stream."""

        _require_name(prefix, "prefix")
        connection = self._require_open()
        # The stream-version index answers a range; LIKE and its case folding would not use it.
        limit = f"{prefix[:-1]}{chr(ord(prefix[-1]) + 1)}"
        with _sqlite_errors("could not read event history"):
            row = connection.execute(
                "SELECT 1 FROM events WHERE stream_id >= ? AND stream_id < ? LIMIT 1",
                (prefix, limit),
            ).fetchone()
        return row is not None

    def verify_history(self) -> IntegrityReport:
        """Walk the whole log and report every integrity fault instead of raising one.

        The checks are the ones the read path performs one page at a time, plus the two
        that only a full walk can make: every payload digest, global sequence
        contiguity, per-stream version contiguity, the AUTOINCREMENT counter against the
        last stored row, and the stored schema definitions against the source DDL. A
        fault is collected, never raised, so a damaged store can still be described. A
        SQLite failure (unreadable file, I/O error, a schema it cannot load) is still an error,
        not a fault.

        Faults arrive in a fixed order: schema objects sorted by ``(type, name)``, then the
        schema objects holding text that is not UTF-8 in `sqlite_master` order, then the
        header's schema marker and then its application id, then the migration record, then
        the projection checkpoints by name, then the sequence counter, then rows by ascending
        sequence. A store opened through `open_for_verification` reaches the schema, header,
        migration and counter faults, which the normal constructor refuses to open at all.
        A store whose only fault is a checkpoint opens normally, and only verify reports it.
        A file holding no schema objects at schema 0 has its marker left alone and its
        application id judged only when it is not 0, so a file the open would initialize
        reports only its missing objects. When the `events` table is itself gone
        the schema faults are reported and the walk is skipped rather than letting SQLite
        raise. A table rebuilt without a column `append` writes, or so `sequence` holds
        anything but an integer, is treated the same way, because the walk reads each row by
        those column names and the counter check and the walk both order and count by that
        integer. The migration table is read only when it is present with its `version`
        column, and only an integer there counts as a record, as `_mark_schema` writes it.
        The walk's first page has no lower bound, so a row numbered below 1, which every
        other command refuses at open, is checked like any other and reported as
        `sequence_gap`. A row holding text that is not valid UTF-8 in any column, which every
        other command refuses on read, is reported once as `event_text_invalid`, and the walk
        goes on past it.
        """

        connection = self._require_open()
        faults: list[IntegrityFault] = []
        checked = 0
        # Text that is not UTF-8 reads as a stand-in, so a fault names it where `sqlite3`'s
        # own decode would end the walk.
        with (
            _sqlite_errors("could not verify event history"),
            _undecodable_text_read(connection),
        ):
            if sqlite3.sqlite_version_info >= _TRIGGERS_UNPARSED_READ_ONLY:
                schema_rows = _stored_schema_rows(connection)
                page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
                _require_loadable_schema(schema_rows, page_count)
            present = self._schema_objects(connection)
            faults.extend(self._schema_faults(connection))
            faults.extend(self._schema_text_faults(connection))
            faults.extend(self._header_faults(connection, present))
            faults.extend(self._migration_faults(connection, present))
            faults.extend(self._checkpoint_faults(connection, present))
            if ("table", "events") not in present:
                return IntegrityReport(ok=not faults, checked_events=0, faults=tuple(faults))
            if (
                not _has_event_columns(connection)
                or connection.execute(
                    "SELECT 1 FROM events WHERE typeof(sequence) != 'integer' LIMIT 1"
                ).fetchone()
                is not None
            ):
                # `sequence` is the integer rowid alias `append` writes through, so only a
                # table rebuilt by hand lacks a column `append` writes or holds anything but
                # an integer there, and `_schema_faults` has reported it. The walk reads each
                # row by those column names, and the counter check and the walk both order
                # by that integer.
                return IntegrityReport(ok=not faults, checked_events=0, faults=tuple(faults))
            faults.extend(self._counter_faults(connection, present))
            expected_sequence = 1
            stream_versions: dict[str, int] = {}
            # `append` numbers from 1 and every other command refuses a row stored below
            # that at open, so the first page has no lower bound and reaches it. A bound
            # computed under the lowest row would overflow SQLite's 64-bit integer when
            # that row sits at -2**63.
            after_sequence: int | None = None
            while True:
                if after_sequence is None:
                    rows = connection.execute(
                        "SELECT * FROM events ORDER BY sequence LIMIT ?", (MAX_READ_BATCH,)
                    ).fetchall()
                else:
                    rows = connection.execute(
                        "SELECT * FROM events WHERE sequence > ? ORDER BY sequence LIMIT ?",
                        (after_sequence, MAX_READ_BATCH),
                    ).fetchall()
                if not rows:
                    break
                for row in rows:
                    checked += 1
                    sequence = int(row["sequence"])
                    after_sequence = sequence
                    undecodable = _undecodable_column(row)
                    if undecodable is None:
                        faults.extend(_column_faults(row, sequence))
                        faults.extend(_payload_faults(row, sequence))
                        faults.extend(_timestamp_faults(row, sequence))
                    else:
                        faults.append(
                            IntegrityFault(
                                sequence=sequence,
                                code="event_text_invalid",
                                message=f"event column {undecodable} {_UNDECODABLE_MESSAGE}",
                            )
                        )
                    if sequence < 1:
                        # Counted, this row would misreport every gap after it, so it stays
                        # out of both the sequence and the stream-version walks.
                        faults.append(
                            IntegrityFault(
                                sequence=sequence,
                                code="sequence_gap",
                                message=(
                                    f"event history holds sequence {sequence}; sequences start at 1"
                                ),
                            )
                        )
                        continue
                    if sequence != expected_sequence:
                        faults.append(
                            IntegrityFault(
                                sequence=sequence,
                                code="sequence_gap",
                                message=(
                                    f"event history is missing sequence {expected_sequence}; "
                                    f"next stored sequence is {sequence}"
                                ),
                            )
                        )
                        expected_sequence = sequence
                    expected_sequence += 1

                    # The string is only the grouping key; the gap message describes the
                    # stored value, so a blob reads as `<blob value>`, not its repr's length.
                    stored_stream_id = row["stream_id"]
                    stream_id = str(stored_stream_id)
                    stream_version = row["stream_version"]
                    if (
                        type(stream_version) is not int
                        or stream_version < 1
                        or stored_stream_id is _UNDECODABLE_TEXT
                    ):
                        # A fault above has reported this row, and a version that is not an
                        # integer of at least 1, or a stream id that is not text, has no place
                        # in a stream's count.
                        continue
                    expected_version = stream_versions.get(stream_id, 0) + 1
                    if stream_version != expected_version:
                        faults.append(
                            IntegrityFault(
                                sequence=sequence,
                                code="stream_version_gap",
                                message=(
                                    f"stream {_shown_name(stored_stream_id)} is missing "
                                    f"version {expected_version}; next stored version is "
                                    f"{stream_version}"
                                ),
                            )
                        )
                    stream_versions[stream_id] = stream_version
        return IntegrityReport(ok=not faults, checked_events=checked, faults=tuple(faults))

    def _schema_faults(self, connection: sqlite3.Connection) -> tuple[IntegrityFault, ...]:
        """Report missing or rewritten schema objects, ordered by ``(type, name)``.

        Missing and altered objects share one ordering so a reader walks the schema once,
        rather than reading the missing ones and then starting over on the altered ones.
        """

        definitions = self._schema_definitions(connection)
        faults: list[IntegrityFault] = []
        for key in sorted(EXPECTED_SCHEMA_OBJECTS):
            object_type, name = key
            if key not in definitions:
                faults.append(
                    IntegrityFault(
                        sequence=None,
                        code="schema_object_missing",
                        message=f"database is missing {object_type} {name}",
                    )
                )
            elif _normalize_sql(definitions[key] or "") != EXPECTED_SCHEMA[key]:
                faults.append(
                    IntegrityFault(
                        sequence=None,
                        code="schema_object_altered",
                        message=f"{object_type} {name} does not match its expected definition",
                    )
                )
        return tuple(faults)

    @staticmethod
    def _schema_text_faults(connection: sqlite3.Connection) -> tuple[IntegrityFault, ...]:
        """Report each schema object the store never created that holds text that is not UTF-8.

        Every other open reads `sqlite_master` strictly and refuses such a row, so verify must
        name it. An expected object whose definition is not UTF-8 is `schema_object_altered`,
        and an unknown object that decodes stays unreported (ADR 0004, amendment 2026-10-21).
        """

        faults: list[IntegrityFault] = []
        # NOTE: SQLite checks `type` and `tbl_name` itself when it loads an object with a
        # definition, so text that is not UTF-8 there is refused as a malformed schema before this
        # runs, for a trigger on SQLite 3.55 by `_require_loadable_schema`. It checks neither on
        # an automatic index, which has no definition.
        rows = connection.execute("SELECT type, name, sql FROM sqlite_master ORDER BY rowid")
        for row in rows.fetchall():
            kind, name = row["type"], row["name"]
            if (
                isinstance(kind, str)
                and isinstance(name, str)
                and (kind.lower(), name) in EXPECTED_SCHEMA_OBJECTS
            ):
                continue
            if kind is _UNDECODABLE_TEXT:
                column = "type"
            elif name is _UNDECODABLE_TEXT:
                column = "name"
            elif row["sql"] is _UNDECODABLE_TEXT:
                column = "sql"
            else:
                continue
            label = kind if isinstance(kind, str) else "schema object"
            faults.append(
                IntegrityFault(
                    sequence=None,
                    code="schema_text_invalid",
                    message=f"{label} {_shown_name(name)} holds {column} text that is not valid "
                    "UTF-8",
                )
            )
        return tuple(faults)

    @staticmethod
    def _header_faults(
        connection: sqlite3.Connection,
        present: frozenset[tuple[str, str]],
    ) -> tuple[IntegrityFault, ...]:
        """Report a schema marker or application id the normal open refuses.

        A file holding no objects at schema 0 is what the open initializes, not a damaged
        store, so its marker is not judged, and its application id may be 0 as well as
        ComplyRoll's. Any other file must carry a marker in the supported range and
        ComplyRoll's application id: the open refuses application id 0 on a file that holds
        objects or claims a schema. Both values are SQLite header integers, so the messages
        stay bounded.
        """

        application_id = int(connection.execute("PRAGMA application_id").fetchone()[0])
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        initializable = not present and version == 0
        faults: list[IntegrityFault] = []
        if not initializable and not SCHEMA_VERSION <= version <= SUPPORTED_SCHEMA_VERSION:
            faults.append(
                IntegrityFault(
                    sequence=None,
                    code="schema_version_unsupported",
                    message=(
                        f"database is marked schema {version}; this build opens schemas "
                        f"{SCHEMA_VERSION} to {SUPPORTED_SCHEMA_VERSION}"
                    ),
                )
            )
        if application_id != APPLICATION_ID and not (initializable and application_id == 0):
            faults.append(
                IntegrityFault(
                    sequence=None,
                    code="application_id_mismatch",
                    message=(
                        f"database application_id is {application_id}; a ComplyRoll store "
                        f"is marked {APPLICATION_ID}"
                    ),
                )
            )
        return tuple(faults)

    @staticmethod
    def _migration_faults(
        connection: sqlite3.Connection,
        present: frozenset[tuple[str, str]],
    ) -> tuple[IntegrityFault, ...]:
        """Report the migration records that disagree with the marker, by record number.

        A record the marker needs and the table lacks is `migration_missing`, and one whose
        description is not the one `_mark_schema` writes for it is `migration_altered`. With
        the marker in the supported range, a record it does not reach is
        `migration_unexpected`, reported after the others: `_mark_schema` inserts each record
        and moves the marker in one transaction, so a record above the marker means the
        marker was lowered, and the next append that marks the store would meet it. A marker
        outside the range is `_header_faults`' business, so nothing is held to it here.

        A database whose migration table is gone, or was rebuilt without its `version`
        column, already carries a schema fault for it, and querying the column would raise
        instead of reporting. Only an integer version counts as a record, as in
        `_missing_migrations`, and a table rebuilt without `description` has its
        descriptions left unread.
        """

        if ("table", "complyroll_schema_migrations") not in present:
            return ()
        columns = _table_columns(connection, "complyroll_schema_migrations")
        if "version" not in columns:
            return ()
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        ranked: list[tuple[int, IntegrityFault]] = [
            (
                missing,
                IntegrityFault(
                    sequence=None,
                    code="migration_missing",
                    message=f"database is missing migration record {missing}",
                ),
            )
            for missing in _missing_migrations(connection, version)
        ]
        stored = _stored_migrations(connection, with_description="description" in columns)
        for record, description in stored.items():
            expected = _MIGRATION_DESCRIPTIONS.get(record)
            if expected is None or "description" not in columns or description == expected:
                continue
            ranked.append(
                (
                    record,
                    IntegrityFault(
                        sequence=None,
                        code="migration_altered",
                        message=f"migration record {record} does not carry its expected "
                        "description",
                    ),
                )
            )
        faults = [fault for _, fault in sorted(ranked, key=lambda item: item[0])]
        if SCHEMA_VERSION <= version <= SUPPORTED_SCHEMA_VERSION:
            faults.extend(
                IntegrityFault(
                    sequence=None,
                    code="migration_unexpected",
                    message=_unexpected_migration_message(record, version),
                )
                for record in sorted(stored)
                if not SCHEMA_VERSION <= record <= version
            )
        return tuple(faults)

    @staticmethod
    def _checkpoint_faults(
        connection: sqlite3.Connection,
        present: frozenset[tuple[str, str]],
    ) -> tuple[IntegrityFault, ...]:
        """Report each projection checkpoint `get_projection_checkpoint` refuses, by name.

        A table that is gone, or was rebuilt without a column the reader reads, already
        carries a schema fault, and querying the column would raise instead of reporting.
        """

        if ("table", "projection_checkpoints") not in present:
            return ()
        if not _table_columns(connection, "projection_checkpoints").issuperset(
            ("projection_name", "last_sequence", "updated_at")
        ):
            return ()
        rows = connection.execute(
            "SELECT projection_name, last_sequence, updated_at FROM projection_checkpoints "
            "ORDER BY projection_name"
        ).fetchall()
        faults: list[IntegrityFault] = []
        for row in rows:
            problem = _checkpoint_problem(row)
            if problem is not None:
                faults.append(
                    IntegrityFault(
                        sequence=None,
                        code="projection_checkpoint_invalid",
                        message=str(_checkpoint_error(row["projection_name"], problem)),
                    )
                )
        return tuple(faults)

    @staticmethod
    def _counter_faults(
        connection: sqlite3.Connection,
        present: frozenset[tuple[str, str]],
    ) -> tuple[IntegrityFault, ...]:
        """Report an AUTOINCREMENT counter that is not the last row's sequence.

        ``sqlite_sequence`` exists only while some table declares AUTOINCREMENT, so a
        database that lost it reads as a counter of zero rather than raising.
        """

        rows: list[Any] = []
        if ("table", "sqlite_sequence") in present:
            rows = connection.execute(_COUNTER_QUERY).fetchall()
        counter = rows[0][0] if rows else 0
        latest = int(
            connection.execute("SELECT COALESCE(MAX(sequence), 0) FROM events").fetchone()[0]
        )
        problem = _counter_problem(rows)
        if problem is not None:
            return (
                IntegrityFault(sequence=latest, code="sequence_counter_mismatch", message=problem),
            )
        if counter == latest:
            return ()
        return (
            IntegrityFault(
                sequence=latest,
                code="sequence_counter_mismatch",
                message=_counter_mismatch_message(latest, counter),
            ),
        )

    def get_projection_checkpoint(self, name: str) -> ProjectionCheckpoint:
        """Return a projection checkpoint, defaulting to sequence zero."""

        _require_name(name, "projection_name")
        connection = self._require_open()
        with _sqlite_errors("could not read projection checkpoints"):
            row = connection.execute(
                """
                SELECT projection_name, last_sequence, updated_at
                FROM projection_checkpoints
                WHERE projection_name = ?
                """,
                (name,),
            ).fetchone()
        if row is None:
            return ProjectionCheckpoint(name=name, last_sequence=0, updated_at=None)
        problem = _checkpoint_problem(row)
        if problem is not None:
            raise _checkpoint_error(name, problem)
        return ProjectionCheckpoint(
            name=str(row["projection_name"]),
            last_sequence=row["last_sequence"],
            updated_at=_parse_timestamp(str(row["updated_at"]), "updated_at"),
        )

    def advance_projection(
        self,
        name: str,
        *,
        expected_sequence: int,
        last_sequence: int,
    ) -> ProjectionCheckpoint:
        """Advance one checkpoint using compare-and-swap semantics."""

        _require_name(name, "projection_name")
        _require_nonnegative_integer(expected_sequence, "expected_sequence")
        _require_nonnegative_integer(last_sequence, "last_sequence")
        if last_sequence < expected_sequence:
            raise ValueError("last_sequence must not move a projection backward")

        connection = self._require_open()
        with (
            _sqlite_errors("could not advance the projection checkpoint"),
            self._transaction(connection),
        ):
            actual_sequence = self._current_projection_sequence(connection, name)
            if actual_sequence != expected_sequence:
                raise ProjectionConcurrencyError(name, expected_sequence, actual_sequence)

            latest_sequence = int(
                connection.execute("SELECT COALESCE(MAX(sequence), 0) FROM events").fetchone()[0]
            )
            if last_sequence > latest_sequence:
                raise ValueError(
                    f"last_sequence {last_sequence} exceeds latest event sequence {latest_sequence}"
                )

            updated_text = _format_timestamp(self._clock(), "updated_at")
            connection.execute(
                """
                INSERT INTO projection_checkpoints (projection_name, last_sequence, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(projection_name) DO UPDATE SET
                    last_sequence = excluded.last_sequence,
                    updated_at = excluded.updated_at
                """,
                (name, last_sequence, updated_text),
            )

        return ProjectionCheckpoint(
            name=name,
            last_sequence=last_sequence,
            updated_at=_parse_timestamp(updated_text, "updated_at"),
        )

    def reset_projection(
        self,
        name: str,
        *,
        expected_sequence: int,
    ) -> ProjectionCheckpoint:
        """Reset one checkpoint to sequence zero before rebuilding its rows."""

        _require_name(name, "projection_name")
        _require_nonnegative_integer(expected_sequence, "expected_sequence")
        connection = self._require_open()
        with (
            _sqlite_errors("could not reset the projection checkpoint"),
            self._transaction(connection),
        ):
            actual_sequence = self._current_projection_sequence(connection, name)
            if actual_sequence != expected_sequence:
                raise ProjectionConcurrencyError(name, expected_sequence, actual_sequence)
            connection.execute(
                "DELETE FROM projection_checkpoints WHERE projection_name = ?",
                (name,),
            )
        return ProjectionCheckpoint(name=name, last_sequence=0, updated_at=None)

    def _transaction(self, connection: sqlite3.Connection) -> _write_transaction:
        return _write_transaction(
            connection,
            on_unrecoverable=self._abandon_connection,
            joined=self._transaction_depth > 0,
        )

    def _abandon_connection(self) -> None:
        """Close and forget a connection whose transaction state is no longer trustworthy."""

        connection, self._connection = self._connection, None
        if connection is not None:
            try:
                connection.close()
            except sqlite3.Error:
                pass

    def _initialize_schema(self) -> None:
        with _sqlite_errors("could not open the database"):
            self._initialize_schema_unchecked()

    def _initialize_schema_unchecked(self) -> None:
        connection = self._require_open()
        try:
            application_id = int(connection.execute("PRAGMA application_id").fetchone()[0])
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            present = self._schema_objects(connection)
        except sqlite3.DatabaseError as exc:
            raise _database_open_error(exc) from exc

        if application_id not in (0, APPLICATION_ID):
            raise UnsupportedSchemaError("database belongs to another application")
        if version > SUPPORTED_SCHEMA_VERSION:
            raise UnsupportedSchemaError(
                f"database schema {version} is newer than supported schema "
                f"{SUPPORTED_SCHEMA_VERSION}"
            )
        if version == 0:
            if present:
                raise UnsupportedSchemaError(
                    "database already contains objects and is not an empty ComplyRoll store"
                )
            with self._transaction(connection):
                # Re-check under the write lock: a peer process may have initialized the
                # store while this connection waited for BEGIN IMMEDIATE.
                version = int(connection.execute("PRAGMA user_version").fetchone()[0])
                if version == 0:
                    if self._schema_objects(connection):
                        raise UnsupportedSchemaError(
                            "database already contains objects and is not an empty ComplyRoll store"
                        )
                    for statement in _SCHEMA_V1:
                        connection.execute(statement)
                    connection.execute(
                        """
                        INSERT INTO complyroll_schema_migrations
                            (version, description, applied_at)
                        VALUES (?, ?, ?)
                        """,
                        (
                            SCHEMA_VERSION,
                            _MIGRATION_DESCRIPTIONS[SCHEMA_VERSION],
                            _format_timestamp(self._clock(), "applied_at"),
                        ),
                    )
                    connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")
                    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                    return
            # A peer initialized the store first; verify its work like any reopen.
            application_id = int(connection.execute("PRAGMA application_id").fetchone()[0])
            present = self._schema_objects(connection)
            if version > SUPPORTED_SCHEMA_VERSION:
                raise UnsupportedSchemaError(
                    f"database schema {version} is newer than supported schema "
                    f"{SUPPORTED_SCHEMA_VERSION}"
                )

        self._verify_existing_schema(
            connection,
            application_id=application_id,
            version=version,
            present=present,
        )

    def _verify_existing_schema(
        self,
        connection: sqlite3.Connection,
        *,
        application_id: int,
        version: int,
        present: frozenset[tuple[str, str]],
    ) -> None:
        """Refuse a database whose marking, schema, migration, counter, or history is wrong.

        Only the writable open path runs these checks. `open_for_verification` skips them
        so `verify_history` can describe the same damage as faults instead of refusing to
        open the file at all.
        """

        if application_id != APPLICATION_ID:
            raise UnsupportedSchemaError("database schema is not marked as a ComplyRoll store")
        if not SCHEMA_VERSION <= version <= SUPPORTED_SCHEMA_VERSION:
            raise _schema_out_of_range(version)

        missing = sorted(EXPECTED_SCHEMA_OBJECTS - present)
        if missing:
            listed = ", ".join(f"{object_type} {name}" for object_type, name in missing)
            raise UnsupportedSchemaError(f"database is missing schema objects: {listed}")

        definitions = self._schema_definitions(connection)
        altered = sorted(
            key
            for key, expected_sql in EXPECTED_SCHEMA.items()
            if _normalize_sql(definitions.get(key) or "") != expected_sql
        )
        if altered:
            listed = ", ".join(f"{object_type} {name}" for object_type, name in altered)
            raise UnsupportedSchemaError(
                f"database schema objects do not match their expected definitions: {listed}"
            )

        missing_migrations = _missing_migrations(connection, version)
        if missing_migrations:
            raise UnsupportedSchemaError(
                f"database is missing migration record {missing_migrations[0]}"
            )
        self._require_sequence_counter_intact(connection)
        self._require_history_contiguous(connection)

    def _mark_schema(self, connection: sqlite3.Connection, required: int) -> None:
        """Mark the store at ``required`` when it is below it, inside the open transaction.

        Every migration record between the current version and the required one is inserted
        before ``user_version`` moves, and both are part of the caller's transaction:
        SQLite journals the header page that holds ``user_version`` like any other page.
        """

        current = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if not SCHEMA_VERSION <= current <= SUPPORTED_SCHEMA_VERSION:
            # The open checked the marker, but another connection can rewrite it after a
            # clean open. No migration exists below SCHEMA_VERSION to mark forward from, and
            # above SUPPORTED_SCHEMA_VERSION the marker names a schema this build cannot
            # write, so both are refused before the early return can let an append through.
            raise _schema_out_of_range(current)
        if int(connection.execute("PRAGMA application_id").fetchone()[0]) != APPLICATION_ID:
            # The open checked the application id as well, and another connection can
            # rewrite it the same way, so the append is refused before it writes into a
            # file marked as another program's.
            raise UnsupportedSchemaError("database schema is not marked as a ComplyRoll store")
        if current >= required:
            return
        # A record above the marker means the marker was lowered after it was written, and
        # inserting that record again would end the append in a UNIQUE constraint failure.
        ahead = connection.execute(
            """
            SELECT MIN(version) FROM complyroll_schema_migrations
            WHERE typeof(version) = 'integer' AND version > ?
            """,
            (current,),
        ).fetchone()[0]
        if ahead is not None:
            raise UnsupportedSchemaError(_unexpected_migration_message(int(ahead), current))
        applied_at = _format_timestamp(self._clock(), "applied_at")
        for version in range(current + 1, required + 1):
            connection.execute(
                """
                INSERT INTO complyroll_schema_migrations (version, description, applied_at)
                VALUES (?, ?, ?)
                """,
                (version, _MIGRATION_DESCRIPTIONS[version], applied_at),
            )
        connection.execute(f"PRAGMA user_version = {int(required)}")

    @staticmethod
    def _schema_objects(connection: sqlite3.Connection) -> frozenset[tuple[str, str]]:
        rows = connection.execute("SELECT type, name FROM sqlite_master").fetchall()
        return frozenset((str(row[0]).lower(), str(row[1])) for row in rows)

    @staticmethod
    def _schema_definitions(connection: sqlite3.Connection) -> dict[tuple[str, str], str | None]:
        rows = connection.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
        return {
            (str(row[0]).lower(), str(row[1])): (None if row[2] is None else str(row[2]))
            for row in rows
        }

    @staticmethod
    def _require_sequence_counter_intact(connection: sqlite3.Connection) -> None:
        """Detect a truncated tail or a lowered counter: it must equal the last stored row.

        Deleting the most recent rows leaves no gap between the rows that remain, but
        SQLite's sequence counter still remembers them, so the two disagree. That is the one
        shape a contiguity check cannot see, and `_require_history_contiguous` covers every
        other one; together they keep an append from ever writing past missing history.
        """

        rows = connection.execute(_COUNTER_QUERY).fetchall()
        counter = rows[0][0] if rows else 0
        latest_row = connection.execute("SELECT COALESCE(MAX(sequence), 0) FROM events").fetchone()
        latest = int(latest_row[0])
        problem = _counter_problem(rows)
        if problem is not None:
            raise EventIntegrityError(problem, sequence=latest)
        if counter != latest:
            raise EventIntegrityError(_counter_mismatch_message(latest, counter), sequence=latest)

    @classmethod
    def _require_history_contiguous(
        cls,
        connection: sqlite3.Connection,
        *,
        stream_id: str | None = None,
    ) -> None:
        """Refuse history with a hole in it, not only history with a truncated tail.

        The counter check above sees rows deleted off the end and nothing else. A row
        removed from the middle leaves the counter and the last stored sequence agreeing,
        so such a file used to open normally and the next append minted a sequence past the
        hole, making the gap permanent and every later full read fail. ADR 0008 says append
        refuses to write past a hole, which has to mean any hole.

        Two counts find one: the stored row count must equal MAX(sequence), and each
        stream's row count must equal its own MAX(stream_version). Both are index-backed
        aggregates, run once per open and once per append, which is the cost Phase 1
        volumes carry. ``stream_id`` narrows the per-stream half to the one stream an append
        is about to touch; the constructor passes none and checks every stream at once.

        `open_for_verification` never reaches this: it exists to inspect damaged files, and
        `verify_history` reports the same damage as `sequence_gap` and `stream_version_gap`
        faults instead.
        """

        cls._require_sequences_contiguous(connection)
        if stream_id is None:
            cls._require_all_streams_contiguous(connection)
        else:
            cls._require_stream_contiguous(connection, stream_id)

    @staticmethod
    def _require_sequences_contiguous(connection: sqlite3.Connection) -> None:
        """Require the global log to hold every sequence from 1 to the highest stored one."""

        row = connection.execute(
            """
            SELECT COUNT(*), COALESCE(MIN(sequence), 0), COALESCE(MAX(sequence), 0)
            FROM events
            """
        ).fetchone()
        stored, lowest, highest = int(row[0]), int(row[1]), int(row[2])
        if stored == 0 or (stored == highest and lowest == 1):
            return
        raise _sequence_gap_error(connection, stored=stored, lowest=lowest, highest=highest)

    @staticmethod
    def _require_all_streams_contiguous(connection: sqlite3.Connection) -> None:
        """Require every stream to hold every version from 1 to its own highest.

        One grouped aggregate covers the whole log, and the offending streams are ordered by
        identifier so the same damaged file always names the same stream.
        """

        row = connection.execute(
            """
            SELECT stream_id, COUNT(*), MIN(stream_version), MAX(stream_version)
            FROM events
            GROUP BY stream_id
            HAVING COUNT(*) <> MAX(stream_version) OR MIN(stream_version) <> 1
            ORDER BY stream_id
            LIMIT 1
            """
        ).fetchone()
        if row is None:
            return
        lowest = _stored_stream_version(connection, row[0], row[2])
        highest = _stored_stream_version(connection, row[0], row[3])
        raise _stream_version_gap_error(
            connection,
            stream_id=row[0],
            stored=int(row[1]),
            lowest=lowest,
            highest=highest,
        )

    @staticmethod
    def _require_stream_contiguous(connection: sqlite3.Connection, stream_id: str) -> None:
        """Require one stream to hold every version from 1 to its own highest."""

        row = connection.execute(
            """
            SELECT COUNT(*), COALESCE(MIN(stream_version), 0), COALESCE(MAX(stream_version), 0)
            FROM events
            WHERE stream_id = ?
            """,
            (stream_id,),
        ).fetchone()
        stored = int(row[0])
        lowest = _stored_stream_version(connection, stream_id, row[1])
        highest = _stored_stream_version(connection, stream_id, row[2])
        if stored == 0 or (stored == highest and lowest == 1):
            return
        raise _stream_version_gap_error(
            connection,
            stream_id=stream_id,
            stored=stored,
            lowest=lowest,
            highest=highest,
        )

    @staticmethod
    def _current_stream_version(connection: sqlite3.Connection, stream_id: str) -> int:
        row = connection.execute(
            "SELECT COALESCE(MAX(stream_version), 0) FROM events WHERE stream_id = ?",
            (stream_id,),
        ).fetchone()
        return _stored_stream_version(connection, stream_id, row[0])

    @staticmethod
    def _current_projection_sequence(connection: sqlite3.Connection, name: str) -> int:
        row = connection.execute(
            "SELECT last_sequence FROM projection_checkpoints WHERE projection_name = ?",
            (name,),
        ).fetchone()
        if row is None:
            return 0
        problem = _checkpoint_count_problem(row[0])
        if problem is not None:
            raise _checkpoint_error(name, problem)
        return int(row[0])

    def _require_open(self) -> sqlite3.Connection:
        if self._connection is None:
            raise EventStoreError("event store is closed")
        return self._connection


class _write_transaction:
    """Transaction context that never leaves its connection inside a transaction.

    Both ``BEGIN IMMEDIATE`` and ``COMMIT`` can fail under contention. Either failure is
    rolled back and re-raised as an ``EventStoreError``, so a caller never sees a raw
    ``sqlite3`` error and never inherits a wedged connection that reports uncommitted rows.
    If the rollback itself fails, the connection can no longer be trusted: it is closed
    through ``on_unrecoverable`` and the error says so, rather than leaving an open
    transaction behind a successful-looking store object.

    ``joined`` marks the enclosing transaction a caller already opened through
    `SQLiteEventStore.transaction`. A joined context issues no statement of its own: it
    requires the enclosing transaction to be open, then leaves committing and rolling back
    to the block that opened it, so several appends land or fail as one. Without that flag
    an already-open transaction is still refused, because the only other way to reach one
    is a leak.
    """

    def __init__(
        self,
        connection: sqlite3.Connection,
        *,
        on_unrecoverable: Callable[[], None] | None = None,
        joined: bool = False,
    ) -> None:
        self.connection = connection
        self.joined = joined
        self._on_unrecoverable = on_unrecoverable

    def __enter__(self) -> None:
        if self.joined:
            if not self.connection.in_transaction:
                raise EventStoreError("expected an enclosing write transaction, but none is open")
            return
        if self.connection.in_transaction:
            raise EventStoreError("connection is already inside a transaction")
        try:
            self.connection.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as exc:
            rollback_error = self._rollback()
            raise self._failure("could not begin a write transaction", exc, rollback_error) from exc

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self.joined:
            return
        if exc_value is not None:
            rollback_error = self._rollback()
            if rollback_error is not None:
                self._abandon()
                raise EventStoreError(
                    f"could not roll back after {exc_value!r}: {rollback_error}; "
                    "the store connection was closed"
                ) from exc_value
            return
        try:
            self.connection.execute("COMMIT")
        except sqlite3.Error as exc:
            rollback_error = self._rollback()
            raise self._failure(
                "could not commit the write transaction", exc, rollback_error
            ) from exc

    def _failure(
        self,
        message: str,
        error: sqlite3.Error,
        rollback_error: sqlite3.Error | None,
    ) -> EventStoreError:
        if rollback_error is None:
            return _transaction_error(message, error)
        self._abandon()
        failure = _transaction_error(message, error, rollback_error)
        return type(failure)(f"{failure}; the store connection was closed")

    def _rollback(self) -> sqlite3.Error | None:
        """Roll back, returning any secondary failure instead of masking the first one."""

        if not self.connection.in_transaction:
            return None
        try:
            self.connection.execute("ROLLBACK")
        except sqlite3.Error as exc:
            return exc
        return None

    def _abandon(self) -> None:
        """Close a connection whose transaction state can no longer be trusted."""

        close = getattr(self.connection, "close", None)
        if close is not None:
            try:
                close()
            except sqlite3.Error:
                pass
        if self._on_unrecoverable is not None:
            self._on_unrecoverable()


_EVENT_COLUMNS = (
    "sequence",
    "event_id",
    "stream_id",
    "stream_version",
    "event_type",
    "event_version",
    "occurred_at",
    "recorded_at",
    "payload_json",
    "metadata_json",
    "payload_sha256",
)
_NAME_COLUMNS = ("event_id", "stream_id", "event_type")
_VERSION_COLUMNS = ("stream_version", "event_version")


def _table_columns(connection: sqlite3.Connection, table: str) -> frozenset[str]:
    """Name the columns of ``table``, lowercased.

    SQLite and `sqlite3.Row` both match a column name without regard to ASCII case, so a
    column renamed only in case is still the one a query reads.
    """

    cursor = connection.execute(f"SELECT * FROM {table} LIMIT 0")
    return frozenset(str(column[0]).lower() for column in cursor.description)


def _has_event_columns(connection: sqlite3.Connection) -> bool:
    """Report whether `events` still has every column `append` writes."""

    return _table_columns(connection, "events").issuperset(_EVENT_COLUMNS)


class _UndecodableText:
    """Stands in for stored text that is not valid UTF-8 while `verify_history` walks."""

    __slots__ = ()


_UNDECODABLE_TEXT = _UndecodableText()


def _stored_text(data: bytes) -> object:
    """Decode one stored text value as `sqlite3` does, or return the stand-in.

    `sqlite3` decodes every text value strictly as UTF-8 and ends the whole fetch on the
    first that fails, with an error quoting the bytes, so a walk could not get past the row.
    """

    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return _UNDECODABLE_TEXT


@contextmanager
def _undecodable_text_read(connection: sqlite3.Connection) -> Iterator[None]:
    """Read text through `_stored_text` for the block, then as `sqlite3` reads it again."""

    connection.text_factory = _stored_text
    try:
        yield
    finally:
        connection.text_factory = str


# SQLite 3.55.0 stopped parsing triggers on a read-only connection; 3.54.0 and older refuse a
# malformed one there as they do on a writable connection.
_TRIGGERS_UNPARSED_READ_ONLY = (3, 55, 0)
_REPLAY_PAGE_SIZE = 512

_SchemaRow = tuple[object, object, object, object, object]


def _stored_schema_rows(connection: sqlite3.Connection) -> list[_SchemaRow]:
    """Read every `sqlite_master` row in order, its text as the stored bytes."""

    text_factory = connection.text_factory
    connection.text_factory = bytes
    try:
        rows = connection.execute(
            "SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master ORDER BY rowid"
        ).fetchall()
    finally:
        connection.text_factory = text_factory
    return [(row[0], row[1], row[2], row[3], row[4]) for row in rows]


def _require_loadable_schema(rows: list[_SchemaRow], page_count: int) -> None:
    """Raise SQLite's own error when a writable connection could not load these schema rows.

    The rows, from a file of `page_count` pages, are copied into an in-memory database whose
    schema SQLite then loads in full, so the store file stays read-only. They are bound as values
    and never executed as statements.
    """

    with closing(sqlite3.connect(":memory:", isolation_level=None)) as memory:
        # WARN: A build that locks `sqlite_master` (Apple's does) refuses the copy, and verify
        # with it. Python 3.12 and newer can lift the lock for this connection.
        if sys.version_info >= (3, 12):
            memory.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, False)
        # A root page must exist in the file that names it, so the filler makes one per row. Pages
        # 1 and 2 hold the schema and the filler's own row.
        memory.execute(f"PRAGMA page_size = {_REPLAY_PAGE_SIZE}")
        memory.execute("CREATE TABLE filler (pages)")
        memory.execute(
            "INSERT INTO filler VALUES (zeroblob(?))", ((len(rows) + 3) * _REPLAY_PAGE_SIZE,)
        )
        memory.execute("PRAGMA writable_schema = ON")
        memory.execute("DELETE FROM sqlite_master")
        # WARN: SQLite reads `sqlite_stat1` as it loads a schema, and with it any generated column
        # a hostile store declared there, so no root is copied to page 2, which holds a row.
        # SQLite also refuses an automatic index on page 1 and two indexes of one table on the same
        # page, so page 1 stays page 1 and equal roots stay equal.
        copied_roots = {0: 0, 1: 1}
        for page, (kind, name, table, stored_root, sql) in enumerate(rows, start=3):
            # The type is judged before the lookup, where 0.0 would equal 0. The range SQLite allows
            # is the store's, not this copy's, and -1 is never in range.
            root = stored_root if isinstance(stored_root, int) else -1
            if root not in copied_roots:
                copied_roots[root] = page if 1 < root <= page_count else -1
            memory.execute(
                "INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql) VALUES "
                "(CAST(? AS TEXT), CAST(? AS TEXT), CAST(? AS TEXT), ?, CAST(? AS TEXT))",
                (kind, name, table, copied_roots[root], sql),
            )
        memory.execute("PRAGMA writable_schema = RESET")
        memory.execute("SELECT 1 FROM sqlite_master").fetchone()


_STORAGE_CLASSES: dict[type, str] = {
    int: "integer",
    float: "real",
    str: "text",
    bytes: "blob",
    type(None): "null",
    _UndecodableText: "text that is not valid UTF-8",
}


def _storage_class(value: object) -> str:
    """Name the SQLite storage class one column value came back as."""

    return _STORAGE_CLASSES.get(type(value), type(value).__name__)


def _shown_name(value: object) -> str:
    """Quote a stored name for a message, or describe one no append could have written.

    A name inside `_require_name`'s grammar is quoted through `shown`, so one past
    `SHOWN_LIMIT` characters is cut like any stored value. Anything else is described by its
    length or storage class and never echoed: a row edited in place can hold any length.
    """

    if not isinstance(value, str):
        return f"<{_storage_class(value)} value>"
    try:
        _require_name(value, "name")
    except ValueError:
        return f"<{len(value)} characters outside the name grammar>"
    return shown(value)


#: How many characters of a quoted stored value a message shows before it is cut.
SHOWN_LIMIT = 200


def bounded(text: str) -> str:
    """Return text for a message, cut short past `SHOWN_LIMIT` characters and counted."""

    if len(text) <= SHOWN_LIMIT:
        return text
    return f"{text[:SHOWN_LIMIT]}... ({len(text)} characters)"


# SECURITY: The payload digest proves a payload is the one recorded, not that its values are
# short, so every message that quotes a value read from the store quotes it through here.
def shown(value: object) -> str:
    """Quote one stored value for a message, cut short past `SHOWN_LIMIT` characters.

    A value whose quoted form fits is shown exactly as `repr` shows it.
    """

    return bounded(repr(value))


def _undecodable_column(row: sqlite3.Row) -> str | None:
    """Name the first column of a row read through `_stored_text` that is not UTF-8."""

    for column in _EVENT_COLUMNS:
        if row[column] is _UNDECODABLE_TEXT:
            return column
    return None


def _name_problem(row: sqlite3.Row) -> str | None:
    """Say why a stored name breaks the append grammar, or return None.

    Append refuses these names (`_require_name`); a row edited in place can still hold one.
    This message never echoes the value, so an over-long name cannot flood the output.
    """

    for column in _NAME_COLUMNS:
        value = row[column]
        try:
            _require_name(value, column)
        except ValueError as exc:
            return f"an unreadable {column}: {exc}"
    return None


def _version_problem(row: sqlite3.Row) -> str | None:
    """Say why a stored version column is not an integer of at least 1, or return None.

    The columns are declared INTEGER without STRICT. SQLite orders TEXT above every integer,
    so `CHECK (stream_version >= 1)` admits text, and integer affinity turns a numeric text
    too long for 64 bits into REAL infinity. `int()` would raise an uncoded ValueError or
    OverflowError on either. A write made with `PRAGMA ignore_check_constraints` on skips
    the CHECK entirely, so an integer below 1 can be stored as well.
    """

    for column in _VERSION_COLUMNS:
        value = row[column]
        if type(value) is not int:
            return f"{column} stored as {_storage_class(value)}, not an integer"
        if value < 1:
            return f"{column} {value}; versions start at 1"
    return None


def _column_faults(row: sqlite3.Row, sequence: int) -> tuple[IntegrityFault, ...]:
    """Report what `_event_from_row` refuses a row's columns for, as faults."""

    faults: list[IntegrityFault] = []
    problem = _name_problem(row)
    if problem is not None:
        faults.append(
            IntegrityFault(
                sequence=sequence, code="event_name_invalid", message=f"event has {problem}"
            )
        )
    problem = _version_problem(row)
    if problem is not None:
        faults.append(
            IntegrityFault(
                sequence=sequence, code="event_version_invalid", message=f"event has {problem}"
            )
        )
    return tuple(faults)


_COUNTER_QUERY = "SELECT seq FROM sqlite_sequence WHERE name = 'events' LIMIT 2"


def _counter_problem(rows: Sequence[Sequence[object]]) -> str | None:
    """Say why the stored AUTOINCREMENT counter is not one integer, or return None.

    `sqlite_sequence.seq` has no declared type, so an edit can leave text in it. The table has
    no key either, so an edit can add a second row for `events`, and which row a check read
    would then depend on row order. `_COUNTER_QUERY` reads at most two rows, enough to tell.
    """

    if len(rows) > 1:
        return "the events sequence counter is stored in more than one row"
    value = rows[0][0] if rows else 0
    if type(value) is int:
        return None
    return f"the events sequence counter is stored as {_storage_class(value)}, not an integer"


def _counter_mismatch_message(latest: int, counter: int) -> str:
    """Word a counter that disagrees with the last stored row, for the open and for verify."""

    if counter > latest:
        return (
            f"event history was truncated: last stored sequence is {latest} but the sequence "
            f"counter is {counter}"
        )
    # A counter behind the last row was lowered after that row was written. SQLite still
    # numbers the next row past the last one, but the counter no longer shows how far
    # history ran, so a tail deleted beside it would leave no trace.
    return (
        f"the sequence counter is behind the event history: last stored sequence is {latest} "
        f"but the sequence counter is {counter}"
    )


def _stored_stream_version(connection: sqlite3.Connection, stream_id: object, value: object) -> int:
    """Return one aggregated stream_version, refusing a stream that stores anything else.

    The open-time and append-time contiguity checks aggregate `stream_version` with raw SQL
    and never pass through `_event_from_row`, so they apply its rule here, before any
    conversion, and name the first offending row.
    """

    if type(value) is int:
        return value
    row = connection.execute(
        "SELECT sequence, typeof(stream_version) FROM events "
        "WHERE stream_id IS ? AND typeof(stream_version) <> 'integer' "
        "ORDER BY sequence LIMIT 1",
        (stream_id,),
    ).fetchone()
    if row is None:
        raise EventIntegrityError(
            f"stream {_shown_name(stream_id)} reports a stream_version stored as "
            f"{_storage_class(value)}, not an integer",
            sequence=None,
        )
    sequence = int(row[0])
    raise EventIntegrityError(
        f"event at sequence {sequence} has stream_version stored as {row[1]}, not an integer",
        sequence=sequence,
    )


def _checkpoint_count_problem(value: object) -> str | None:
    """Say why a stored checkpoint count is not a non-negative integer, or return None.

    The column is INTEGER without STRICT. SQLite orders text above every integer, so text
    passes `CHECK (last_sequence >= 0)`, and `int()` would truncate a real or raise on text.
    """

    if type(value) is not int:
        return f"last_sequence stored as {_storage_class(value)}, not an integer"
    if value < 0:
        return f"last_sequence {value}; checkpoints start at 0"
    return None


def _checkpoint_problem(row: sqlite3.Row) -> str | None:
    """Say why a stored checkpoint row is not one `advance_projection` writes, or return None."""

    problem = _checkpoint_count_problem(row["last_sequence"])
    if problem is not None:
        return problem
    try:
        _parse_timestamp(str(row["updated_at"]), "updated_at")
    except EventIntegrityError:
        return "an updated_at that is not an ISO 8601 timestamp with a timezone"
    return None


def _checkpoint_error(name: object, problem: str) -> EventIntegrityError:
    return EventIntegrityError(f"projection checkpoint {_shown_name(name)} has {problem}")


def _append_json_problem(value: Mapping[str, Any], text: str, field_name: str) -> str | None:
    """Name the first of append's JSON rules a decoded column breaks, or return None.

    `json.loads` accepts what `append` refuses: NaN and infinity, nesting past
    MAX_EVENT_JSON_DEPTH, more than MAX_EVENT_JSON_VALUES values, and a lone surrogate escape
    that only fails later, when the text is encoded for output. Re-running the canonicalizer
    applies the same rules on every interpreter, and no reason it gives quotes the value.

    It also accepts any spelling of a value, and `append` writes exactly one: the text the
    canonicalizer returns, which it has returned unchanged since the store's first commit.
    Stored text that differs from the value encoded again, reindented, padded, reordered, or
    holding a duplicate member the decoder dropped, is text no `append` wrote.
    """

    try:
        encoded = _canonical_json_object(value, field_name)
    except UnicodeEncodeError:
        return f"{field_name} contains text that is not valid Unicode"
    except ValueError as exc:
        return str(exc)
    if encoded != text:
        return f"{field_name} is not the canonical JSON text append writes"
    return None


def _timestamp_problem(value: object, field_name: str) -> str | None:
    """Say why a stored timestamp is not the text `_format_timestamp` writes, or return None.

    `append` writes both timestamp columns only through `_format_timestamp`, unchanged since
    the store's first commit: UTC, six fraction digits, and a `Z`. Any other spelling, an
    offset east or west of UTC included, is text no `append` wrote. The message never echoes
    the value, so a long one cannot flood the output.
    """

    if not isinstance(value, str):
        return f"{field_name} stored as {_storage_class(value)}, not text"
    normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return f"{field_name} is not an ISO 8601 timestamp"
    offset = parsed.utcoffset()
    if offset is None:
        return f"{field_name} does not include a timezone"
    # The offset is checked first: converting a year-1 instant east of UTC would overflow.
    if offset != timedelta(0) or _format_timestamp(parsed, field_name) != value:
        return f"{field_name} is not in the UTC form append writes"
    return None


def _timestamp_faults(row: sqlite3.Row, sequence: int) -> tuple[IntegrityFault, ...]:
    """Report what `_event_from_row` refuses a row's timestamps for, as one fault."""

    problem = _timestamp_problem(row["occurred_at"], "occurred_at") or _timestamp_problem(
        row["recorded_at"], "recorded_at"
    )
    if problem is None:
        return ()
    return (
        IntegrityFault(
            sequence=sequence,
            code="event_timestamp_invalid",
            message=f"event {_shown_name(row['event_id'])} {problem}",
        ),
    )


def _event_from_row(row: sqlite3.Row) -> EventRecord:
    sequence = int(row["sequence"])
    # The columns go first: every message below names the event by its id, and the id is
    # only bounded once it is known to be one append could have written.
    problem = _name_problem(row) or _version_problem(row)
    if problem is not None:
        raise EventIntegrityError(f"event at sequence {sequence} has {problem}", sequence=sequence)
    payload_json = str(row["payload_json"])
    expected_digest = str(row["payload_sha256"])
    actual_digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
    if actual_digest != expected_digest:
        raise EventIntegrityError(
            f"event {_shown_name(row['event_id'])} payload does not match its recorded digest",
            sequence=sequence,
        )
    metadata_json = str(row["metadata_json"])
    problem = _json_size_problem(payload_json, "payload") or _json_size_problem(
        metadata_json, "metadata"
    )
    if problem is not None:
        raise EventIntegrityError(
            f"event {_shown_name(row['event_id'])} {problem}", sequence=sequence
        )

    try:
        payload = json.loads(payload_json)
        metadata = json.loads(metadata_json)
    except json.JSONDecodeError as exc:
        raise EventIntegrityError(
            f"event {_shown_name(row['event_id'])} contains invalid JSON",
            sequence=sequence,
        ) from exc
    except (ValueError, RecursionError) as exc:
        # An integer literal past the interpreter's digit limit raises a bare ValueError and
        # nesting past the recursion limit a RecursionError; neither is a JSONDecodeError.
        raise EventIntegrityError(
            f"event {_shown_name(row['event_id'])} contains JSON past the decoder's limits",
            sequence=sequence,
        ) from exc
    if not isinstance(payload, dict) or not isinstance(metadata, dict):
        raise EventIntegrityError(
            f"event {_shown_name(row['event_id'])} JSON must contain objects",
            sequence=sequence,
        )
    problem = _append_json_problem(payload, payload_json, "payload") or _append_json_problem(
        metadata, metadata_json, "metadata"
    )
    if problem is not None:
        raise EventIntegrityError(
            f"event {_shown_name(row['event_id'])} {problem}", sequence=sequence
        )
    problem = _timestamp_problem(row["occurred_at"], "occurred_at") or _timestamp_problem(
        row["recorded_at"], "recorded_at"
    )
    if problem is not None:
        raise EventIntegrityError(
            f"event {_shown_name(row['event_id'])} {problem}", sequence=sequence
        )

    return EventRecord(
        sequence=sequence,
        event_id=str(row["event_id"]),
        stream_id=str(row["stream_id"]),
        stream_version=int(row["stream_version"]),
        event_type=str(row["event_type"]),
        event_version=int(row["event_version"]),
        occurred_at=_parse_timestamp(str(row["occurred_at"]), "occurred_at"),
        recorded_at=_parse_timestamp(str(row["recorded_at"]), "recorded_at"),
        payload=payload,
        metadata=metadata,
        payload_sha256=expected_digest,
    )


def _payload_faults(row: sqlite3.Row, sequence: int) -> tuple[IntegrityFault, ...]:
    """Check one stored row's payload digest and JSON without raising."""

    payload_json = str(row["payload_json"])
    expected_digest = str(row["payload_sha256"])
    actual_digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
    if actual_digest != expected_digest:
        return (
            IntegrityFault(
                sequence=sequence,
                code="payload_digest_mismatch",
                message=(
                    f"event {_shown_name(row['event_id'])} payload does not match its recorded "
                    "digest"
                ),
            ),
        )
    metadata_json = str(row["metadata_json"])
    problem = _json_size_problem(payload_json, "payload") or _json_size_problem(
        metadata_json, "metadata"
    )
    if problem is not None:
        return (
            IntegrityFault(
                sequence=sequence,
                code="payload_not_json",
                message=f"event {_shown_name(row['event_id'])} {problem}",
            ),
        )
    try:
        payload = json.loads(payload_json)
        metadata = json.loads(metadata_json)
    except json.JSONDecodeError:
        return (
            IntegrityFault(
                sequence=sequence,
                code="payload_not_json",
                message=f"event {_shown_name(row['event_id'])} contains invalid JSON",
            ),
        )
    except (ValueError, RecursionError):
        return (
            IntegrityFault(
                sequence=sequence,
                code="payload_not_json",
                message=(
                    f"event {_shown_name(row['event_id'])} contains JSON past the decoder's limits"
                ),
            ),
        )
    if not isinstance(payload, dict) or not isinstance(metadata, dict):
        return (
            IntegrityFault(
                sequence=sequence,
                code="payload_not_object",
                message=f"event {_shown_name(row['event_id'])} JSON must contain objects",
            ),
        )
    problem = _append_json_problem(payload, payload_json, "payload") or _append_json_problem(
        metadata, metadata_json, "metadata"
    )
    if problem is not None:
        return (
            IntegrityFault(
                sequence=sequence,
                code="payload_not_json",
                message=f"event {_shown_name(row['event_id'])} {problem}",
            ),
        )
    return ()


def _sequence_gap_error(
    connection: sqlite3.Connection,
    *,
    stored: int,
    lowest: int,
    highest: int,
) -> EventIntegrityError:
    """Name the first sequence missing from the global log, in the read path's wording.

    The lowest stored sequence whose predecessor is absent bounds the first hole from
    above, and history that no longer starts at 1 answers this query with its own first
    row. Both lookups ride the primary key, and the query runs only once damage is already
    known, so the walk it costs is never paid by a healthy store.
    """

    row = connection.execute(
        """
        SELECT MIN(e.sequence)
        FROM events AS e
        WHERE e.sequence > 1
          AND NOT EXISTS (SELECT 1 FROM events AS p WHERE p.sequence = e.sequence - 1)
        """
    ).fetchone()
    following = None if row is None or row[0] is None else int(row[0])
    if following is None:
        # Every stored row has its predecessor, so the count can only disagree with the
        # highest sequence because some row carries a sequence at or below zero.
        return EventIntegrityError(
            f"event history holds {stored} event(s) but its sequences run from {lowest} to "
            f"{highest}",
            sequence=highest,
        )
    return EventIntegrityError(
        f"event history is missing sequence {following - 1}; next stored sequence is {following}",
        sequence=following,
    )


def _stream_version_gap_error(
    connection: sqlite3.Connection,
    *,
    stream_id: str,
    stored: int,
    lowest: int,
    highest: int,
) -> EventIntegrityError:
    """Name the first version missing from one stream, in the read path's wording.

    The bare ``sequence`` beside ``MIN(stream_version)`` is the sequence of the row that
    produced the minimum: SQLite defines bare columns that way when a query aggregates with
    a single MIN or MAX, so locating the row costs no second query.
    """

    row = connection.execute(
        """
        SELECT MIN(e.stream_version), e.sequence
        FROM events AS e
        WHERE e.stream_id = ?
          AND e.stream_version > 1
          AND NOT EXISTS (
              SELECT 1
              FROM events AS p
              WHERE p.stream_id = e.stream_id AND p.stream_version = e.stream_version - 1
          )
        """,
        (stream_id,),
    ).fetchone()
    following = (
        None
        if row is None or row[0] is None
        else _stored_stream_version(connection, stream_id, row[0])
    )
    if following is None:
        # No version above one lacks its predecessor, so the count outruns the versions
        # only if one sits below one or two rows share one. The table's CHECK refuses the
        # first unless the writer set `PRAGMA ignore_check_constraints`, and its UNIQUE
        # (stream_id, stream_version) refuses the second unless the schema itself was
        # rewritten. Reaching this without a message would be worse than the guard costing
        # a branch.
        return EventIntegrityError(
            f"stream {_shown_name(stream_id)} holds {stored} event(s) but its versions run from "
            f"{lowest} to {highest}",
            sequence=None,
        )
    return EventIntegrityError(
        f"stream {_shown_name(stream_id)} is missing version {following - 1}; next stored "
        f"version is {following}",
        sequence=int(row[1]),
    )


def _require_contiguous_sequences(
    records: Sequence[EventRecord],
    after_sequence: int,
) -> None:
    """Reject a page whose global sequences are not gap-free.

    ``sequence`` is an AUTOINCREMENT key and SQLite rolls ``sqlite_sequence`` back with an
    aborted transaction, so committed history is contiguous. A gap means a committed row
    was deleted out of band.
    """

    expected = after_sequence + 1
    for record in records:
        if record.sequence != expected:
            raise EventIntegrityError(
                f"event history is missing sequence {expected}; next stored sequence is "
                f"{record.sequence}",
                sequence=record.sequence,
            )
        expected += 1


def _require_contiguous_stream_versions(
    records: Sequence[EventRecord],
    stream_id: str,
    after_version: int,
) -> None:
    """Reject a stream page whose versions are not gap-free."""

    expected = after_version + 1
    for record in records:
        if record.stream_version != expected:
            raise EventIntegrityError(
                f"stream {stream_id!r} is missing version {expected}; next stored version is "
                f"{record.stream_version}",
                sequence=record.sequence,
            )
        expected += 1


def _insert_refusal(event_id: str, error: sqlite3.IntegrityError) -> EventConflictError:
    """Word one insert SQLite refused: a conflict for a UNIQUE key, else SQLite's own reason.

    `append` checks every column before the insert, so a UNIQUE key, the event id or the
    stream version, is the conflict with history. Anything else is a constraint the store
    never created, such as a planted trigger's `RAISE(ABORT, ...)`.
    """

    if _sqlite_error_name(error) == "SQLITE_CONSTRAINT_UNIQUE":
        return EventConflictError(f"event {event_id!r} conflicts with committed history")
    return EventConflictError(f"the database refused event {event_id!r}: {shown(str(error))}")


def _sqlite_error_name(error: BaseException) -> str:
    """Return SQLite's symbolic result name (Python 3.11+), or an empty string."""

    return str(getattr(error, "sqlite_errorname", "") or "")


def _is_busy_error(error: BaseException) -> bool:
    name = _sqlite_error_name(error)
    if name:
        return name.startswith(("SQLITE_BUSY", "SQLITE_LOCKED"))
    text = str(error).lower()
    return "database is locked" in text or "database is busy" in text


def _is_corruption_error(error: BaseException) -> bool:
    name = _sqlite_error_name(error)
    if name:
        return name.startswith("SQLITE_CORRUPT")
    return "malformed" in str(error).lower()


def _is_not_a_database_error(error: BaseException) -> bool:
    name = _sqlite_error_name(error)
    if name:
        return name.startswith("SQLITE_NOTADB")
    return "not a database" in str(error).lower()


_UNDECODABLE_PREFIX = "Could not decode to UTF-8 column "
_UNDECODABLE_COLUMN = re.compile(r"'([A-Za-z_][A-Za-z0-9_]{0,63})' with text ")
_UNDECODABLE_MESSAGE = "holds text that is not valid UTF-8"


def _storage_error(
    context: str,
    error: sqlite3.Error | UnicodeDecodeError,
    rollback_error: sqlite3.Error | None = None,
) -> EventStoreError:
    """Map any SQLite failure onto the store's error vocabulary.

    Contention becomes the retryable ``EventStoreBusyError``, a corrupt file and stored text
    that is not valid UTF-8 become ``EventIntegrityError``, the second naming its column and
    never its text, a file that is not SQLite at all becomes
    ``UnsupportedSchemaError``, and everything else (disk full, read-only media, I/O
    errors) becomes a plain ``EventStoreError`` that still carries SQLite's message.
    """

    if isinstance(error, UnicodeDecodeError):
        # SQLite's message quoted stored text, such as an object name, that `sqlite3` could not
        # decode, so the failure itself is lost and only the damage is known.
        return EventIntegrityError(f"{context}: SQLite's error message {_UNDECODABLE_MESSAGE}")
    if isinstance(error, sqlite3.OperationalError) and str(error).startswith(_UNDECODABLE_PREFIX):
        # `sqlite3` raises this one, not SQLite, so it carries no result name, and the text it
        # quotes is stored text: damaged history, never a busy or unavailable store.
        named = _UNDECODABLE_COLUMN.match(str(error)[len(_UNDECODABLE_PREFIX) :])
        column = "a column" if named is None else f"column {named[1]}"
        return EventIntegrityError(f"{context}: {column} {_UNDECODABLE_MESSAGE}")
    detail = f"{context}: {error}"
    if rollback_error is not None:
        detail = f"{detail} (rollback also failed: {rollback_error})"
    if _is_busy_error(error):
        return EventStoreBusyError(detail)
    if _is_corruption_error(error):
        return EventIntegrityError(detail)
    if _is_not_a_database_error(error):
        return UnsupportedSchemaError(f"{context}: not a SQLite database ({error})")
    return EventStoreError(detail)


def _transaction_error(
    message: str,
    error: sqlite3.Error,
    rollback_error: sqlite3.Error | None = None,
) -> EventStoreError:
    """Map a SQLite transaction failure onto the store's error vocabulary."""

    return _storage_error(message, error, rollback_error)


def _database_open_error(error: sqlite3.Error | UnicodeDecodeError) -> EventStoreError:
    """Map a failure while opening or reading a database header."""

    return _storage_error("could not open the database", error)


class _sqlite_errors:
    """Context that converts any escaping SQLite failure into a store error."""

    def __init__(self, context: str) -> None:
        self.context = context

    def __enter__(self) -> None:
        return None

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if isinstance(exc_value, (sqlite3.Error, UnicodeDecodeError)):
            raise _storage_error(self.context, exc_value) from exc_value


def _read_only_uri(path: Path) -> str:
    """Build the SQLite URI that opens an existing file read-only and creates nothing.

    Percent-encoding matters: a path holding ``?`` or ``#`` would otherwise be read as URI
    syntax and silently address a different file.
    """

    return f"file:{quote(str(path))}?mode=ro"


def _is_memory_database(database: str) -> bool:
    if database in ("", ":memory:"):
        return True
    lowered = database.lower()
    return lowered.startswith("file:") and (":memory:" in lowered or "mode=memory" in lowered)


def _require_name(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field_name} must be non-blank text without surrounding whitespace")
    if len(value) > 500 or _NAME_PATTERN.fullmatch(value) is None:
        raise ValueError(f"{field_name} contains unsupported characters or is too long")


def _require_nonnegative_integer(value: int, field_name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")


def _require_positive_integer(value: int, field_name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{field_name} must be a positive integer")


def _require_read_limit(limit: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_READ_BATCH:
        raise ValueError(f"limit must be between 1 and {MAX_READ_BATCH}")


def _require_supported_schema(value: int) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not SCHEMA_VERSION <= value <= SUPPORTED_SCHEMA_VERSION
    ):
        raise ValueError(
            f"requires_schema must be between {SCHEMA_VERSION} and {SUPPORTED_SCHEMA_VERSION}"
        )


def _schema_out_of_range(version: int) -> UnsupportedSchemaError:
    """Describe a ``user_version`` marker this build has no migrations for."""

    return UnsupportedSchemaError(
        f"database schema {version} is outside supported schemas {SCHEMA_VERSION} to "
        f"{SUPPORTED_SCHEMA_VERSION}"
    )


def _missing_migrations(connection: sqlite3.Connection, version: int) -> tuple[int, ...]:
    """Return the migration records a store marked at ``version`` lacks, in order.

    A store at version 1 needs record 1, and one at version 2 to 6 every record up to it. A
    version this build does not open is held to the records it knows, so `verify_history`
    can still describe such a file rather than raising. Only a record stored as an integer
    counts. The column is an alias for the rowid and holds nothing else, so only a table
    rebuilt by hand, which `_schema_faults` reports, can hold text there, and text such as
    ``'1x'`` compares as text against the bounds and then fails `int`.
    """

    newest = max(SCHEMA_VERSION, min(version, SUPPORTED_SCHEMA_VERSION))
    recorded = {
        int(row[0])
        for row in connection.execute(
            """
            SELECT version
            FROM complyroll_schema_migrations
            WHERE typeof(version) = 'integer' AND version BETWEEN ? AND ?
            """,
            (SCHEMA_VERSION, newest),
        ).fetchall()
    }
    return tuple(
        required for required in range(SCHEMA_VERSION, newest + 1) if required not in recorded
    )


def _stored_migrations(
    connection: sqlite3.Connection, *, with_description: bool
) -> dict[int, object]:
    """Map each migration record stored as an integer to its description, as stored.

    The description is None when the table has no `description` column to read.
    """

    if with_description:
        rows = connection.execute(
            "SELECT version, description FROM complyroll_schema_migrations "
            "WHERE typeof(version) = 'integer'"
        ).fetchall()
        return {int(row[0]): row[1] for row in rows}
    rows = connection.execute(
        "SELECT version FROM complyroll_schema_migrations WHERE typeof(version) = 'integer'"
    ).fetchall()
    return {int(row[0]): None for row in rows}


def _unexpected_migration_message(record: int, marker: int) -> str:
    """Word a migration record the schema marker does not account for."""

    if record < SCHEMA_VERSION:
        return (
            f"database holds migration record {record}; migration records start at {SCHEMA_VERSION}"
        )
    return f"database holds migration record {record} above its schema marker {marker}"


def _format_timestamp(value: datetime, field_name: str) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must include a timezone")
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_timestamp(value: str, field_name: str) -> datetime:
    normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise EventIntegrityError(f"stored {field_name} is not an ISO 8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise EventIntegrityError(f"stored {field_name} does not include a timezone")
    return parsed


def _canonical_json_object(value: Mapping[str, Any], field_name: str) -> str:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be a JSON object")
    _validate_json_tree(value, field_name)
    try:
        encoded = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError(f"{field_name} must contain valid JSON values") from exc
    problem = _json_size_problem(encoded, field_name)
    if problem is not None:
        raise EventPayloadLimitError(problem)
    return encoded


def require_storable_payload(payload: Mapping[str, Any]) -> None:
    """Raise what `append` would raise about a payload's JSON, and touch no store.

    `append` applies the value, depth and byte limits as it writes. A writer that promises a
    whole run is judged before its first append asks here, so the limits keep one home.
    """

    _canonical_json_object(payload, "payload")


def _json_size_problem(text: str, field_name: str) -> str | None:
    """Name the size limit a JSON column's text breaks, or return None.

    `append` applies it to the canonical text it stores. Reads apply it to the stored text
    before decoding it, because text padded past the limit can still decode to a small value.
    """

    if len(text.encode("utf-8")) > MAX_EVENT_JSON_BYTES:
        return f"{field_name} exceeds the {MAX_EVENT_JSON_BYTES}-byte limit"
    return None


def _validate_json_tree(value: Mapping[str, Any], field_name: str) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    values_seen = 0
    while stack:
        current, depth = stack.pop()
        values_seen += 1
        if values_seen > MAX_EVENT_JSON_VALUES:
            raise EventPayloadLimitError(f"{field_name} exceeds the JSON value limit")
        if depth > MAX_EVENT_JSON_DEPTH:
            raise EventPayloadLimitError(f"{field_name} exceeds the JSON depth limit")

        if isinstance(current, Mapping):
            for key, child in current.items():
                if not isinstance(key, str):
                    raise ValueError(f"{field_name} JSON object keys must be strings")
                stack.append((child, depth + 1))
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)
        elif current is None or isinstance(current, (bool, int, str)):
            continue
        elif isinstance(current, float):
            if not math.isfinite(current):
                raise ValueError(f"{field_name} cannot contain NaN or infinity")
        else:
            raise ValueError(
                f"{field_name} contains a non-JSON value of type {type(current).__name__}"
            )
