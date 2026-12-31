from __future__ import annotations

import hashlib
import os
import sqlite3
import warnings
from collections import Counter
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast

from pydantic import Field

from pwned.models import NonNegativeInt, _HIBPBase

ExposureTargetType = Literal["account", "domain"]
ExposureCategory = Literal["breach", "paste", "stealer_log", "alias_breach", "alias_stealer_log"]

_NEEDS_TARGET_CHANGE_REPAIR = """
    SELECT r.id FROM monitor_runs AS r
    LEFT JOIN latest_target_changes AS c ON c.run_id = r.id
    WHERE r.id = COALESCE(?, (SELECT MAX(id) FROM monitor_runs))
    GROUP BY r.id
    HAVING (COUNT(c.run_id) = 0 AND r.new_exposures + r.resolved_exposures > 0)
        OR SUM(c.new_count) > r.new_exposures
        OR SUM(c.resolved_count) > r.resolved_exposures
        OR MAX(
            (c.new_count IS NULL OR c.resolved_count IS NULL) AND (
                (c.target_type = 'account' AND r.accounts_checked = 0 AND r.domains_checked > 0)
                OR (c.target_type = 'domain' AND r.domains_checked = 0 AND r.accounts_checked > 0)
            )
        )
"""

# Older databases have no run IDs on exposures. A repeat sighting cannot be a
# new activation unless the exposure was resolved first. Keep ambiguous counts
# NULL when several runs share the latest timestamp. Both checked counts may
# be zero for callers that did not supply them.
_LEGACY_TARGET_CHANGES = """
    WITH latest AS (
        SELECT r.*,
               EXISTS (
                   SELECT 1
                   FROM monitor_runs AS prior
                   WHERE prior.id < r.id
                     AND prior.resolved_exposures > 0
                     AND prior.id > (
                         SELECT MIN(first_run.id)
                         FROM monitor_runs AS first_run
                         WHERE first_run.recorded_at = r.recorded_at
                     )
               ) AS can_reactivate
        FROM monitor_runs AS r
        WHERE r.id = ?
    ), candidates AS (
        SELECT e.target_type, e.target,
               COUNT(*) - COUNT(e.resolved_at) AS opened,
               COUNT(e.resolved_at) AS closed
        FROM exposures AS e JOIN latest AS l
          ON COALESCE(e.resolved_at, e.activated_at) = l.recorded_at
        WHERE NOT (
            (e.target_type = 'account' AND l.accounts_checked = 0 AND l.domains_checked > 0)
            OR (e.target_type = 'domain' AND l.domains_checked = 0 AND l.accounts_checked > 0)
        )
          AND ((e.resolved_at IS NOT NULL AND l.resolved_exposures > 0)
               OR (e.resolved_at IS NULL AND e.last_seen_at = l.recorded_at
                   AND l.new_exposures > 0 AND (
                       e.times_seen = 1 OR e.first_seen_at != e.activated_at
                       OR l.can_reactivate
                   )))
        GROUP BY e.target_type, e.target
    )
    SELECT l.id AS run_id, c.target_type, c.target,
           CASE WHEN c.opened = 0 OR SUM(c.opened) OVER ()
                     IN (c.opened, l.new_exposures)
                THEN MIN(c.opened, l.new_exposures) END AS new_count,
           CASE WHEN c.closed = 0 OR SUM(c.closed) OVER ()
                     IN (c.closed, l.resolved_exposures)
                THEN MIN(c.closed, l.resolved_exposures) END AS resolved_count
    FROM candidates AS c CROSS JOIN latest AS l
"""

_SCOPED_COUNTS = """
    SELECT COALESCE(SUM(new_count), 0) AS new_count,
           COALESCE(SUM(resolved_count), 0) AS resolved_count,
           COUNT(*) != COUNT(new_count) OR COUNT(*) != COUNT(resolved_count) AS ambiguous
    FROM target_changes
    WHERE (? IS NULL OR target_type = ?)
      AND (? IS NULL OR target = ?)
"""
_STORED_TARGET_CHANGES = """
    SELECT target_type, target, new_count, resolved_count
    FROM latest_target_changes
    WHERE run_id = ?
"""
_STORED_SCOPED_COUNTS = "WITH target_changes AS (" + _STORED_TARGET_CHANGES + ")" + _SCOPED_COUNTS
_LEGACY_SCOPED_COUNTS = "WITH target_changes AS (" + _LEGACY_TARGET_CHANGES + ")" + _SCOPED_COUNTS


class ExposureRecord(_HIBPBase):
    """Persisted lifecycle record for an individual account or domain exposure."""

    target_type: ExposureTargetType
    target: str
    category: ExposureCategory
    identifier: str
    first_seen_at: str
    last_seen_at: str
    resolved_at: str | None = None
    times_seen: NonNegativeInt


class HistoryTrendSummary(_HIBPBase):
    """Aggregate exposure remediation trend metrics."""

    total_runs: NonNegativeInt
    active_exposures: NonNegativeInt
    new_in_latest_run: NonNegativeInt
    resolved_in_latest_run: NonNegativeInt
    total_resolved: NonNegativeInt
    remediation_rate: float = Field(ge=0.0, le=100.0)


class HistorySyncResult(_HIBPBase):
    """Outcome of recording a monitoring run snapshot into ExposureHistoryStore."""

    run_id: int
    new_exposures: NonNegativeInt
    resolved_exposures: NonNegativeInt
    active_exposures: NonNegativeInt
    summary: HistoryTrendSummary


# Seconds a connection waits for another writer before "database is locked".
_BUSY_TIMEOUT = 30.0


def _format_timestamp(timestamp: datetime | None) -> str:
    if timestamp is None:
        return datetime.now(UTC).isoformat()
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC).isoformat()
    return timestamp.astimezone(UTC).isoformat()


def _checkpointed_read_only_path(db_path: Path) -> Path | None:
    """Check whether a read-only database can be opened without WAL locking."""
    try:
        path = db_path.resolve(strict=True)
        if os.access(path, os.W_OK) or os.access(path.parent, os.W_OK):
            return None
        # Another process may have write access when mode bits allow it.
        read_only_flag: int = getattr(os, "ST_RDONLY", 0)
        if (path.stat().st_mode | path.parent.stat().st_mode) & 0o222 and (
            not hasattr(os, "statvfs") or not os.statvfs(path).f_flag & read_only_flag
        ):
            return None
        # Immutable SQLite opens skip recovery. Refuse to bypass any existing
        # sidecar, including symlinks and files we cannot inspect.
        for suffix in ("-wal", "-shm", "-journal"):
            try:
                path.with_name(path.name + suffix).lstat()
            except FileNotFoundError:
                continue
            return None
    except OSError:
        return None
    return path


class ExposureHistoryStore:
    """SQLite-backed store tracking exposure discovery, persistence, and remediation."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._db_path = db_path
        if str(db_path) != ":memory:":
            # Create new stores owner-only; SQLite gives its -wal/-shm files the same mode.
            # Any other failure must stop here, or SQLite could create a readable file.
            # O_EXCL reports a dangling symlink as existing, so create its target instead.
            with suppress(FileExistsError):
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                os.close(os.open(os.path.realpath(db_path), flags, 0o600))
        self._conn = sqlite3.connect(str(db_path), timeout=_BUSY_TIMEOUT)
        self._conn.row_factory = sqlite3.Row
        self._read_only = False
        try:
            self._initialize()
        except sqlite3.Error:
            self.close()
            raise

    def _initialize(self) -> None:
        try:
            self._initialize_writable()
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", 0) & 0xFF != sqlite3.SQLITE_READONLY:
                raise
            self._initialize_read_only()

    def _initialize_read_only(self) -> None:
        # A read-only store must already have the original history tables.
        probe = "SELECT 1 FROM monitor_runs CROSS JOIN exposures LIMIT 0"
        try:
            self._conn.execute(probe)
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", 0) not in (
                sqlite3.SQLITE_READONLY_DIRECTORY,
                sqlite3.SQLITE_READONLY_CANTLOCK,
            ):
                raise
            path = _checkpointed_read_only_path(self._db_path)
            if path is None:
                raise
            self._conn.close()
            # Immutable connections take no locks, so no busy timeout is needed.
            self._conn = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute(probe)
        self._read_only = True

    def _initialize_writable(self) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL;")
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitor_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recorded_at TEXT NOT NULL,
                    accounts_checked INTEGER NOT NULL,
                    domains_checked INTEGER NOT NULL,
                    new_exposures INTEGER NOT NULL,
                    resolved_exposures INTEGER NOT NULL,
                    active_exposures INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS exposures (
                    target_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    category TEXT NOT NULL,
                    identifier TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    activated_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    resolved_at TEXT,
                    times_seen INTEGER NOT NULL,
                    PRIMARY KEY (target_type, target, category, identifier)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS latest_target_changes (
                    run_id INTEGER, target_type TEXT, target TEXT,
                    new_count INTEGER, resolved_count INTEGER
                )
                """
            )
            # Repair missing, inflated, or newly attributable legacy counts.
            # Preserve exact changes recorded by newer runs.
            if self._conn.execute(_NEEDS_TARGET_CHANGE_REPAIR, (None,)).fetchone() is None:
                return
            # Leave normal opens read-only. Another monitor may have committed
            # an exact snapshot while we were waiting for the write lock.
            self._conn.execute("BEGIN IMMEDIATE")
            legacy_run = self._conn.execute(_NEEDS_TARGET_CHANGE_REPAIR, (None,)).fetchone()
            if legacy_run is None:
                return
            self._conn.execute(
                "DELETE FROM latest_target_changes WHERE run_id = ?", (legacy_run[0],)
            )
            self._conn.execute(
                """
                INSERT INTO latest_target_changes
                    (run_id, target_type, target, new_count, resolved_count)
                """
                + _LEGACY_TARGET_CHANGES,
                (legacy_run[0],),
            )

    def __enter__(self) -> ExposureHistoryStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def latest_run_id(self) -> int:
        """Return a monotonic snapshot version, even when run timestamps coincide."""
        row = self._conn.execute("SELECT COALESCE(MAX(id), 0) FROM monitor_runs").fetchone()
        return int(row[0])

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Keep snapshot changes provisional until the outer operation succeeds."""
        if self._conn.in_transaction:
            yield
            return
        with self._conn:
            # Serialize writers before checking which snapshot they are replacing.
            self._conn.execute("BEGIN IMMEDIATE")
            yield

    def preview_snapshot(
        self,
        *,
        checked_targets: Sequence[tuple[ExposureTargetType, str]],
        observed_exposures: Sequence[tuple[ExposureTargetType, str, ExposureCategory, str]],
        reconcile_scopes: Sequence[tuple[ExposureTargetType, str, ExposureCategory]] | None = None,
        accounts_checked: int = 0,
        domains_checked: int = 0,
        accounts_failed: int | None = None,
        domains_failed: int | None = None,
        timestamp: datetime | None = None,
        started_after_run_id: int | None = None,
    ) -> HistorySyncResult:
        """Return what ``record_snapshot`` would return, leaving the database unchanged.

        The snapshot is recorded inside a write transaction that is always rolled back,
        so the write lock is released on return. Raises the same stale-history ``OSError``
        as ``record_snapshot`` and refuses to run inside an open transaction.
        """
        if self._conn.in_transaction:
            raise RuntimeError("preview_snapshot cannot run inside an open transaction")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            return self.record_snapshot(
                checked_targets=checked_targets,
                observed_exposures=observed_exposures,
                reconcile_scopes=reconcile_scopes,
                accounts_checked=accounts_checked,
                domains_checked=domains_checked,
                accounts_failed=accounts_failed,
                domains_failed=domains_failed,
                timestamp=timestamp,
                started_after_run_id=started_after_run_id,
            )
        finally:
            self._conn.rollback()

    def record_snapshot(
        self,
        *,
        checked_targets: Sequence[tuple[ExposureTargetType, str]],
        observed_exposures: Sequence[tuple[ExposureTargetType, str, ExposureCategory, str]],
        reconcile_scopes: Sequence[tuple[ExposureTargetType, str, ExposureCategory]] | None = None,
        accounts_checked: int = 0,
        domains_checked: int = 0,
        accounts_failed: int | None = None,
        domains_failed: int | None = None,
        timestamp: datetime | None = None,
        started_after_run_id: int | None = None,
    ) -> HistorySyncResult:
        """Record a monitoring run snapshot and update active/resolved exposure state.

        When ``reconcile_scopes`` is supplied, only active exposures matching one of the
        explicit ``(target_type, target, category)`` scopes are reconciled for resolution;
        categories outside the queried scope are preserved untouched.
        Pass the latest run ID from before lookup to reject stale results for the same targets.
        Failed counts are stored as NULL (unknown) when omitted, as for runs by older versions.
        """
        ts = _format_timestamp(timestamp)
        normalized_targets: set[tuple[ExposureTargetType, str]] = {
            (target_type, target.lower()) for target_type, target in checked_targets
        }
        normalized_scopes: set[tuple[ExposureTargetType, str, ExposureCategory]] | None = (
            {
                (target_type, target.lower(), category)
                for target_type, target, category in reconcile_scopes
            }
            if reconcile_scopes is not None
            else None
        )
        normalized_exposures: set[tuple[ExposureTargetType, str, ExposureCategory, str]] = {
            (target_type, target.lower(), category, identifier)
            for target_type, target, category, identifier in observed_exposures
        }
        # A clean check also supersedes older observations. Avoid recording the
        # cleartext names of targets with no exposures just to coordinate writers.
        touched = normalized_targets | {(kind, name) for kind, name, _, _ in normalized_exposures}
        if normalized_scopes:
            touched.update((kind, name) for kind, name, _ in normalized_scopes)
        target_hashes = {
            hashlib.sha256(f"{kind}:{name}".encode()).digest() for kind, name in touched
        }

        new: Counter[tuple[ExposureTargetType, str]] = Counter()
        resolved: Counter[tuple[ExposureTargetType, str]] = Counter()

        with self.transaction():
            # Readers of pre-upgrade databases need no schema changes.
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS target_versions (
                    target_hash BLOB PRIMARY KEY, run_id INTEGER NOT NULL
                ) WITHOUT ROWID
                """
            )
            columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(monitor_runs)")}
            if "accounts_failed" not in columns:
                self._conn.execute("ALTER TABLE monitor_runs ADD COLUMN accounts_failed INTEGER")
                self._conn.execute("ALTER TABLE monitor_runs ADD COLUMN domains_failed INTEGER")
            if started_after_run_id is not None and self.latest_run_id() != started_after_run_id:
                newer = self._conn.execute(
                    "SELECT target_hash FROM target_versions WHERE run_id > ?",
                    (started_after_run_id,),
                )
                if any(row[0] in target_hashes for row in newer):
                    raise OSError("Monitor history changed during this run. Retry the monitor.")

            for target_type, target_norm, category, identifier in sorted(normalized_exposures):
                existing = self._conn.execute(
                    """
                    SELECT resolved_at
                    FROM exposures
                    WHERE target_type = ? AND target = ? AND category = ? AND identifier = ?
                    """,
                    (target_type, target_norm, category, identifier),
                ).fetchone()
                if existing is None:
                    self._conn.execute(
                        """
                        INSERT INTO exposures (
                            target_type,
                            target,
                            category,
                            identifier,
                            first_seen_at,
                            activated_at,
                            last_seen_at,
                            resolved_at,
                            times_seen
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 1)
                        """,
                        (target_type, target_norm, category, identifier, ts, ts, ts),
                    )
                    new[target_type, target_norm] += 1
                elif existing["resolved_at"] is not None:
                    self._conn.execute(
                        """
                        UPDATE exposures
                        SET activated_at = ?, last_seen_at = ?, resolved_at = NULL,
                            times_seen = times_seen + 1
                        WHERE target_type = ? AND target = ? AND category = ? AND identifier = ?
                        """,
                        (ts, ts, target_type, target_norm, category, identifier),
                    )
                    new[target_type, target_norm] += 1
                else:
                    self._conn.execute(
                        """
                        UPDATE exposures
                        SET last_seen_at = ?, times_seen = times_seen + 1
                        WHERE target_type = ? AND target = ? AND category = ? AND identifier = ?
                        """,
                        (ts, target_type, target_norm, category, identifier),
                    )

            if normalized_scopes is not None:
                for target_type, target_norm, category in sorted(normalized_scopes):
                    active_rows = self._conn.execute(
                        """
                        SELECT identifier
                        FROM exposures
                        WHERE target_type = ? AND target = ? AND category = ?
                          AND resolved_at IS NULL
                        """,
                        (target_type, target_norm, category),
                    ).fetchall()
                    for row in active_rows:
                        key = (target_type, target_norm, category, str(row["identifier"]))
                        if key not in normalized_exposures:
                            self._conn.execute(
                                """
                                UPDATE exposures
                                SET resolved_at = ?
                                WHERE target_type = ? AND target = ? AND category = ?
                                  AND identifier = ?
                                """,
                                (ts, target_type, target_norm, category, key[3]),
                            )
                            resolved[target_type, target_norm] += 1
            else:
                for target_type, target_norm in sorted(normalized_targets):
                    active_rows = self._conn.execute(
                        """
                        SELECT category, identifier
                        FROM exposures
                        WHERE target_type = ? AND target = ? AND resolved_at IS NULL
                        """,
                        (target_type, target_norm),
                    ).fetchall()
                    for row in active_rows:
                        key = (
                            target_type,
                            target_norm,
                            cast(ExposureCategory, row["category"]),
                            str(row["identifier"]),
                        )
                        if key not in normalized_exposures:
                            self._conn.execute(
                                """
                                UPDATE exposures
                                SET resolved_at = ?
                                WHERE target_type = ? AND target = ? AND category = ?
                                  AND identifier = ?
                                """,
                                (ts, target_type, target_norm, key[2], key[3]),
                            )
                            resolved[target_type, target_norm] += 1

            active_row = self._conn.execute(
                "SELECT COUNT(*) AS active_count FROM exposures WHERE resolved_at IS NULL"
            ).fetchone()
            active_count = int(active_row["active_count"])
            new_count = new.total()
            resolved_count = resolved.total()

            self._conn.execute(
                """
                INSERT INTO monitor_runs (
                    recorded_at,
                    accounts_checked,
                    domains_checked,
                    new_exposures,
                    resolved_exposures,
                    active_exposures,
                    accounts_failed,
                    domains_failed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    accounts_checked,
                    domains_checked,
                    new_count,
                    resolved_count,
                    active_count,
                    accounts_failed,
                    domains_failed,
                ),
            )
            run_id_row = self._conn.execute("SELECT last_insert_rowid()").fetchone()
            run_id = int(run_id_row[0])
            self._conn.executemany(
                "INSERT OR REPLACE INTO target_versions (target_hash, run_id) VALUES (?, ?)",
                ((key, run_id) for key in target_hashes),
            )
            self._conn.execute("DELETE FROM latest_target_changes")
            self._conn.executemany(
                """
                INSERT INTO latest_target_changes
                    (run_id, target_type, target, new_count, resolved_count)
                VALUES (?, ?, ?, ?, ?)
                """,
                ((run_id, *key, new[key], resolved[key]) for key in new.keys() | resolved.keys()),
            )

            summary = self.get_trend_summary()
        return HistorySyncResult(
            run_id=run_id,
            new_exposures=new_count,
            resolved_exposures=resolved_count,
            active_exposures=active_count,
            summary=summary,
        )

    def list_exposures(
        self,
        *,
        target_type: ExposureTargetType | None = None,
        target: str | None = None,
        include_resolved: bool = False,
    ) -> list[ExposureRecord]:
        """Return stored exposure records sorted deterministically."""
        target_norm = target.lower() if target is not None else None
        rows = self._conn.execute(
            """
            SELECT
                target_type,
                target,
                category,
                identifier,
                first_seen_at,
                last_seen_at,
                resolved_at,
                times_seen
            FROM exposures
            WHERE (? IS NULL OR target_type = ?)
              AND (? IS NULL OR target = ?)
              AND (? = 1 OR resolved_at IS NULL)
            ORDER BY target_type, target, category, identifier
            """,
            (target_type, target_type, target_norm, target_norm, int(include_resolved)),
        ).fetchall()
        return [
            ExposureRecord(
                target_type=row["target_type"],
                target=row["target"],
                category=row["category"],
                identifier=row["identifier"],
                first_seen_at=row["first_seen_at"],
                last_seen_at=row["last_seen_at"],
                resolved_at=row["resolved_at"],
                times_seen=row["times_seen"],
            )
            for row in rows
        ]

    def get_trend_summary(
        self,
        *,
        target_type: ExposureTargetType | None = None,
        target: str | None = None,
    ) -> HistoryTrendSummary:
        """Compute aggregate or target-filtered exposure remediation trend metrics."""
        if self._conn.in_transaction:
            return self._read_trend_summary(target_type, target)
        # Pin all summary queries to one snapshot without taking a write lock.
        with self._conn:
            self._conn.execute("BEGIN")
            return self._read_trend_summary(target_type, target)

    def _read_trend_summary(
        self, target_type: ExposureTargetType | None, target: str | None
    ) -> HistoryTrendSummary:
        target_norm = target.lower() if target is not None else None
        counts_row = self._conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN resolved_at IS NULL THEN 1 ELSE 0 END), 0) AS active_count,
                COALESCE(
                    SUM(CASE WHEN resolved_at IS NOT NULL THEN 1 ELSE 0 END), 0
                ) AS resolved_count
            FROM exposures
            WHERE (? IS NULL OR target_type = ?)
              AND (? IS NULL OR target = ?)
            """,
            (target_type, target_type, target_norm, target_norm),
        ).fetchone()
        active_exposures = int(counts_row["active_count"])
        total_resolved = int(counts_row["resolved_count"])

        runs_row = self._conn.execute("SELECT COUNT(*) AS total_runs FROM monitor_runs").fetchone()
        total_runs = int(runs_row["total_runs"])

        latest_row = self._conn.execute(
            """
            SELECT id, new_exposures, resolved_exposures
            FROM monitor_runs
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()

        if latest_row is None:
            new_in_latest_run = 0
            resolved_in_latest_run = 0
        elif target_type is None and target_norm is None:
            new_in_latest_run = int(latest_row["new_exposures"])
            resolved_in_latest_run = int(latest_row["resolved_exposures"])
        else:
            query = _STORED_SCOPED_COUNTS
            if self._read_only:
                changes_table = self._conn.execute(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'latest_target_changes'"
                ).fetchone()
                if (
                    changes_table is None
                    or self._conn.execute(
                        _NEEDS_TARGET_CHANGE_REPAIR, (latest_row["id"],)
                    ).fetchone()
                    is not None
                ):
                    query = _LEGACY_SCOPED_COUNTS
            latest_filtered_row = self._conn.execute(
                query,
                (latest_row["id"], target_type, target_type, target_norm, target_norm),
            ).fetchone()
            if latest_filtered_row["ambiguous"]:
                # NULL legacy counts cannot be safely assigned to a target.
                warnings.warn(
                    "Legacy history has ambiguous changes at the latest timestamp. "
                    "Unattributable changes are omitted from scoped counts.",
                    stacklevel=3,
                )
            new_in_latest_run = int(latest_filtered_row["new_count"])
            resolved_in_latest_run = int(latest_filtered_row["resolved_count"])

        total_seen = active_exposures + total_resolved
        remediation_rate = (
            round((total_resolved / total_seen) * 100.0, 1) if total_seen > 0 else 0.0
        )

        return HistoryTrendSummary(
            total_runs=total_runs,
            active_exposures=active_exposures,
            new_in_latest_run=new_in_latest_run,
            resolved_in_latest_run=resolved_in_latest_run,
            total_resolved=total_resolved,
            remediation_rate=remediation_rate,
        )
