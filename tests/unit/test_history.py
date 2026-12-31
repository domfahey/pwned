from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

import pytest
from pydantic import ValidationError

from pwned.history import (
    _BUSY_TIMEOUT,
    ExposureHistoryStore,
    ExposureRecord,
    HistorySyncResult,
    HistoryTrendSummary,
    _checkpointed_read_only_path,
)


def test_history_models_validation_and_immutability() -> None:
    record = ExposureRecord(
        target_type="account",
        target="alice@example.com",
        category="breach",
        identifier="Adobe",
        first_seen_at="2026-01-01T00:00:00+00:00",
        last_seen_at="2026-01-02T00:00:00+00:00",
        times_seen=2,
    )
    assert record.resolved_at is None
    with pytest.raises(ValidationError):
        record.times_seen = 3
    with pytest.raises(ValidationError):
        ExposureRecord(
            target_type="account",
            target="alice@example.com",
            category="breach",
            identifier="Adobe",
            first_seen_at="2026-01-01T00:00:00+00:00",
            last_seen_at="2026-01-02T00:00:00+00:00",
            times_seen=-1,
        )

    summary = HistoryTrendSummary(
        total_runs=2,
        active_exposures=1,
        new_in_latest_run=0,
        resolved_in_latest_run=1,
        total_resolved=1,
        remediation_rate=50.0,
    )
    with pytest.raises(ValidationError):
        HistoryTrendSummary(
            total_runs=1,
            active_exposures=0,
            new_in_latest_run=0,
            resolved_in_latest_run=0,
            total_resolved=0,
            remediation_rate=101.0,
        )
    with pytest.raises(ValidationError):
        HistoryTrendSummary(
            total_runs=1,
            active_exposures=0,
            new_in_latest_run=0,
            resolved_in_latest_run=0,
            total_resolved=0,
            remediation_rate=-0.1,
        )

    sync = HistorySyncResult(
        run_id=1,
        new_exposures=1,
        resolved_exposures=0,
        active_exposures=1,
        summary=summary,
    )
    assert sync.run_id == 1


def test_store_creates_parent_dirs_wal_mode_and_empty_summary(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "dir" / "history.db"
    assert not db_path.parent.exists()

    with ExposureHistoryStore(db_path) as store:
        assert db_path.is_file()
        assert store.list_exposures() == []
        assert store.list_exposures(include_resolved=True) == []

        empty_global = store.get_trend_summary()
        assert empty_global == HistoryTrendSummary(
            total_runs=0,
            active_exposures=0,
            new_in_latest_run=0,
            resolved_in_latest_run=0,
            total_resolved=0,
            remediation_rate=0.0,
        )

        empty_filtered = store.get_trend_summary(target_type="domain", target="example.com")
        assert empty_filtered == empty_global

    conn = sqlite3.connect(str(db_path))
    try:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(journal_mode).lower() == "wal"
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert {"monitor_runs", "exposures"}.issubset(tables)
        run_cols = [row[1] for row in conn.execute("PRAGMA table_info(monitor_runs)").fetchall()]
        assert run_cols == [
            "id",
            "recorded_at",
            "accounts_checked",
            "domains_checked",
            "new_exposures",
            "resolved_exposures",
            "active_exposures",
        ]
        exp_cols = [row[1] for row in conn.execute("PRAGMA table_info(exposures)").fetchall()]
        assert exp_cols == [
            "target_type",
            "target",
            "category",
            "identifier",
            "first_seen_at",
            "activated_at",
            "last_seen_at",
            "resolved_at",
            "times_seen",
        ]
    finally:
        conn.close()


def test_existing_history_is_readable_before_first_versioned_write(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    with ExposureHistoryStore(path) as store:
        store.record_snapshot(
            checked_targets=[("account", "alice@example.com")],
            observed_exposures=[("account", "alice@example.com", "breach", "Demo")],
        )
    with closing(sqlite3.connect(path)) as db:
        db.execute("DROP TABLE IF EXISTS target_versions")

    # A domain report can open an older database from a read-only volume.
    readonly = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    with (
        patch.object(sqlite3, "connect", return_value=readonly),
        ExposureHistoryStore(path) as store,
    ):
        assert store.get_trend_summary().active_exposures == 1
        version = store.latest_run_id()
    with ExposureHistoryStore(path) as store:
        update = store.record_snapshot(
            checked_targets=[("account", "alice@example.com")],
            observed_exposures=[],
            started_after_run_id=version,
        )
        assert update.resolved_exposures == 1


def _make_history_with_separate_target_types(path: Path) -> None:
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    with ExposureHistoryStore(path) as store:
        store.record_snapshot(
            checked_targets=[("account", "alice@example.test"), ("domain", "example.test")],
            observed_exposures=[
                ("account", "alice@example.test", "breach", "Old"),
                ("domain", "example.test", "alias_breach", "alice:Old"),
            ],
            accounts_checked=1,
            domains_checked=1,
            timestamp=stamp - timedelta(days=1),
        )
        store.record_snapshot(
            checked_targets=[("account", "alice@example.test")],
            observed_exposures=[("account", "alice@example.test", "breach", "New")],
            accounts_checked=1,
            timestamp=stamp,
        )
        store.record_snapshot(
            checked_targets=[("domain", "example.test")],
            observed_exposures=[("domain", "example.test", "alias_breach", "alice:New")],
            domains_checked=1,
            timestamp=stamp,
        )


@pytest.mark.parametrize("migration_state", ["inflated", "absent", "ambiguous"])
@pytest.mark.parametrize("read_only", [True, False])
def test_legacy_tied_runs_attribute_changes_to_checked_target_type(
    tmp_path: Path, migration_state: str, read_only: bool
) -> None:
    path = tmp_path / "history.db"
    _make_history_with_separate_target_types(path)
    with closing(sqlite3.connect(path)) as db, db:
        if migration_state == "inflated":
            db.execute(
                "INSERT INTO latest_target_changes "
                "SELECT MAX(id), 'account', 'alice@example.test', 1, 1 FROM monitor_runs"
            )
        elif migration_state == "absent":
            db.execute("DROP TABLE latest_target_changes")
        else:
            db.execute("UPDATE latest_target_changes SET new_count = NULL, resolved_count = NULL")
            db.execute(
                "INSERT INTO latest_target_changes "
                "SELECT MAX(id), 'account', 'alice@example.test', NULL, NULL FROM monitor_runs"
            )

    connection = (
        sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        if read_only
        else sqlite3.connect(path)
    )
    with (
        patch.object(sqlite3, "connect", return_value=connection),
        ExposureHistoryStore(path) as store,
    ):
        overall = store.get_trend_summary()
        assert (overall.new_in_latest_run, overall.resolved_in_latest_run) == (1, 1)
        domain = store.get_trend_summary(target_type="domain", target="EXAMPLE.test")
        assert (domain.new_in_latest_run, domain.resolved_in_latest_run) == (1, 1)
        account = store.get_trend_summary(target_type="account")
        assert (account.new_in_latest_run, account.resolved_in_latest_run) == (0, 0)

    with closing(sqlite3.connect(path)) as db:
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE name = 'latest_target_changes'"
        ).fetchone()
        if migration_state != "absent" or not read_only:
            rows = db.execute(
                "SELECT target_type, new_count, resolved_count FROM latest_target_changes "
                "ORDER BY target_type"
            ).fetchall()
            if not read_only:
                assert rows == [("domain", 1, 1)]
            elif migration_state == "inflated":
                assert rows == [("account", 1, 1), ("domain", 1, 1)]
            else:
                assert rows == [("account", None, None), ("domain", None, None)]
        else:
            assert exists is None


def test_read_only_history_without_wal_preserves_exact_target_counts(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    with ExposureHistoryStore(path) as store:
        for target in ("old.test", "new.test"):
            store.record_snapshot(
                checked_targets=[("domain", target)],
                observed_exposures=[("domain", target, "alias_breach", "alice:Demo")],
                timestamp=stamp,
            )
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"

    readonly = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    with (
        patch.object(sqlite3, "connect", return_value=readonly),
        ExposureHistoryStore(path) as store,
    ):
        assert store.get_trend_summary(target="old.test").new_in_latest_run == 0
        assert store.get_trend_summary(target="new.test").new_in_latest_run == 1


def test_read_only_history_reads_uncheckpointed_wal_changes(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    _make_history_with_separate_target_types(path)
    checkpointed = path.read_bytes()
    with ExposureHistoryStore(path) as writer:
        writer._conn.execute("PRAGMA wal_autocheckpoint=0")
        writer.record_snapshot(
            checked_targets=[("domain", "example.test")],
            observed_exposures=[],
            domains_checked=1,
            timestamp=datetime(2026, 1, 2, tzinfo=UTC),
        )
        writer._conn.execute("DROP TABLE latest_target_changes")
        assert path.read_bytes() == checkpointed
        assert all(path.with_name(path.name + suffix).stat().st_size for suffix in ("-wal", "-shm"))
        readonly = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        with (
            patch.object(sqlite3, "connect", return_value=readonly) as connect,
            ExposureHistoryStore(path) as store,
        ):
            summary = store.get_trend_summary(target_type="domain", target="example.test")
            assert (summary.total_runs, summary.total_resolved, summary.resolved_in_latest_run) == (
                4,
                2,
                1,
            )
        connect.assert_called_once_with(str(path), timeout=_BUSY_TIMEOUT)


@pytest.mark.parametrize("pending_sidecar", [None, "wal", "journal"])
def test_wal_history_on_read_only_directory(tmp_path: Path, pending_sidecar: str | None) -> None:
    directory = tmp_path / "read-only"
    path = directory / "history #.db"
    _make_history_with_separate_target_types(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DROP TABLE latest_target_changes")
    wal = directory / f"{path.name}-wal"
    shm = directory / f"{path.name}-shm"
    if pending_sidecar == "wal":
        if not hasattr(sqlite3, "SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE"):
            pytest.skip("SQLite cannot leave committed frames in the WAL on connection close")
        with closing(sqlite3.connect(path)) as db, db:
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
            db.execute("UPDATE monitor_runs SET recorded_at = 'different' WHERE id = 3")
        assert wal.stat().st_size > 0
        shm.unlink()
    else:
        assert not wal.exists() and not shm.exists()
        if pending_sidecar == "journal":
            journal = directory / f"{path.name}-journal"
            journal.write_bytes(b"unrecognized journal content")
            journal.chmod(0o000)

    path.chmod(0o444)
    directory.chmod(0o555)
    try:
        if os.access(path, os.W_OK) or os.access(directory, os.W_OK):
            pytest.skip("File permissions do not prevent writes for this user")
        if pending_sidecar is not None:
            with pytest.raises(sqlite3.OperationalError) as raised:
                ExposureHistoryStore(path)
            assert raised.value.sqlite_errorcode & 0xFF in (
                sqlite3.SQLITE_READONLY,
                sqlite3.SQLITE_CANTOPEN,
            )
        else:
            with ExposureHistoryStore(path) as store:
                domain = store.get_trend_summary(target_type="domain", target="example.test")
                assert (domain.active_exposures, domain.total_resolved) == (1, 1)
                assert (domain.new_in_latest_run, domain.resolved_in_latest_run) == (1, 1)
        assert not shm.exists()
    finally:
        directory.chmod(0o755)
        path.chmod(0o644)


def test_immutable_open_requires_a_read_only_location(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    _make_history_with_separate_target_types(path)

    # Read-only access for this process can coexist with other users writing.
    with patch.object(os, "access", return_value=False):
        assert _checkpointed_read_only_path(path) is None


@pytest.mark.parametrize("scenario", ["writable", "missing", "stale_sidecar", "inspection_denied"])
def test_immutable_open_preserves_probe_error_when_unsafe(
    tmp_path: Path, scenario: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path.resolve() / "history.db"
    sidecar = path.with_name(path.name + "-shm")
    if scenario != "missing":
        path.touch()
    if scenario == "stale_sidecar":
        sidecar.touch()
    if scenario == "inspection_denied":
        # Some Python versions implement lstat independently of Path.stat.
        monkeypatch.setattr(Path, "lstat", Mock(side_effect=PermissionError("cannot inspect WAL")))

    original_stat = Path.stat

    def read_only_stat(entry: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        info = original_stat(entry, follow_symlinks=follow_symlinks)
        return os.stat_result((info.st_mode & ~0o222, *info[1:]))

    write_error = sqlite3.OperationalError("read-only database")
    write_error.sqlite_errorcode = sqlite3.SQLITE_READONLY
    probe_error = sqlite3.OperationalError("read-only directory")
    probe_error.sqlite_errorcode = sqlite3.SQLITE_READONLY_DIRECTORY
    connection = Mock(spec=sqlite3.Connection)
    connection.execute.side_effect = (write_error, probe_error)
    with (
        patch.object(os, "access", return_value=scenario == "writable"),
        patch.object(Path, "stat", autospec=True, side_effect=read_only_stat),
        # Take the path for a database that already exists.
        patch.object(os, "open", side_effect=FileExistsError),
        patch.object(sqlite3, "connect", return_value=connection) as connect,
        pytest.raises(sqlite3.OperationalError) as raised,
    ):
        ExposureHistoryStore(path)
    assert raised.value is probe_error
    connect.assert_called_once_with(str(path), timeout=_BUSY_TIMEOUT)
    connection.close.assert_called_once_with()


@pytest.mark.parametrize("checked_count", [0, 1])
@pytest.mark.parametrize("already_migrated", [False, True])
def test_read_only_legacy_history_preserves_ambiguity(
    tmp_path: Path, checked_count: int, already_migrated: bool
) -> None:
    path = tmp_path / "history.db"
    _make_history_with_separate_target_types(path)
    with closing(sqlite3.connect(path)) as db, db:
        if already_migrated:
            db.execute("UPDATE latest_target_changes SET new_count = NULL, resolved_count = NULL")
            db.execute(
                "INSERT INTO latest_target_changes "
                "SELECT MAX(id), 'account', 'alice@example.test', NULL, NULL FROM monitor_runs"
            )
        else:
            db.execute("DROP TABLE latest_target_changes")
        db.execute(
            "UPDATE monitor_runs SET accounts_checked = ?, domains_checked = ?",
            (checked_count, checked_count),
        )

    readonly = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    with (
        patch.object(sqlite3, "connect", return_value=readonly),
        ExposureHistoryStore(path) as store,
    ):
        overall = store.get_trend_summary()
        assert (overall.new_in_latest_run, overall.resolved_in_latest_run) == (1, 1)
        with pytest.warns(UserWarning, match="ambiguous"):
            domain = store.get_trend_summary(target_type="domain", target="example.test")
        assert (domain.new_in_latest_run, domain.resolved_in_latest_run) == (0, 0)


def test_history_propagates_unrelated_sql_error(tmp_path: Path) -> None:
    path = tmp_path / "history.db"
    _make_history_with_separate_target_types(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("ALTER TABLE latest_target_changes RENAME COLUMN new_count TO wrong_count")

    readonly = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    with (
        patch.object(sqlite3, "connect", return_value=readonly),
        pytest.raises(sqlite3.OperationalError, match="no such column: c.new_count"),
    ):
        ExposureHistoryStore(path)
    with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
        readonly.execute("SELECT 1")


@pytest.mark.parametrize(("scoped", "legacy"), [(False, False), (True, False), (True, True)])
def test_same_timestamp_distinguishes_changes_by_run(
    tmp_path: Path, scoped: bool, legacy: bool
) -> None:
    db_path = tmp_path / "history.db"
    fixed = datetime(2026, 1, 1, tzinfo=UTC)
    for present, new, resolved in (
        (True, 1, 0),
        (True, 0, 0),
        (False, 0, 1),
        (False, 0, 0),
        (True, 1, 0),
    ):
        with ExposureHistoryStore(db_path) as store:
            run = store.record_snapshot(
                checked_targets=[("domain", "example.test")],
                observed_exposures=[("domain", "example.test", "alias_breach", "a:Demo")]
                if present
                else [],
                reconcile_scopes=[("domain", "example.test", "alias_breach")] if scoped else None,
                timestamp=fixed,
            )
            assert (run.new_exposures, run.resolved_exposures) == (new, resolved)
        if legacy:
            # Older files contain only the exposures and monitor_runs tables.
            with closing(sqlite3.connect(db_path)) as db:
                db.execute("DROP TABLE IF EXISTS latest_target_changes")
        with ExposureHistoryStore(db_path) as store:
            trend = store.get_trend_summary(target_type="domain", target="EXAMPLE.test")
            assert (trend.new_in_latest_run, trend.resolved_in_latest_run) == (new, resolved)


@pytest.mark.parametrize("repeat_first", [True, False])
@pytest.mark.parametrize("already_migrated", [False, True])
def test_legacy_same_timestamp_changes_are_not_double_counted(
    tmp_path: Path, repeat_first: bool, already_migrated: bool
) -> None:
    db_path = tmp_path / "legacy.db"
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    with ExposureHistoryStore(db_path) as store:
        for domains in (["a.test"], ["a.test", "b.test"] if repeat_first else ["b.test"]):
            store.record_snapshot(
                checked_targets=[("domain", domain) for domain in domains],
                observed_exposures=[
                    ("domain", domain, "alias_breach", "a:Demo") for domain in domains
                ],
                timestamp=stamp,
            )
    with closing(sqlite3.connect(db_path)) as db:
        if already_migrated:
            # The previous migration counted A again alongside the actual new B.
            db.execute(
                "INSERT INTO latest_target_changes "
                "SELECT MAX(id), 'domain', 'a.test', 1, 0 FROM monitor_runs"
            )
            db.commit()
        else:
            db.execute("DROP TABLE latest_target_changes")

    with ExposureHistoryStore(db_path) as store:
        assert store.get_trend_summary().new_in_latest_run == 1
        if repeat_first:
            assert store.get_trend_summary(target="a.test").new_in_latest_run == 0
            assert store.get_trend_summary(target="b.test").new_in_latest_run == 1
        else:
            # Neither target was checked twice. Only the global count is known.
            for domain in ("a.test", "b.test"):
                with pytest.warns(UserWarning, match="ambiguous"):
                    assert store.get_trend_summary(target=domain).new_in_latest_run == 0


def test_legacy_repair_preserves_a_concurrent_snapshot(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    with ExposureHistoryStore(db_path) as writer:
        writer.record_snapshot(
            checked_targets=[("domain", "a.test")],
            observed_exposures=[("domain", "a.test", "alias_breach", "a:Demo")],
        )
        with writer._conn:
            writer._conn.execute("UPDATE latest_target_changes SET new_count = 2")

        def before_write(sql: str) -> None:
            if sql == "BEGIN IMMEDIATE":
                writer.record_snapshot(
                    checked_targets=[("domain", "a.test")], observed_exposures=[]
                )

        class Reader(ExposureHistoryStore):
            def _initialize(self) -> None:
                self._conn.set_trace_callback(before_write)
                super()._initialize()

        with Reader(db_path) as reader:
            trend = reader.get_trend_summary(target="a.test")
            assert (trend.total_runs, trend.new_in_latest_run, trend.resolved_in_latest_run) == (
                2,
                0,
                1,
            )


def test_legacy_reactivation_at_older_timestamp_is_ambiguous(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    with ExposureHistoryStore(db_path) as store:
        store.record_snapshot(
            checked_targets=[("domain", "a.test"), ("domain", "b.test")],
            observed_exposures=[
                ("domain", "a.test", "alias_breach", "a:Demo"),
                ("domain", "b.test", "alias_breach", "b:Demo"),
            ],
            timestamp=stamp,
        )
        store.record_snapshot(
            checked_targets=[("domain", "a.test")],
            observed_exposures=[],
            timestamp=stamp + timedelta(days=1),
        )
        store.record_snapshot(
            checked_targets=[("domain", "a.test")],
            observed_exposures=[("domain", "a.test", "alias_breach", "a:Demo")],
            timestamp=stamp,
        )
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("DROP TABLE latest_target_changes")

    with ExposureHistoryStore(db_path) as store:
        for domain in ("a.test", "b.test"):
            with pytest.warns(UserWarning, match="ambiguous"):
                assert store.get_trend_summary(target=domain).new_in_latest_run == 0


def test_legacy_same_timestamp_resolutions_are_not_double_counted(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    with ExposureHistoryStore(db_path) as store:
        store.record_snapshot(
            checked_targets=[("domain", "a.test"), ("domain", "b.test")],
            observed_exposures=[
                ("domain", "a.test", "alias_breach", "a:Demo"),
                ("domain", "b.test", "alias_breach", "b:Demo"),
            ],
            timestamp=stamp - timedelta(days=1),
        )
        for domain in ("a.test", "b.test"):
            store.record_snapshot(
                checked_targets=[("domain", domain)], observed_exposures=[], timestamp=stamp
            )
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("DROP TABLE latest_target_changes")

    with ExposureHistoryStore(db_path) as store:
        assert store.get_trend_summary().resolved_in_latest_run == 1
        with pytest.warns(UserWarning, match="ambiguous"):
            assert store.get_trend_summary(target="a.test").resolved_in_latest_run == 0


def test_record_snapshot_lifecycle_new_active_resolved_reappeared(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    ts1 = datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)
    ts2 = datetime(2026, 1, 2, 10, 0, 0)  # naive UTC timestamp
    tz_plus2 = timezone(timedelta(hours=2))
    ts3 = datetime(2026, 1, 3, 12, 0, 0, tzinfo=tz_plus2)  # converts to 10:00:00+00:00

    with ExposureHistoryStore(db_path) as store:
        # Run 1: initial observations with duplicate entries and mixed-case targets
        sync1 = store.record_snapshot(
            checked_targets=[
                ("account", "Alice@Example.COM"),
                ("account", "alice@example.com"),
                ("domain", "Example.COM"),
            ],
            observed_exposures=[
                ("account", "Alice@Example.COM", "breach", "Adobe"),
                ("account", "alice@example.com", "breach", "Adobe"),
                ("account", "alice@example.com", "paste", "Pastebin:abc"),
                ("domain", "Example.COM", "alias_breach", "bob:LinkedIn"),
                ("domain", "example.com", "alias_stealer_log", "bob:stealer.test"),
            ],
            accounts_checked=1,
            domains_checked=1,
            timestamp=ts1,
        )
        assert sync1.run_id == 1
        assert sync1.new_exposures == 4
        assert sync1.resolved_exposures == 0
        assert sync1.active_exposures == 4
        assert sync1.summary == HistoryTrendSummary(
            total_runs=1,
            active_exposures=4,
            new_in_latest_run=4,
            resolved_in_latest_run=0,
            total_resolved=0,
            remediation_rate=0.0,
        )

        # Run 2: Adobe stays active, Pastebin:abc disappears (resolved!), Canva is new.
        # Domain is NOT in checked_targets (simulating error/skip) -> domain exposures untouched!
        sync2 = store.record_snapshot(
            checked_targets=[("account", "alice@example.com")],
            observed_exposures=[
                ("account", "alice@example.com", "breach", "Adobe"),
                ("account", "alice@example.com", "breach", "Canva"),
            ],
            accounts_checked=1,
            domains_checked=0,
            timestamp=ts2,
        )
        assert sync2.run_id == 2
        assert sync2.new_exposures == 1
        assert sync2.resolved_exposures == 1
        assert sync2.active_exposures == 4
        assert sync2.summary == HistoryTrendSummary(
            total_runs=2,
            active_exposures=4,
            new_in_latest_run=1,
            resolved_in_latest_run=1,
            total_resolved=1,
            remediation_rate=20.0,
        )

        # Verify sorting and filtering of list_exposures
        active = store.list_exposures()
        assert [(r.target_type, r.target, r.category, r.identifier) for r in active] == [
            ("account", "alice@example.com", "breach", "Adobe"),
            ("account", "alice@example.com", "breach", "Canva"),
            ("domain", "example.com", "alias_breach", "bob:LinkedIn"),
            ("domain", "example.com", "alias_stealer_log", "bob:stealer.test"),
        ]
        assert active[0].first_seen_at == "2026-01-01T10:00:00+00:00"
        assert active[0].last_seen_at == "2026-01-02T10:00:00+00:00"
        assert active[0].times_seen == 2
        assert active[0].resolved_at is None

        all_alice = store.list_exposures(
            target_type="account",
            target="ALICE@EXAMPLE.COM",
            include_resolved=True,
        )
        assert len(all_alice) == 3
        paste_rec = next(r for r in all_alice if r.category == "paste")
        assert paste_rec.resolved_at == "2026-01-02T10:00:00+00:00"
        assert paste_rec.times_seen == 1

        # Run 3: Pastebin:abc REAPPEARS, and domain example.com is now clean (both resolved!)
        sync3 = store.record_snapshot(
            checked_targets=[
                ("account", "alice@example.com"),
                ("domain", "example.com"),
            ],
            observed_exposures=[
                ("account", "alice@example.com", "breach", "Adobe"),
                ("account", "alice@example.com", "breach", "Canva"),
                ("account", "alice@example.com", "paste", "Pastebin:abc"),
            ],
            accounts_checked=1,
            domains_checked=1,
            timestamp=ts3,
        )
        assert sync3.run_id == 3
        assert sync3.new_exposures == 1  # Pastebin:abc reappeared!
        assert sync3.resolved_exposures == 2  # both domain exposures resolved!
        assert sync3.active_exposures == 3
        assert sync3.summary == HistoryTrendSummary(
            total_runs=3,
            active_exposures=3,
            new_in_latest_run=1,
            resolved_in_latest_run=2,
            total_resolved=2,
            remediation_rate=40.0,
        )

        # Reappeared exposure preserves original first_seen_at, clears resolved_at, bumps times_seen
        reappeared = next(
            r
            for r in store.list_exposures(target_type="account", target="alice@example.com")
            if r.category == "paste"
        )
        assert reappeared.first_seen_at == "2026-01-01T10:00:00+00:00"
        assert reappeared.last_seen_at == "2026-01-03T10:00:00+00:00"
        assert reappeared.resolved_at is None
        assert reappeared.times_seen == 2

    # Re-open store to verify persistence and per-target trend summaries
    with ExposureHistoryStore(db_path) as reopened:
        domain_summary = reopened.get_trend_summary(target_type="domain", target="Example.COM")
        assert domain_summary == HistoryTrendSummary(
            total_runs=3,
            active_exposures=0,
            new_in_latest_run=0,
            resolved_in_latest_run=2,
            total_resolved=2,
            remediation_rate=100.0,
        )

        account_summary = reopened.get_trend_summary(target_type="account")
        assert account_summary == HistoryTrendSummary(
            total_runs=3,
            active_exposures=3,
            new_in_latest_run=1,
            resolved_in_latest_run=0,
            total_resolved=0,
            remediation_rate=0.0,
        )

        by_target_only = reopened.get_trend_summary(target="example.com")
        assert by_target_only == domain_summary

        unknown_summary = reopened.get_trend_summary(target_type="domain", target="missing.example")
        assert unknown_summary == HistoryTrendSummary(
            total_runs=3,
            active_exposures=0,
            new_in_latest_run=0,
            resolved_in_latest_run=0,
            total_resolved=0,
            remediation_rate=0.0,
        )


def test_record_snapshot_default_timestamp_empty_snapshot_and_rounding(tmp_path: Path) -> None:
    db_path = tmp_path / "rounding.db"
    with ExposureHistoryStore(db_path) as store:
        # Empty snapshot with default UTC timestamp
        empty_sync = store.record_snapshot(
            checked_targets=[],
            observed_exposures=[],
        )
        assert empty_sync.run_id == 1
        assert empty_sync.new_exposures == 0
        assert empty_sync.resolved_exposures == 0
        assert empty_sync.active_exposures == 0
        assert empty_sync.summary.total_runs == 1
        assert empty_sync.summary.remediation_rate == 0.0

        # 3 exposures on domain, then 1 resolved -> 33.3%
        ts_a = datetime(2026, 2, 1, 0, 0, 0, tzinfo=UTC)
        ts_b = datetime(2026, 2, 2, 0, 0, 0, tzinfo=UTC)
        store.record_snapshot(
            checked_targets=[("domain", "corp.example")],
            observed_exposures=[
                ("domain", "corp.example", "alias_breach", "a:B1"),
                ("domain", "corp.example", "alias_breach", "b:B2"),
                ("domain", "corp.example", "alias_breach", "c:B3"),
            ],
            domains_checked=1,
            timestamp=ts_a,
        )
        sync_b = store.record_snapshot(
            checked_targets=[("domain", "corp.example")],
            observed_exposures=[
                ("domain", "corp.example", "alias_breach", "a:B1"),
                ("domain", "corp.example", "alias_breach", "b:B2"),
            ],
            domains_checked=1,
            timestamp=ts_b,
        )
        assert sync_b.summary.remediation_rate == 33.3

        # Filtered summary sees newly added exposure in latest run
        ts_c = datetime(2026, 2, 3, 0, 0, 0, tzinfo=UTC)
        store.record_snapshot(
            checked_targets=[("domain", "corp.example")],
            observed_exposures=[
                ("domain", "corp.example", "alias_breach", "a:B1"),
                ("domain", "corp.example", "alias_breach", "b:B2"),
                ("domain", "corp.example", "alias_breach", "d:B4"),
            ],
            domains_checked=1,
            timestamp=ts_c,
        )
        corp_summary = store.get_trend_summary(target_type="domain", target="corp.example")
        assert corp_summary.active_exposures == 3
        assert corp_summary.total_resolved == 1
        assert corp_summary.new_in_latest_run == 1
        assert corp_summary.resolved_in_latest_run == 0
        assert corp_summary.remediation_rate == 25.0

        # Account stealer_log category support
        store.record_snapshot(
            checked_targets=[("account", "user@corp.example")],
            observed_exposures=[("account", "user@corp.example", "stealer_log", "evil.site")],
            accounts_checked=1,
        )
        records = store.list_exposures(target_type="account")
        assert len(records) == 1
        assert records[0].category == "stealer_log"
        assert records[0].identifier == "evil.site"
        assert datetime.fromisoformat(records[0].first_seen_at).tzinfo is not None

    # Direct open/close without context manager & verify monitor_runs persisted rows
    direct_store = ExposureHistoryStore(db_path)
    try:
        assert direct_store.get_trend_summary().total_runs == 5
    finally:
        direct_store.close()

    conn = sqlite3.connect(str(db_path))
    try:
        runs = conn.execute(
            "SELECT id, accounts_checked, domains_checked, new_exposures, "
            "resolved_exposures, active_exposures FROM monitor_runs ORDER BY id"
        ).fetchall()
        assert runs == [
            (1, 0, 0, 0, 0, 0),
            (2, 0, 1, 3, 0, 3),
            (3, 0, 1, 0, 1, 2),
            (4, 0, 1, 1, 0, 3),
            (5, 1, 0, 1, 0, 4),
        ]
    finally:
        conn.close()


def test_reconcile_scopes_and_reopened_filtered_domain_summary(tmp_path: Path) -> None:
    db_path = tmp_path / "scoped.db"
    ts1 = datetime(2026, 3, 1, tzinfo=UTC)
    ts2 = datetime(2026, 3, 2, tzinfo=UTC)
    ts3 = datetime(2026, 3, 3, tzinfo=UTC)

    with ExposureHistoryStore(db_path) as store:
        # Run 1: observe breach + stealer_log on account and alias exposures on domain
        store.record_snapshot(
            checked_targets=[("account", "alice@example.com"), ("domain", "example.com")],
            reconcile_scopes=[
                ("account", "alice@example.com", "breach"),
                ("account", "alice@example.com", "stealer_log"),
                ("domain", "example.com", "alias_breach"),
                ("domain", "example.com", "alias_stealer_log"),
            ],
            observed_exposures=[
                ("account", "alice@example.com", "breach", "Adobe"),
                ("account", "alice@example.com", "stealer_log", "evil.test"),
                ("domain", "example.com", "alias_breach", "alice:Adobe"),
                ("domain", "example.com", "alias_stealer_log", "alice:evil.test"),
            ],
            timestamp=ts1,
        )

        # Run 2: only reconcile breach and alias_breach (stealer logs not queried -> untouched!)
        sync2 = store.record_snapshot(
            checked_targets=[("account", "alice@example.com"), ("domain", "example.com")],
            reconcile_scopes=[
                ("account", "alice@example.com", "breach"),
                ("domain", "example.com", "alias_breach"),
            ],
            observed_exposures=[
                ("account", "alice@example.com", "breach", "Adobe"),
            ],
            timestamp=ts2,
        )
        assert sync2.resolved_exposures == 1  # only alias_breach resolved
        active = store.list_exposures()
        assert [(r.target_type, r.category, r.identifier) for r in active] == [
            ("account", "breach", "Adobe"),
            ("account", "stealer_log", "evil.test"),
            ("domain", "alias_stealer_log", "alice:evil.test"),
        ]

        # Run 3: alice:Adobe reappears on domain -> domain-filtered new_in_latest_run MUST be 1
        sync3 = store.record_snapshot(
            checked_targets=[("domain", "example.com")],
            reconcile_scopes=[("domain", "example.com", "alias_breach")],
            observed_exposures=[("domain", "example.com", "alias_breach", "alice:Adobe")],
            timestamp=ts3,
        )
        assert sync3.new_exposures == 1
        domain_summary = store.get_trend_summary(target_type="domain", target="example.com")
        assert domain_summary.new_in_latest_run == 1
        assert domain_summary.active_exposures == 2
        assert domain_summary.total_resolved == 0


def _snapshot_args(present: bool, target: str = "alice@example.com") -> dict[str, Any]:
    return {
        "checked_targets": [("account", target)],
        "observed_exposures": [("account", target, "breach", "Adobe")] if present else [],
        "timestamp": datetime(2026, 1, 1, tzinfo=UTC),
    }


def test_preview_snapshot_matches_record_without_changing_history(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    with ExposureHistoryStore(db_path) as store:
        store.record_snapshot(**_snapshot_args(True))
        before_run = store.latest_run_id()
        before_rows = store.list_exposures(include_resolved=True)

        preview = store.preview_snapshot(**_snapshot_args(False))

        assert store.latest_run_id() == before_run
        assert store.list_exposures(include_resolved=True) == before_rows
        assert not store._conn.in_transaction
        recorded = store.record_snapshot(**_snapshot_args(False))
        assert preview == recorded
        assert preview.resolved_exposures == 1
        assert store.latest_run_id() == before_run + 1


def test_preview_snapshot_on_empty_history_leaves_it_empty(tmp_path: Path) -> None:
    with ExposureHistoryStore(tmp_path / "history.db") as store:
        preview = store.preview_snapshot(**_snapshot_args(True))
        assert (preview.run_id, preview.new_exposures) == (1, 1)
        assert store.latest_run_id() == 0
        assert store.list_exposures(include_resolved=True) == []


def test_preview_snapshot_rejects_a_stale_run_id(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    with ExposureHistoryStore(db_path) as first, ExposureHistoryStore(db_path) as second:
        started = first.latest_run_id()
        second.record_snapshot(**_snapshot_args(True))
        with pytest.raises(OSError, match="Monitor history changed"):
            first.preview_snapshot(**_snapshot_args(False), started_after_run_id=started)
        # A different target is not affected by the newer snapshot.
        other = first.preview_snapshot(
            **_snapshot_args(True, "bob@example.com"), started_after_run_id=started
        )
        assert other.new_exposures == 1


def test_preview_snapshot_refuses_inside_a_transaction(tmp_path: Path) -> None:
    with ExposureHistoryStore(tmp_path / "history.db") as store:
        with store.transaction():
            store.record_snapshot(**_snapshot_args(True))
            with pytest.raises(RuntimeError, match="open transaction"):
                store.preview_snapshot(**_snapshot_args(False))
        assert store.latest_run_id() == 1
        assert len(store.list_exposures()) == 1


def test_connection_uses_a_thirty_second_busy_timeout(tmp_path: Path) -> None:
    assert _BUSY_TIMEOUT == 30.0
    with (
        patch("pwned.history.sqlite3.connect", wraps=sqlite3.connect) as connect,
        ExposureHistoryStore(tmp_path / "history.db"),
    ):
        pass
    assert connect.call_args.kwargs["timeout"] == 30.0


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_new_history_database_is_owner_only(tmp_path: Path) -> None:
    db = tmp_path / "history.db"
    previous = os.umask(0o022)
    try:
        with ExposureHistoryStore(db) as store:
            store.record_snapshot(
                checked_targets=[("account", "a@example.com")],
                observed_exposures=[("account", "a@example.com", "breach", "Adobe")],
            )
            files = [p for p in tmp_path.iterdir() if p.name.startswith("history.db")]
            modes = {p.name: stat.S_IMODE(p.stat().st_mode) for p in files}
    finally:
        os.umask(previous)
    assert modes["history.db"] == 0o600
    assert all(mode & 0o077 == 0 for mode in modes.values()), modes


def test_history_creation_failure_does_not_fall_back_to_sqlite(tmp_path: Path) -> None:
    with (
        patch.object(os, "open", side_effect=PermissionError("denied")),
        patch.object(sqlite3, "connect") as connect,
        pytest.raises(PermissionError, match="denied"),
    ):
        ExposureHistoryStore(tmp_path / "history.db")
    connect.assert_not_called()


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_history_created_through_dangling_symlink_is_owner_only(tmp_path: Path) -> None:
    target = tmp_path / "real.db"
    link = tmp_path / "history.db"
    link.symlink_to(target)
    previous = os.umask(0o022)
    try:
        with ExposureHistoryStore(link):
            pass
    finally:
        os.umask(previous)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_in_memory_history_creates_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    with ExposureHistoryStore(Path(":memory:")) as store:
        assert store.latest_run_id() == 0
    assert list(tmp_path.iterdir()) == []


def test_snapshot_transition_matrix(tmp_path: Path) -> None:
    """Compare all transitions between subsets, including repeated and clean checks."""
    path = tmp_path / "履歴 #1.db"
    names = ["A", "ß", "空"]
    states = [{name for i, name in enumerate(names) if mask & (1 << i)} for mask in range(8)]
    seen: dict[str, int] = {}
    active: set[str] = set()
    with ExposureHistoryStore(path) as store:
        for before in states:
            for after in states:
                for current in (before, after):
                    args = _snapshot_args(False, "Zoë@example.com")
                    args["observed_exposures"] = [
                        ("account", target, "breach", name)
                        for name in sorted(current, reverse=True)
                        for target in ("ZOË@example.com", "zoë@example.com")
                    ]
                    preview = store.preview_snapshot(**args)
                    assert store.record_snapshot(**args) == preview
                    assert preview.new_exposures == len(current - active)
                    assert preview.resolved_exposures == len(active - current)
                    assert preview.active_exposures == len(current)
                    for name in current:
                        seen[name] = seen.get(name, 0) + 1
                    active = current
    with ExposureHistoryStore(path) as reopened:
        rows = reopened.list_exposures(include_resolved=True)
        assert {row.identifier: row.times_seen for row in rows} == seen
        assert {row.identifier for row in reopened.list_exposures()} == active


def test_clean_commit_supersedes_other_connections_preview(tmp_path: Path) -> None:
    path = tmp_path / "shared.db"
    with ExposureHistoryStore(path) as first, ExposureHistoryStore(path) as second:
        version = first.latest_run_id()
        pending = _snapshot_args(True, "ALICE@example.com")
        assert first.preview_snapshot(**pending, started_after_run_id=version).new_exposures == 1
        second.record_snapshot(**_snapshot_args(False))
        with pytest.raises(OSError, match="history changed"):
            first.record_snapshot(**pending, started_after_run_id=version)
        assert first.list_exposures(include_resolved=True) == []
        assert first.get_trend_summary().total_runs == 1


def test_snapshot_summary_matches_own_commit(tmp_path: Path) -> None:
    path = tmp_path / "concurrent.db"

    class InterleavedStore(ExposureHistoryStore):
        @contextmanager
        def transaction(self) -> Iterator[None]:
            with super().transaction():
                yield
            # Schedule the other writer immediately after the first commit.
            second.record_snapshot(**_snapshot_args(False))

    with ExposureHistoryStore(path) as second, InterleavedStore(path) as first:
        result = first.record_snapshot(**_snapshot_args(True))
        assert result.summary.active_exposures == result.active_exposures == 1
        assert result.summary.new_in_latest_run == result.new_exposures == 1
        assert second.get_trend_summary().active_exposures == 0


def test_trend_summary_reads_one_snapshot_across_concurrent_commit(tmp_path: Path) -> None:
    db = tmp_path / "history.db"
    with ExposureHistoryStore(db) as reader, ExposureHistoryStore(db) as writer:
        first = writer.record_snapshot(
            checked_targets=[("account", "alice")],
            observed_exposures=[("account", "alice", "breach", "Adobe")],
        )

        def resolve_before_run_count(sql: str) -> None:
            if "AS total_runs" in sql:
                writer.record_snapshot(
                    checked_targets=[("account", "alice")], observed_exposures=[]
                )

        reader._conn.set_trace_callback(resolve_before_run_count)
        summary = reader.get_trend_summary(target="alice")
        reader._conn.set_trace_callback(None)
        assert reader.latest_run_id() == first.run_id + 1
        assert summary == first.summary
        assert reader.get_trend_summary(target="alice").resolved_in_latest_run == 1


def test_failed_counts_are_added_to_an_older_database(tmp_path: Path) -> None:
    db_path = tmp_path / "history.sqlite3"
    # Opening the store creates the original columns only.
    with ExposureHistoryStore(db_path):
        pass
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute(
            "INSERT INTO monitor_runs (recorded_at, accounts_checked, domains_checked, "
            "new_exposures, resolved_exposures, active_exposures) "
            "VALUES ('2026-01-01T00:00:00+00:00', 3, 0, 0, 0, 0)"
        )

    with ExposureHistoryStore(db_path) as store:
        store.preview_snapshot(checked_targets=[], observed_exposures=[], accounts_failed=1)
        store.record_snapshot(
            checked_targets=[], observed_exposures=[], accounts_failed=2, domains_failed=0
        )
        # Callers that do not count failures leave them unknown.
        store.record_snapshot(checked_targets=[], observed_exposures=[])

    with closing(sqlite3.connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT accounts_failed, domains_failed FROM monitor_runs ORDER BY id"
        ).fetchall()
    assert rows == [(None, None), (2, 0), (None, None)]
