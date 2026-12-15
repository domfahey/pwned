# 0002. Exclusive rename with a locked fallback; the monitor lock waits

- Status: Accepted
- Date: 2026-12-14

## Context

Offline dumps and monitor baselines are published by renaming staged files into place (see [ARCHITECTURE.md][publish]). Two questions came up in review.

[publish]: https://github.com/domfahey/pwned/blob/main/ARCHITECTURE.md#local-state-is-published-whole-or-not-at-all

**Renames that must not overwrite.** A new range file must not replace one that appeared during the
download. A rollback must not replace whatever now holds the original name. POSIX `rename` replaces
files, and empty directories, silently. The exclusive versions are platform-specific:

- macOS `renamex_np(RENAME_EXCL)`
- glibc Linux `renameat2(RENAME_NOREPLACE)`

musl (Alpine) and FreeBSD may lack them. NFS, some FUSE mounts, and older ZFS reject the flag with
`ENOTSUP`, `EINVAL`, or `ENOSYS`. Refusing in those cases made a failed conversion's rollback fail
too, so the configured dump path ended up empty.

**Waiting for locks.** An offline download holds its lock for minutes to hours. A monitor run holds
the baseline lock only for the swap and the SQLite commit. Monitor runs from cron often start in the
same minute. The lock is taken after alerts are sent, so failing at once rolled back a run whose
alerts had already gone out, and its next run sent them again.

## Decision

- `_rename_without_replacement` uses the native exclusive rename when it exists. If it is missing,
  or the filesystem rejects the flag with `ENOTSUP`, `EOPNOTSUPP`, `EINVAL`, or `ENOSYS`, it checks
  that the destination is absent and does a plain `rename`. Every caller holds the dump's writer
  lock, so another `pwned` process cannot race the check. Any other error is raised.
- The offline dump lock fails at once with "Another offline download is in progress".
- The monitor baseline lock retries for up to 30 seconds (`_BASELINE_LOCK_TIMEOUT`), then fails
  with "Another monitor run is publishing baselines in <dir>".

## Consequences

- Conversions and rollbacks work on Alpine, FreeBSD, and network filesystems.
- On those systems, a process other than `pwned` that creates the destination between the check and
  the rename can still lose its file. That is out of scope: nothing else should write into a
  managed dump.
- Overlapping monitor runs on different targets both succeed. Runs on the same target still fail
  the baseline version check, which is correct: the later run's results are stale.
- A monitor run can now block for up to 30 seconds before failing.

## Amendment: history database lock

Before this amendment, a monitor run opened a SQLite write transaction before sending
notifications and kept it until after baselines were published. Slow webhooks, email, or
PagerDuty calls held the write lock. Other writers failed after SQLite's 5 s default busy timeout.

Now a run previews its history snapshot in a transaction that is rolled back. The report's
resolved exposures and history summary come from that preview, so alerts carry the same fields as
before. Notifications and `on_report` run with no database transaction and no baseline lock held.
The run then records the snapshot again, with the same timestamp, inside the write transaction. It
rejects the snapshot if another run committed history for the same targets since this run started,
before its lookups. The preview applies the same check, so a conflict that is already present fails
the run before any alert is sent.

The preview comes first because notifications need its results. The re-record is needed because
another run may commit while this one is notifying.

SQLite connections now wait up to 30 seconds (`_BUSY_TIMEOUT`), matching the baseline lock wait.
A writer can still time out if the lock holder spends most of that time waiting for the baseline
lock. Lock order is unchanged: SQLite first, then the baseline directory.

Consequences:

- A run on the same targets that commits while another run is notifying makes the slower run fail
  after its alerts have gone out. Its findings are alerted twice: once by each run, or again by its
  next run if the other run saved no baselines. Delivery stays at-least-once.
- The previewed history summary (total runs, active exposures, total resolved, remediation rate)
  can differ from the committed state if runs on other targets commit in between. The returned
  report keeps the previewed values. Per-target figures (new and resolved exposures for this run's
  targets) cannot drift.
- A history-only run's check that baselines did not change now runs just before commit, instead of
  before notifications, so the unchecked window shrinks from the whole notification phase to a few
  statements.
