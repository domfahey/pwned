# Architecture

This file explains how `pwned` is put together and which rules hold across modules. It is for
contributors and reviewers. For a file-by-file list, see the tree in [`AGENTS.md`](AGENTS.md).
For the reasons behind individual decisions, see the [ADRs](docs/adr/README.md).

## Layers

Dependencies point downward. Lower layers never import the CLI.

| Layer | Modules | Role |
|---|---|---|
| Surfaces | `cli.py`, `cli_commands.py`, `cli_helpers.py`, `mcp_server.py`, `server.py`, `action.yml`, `Dockerfile` | Parse input, call features, render output. Kept thin. |
| Features | `audit.py`, `strength.py`, `validators.py`, `batch.py`, `filtering.py`, `reporting.py`, `baseline.py`, `monitor.py`, `history.py`, `evidence.py`, `notify.py`, `doctor.py` | Domain logic, usable as a library. |
| Lookups | `client.py`, `async_client.py`, `passwords.py`, `cache.py`, `offline.py`, `offline_index.py`, `offline_download.py` | Talk to HIBP or read local dumps. |
| Foundation | `models.py`, `_parsers.py`, `config.py`, `formatting.py` | Pydantic models, stdlib parsers, settings, output formats. |

`__init__.py` re-exports the public library API, including `ExitCode` from `cli_helpers`.

## Invariants

These rules span several modules. A change that breaks one needs an ADR.

### Plaintext passwords never leave the process

- Passwords are hashed locally (SHA-1, or NTLM with `--ntlm`). Only the first 5 hex characters are
  sent to the range API (*k*-anonymity). `Add-Padding` is on by default (`pad=True`).
- With an offline dump (`--offline-db`, `OfflinePasswordsClient`) no request is made.
- `pwned mcp` speaks JSON-RPC over stdio and never logs plaintext passwords.
- `pwned serve` binds `127.0.0.1` by default. In proxy mode it forwards only prefixes upstream.

### Credentials

- The API key is a `pydantic.SecretStr` and is sent only to authenticated endpoints.
- Precedence: `--api-key` > `HIBP_API_KEY` > CWD `.env` > `~/.config/pwned/.env` > OS keyring.
- The response cache (`cache.py`) stores public endpoints and password ranges only. Cache file
  names are SHA-256 digests of the request key.

### Local state is published whole or not at all

Every write that another process may read is staged and then swapped into place.

- **Single files**: write a sibling temp file, then `os.replace`.
- **Offline directory dumps** (`offline_download.py`):
  - One writer per dump. On POSIX this is an `flock` on the directory. On Windows it is a sibling
    marker file opened with `O_TEMPORARY`.
  - A refresh replaces each range file atomically. A new range file never overwrites one that
    appeared during the download.
  - A hash-mode conversion (SHA-1 to NTLM, or back) builds a complete tree in `.pwned-convert-*`,
    then swaps directories, so no index ever describes a mix of modes. If the swap or its rollback
    fails, both trees are kept and the error names where they are.
- **Monitor baselines and history** (`monitor.py`, `history.py`). One run happens in this order:
  1. Check every target. No lock or transaction is held during network requests.
  2. Stage new baselines in `.monitor-recovery-*`, with backups of the files they replace.
  3. Preview the history snapshot in a write transaction that is rolled back. This applies the
     same stale-history check as step 5, so a conflict found here fails the run before any alert.
     The report's resolved exposures and history summary come from this preview.
  4. Send notifications, then call `on_report`. No database transaction or baseline lock is held.
  5. Open the SQLite write transaction, record the snapshot again with the same timestamp, and
     reject it if another run changed history for the same targets since step 1.
  6. Take the baseline directory lock, check that no baseline changed since step 1, and swap the
     staged files in.
  7. Commit SQLite. If the commit fails, the swapped files are restored from the backups.

  SQLite is always locked before the baseline directory.

  Alerts go out before state is committed, so delivery is at-least-once. A run that fails after
  notifying but before the commit saves nothing. Its alerts are sent again by the next run, or
  were already sent by the concurrent run that caused the failure. They are never silently dropped.

### Damaged state fails closed

If a baseline or history file that a run needs is damaged, the run stops with an error. It does
not guess. Damaged files that cannot affect the result are skipped. See
[ADR 0001](docs/adr/0001-fail-closed-on-damaged-baselines.md).

### What is stored on disk

- Baseline file names are digests of the email, domain, or filter scope. The contents are breach
  and paste data for that target.
- The SQLite history database stores target emails and domains in plain text. Protect it like any
  other file that holds account data.
- Evidence records (`evidence.py`) hold counts, settings and the user's scope label. They never hold
  passwords, hashes, account names, entry names, file paths or error messages. A check that did not
  run is `null`, never `0`.

## Concurrency

| Resource | Lock | On contention |
|---|---|---|
| Offline dump directory | `flock` on the directory (POSIX), sibling marker (Windows) | Fails at once: downloads are long ([ADR 0002](docs/adr/0002-exclusive-rename-and-publication-locks.md)) |
| Missing dump name during create or swap | `flock` on a sibling `.<name>.pwned-download.lock` directory | Fails at once |
| Monitor baseline directory | `flock` on the directory (POSIX), `.monitor.lock` with `O_TEMPORARY` (Windows) | Waits up to 30 s, then fails with a clear error |
| SQLite history | SQLite write transaction (`BEGIN IMMEDIATE`), taken briefly for the preview and again from record through commit; never held during notifications | Waits up to 30 s, then fails |

Locks are advisory and released by the OS when the process exits, so a crash never leaves a stale
lock behind.

## Testing

- Unit tests mock HTTP with `pytest-httpx` and never reach the network.
- Tests never touch the real OS keyring or other user state
  ([ADR 0004](docs/adr/0004-tests-never-touch-os-secret-stores.md)).
- Integration tests are marked `integration`, excluded by default, and use HIBP's public test key.
- CI runs on Linux, macOS, and Windows without optional extras, so code behind an extra needs unit
  tests with fakes. A separate Linux job installs every extra and also runs the tests marked `extras`
  against the real packages, once on the lockfile and once on the minimum versions
  ([ADR 0003](docs/adr/0003-loose-dependency-floors.md)).
- CI also builds the Docker image and checks that it starts.
