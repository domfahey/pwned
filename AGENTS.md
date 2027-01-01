# AGENTS.md

## Commands

```bash
make install          # Set up venv and install deps
make doctor           # Verify environment and dependencies
make test             # Run unit tests (integration excluded by default)
make test-integration # Run integration tests (hits live API)
make test-extras      # Test the real optional packages in a temporary environment
make test-frameworks  # Run the login recipes with the current Django, Flask and FastAPI
make coverage         # Run unit tests with coverage report
make lint             # Check code with ruff
make format           # Auto-fix lint issues and format
make type             # Run mypy strict type checking
make check            # Run lint + type + test (non-mutating, CI-safe)
```

## Dependencies

Uses **uv** for package management (not pip/poetry).
All commands run through `uv run` (e.g., `uv run pytest`, `uv run mypy`). Python >=3.12 required.

## CLI Entrypoint

`pwned = "pwned.cli:cli"` — run with `uv run pwned` after install.

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for cross-module invariants and [docs/adr/](docs/adr/README.md) for design decisions. Read the relevant ADR before changing behavior it covers.

```
src/pwned/
├── __init__.py         # Public library API exports
├── _parsers.py         # Zero-dependency stdlib parsers (MD4, range response, HTML stripper, input lines)
├── async_client.py     # Async HIBP API client (`AsyncHIBPClient`)
├── audit.py            # Password manager vault auditing & reused password detection
├── baseline.py         # Exposure baseline snapshotting and diffing
├── batch.py            # Batch account/password checks with RPM rate limiting and stats
├── cache.py            # File-based TTL response caching for public endpoints & ranges
├── cli.py              # Click command groups and global option parser
├── cli_commands.py     # Additional commands (`auth`, `search`, `account-range`, `password-range`, `domain-verify`, `audit`, `offline`, `serve`, `domain-report`, `monitor`, `mcp`, `cache`, `completion`, `doctor`)
├── cli_helpers.py      # CLI output rendering, error handling, and API key validation
├── client.py           # Sync HIBP API client (`HIBPClient`)
├── config.py           # pydantic-settings configuration with XDG fallback and OS Keychain backend
├── doctor.py           # End-user environment, credential, cache, offline DB, and API diagnostics (`run_doctor`)
├── evidence.py         # Dated audit records without vault data (`audit --evidence`)
├── filtering.py        # Breach filtering and sorting helpers
├── formatting.py       # Output formatters (`text`, `json`, `jsonl`, `csv`, `table`, `sarif`, `markdown`, `html`)
├── history.py          # SQLite exposure history & remediation tracking (`ExposureHistoryStore`)
├── mcp_server.py       # Local privacy-first stdio Model Context Protocol server
├── models.py           # Pydantic v2 models for API responses
├── monitor.py          # Declarative TOML exposure monitoring engine
├── notify.py           # Alert notification client (Slack, Discord, Teams, PagerDuty, SMTP email, GitHub Issues, generic JSON)
├── offline.py          # Offline hash lookups across directories, compact binary indexes, Bloom filters, and text dumps (`OfflinePasswordsClient`)
├── offline_download.py # Resumable official Pwned Passwords dump downloader
├── offline_index.py    # Compact binary prefix-indexed dumps (`PWNB`) and mmap-able Bloom filters (`PWNL`)
├── passwords.py        # Sync & async Pwned Passwords clients (`PwnedPasswordsClient`, `AsyncPwnedPasswordsClient`)
├── py.typed            # PEP 561 type marker
├── reporting.py        # Domain exposure risk summary reporting
├── server.py           # Self-hosted k-anonymity HTTP range server & caching proxy (`PwnedRangeServer`)
├── strength.py         # Password strength heuristics & zxcvbn integration
└── validators.py       # Framework password validation helpers (Pydantic / FastAPI / Django)
```

Client families and features:
- HTTP client families: `HIBPClient` / `AsyncHIBPClient` (main API, auth required for most endpoints) and `PwnedPasswordsClient` / `AsyncPwnedPasswordsClient` (password range API, no auth, uses k-anonymity).
- Offline client: `OfflinePasswordsClient` for local `O(log N)` binary search over official HIBP password hash dumps.
- Optional extras: `keepass` (`pykeepass`), `keyring` (`keyring`), `crypto` (`cryptography>=44.0` for Bitwarden encrypted JSON & Argon2id), `strength` (`zxcvbn`), and `all`.

## Code Conventions

- Pydantic models use **PascalCase aliases** matching the HIBP API JSON fields (e.g., `Field(alias="PwnCount")`).
  Serialization uses `by_alias=True` to preserve API field names.
- `src/` layout — imports are `from pwned.xxx import ...` (not `from src.pwned`).
- Strict mypy (`mypy --strict`). Ruff rules: E, F, I, N, UP, B, SIM, S. Line length 100.
- Tests allow `assert` (`S101`), hardcoded passwords (`S106`), and insecure hash (`S324`) via ruff per-file-ignores.

## Testing

- Unit tests use **pytest-httpx** for HTTP mocking and **click.testing.CliRunner** for CLI tests.
- CI requires 100% line and branch coverage on Linux with Python 3.12. macOS reports slightly less, because a few
  lines need a case-sensitive filesystem.
- Test layout: `tests/unit/` and `tests/integration/`, shared fixtures in `tests/conftest.py`.
- Tests of the real optional packages (`tests/unit/test_extras.py`) are marked `@pytest.mark.extras` and excluded
  by default. Run with `make test-extras`. Other tests replace those packages with fakes.
- `tests/frameworks/` runs the code in `docs/login-checks.md` with the real Django, Flask and FastAPI. It is marked
  `@pytest.mark.frameworks` and excluded by default. Run it with `make test-frameworks` after changing that guide.
- `tests/containers/linux_passwords.py` runs the commands in `docs/linux-passwords.md` in a throwaway container.
  Extended CI runs it on every supported Linux version. Never run it on a real machine: it changes PAM settings.
- `tests/containers/deploy_serve.py` runs the files in `docs/deploy-serve.md` with Docker Compose and Kubernetes,
  inside throwaway containers. It needs Docker. Extended CI runs it too.
- Integration tests are marked `@pytest.mark.integration` and excluded by default.
  Run with `make test-integration`. They use the HIBP test API key (`00000000000000000000000000000000`)
  and test accounts on `hibp-integration-tests.com`.

## Configuration

Settings are loaded via pydantic-settings with env prefix `HIBP_` and XDG fallback (`~/.config/pwned/.env`) plus OS Keychain backend support:
- `HIBP_API_KEY` — required for authenticated endpoints
- `HIBP_USER_AGENT` — custom User-Agent (default: `pwned-cli`)
- Precedence: `--api-key` > `HIBP_API_KEY` > CWD `.env` > `~/.config/pwned/.env` > OS Keychain (`keyring`)
