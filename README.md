# pwned

[![CI](https://github.com/domfahey/pwned/actions/workflows/ci.yml/badge.svg)](https://github.com/domfahey/pwned/actions/workflows/ci.yml)
[![Docs](https://github.com/domfahey/pwned/actions/workflows/docs.yml/badge.svg)](https://domfahey.github.io/pwned/)
[![CodeQL](https://github.com/domfahey/pwned/actions/workflows/codeql.yml/badge.svg)](https://github.com/domfahey/pwned/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/domfahey/pwned/badge)](https://scorecard.dev/viewer/?uri=github.com/domfahey/pwned)
[![Release](https://img.shields.io/github/v/release/domfahey/pwned)](https://github.com/domfahey/pwned/releases)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

An unofficial, typed Python SDK and security-workflow toolkit for [Troy Hunt](https://www.troyhunt.com)'s [Have I Been Pwned](https://haveibeenpwned.com/) service (API v3): offline password auditing, vault and Active Directory hygiene checks, declarative breach monitoring, and a local stdio MCP server, all built on a full API client.

- **Privacy-first password checks** — *k*-anonymity (SHA-1 & NTLM, 5-char prefix only, padded by default), air-gapped `O(1)` per-prefix range directories, ~40–45% smaller `PWNB` compact binary indexes, ~1.2 bytes-per-hash `PWNL` Bloom filters, `O(log N)` sorted text dumps, and self-hosted `pwned serve` range servers; plaintext passwords never leave your machine.
- **18 vault & Active Directory audit sources** — Bitwarden (JSON, PBKDF2/Argon2id encrypted JSON, CSV, live `bw`/`rbw` CLI), 1Password (CSV, 1PUX, live `op` CLI), LastPass, Dashlane, Proton Pass, Chrome/Edge, Firefox, Apple Passwords, generic CSV, KeePass `.kdbx`, AD `pwdump`/`secretsdump` (with hygiene checks & banned wordlists), and live Unix `pass`/`gopass`, plus Watchtower-style breach & stealer-log correlation.
- **CI/CD & reporting ready** — `text`, `json`, `jsonl`, `csv`, `table`, `sarif`, `markdown`, and standalone `html` outputs, declarative `pwned.toml` monitoring with SQLite exposure history & baseline diffing, Slack/Discord/Teams/PagerDuty/SMTP/GitHub Issues alerts, GitHub Action, and multi-arch container images.
- **Python SDK with full HIBP API v3 coverage** — all 21 / 21 endpoints in sync and async clients, strict Pydantic v2 models, and Pydantic/FastAPI password validators with a Django recipe ([coverage matrix](docs/hibp-api-coverage.md)).

### `pwned` or the official CLI?

Have I Been Pwned publishes an official [.NET CLI (`hibp`)](https://haveibeenpwned.com/cli), currently in preview (requires the .NET 10 SDK; install with `dotnet tool install --global HaveIBeenPwned.Cli --prerelease`). **For one-off breach, account, domain, or password lookups, use `hibp`.** It is maintained by HIBP and covers the API directly. `pwned` uses the same exit codes and shares some flags (`--markdown`, `--outfile`, and `--fail-if-found`, an alias of `--fail-if-pwned`). Command names and default output differ, though: `hibp` prints JSON by default, while `pwned` prints text unless given `--json`.

Use `pwned` when you need what the official CLI doesn't do:

| Need | `hibp` | `pwned` |
|---|:---:|:---:|
| Breach, account, paste, domain, stealer-log, and password lookups | Yes | Yes |
| Download offline Pwned Passwords dumps | Yes | Yes |
| Query offline dumps, compact indexes, and Bloom filters locally | | Yes |
| Self-hosted *k*-anonymity range server (`pwned serve`) | | Yes |
| Audit password-manager vaults and AD `pwdump` exports | | Yes |
| Declarative monitoring, baselines, history, and alert webhooks | | Yes |
| SARIF, CSV, JSONL, table, and HTML output | | Yes |
| Importable Python library (sync/async clients, validators) | | Yes |
| Local stdio MCP server | | Yes |
| Installs with `uv`/`pip`, no .NET runtime | | Yes |

## Quickstart

Try a public breach lookup without installing anything (free, no API key or secrets required):

```bash
uvx --from git+https://github.com/domfahey/pwned.git@v0.13.0 pwned breach Adobe
```

Common workflows once installed from a pinned or verified release:

```bash
# Check a password privately (hidden prompt, k-anonymity + padding on by default)
pwned password

# Audit a password manager export locally for breaches, reuse, and weak passwords
pwned audit vault.json --source bitwarden-json --check-reuse --check-strength

# Check an account for breaches, pastes, and stealer logs (requires HIBP API key)
pwned auth set
pwned search user@example.com --include-stealer-logs --format table

# Generate a standalone HTML domain exposure risk report
pwned domain-report example.com --cache --format html > report.html
```

## Documentation

Read the hosted docs at **[domfahey.github.io/pwned](https://domfahey.github.io/pwned/)** or browse [`docs/`](docs/README.md):

| Guide | Topics |
|---|---|
| [CLI Reference](docs/cli-reference.md) | Commands, short aliases, global flags, output formats, credential precedence, exit codes |
| [HIBP API v3 Coverage](docs/hibp-api-coverage.md) | 21 / 21 endpoint parity matrix, response models, rate limiting, error handling, test accounts |
| [Python Library Guide](docs/python-api.md) | Sync/async clients, caching, retry jitter, batching, Pydantic/FastAPI validators, Django recipe |
| [Checking Passwords at Login](docs/login-checks.md) | Tested recipes for Django, Flask and FastAPI |
| [Vault & Active Directory Auditing](docs/vault-auditing.md) | 18 vault/browser/`pwdump`/`pass`/`gopass`/live CLI sources, Argon2id, AD hygiene, banned wordlists, breach correlation, reuse & strength scoring |
| [Monitoring, Webhooks & CI/CD](docs/monitoring-and-ci.md) | `pwned.toml`, SQLite history, baselines, Slack/Discord/Teams/PagerDuty/SMTP/GitHub Issues, SARIF/Markdown/HTML, GitHub Action, pre-commit, Docker |
| [Offline Lookups & Local MCP Server](docs/offline-and-mcp.md) | Resumable offline dumps, compact `PWNB`/Bloom `PWNL` indexes, `pwned serve`, `OfflinePasswordsClient`, and `pwned mcp` |
| [Deploying `pwned serve`](docs/deploy-serve.md) | Docker Compose and Kubernetes files, data updates, networks with no internet access |
| [Roadmap](docs/roadmap.md) | Completed milestones through `v0.6.0` and future backlog |

## Installation

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/) (or Docker/Podman for container usage).

### Global CLI (`uv tool`)

```bash
uv tool install git+https://github.com/domfahey/pwned.git@v0.13.0

# With all optional extras (KeePass, OS Keychain, Bitwarden encryption, zxcvbn)
uv tool install "pwned[all] @ git+https://github.com/domfahey/pwned.git@v0.13.0"
```

For sensitive password or vault audits, prefer a pinned release tag, verified [GitHub Release](https://github.com/domfahey/pwned/releases) wheel (`SHA256SUMS.txt`, CycloneDX SBOM, and Sigstore `gh attestation verify`), or audited local clone (`uv sync --frozen`).

Optional extras: `keepass` (`pykeepass`), `keyring` (OS Keychain), `crypto` (`cryptography>=44.0` for Bitwarden PBKDF2 & Argon2id encrypted JSON), `strength` (`zxcvbn`), or `all`.

### Python Library Dependency

```bash
uv add "pwned @ git+https://github.com/domfahey/pwned.git"
```

### Container Image (`ghcr.io/domfahey/pwned`)

Multi-arch (`linux/amd64`, `linux/arm64`) non-root (`65532:65532`) images with SLSA provenance attestations:

```bash
# Attach stdin (-i) when piping passwords
docker run --rm -i ghcr.io/domfahey/pwned password --stdin < passwords.txt

# Mount local vault exports read-only (:ro)
docker run --rm -v "$(pwd):/data:ro" ghcr.io/domfahey/pwned \
  audit /data/vault.json --source bitwarden-json --check-reuse --format markdown
```

### Local Development

```bash
git clone https://github.com/domfahey/pwned.git && cd pwned
make install
```

When running from a local clone, prefix commands with `uv run pwned ...`.

## Configuration

Authenticated endpoints require an [HIBP API key](https://haveibeenpwned.com/API/Key). Manage credentials securely via `pwned auth`:

```bash
pwned auth set                      # Store in OS Keychain if pwned[keyring] is installed, else ~/.config/pwned/.env (0600)
pwned auth set --backend file       # Force file storage (~/.config/pwned/.env, mode 0600)
pwned auth set --backend keyring    # Force OS Keychain storage (requires pwned[keyring])
pwned auth show                     # Show masked key status and active source
pwned auth clear                    # Remove stored key from OS Keychain and/or config file
```

API key precedence (highest first): `--api-key` CLI flag > `HIBP_API_KEY` env var > CWD `.env` (see [.env.example](.env.example)) > `~/.config/pwned/.env` > OS Keychain.

## CLI Overview

Commands are grouped by HIBP subscription tier. Protected commands (`Core` and above) require an [HIBP API key](https://haveibeenpwned.com/API/Key) configured via `pwned auth set` (see [CLI Reference](docs/cli-reference.md) for all flags and examples).

| Plan Tier | Commands |
|---|---|
| **Free / No API key** | `password` (`pw`), `password-range` (`pr`), `audit`, `offline download\|compact\|build-bloom`, `serve`, `mcp`, `breach`, `breaches`, `latest-breach` (`lb`), `dataclasses` (`dc`), `cache clear`, `auth set\|show\|clear`, `doctor`, `completion` |
| **Core / Pro / High RPM** | `account` (`ba`), `search`, `pastes` (`pa`), `subscription`, `domain` (`bd`), `domain-report`, `monitor`, `subscribed-domains` (`sd`) |
| **Pro / High RPM** | `account-range` (`bar`) |
| **Pro** | `stealer email\|website\|domain`, `domain-verify dns-token\|dns-check\|meta-tag\|meta-check\|email`, `subscribed-domains remove` |

### Global Options

Global flags are accepted before or after subcommands (`pwned --json --cache breach Adobe` or `pwned breach Adobe --format html > report.html`):

| Flag | Description |
|---|---|
| `--api-key TEXT` | HIBP API key override |
| `--user-agent TEXT` | Custom `User-Agent` header override (default `pwned-cli`) |
| `--format TEXT` | Output format: `text`, `json`, `jsonl`, `csv`, `table`, `sarif`, `markdown`, `html` |
| `--json` | Shorthand for `--format json` |
| `--markdown` | Shorthand for `--format markdown` |
| `--outfile PATH` | Write UTF-8 output atomically. If both hard links and exclusive rename are unavailable, a new file may be visible while being written. |
| `--force` | Overwrite an existing `--outfile`, except a file that the same command uses |
| `--cache / --no-cache` | Cache public endpoints and password range lookups locally |
| `--version` | Show CLI version and exit |

## Python Library Usage

`pwned` ships PEP 561 type annotations (`py.typed`) with sync, async, offline, and framework validator APIs. See [Python Library Guide](docs/python-api.md) for full details.

### Sync & Offline Clients

```python
from pathlib import Path
from pwned import HIBPClient, OfflinePasswordsClient, PwnedPasswordsClient, ResponseCache

with PwnedPasswordsClient() as pw:
    print(pw.is_pwned("hunter2", threshold=1))

with HIBPClient(api_key="your_api_key", user_agent="my-app", cache=ResponseCache()) as client:
    breaches = client.get_account_breaches("user@example.com", truncate=False)
    print(f"Found {len(breaches)} breaches")

with OfflinePasswordsClient(Path("/path/to/pwned-passwords-sha1.txt")) as offline:
    print(offline.check_password("hunter2"))
```

### Async Clients

```python
import asyncio
from pwned import AsyncHIBPClient, AsyncPwnedPasswordsClient

async def main() -> None:
    async with AsyncPwnedPasswordsClient() as pw:
        print(await pw.check_password("hunter2", pad=True))
    async with AsyncHIBPClient(api_key="your_api_key") as client:
        print(await client.get_subscription_status())

asyncio.run(main())
```

### Pydantic / FastAPI Password Validator

```python
from pydantic import BaseModel
from pwned import SafePassword

class SignupForm(BaseModel):
    username: str
    password: SafePassword

# password is a SecretStr; errors raised by this field's breach check omit the submitted value.
# Type errors, errors on other fields and any validator or constraint you add still record the
# input: see the Python Library Guide for a FastAPI handler that removes it.
# SignupForm.model_validate({"username": "a", "password": "..."}).password.get_secret_value()
```

## Monitoring, CI/CD & GitHub Action

### Declarative Monitoring (`pwned.toml`)

```toml
[monitor]
baseline_dir = ".pwned-baselines"
cache = true
format = "markdown"
fail_if_pwned = true

[notify]
webhook_url = "${PWNED_WEBHOOK_URL}"
format = "auto"

[[accounts]]
email = "security@example.com"
include_stealer_logs = true

[[domains]]
domain = "example.com"
include_stealer_logs = true
```

```bash
export HIBP_API_KEY="your_api_key"
export PWNED_WEBHOOK_URL="https://hooks.slack.com/services/..."  # required when [notify] is set
pwned monitor --config pwned.toml --save-baselines
```

### GitHub Action

Run scheduled exposure monitoring or local vault/hash audits in GitHub Actions with `domfahey/pwned@v0.13.0`:

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: domfahey/pwned@v0.13.0
    env:
      PWNED_WEBHOOK_URL: ${{ secrets.PWNED_WEBHOOK_URL }}
    with:
      args: monitor --config pwned.toml --save-baselines --fail-if-pwned
      api-key: ${{ secrets.HIBP_API_KEY }}
```

Commands like `password` and `audit` use the free *k*-anonymity API and do not require `api-key`. Exit codes mirror the official HIBP CLI (`0` clean/success, `8` exposure found with `--fail-if-pwned`, `2`–`7`/`9`/`130` usage, auth, plan, rate-limit, network, file/store, missing-resource, or cancellation codes — see [CLI Reference](docs/cli-reference.md#exit-codes)).

| Input | Required | Default | Description |
|---|---|---|---|
| `args` | Yes | — | CLI arguments passed to `pwned` |
| `api-key` | No | `""` | HIBP API key (injected via `HIBP_API_KEY` env var) |
| `version` | No | The version in `uses:` | Git tag, branch, or commit of `domfahey/pwned` to run instead |
| `output-file` | No | `""` | Optional file path to redirect stdout (e.g. `pwned.sarif`) |
| `python-version` | No | `"3.12"` | Python version set up via `astral-sh/setup-uv` |

The action runs the version named in `uses:`, with the dependency versions in that version's `uv.lock`. Pin a release tag or commit to run the same code every time.

### Pre-commit Hook

Add `pwned-audit` to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/domfahey/pwned
    rev: v0.13.0
    hooks:
      - id: pwned-audit
```

`pwned-audit` defaults to `stages: [manual]` so vault files are audited on demand:

```bash
pre-commit run pwned-audit --hook-stage manual --files vault.json
```

## Model Context Protocol (MCP)

`pwned` complements HIBP's [official remote MCP server](https://haveibeenpwned.com/Docs/MCP) (`https://haveibeenpwned.com/mcp`) with a built-in, zero-dependency **local stdio MCP server** (`pwned mcp`) for workflows where plaintext passwords or internal vaults must never leave your machine (`check_password_hash`, `audit_vault`, `diff_baseline`, `lookup_breach`, `check_account_range`). A failed tool call returns an `isError` result and the server keeps running:

```json
{
  "mcpServers": {
    "pwned-local": {
      "command": "pwned",
      "args": ["mcp", "--offline-db", "/path/to/pwned-passwords-sha1.txt"]
    }
  }
}
```

See [Offline Lookups & Local MCP Server](docs/offline-and-mcp.md) for both local stdio and HIBP remote HTTP MCP configurations.

## Development

Run `make` (or `make help`) to list all targets:

```bash
make install          # Install runtime and development dependencies
make install-all      # Install all optional extras and dependency groups
make doctor           # Verify uv, Python, deps, extras, and API key source
make test             # Run unit tests (integration excluded by default)
make test-integration # Run live HIBP API integration tests (uses HIBP test key)
make test-extras      # Test the real optional packages in a temporary environment
make test-frameworks  # Run the login recipes with the current Django, Flask and FastAPI
make coverage         # Run unit tests with branch coverage report
make lint             # Check code style and formatting with ruff
make format           # Auto-fix lint issues and format code with ruff
make type             # Run mypy strict type checking
make check            # Run lint + type + test (CI-safe)
make docs             # Build MkDocs Material site with --strict
make docs-serve       # Serve docs locally with live reload
make build            # Build sdist and wheel distributions
make clean            # Remove build, test, docs, and cache artifacts
```

Optional contributor hooks: `uvx pre-commit install` (see [Contributing Guide](.github/CONTRIBUTING.md)).

<details>
<summary>Project structure</summary>

```text
src/pwned/
├── __init__.py         # Public library API exports
├── _parsers.py         # Zero-dependency stdlib parsers (MD4, range, HTML, pwdump, input lines)
├── async_client.py     # Async HIBP API client (httpx.AsyncClient)
├── audit.py            # Vault, browser, AD pwdump, and pass/gopass auditing
├── baseline.py         # Exposure baseline snapshotting and diffing
├── batch.py            # Sync & async batching with RPM pacing and stats
├── cache.py            # File-based XDG TTL response caching
├── cli.py              # Click command groups and global option parser
├── cli_commands.py     # Additional CLI commands (auth, search, audit, offline, serve, monitor, mcp, ...)
├── cli_helpers.py      # CLI output rendering, error handling, and validation helpers
├── client.py           # Sync HIBP API client (haveibeenpwned.com)
├── config.py           # pydantic-settings config with XDG fallback and OS Keychain
├── doctor.py           # End-user environment, credential, cache, offline DB, and API diagnostics
├── filtering.py        # Breach filtering and sorting helpers
├── formatting.py       # Output formatters (text, json, jsonl, csv, table, sarif, markdown, html)
├── history.py          # SQLite exposure history & remediation tracking (ExposureHistoryStore)
├── mcp_server.py       # Local privacy-first stdio MCP server
├── models.py           # Pydantic v2 response models
├── monitor.py          # Declarative TOML monitoring engine
├── notify.py           # Alert notifications (Slack, Discord, Teams, PagerDuty, SMTP, GitHub Issues, JSON)
├── offline.py          # Offline hash lookups across directories, PWNB/PWNL indexes, and text dumps
├── offline_download.py # Resumable official Pwned Passwords dump downloader
├── offline_index.py    # Compact binary prefix-indexed dumps (PWNB) and mmap-able Bloom filters (PWNL)
├── passwords.py        # Sync & async Pwned Passwords clients (k-anonymity)
├── py.typed            # PEP 561 type marker
├── reporting.py        # Domain exposure risk summary reporting
├── server.py           # Self-hosted k-anonymity HTTP range server & caching proxy (PwnedRangeServer)
├── strength.py         # Password strength heuristics & optional zxcvbn integration
└── validators.py       # Framework password validators (Pydantic / FastAPI)

tests/
├── unit/               # Fast unit tests with mocked HTTP (100% branch coverage)
└── integration/        # Live API tests against hibp-integration-tests.com test accounts
```

</details>

## Contributing & Security

- [Changelog](CHANGELOG.md) — Release history
- [Contributing Guide](.github/CONTRIBUTING.md) — Development workflow and PR checklist
- [Security Policy](.github/SECURITY.md) — Vulnerability reporting and security design
- [Code of Conduct](.github/CODE_OF_CONDUCT.md) — Community standards

### See Also

Other Have I Been Pwned CLIs:

- [`HaveIBeenPwned.Cli`](https://haveibeenpwned.com/cli) — .NET (official HIBP CLI; recommended for quick lookups)
- [`wKovacs64/pwned`](https://github.com/wKovacs64/pwned) — Node.js/TypeScript
- [`brycx/checkpwn`](https://github.com/brycx/checkpwn) — Rust

## License

Code is licensed under the [MIT License](LICENSE).

Breach and paste data returned by the Have I Been Pwned API is sourced from [Have I Been Pwned](https://haveibeenpwned.com/) and licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Applications displaying HIBP breach or paste data must clearly attribute Have I Been Pwned with a link to `https://haveibeenpwned.com/`.
