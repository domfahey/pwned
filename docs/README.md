# `pwned` Documentation

Complete user and developer documentation for `pwned` — the command-line interface, typed Python SDK, offline password auditor, declarative breach monitor, and local privacy-first MCP server for [Have I Been Pwned](https://haveibeenpwned.com/).

## Guides

| Guide | What It Covers |
|---|---|
| [CLI Reference](cli-reference.md) | All commands, subcommands, short aliases, global options, output formats (`text`, `json`, `jsonl`, `csv`, `table`, `sarif`, `markdown`, `html`), credential precedence, and exit codes |
| [HIBP API v3 Coverage](hibp-api-coverage.md) | Full 21 / 21 HIBP API v3 endpoint matrix, response model field parity, headers, rate limiting, error parsing, and test accounts |
| [Python Library Guide](python-api.md) | Sync & async HIBP and Pwned Passwords clients, caching, retry jitter, batching, framework validators (Pydantic/FastAPI/Django), reporting, webhooks, and exception handling |
| [Checking Passwords at Login](login-checks.md) | Rechecking passwords after a correct login, with tested recipes for Django, Flask and FastAPI |
| [Vault & Active Directory Auditing](vault-auditing.md) | Auditing 18 password manager, browser, live CLI (`bw`/`rbw`/`op`), Active Directory `pwdump`/`secretsdump`, and Unix `pass`/`gopass` sources locally with AD hygiene checks, banned wordlists, breach correlation, `--check-reuse`, and `--check-strength` |
| [Monitoring, Webhooks & CI/CD](monitoring-and-ci.md) | Declarative `pwned.toml` monitoring, SQLite exposure history, baseline diffing, Slack/Discord/Teams/PagerDuty/SMTP/GitHub Issues alerts, SARIF/Markdown/HTML reports, GitHub Action, pre-commit hook, and Docker images |
| [Offline Lookups & Local MCP Server](offline-and-mcp.md) | Resumable Pwned Passwords dump downloads, compact `PWNB` binary & `PWNL` Bloom indexes, self-hosted `pwned serve` range server, `OfflinePasswordsClient`, and local privacy-first stdio MCP server (`pwned mcp`) vs. HIBP's remote MCP server |
| [Deploying `pwned serve`](deploy-serve.md) | Running your own breached-password server with Docker Compose or Kubernetes, with scheduled data updates, and on networks with no internet access |

## Project References

- [README](https://github.com/domfahey/pwned/blob/main/README.md) — Quickstart, installation, and feature overview
- [Architecture](https://github.com/domfahey/pwned/blob/main/ARCHITECTURE.md) — Layers, cross-module invariants, and the locking model
- [Architecture Decision Records](adr/README.md) — Why non-obvious decisions were made
- [Roadmap](roadmap.md) — Completed milestones and backlog
- [CHANGELOG](https://github.com/domfahey/pwned/blob/main/CHANGELOG.md) — Release history
- [Security Policy](https://github.com/domfahey/pwned/blob/main/.github/SECURITY.md) — Vulnerability reporting and security design
- [Contributing](https://github.com/domfahey/pwned/blob/main/.github/CONTRIBUTING.md) — Local development setup and testing workflow
- [Code of Conduct](https://github.com/domfahey/pwned/blob/main/.github/CODE_OF_CONDUCT.md) — Community standards
