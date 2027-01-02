# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) to the v0.13.0 tarball.

## [0.13.0] - 2027-01-01

### Upgrade notes
- **Incomplete offline data now causes an error.** If `--offline-db` or `OfflinePasswordsClient` has no hashes for a password's range, `pwned password` and `pwned audit` stop with exit code 7, MCP tools return an error, and Python lookups raise `OSError`. Earlier versions reported those passwords as not found. If your data is partial on purpose, such as your own list of passwords, add `--allow-partial`, or `allow_partial=True` in Python. Nothing changes for a full download.
- **Building from partial data is refused.** `pwned offline compact` and `build-bloom`, and their Python functions, now stop if the source has ranges missing. `--allow-partial` or `allow_partial=True` builds from it anyway. Bloom filters you already have keep working, but can't show whether they are complete. Rebuild them to find out.

### Added
- `--allow-partial` for `pwned password`, `pwned audit` and `pwned mcp`, and `allow_partial` on `OfflinePasswordsClient` and `MCPServer`
- `--allow-partial` for `pwned offline compact` and `build-bloom`. Build results and the index readers include `range_count`, the number of ranges that have hashes
- New Bloom filters record how many ranges they cover. One with ranges missing opens only with `--allow-partial`. v0.12.0 can still read new filters
- `pwned doctor` warns when a folder, compact index or Bloom filter has ranges missing, and says how many
- Audit records (`--evidence`) show whether `--allow-partial` was on

### Changed
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) to the v0.12.0 tarball.

### Fixed
- Offline lookups no longer report a breached password as not found when its range is missing from the data. This covers folders, text files, compact indexes and newly built Bloom filters
- `pwned offline download` downloads empty range files again. It used to keep them, so the data stayed incomplete
- The documented `--expected-items` example for `build-bloom` was less than half of the real number of hashes, which would have caused many false alarms

## [0.12.0] - 2027-01-01

### Upgrade notes
- **`pwned serve` with partial data:** ranges missing from `--offline-db` now return an error (503) instead of an empty answer. If you serve a partial dump on purpose, add `--allow-partial`, or `allow_partial=True` in Python.

### Added
- A [guide](https://domfahey.github.io/pwned/deploy-serve/) to running `pwned serve` permanently with Docker Compose or Kubernetes, with scheduled data updates and steps for networks with no internet access. Extended CI runs its files
- `pwned serve --allow-partial`, and `allow_partial` on `PwnedRangeServer` and `create_range_server`

### Changed
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) to the v0.11.0 tarball.

### Fixed
- `pwned serve` no longer answers "not breached" for ranges missing from incomplete offline data. It returns 503, so clients know that the lookup failed
- `pwned serve` stops when a container is stopped. It ignored `SIGTERM` as a container's first process, and was killed after the time limit
- `pwned serve` lets 128 new connections wait instead of 5. Short bursts were delayed by a second or more, or dropped

## [0.11.0] - 2026-12-31

### Upgrade notes
- **Check your validators if you use a Bloom filter with a `threshold` above 1.** Earlier versions accepted every password with those settings. This version raises `ValueError`, so set `threshold` to 1, or use a compact index, which has breach counts.

### Added
- A [guide](https://domfahey.github.io/pwned/linux-passwords/) to blocking breached passwords in `passwd` on Debian, Ubuntu, Rocky Linux and Fedora, with a filter built from `pwned offline download`. Extended CI runs the guide's commands on seven Linux versions
- `PwnedPasswordsClient` and `AsyncPwnedPasswordsClient` accept `base_url`, to check passwords against your own `pwned serve`
- `async_validate_password_not_pwned` accepts an `OfflinePasswordsClient`
- `password_status` and `async_password_status` say whether a password is breached, not found or could not be checked, for use at login. A [guide](https://domfahey.github.io/pwned/login-checks/) has recipes for Django, Flask and FastAPI, which Extended CI runs with the real frameworks

### Changed
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) to the v0.10.0 tarball.

### Fixed
- The password validators accepted every password when given a Bloom filter and a `threshold` above 1. They now raise `ValueError`, because a Bloom filter has no breach counts
- With a Bloom filter, the validators no longer say that a password "has appeared 1 times"

## [0.10.0] - 2026-12-31

### Upgrade notes
- **`monitor` counts:** `accounts_checked` and `domains_checked` no longer include failed lookups, so they can be lower than before. For the number of configured targets, add `accounts_failed` and `domains_failed`. Alerts and exit codes are unchanged.
- **History database:** the first run saved by this version adds two columns to an existing `--db` file. v0.9.0 can still read and write that file, but its runs count failed lookups as checked and leave the new columns empty.

### Added
- `pwned audit --evidence DIR` saves a small dated record of each audit: when it ran, what it covered, how it ended and the totals, without any vault data. `--evidence-scope TEXT` labels what was audited

### Changed
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) to the v0.9.0 tarball.

### Tests & CI
- CI now requires 100% line and branch coverage on Linux with Python 3.12, up from 95%, with tests for the lines that were still uncovered

### Fixed
- A damaged Bitwarden encrypted export is no longer always reported as "Invalid master password". If the password is right and only the vault data is damaged, the error now says so
- `monitor` no longer counts failed lookups as checked. `accounts_checked` and `domains_checked` now leave them out, in reports and in the history database, and the new `accounts_failed` and `domains_failed` count them. Older history rows keep their original counts, with the failed counts unknown (`NULL`)

## [0.9.0] - 2026-12-30

### Upgrade notes
- **Python API:** in `audit_entries` and `async_audit_entries`, a failed account lookup (rate limit, network or server error) no longer raises. Check `AuditSummary.failed_accounts`, or pass `on_lookup_error`. With `check_breaches`, a custom `hibp_client` now also needs `get_subscription_status`.
- **`audit --check-breaches`:** large vaults take longer, because account lookups now follow your subscription's rate limit. At 10 requests per minute, 300 addresses take about 30 minutes. The MCP `audit_vault` tool follows it too, so a large vault may exceed your MCP client's timeout.
- **Pwned Passwords outages:** a lasting failure takes at least 1.5 seconds longer to report, because lookups are now retried.
- **Cache:** the first cache write of each process also deletes expired entries, so it takes longer when the cache is large.

### Changed
- The MCP `audit_vault` tool now checks up to 10 passwords at a time instead of one, like `pwned audit`. Account lookups still follow your subscription's rate limit
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) to the v0.8.0 tarball.

### Fixed
- The response cache now deletes expired entries, so a long-running `pwned serve` cache no longer grows without limit. It cleans up on a process's first cache write, then at most once an hour
- The GitHub Action now installs exactly the version named in `uses:`, with the dependency versions in its `uv.lock`. Before, it resolved dependencies afresh on every run and could fall back to `main`
- `audit --check-breaches` now spaces account and stealer-log lookups to your subscription's rate limit, and one failed lookup no longer discards the report. Failures are counted in `failed_accounts`, and the command then exits `5` (rate limited) or `6` (network or server error). Large vaults take longer. In the Python API these failures no longer raise: check `AuditSummary.failed_accounts` or pass `on_lookup_error`
- Pwned Passwords lookups now retry connection errors and HTTP 429, 500, 502, 503 and 504 up to 2 more times, so a brief failure no longer fails a password check, batch item or audit. Timeouts are not retried. A lasting failure takes at least 1.5 seconds longer to report

### Tests & CI
- Added a weekly CI job that runs the integration tests against the live Have I Been Pwned service with its public test key, so an API change is noticed. It is not required for merging

## [0.8.0] - 2026-12-30

### Upgrade notes
- **Baselines:** `account`, `domain` and `search` now save `--save-baseline` after the report and the webhook alert, not before. If delivery fails, the next run reports the same exposures again. If the alert is delivered but the baseline cannot be saved, the same alert is sent again.
- **`pwned serve`:** a connection is closed after 30 seconds without data, and connections beyond 128 at once are closed without a response. Clients should retry. The limits cannot be changed.
- **Vault audits:** exports above the new limits are rejected with exit code 7. The Bitwarden limits are the maximums Bitwarden itself allows. A 1PUX archive may hold at most 256 MiB of `export.data` after decompression.

### Added
- Commands with `--notify-webhook` can read the URL from the `PWNED_NOTIFY_WEBHOOK` environment variable, which keeps it out of process listings and shell history. The flag wins over the variable, and so does `notify.webhook_url` in the `monitor` config.

### Changed
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) to the v0.7.1 tarball.
- The `pwned mcp` tool `audit_vault` and its docs now say that `check_breaches` sends the vault's email addresses to Have I Been Pwned when an API key is configured. It is still off by default.

### Fixed
- `account`, `domain` and `search` save `--save-baseline` only after the report is written and the webhook alert is delivered. Before, a failed webhook lost the alert: the new exposures were already in the baseline, so the next run did not report them.
- `pwned audit` rejects an encrypted Bitwarden export whose key-derivation settings are above the maximums Bitwarden allows, and a 1PUX archive whose `export.data` is larger than 256 MiB after decompression. A crafted file could hang the audit or exhaust memory.
- Audit findings no longer include credentials from a URL. When a browser or password-manager CSV entry has no name, its URL is used, so `https://user:password@host` appeared in reports and in `pwned mcp` results.
- `pwned serve` closes connections that are idle for 30 seconds and handles at most 128 at once. Before, clients that sent nothing each held a thread forever. Connections over the limit are closed without a response.

## [0.7.1] - 2026-12-30

### Upgrade notes
- **Bitwarden audits:** if you audited a Bitwarden JSON export that contains `"encrypted": true` with the default `--source bitwarden-json`, that result is not valid, because no real password was checked. This affects earlier versions too. Export again as password-protected JSON and audit it with `--source bitwarden-encrypted-json`.
- **GitHub issue alerts:** `pwned monitor` no longer posts to a public repository. It exits with code 6, posts no issue and saves no baselines, so the alert is tried again on the next run. Use a private repository, or set `allow_public_repo = true` under `[notify.github_issue]`.
- **Exit code:** pointing `--outfile` at a file the same command uses now exits with code 2. Without `--force` it exited with code 7 before.

### Changed
- **GitHub issue alerts:** `pwned monitor` and `send_github_issue_notification()` no longer post to a public repository, because reports contain monitored email addresses. The notification fails instead, and nothing is posted. Set `allow_public_repo = true` under `[notify.github_issue]` to keep posting there. Private repositories need one extra API request per alert.
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) to the v0.7.0 tarball.

### Fixed
- `pwned audit` no longer reports a Bitwarden export encrypted with an account key as clean. The default `bitwarden-json` source read the encrypted text as the passwords, so nothing was really checked. It now exits with code 7 and says to export again as password-protected JSON.
- `pwned audit` names the right `--source` when it is given a KeePass database or a password-protected Bitwarden export, instead of reporting invalid JSON or a missing `items` list.
- `--outfile` with `--force` can no longer replace a file that the same command reads, such as a `--baseline` file, batch input, vault export, offline dump or monitor config. It also refuses range files in a dump directory, entries in a password store and baselines in the monitor's `baseline_dir`. The command exits with code 2 before doing any work. Other files in those directories can still be replaced.

## [0.7.0] - 2026-12-30

### Upgrade notes
- **Exit codes:** `pwned account` and `pwned password` batch checks and `pwned monitor` now exit non-zero when a lookup fails, with or without `--fail-if-pwned` (for example 3 for a rejected API key, 5 for a rate limit, 6 for a network or server failure). A failed lookup takes priority over exit code 8. Before, they exited 0, or 8 if `--fail-if-pwned` was set and another lookup found something. A `--hashed` batch with an invalid hash now exits 2 instead of 0, or 8 if `--fail-if-pwned` finds something.
- **New alerts:** using the same file for `--baseline` and `--save-baseline` now reports new exposures. Before, it never did. Scheduled jobs set up this way can start alerting and exiting with code 8.
- **Vault audits:** when HIBP rejects an account lookup, `pwned audit --check-breaches` now finishes the report and sends any configured webhook, instead of stopping with exit code 2. It then exits 0, or 8 with `--fail-if-pwned`.
- **Monitor state:** the first `--save-baselines` run writes new account baseline files and leaves the old account files in place. Domain baseline files keep their names. Upgrade every process that shares a history database. See [Monitoring & CI](https://github.com/domfahey/pwned/blob/main/docs/monitoring-and-ci.md) for how old baselines are used.
- **SMTP alerts:** a username and password now require `use_tls` or `use_ssl`, unless `allow_insecure_auth = true` is set. Otherwise `pwned monitor` rejects the config with exit code 7 and checks nothing.
- **Dependencies:** the minimum versions of `pydantic`, `pydantic-settings` and `pykeepass` are higher (see Changed).

### Added
- Added contributor `.pre-commit-config.yaml` (local `uv run` hooks for ruff and mypy) and `.editorconfig`. Enable the hooks with `uvx pre-commit install`.
- Added `SafePassword` and `SafePasswordCheck` (used as `Annotated[SecretStr, SafePasswordCheck(...)]`, with optional `min_length`/`max_length`) so Pydantic/FastAPI password fields reject breached passwords without echoing the submitted value in errors raised by this field's breach check. Type errors, errors on other fields or in model validators, and validators or constraints you add to the field still record the input; the Python Library Guide has a FastAPI handler that removes it.

### Changed
- Raised three minimum versions that did not work on Python 3.12: `pydantic>=2.3`, `pydantic-settings>=2.1` and `pykeepass>=4.1`. A manually started Extended CI workflow tests the minimum versions, the optional extras and the Docker image build.
- `python-dotenv` is now a direct dependency. It was already installed through `pydantic-settings`.
- The container image is now based on Python 3.13.
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) to the v0.6.1 tarball.
- Added a Fixes & Hardening section to `docs/roadmap.md` from a code audit of v0.6.1.

### Fixed
- Batch `account` and `password` checks and `monitor` runs return a non-zero exit code when a lookup fails, so CI jobs no longer pass without having checked anything.
- `--baseline` and `--save-baseline` can point to the same file. The comparison now happens before the file is replaced.
- `monitor` saves baselines and history only after notifications succeed, so a failed delivery no longer loses the alert. One failing channel no longer stops the others, and an email refused for some recipients counts as a failed delivery.
- `pwned audit --check-breaches` and `domain-report` warn when the breach catalog cannot be loaded instead of reporting no correlations.
- `pwned audit` continues when HIBP rejects an account lookup. It counts the affected accounts in `rejected_accounts` and redacts their addresses.
- Webhook delivery errors no longer print the webhook URL. Webhook hosts and ports are validated before sending.
- New exposure history databases are created with owner-only permissions. Existing files keep their permissions.
- A wrong KeePass master password, an unreadable history database and a corrupt monitor baseline exit with code 7. `monitor` and `account-range` exit 1 instead of 2 when an API response does not match the expected format.
- Opening an offline dump with the wrong hash mode is an error, also when it has no index. Resuming a single-file download in a different hash mode is refused instead of mixing both hash types.
- Pwned Passwords responses with malformed lines are not cached and can no longer report a password as clean. A readable match in one is still reported.
- `--outfile` can no longer replace the `--save-baseline` file, the history database or the output of an `offline` command. Files a command only reads, such as `--baseline` and `--offline-db`, and monitor baselines are not protected when `--force` is used. Without `--force`, a file created while the report is being written is no longer overwritten.
- `pwned monitor` honors an explicit `--format`, `--json`, `--markdown` or `--no-cache` over the TOML config.
- `--fail-if-pwned` on domain searches ignores aliases with no findings.
- SARIF output now includes monitor, domain report, single-password (respecting `--threshold`), paste and account range findings.
- `pwned serve` releases its port when startup fails.
- `pwned audit` no longer crashes on a vault password containing an invalid Unicode character (a lone surrogate). It stops with exit code 7 and gives the entry's position. In entry names, usernames and domains, such characters are shown as `?`. Checking such a password through the library raises a `ValueError` that omits it.
- Error messages and tracebacks no longer include the API key, GitHub token or other header values that the HTTP library rejects.
- Surrounding whitespace is now stripped from the HIBP API key. Keys, GitHub tokens and PagerDuty routing keys containing whitespace, control or non-ASCII characters are rejected with a message that omits the value (CLI exit code 2; `ValueError` in library use). Surrounding whitespace is also stripped from `HIBP_USER_AGENT`.
- A User-Agent that is not printable ASCII (`HIBP_USER_AGENT`, `--user-agent` or the `user_agent` argument) is rejected with a clear message (CLI exit code 2; `ValueError` in library use) instead of an unhandled `UnicodeEncodeError`.
- SMTP email alerts with a non-ASCII username or password fail with a clear `HIBPError` before connecting. Before, they raised an unhandled `UnicodeEncodeError` that contained the credentials.
- Offline text-dump lookups skip malformed lines (blank rows, missing `:`, non-hex keys, non-digit counts) instead of returning a miss when a binary-search probe lands on one. A matching hash with an unreadable count raises `OSError`.
- An empty response from the Pwned Passwords service is a failed lookup (CLI exit code 6, `HIBPError` in library use) instead of a clean result, and `offline download` no longer stores it. Self-hosted servers may still return empty ranges.
- `pwned audit` reports a corrupt KeePass file with exit code 7 instead of a traceback.
- `str()` and `repr()` of a `ValidationError` raised by validating `EmailNotifyConfig`, `GitHubIssueNotifyConfig`, `MonitorNotifyConfig` or `MonitorConfig` directly no longer include input values such as GitHub tokens, SMTP passwords, or webhook URLs (`hide_input_in_errors`). The error's `errors()` and `json()` still include the input, and so does the text when one of these models is validated inside another model or a `TypeAdapter`.
- `pwned monitor` config errors no longer echo input values. Before, they could print part or all of an SMTP password or GitHub token.
- `repr()` and `str()` of `MonitorNotifyConfig` and `MonitorConfig` no longer show `webhook_url`, those of `EmailNotifyConfig` no longer show `username`, and those of `GitHubIssueNotifyConfig` no longer show `api_base_url`.
- GitHub issue notification errors no longer print a username or password embedded in `api_base_url`.
- SMTP email alerts reject username/password authentication without TLS or SSL unless `allow_insecure_auth` is set. The rule is checked when the config is validated and again by `send_email_notification` before it connects, so a config built with `model_copy(update=...)` or `model_construct()` cannot log in over cleartext. Unauthenticated cleartext SMTP is still allowed.
- A CSV parser error (such as an oversized field) or a corrupt compressed 1PUX member no longer ends the `pwned mcp` stdio loop or raises an unhandled error in `pwned audit`. Both are reported as errors that do not echo vault contents or passwords.
- An unexpected exception in any MCP tool now returns the tool error `Internal error in <tool>.` instead of ending the stdio loop. The exception class and stack frames are written to stderr, without the exception message.
- Vault and baseline parse errors no longer quote file contents, in `pwned audit`, `--baseline` and MCP. Unsupported Bitwarden cipher and KDF types are quoted only when they are small integers, and a wrong-shaped domain baseline no longer names the alias. Corrupt 1PUX archive errors drop the `zipfile` detail, which could contain file data. Invalid JSON errors give only the line and column. Vault, baseline and wordlist files that are not valid UTF-8 are reported as such, with the file named, and undecodable `pass`, `gopass`, `bw`, `rbw` or `op` output names the command without quoting it.
- MCP tool errors no longer quote rejected input: validation failures (`diff_baseline` snapshots, API responses) list the error types only, and Unicode errors use a fixed message.
- `pwned mcp` answers a stdin line that is not valid UTF-8 with a JSON-RPC parse error and keeps serving. Stdin is decoded as UTF-8 whatever the locale.
- History connections wait up to 30 s for the database lock instead of failing after 5 s.
- GitHub issue notifications with `dedup_title` now fail on a malformed issue search response instead of opening a possibly duplicate issue.
- Single-file offline downloads on Windows accept destination names of 250 to 255 characters.
- Baseline errors about a file's shape now name the file, in monitor runs, `--baseline` diffs and the MCP `diff_baseline` tool. The new `BaselineError` is a `ValueError` with a `path` attribute, set when the message names its file.
- Monitor baselines now track breaches by filter and share pastes and stealer logs by email. A breach that disappears on a saved full check triggers a new alert if it returns under a filter. Changing log settings no longer repeats or suppresses breach and paste alerts. Migration skips damaged snapshots that cannot supply a needed category.
- Failed writes preserve other runs' saved baselines and roll back SQLite history. If restoration fails, the monitor retains backups and reports their location. Overlapping checks cannot overwrite newer findings for the same target.
- Read-only history reports can calculate legacy changes without migrating the database. For runs with identical timestamps, reports use the recorded target types to narrow the candidates and warn about any remaining ambiguity.
- Offline directory refreshes support long names, reject overlapping writers and validate lowercase range files before replacing them. Mode conversions preserve user extended attributes on macOS and Linux, retain recovery files if rollback encounters concurrent changes, and prevent false clean lookups during the switch. Reopen clients and restart `pwned serve` after conversion.
- Monitor runs with `smart_precheck` and stealer logs now stop on a damaged `breaches` value in a domain baseline instead of saving it again.
- Rate-limited password batches return exit code 5, and distinct encoded service paths and base URL queries use separate cache entries. Older cache entries refresh on first use.
- Saving and clearing an API key now handles quoted dotenv assignments without changing unrelated settings.
- Corrected `docs/python-api.md`: `send_webhook_notification` and `send_github_issue_notification` accept `client=` only, not `proxy=`.
- Documented that the `pwned-audit` pre-commit hook runs in the `manual` stage (`pre-commit run pwned-audit --hook-stage manual`) in `docs/monitoring-and-ci.md`.

## [0.6.1] - 2026-11-28

### Changed
- Repositioned `README.md` around the Python SDK and security-workflow toolkit, with a comparison table recommending the official `hibp` CLI for one-off lookups.
- Added a Planned section to `docs/roadmap.md` (directory matching, multi-tenant reports, PAM password filter, compliance evidence, and more).
- Updated the Homebrew formula template (`packaging/homebrew/pwned.rb`) from the v0.4.0 tarball to v0.6.0.

### Fixed
- Corrected documentation claims carried in earlier release notes: `PWNL` Bloom filters need ~1.2 bytes per hash at the default 1% FPR (sub-1 GB only at `--fpr 0.02` for ~900M hashes, not at the default as stated in 0.6.0); `PWNB` indexes are ~40–45% smaller than ASCII dumps (not ~50%, as stated in 0.6.0); `--mode`, `-n`, and `--parallelism`/`-p` are per-command options, not global (as stated in 0.5.0); Django support is a documented recipe, not a validator factory (as stated in 0.3.0).

## [0.6.0] - 2026-11-28

### Added
- Release assets now include a CycloneDX SBOM (`pwned-<version>.cdx.json`) and the Sigstore-signed build provenance bundle (`pwned-<version>.sigstore.json`), verifiable with `gh attestation verify <file> --bundle pwned-<version>.sigstore.json --repo domfahey/pwned`.
- Added extended Active Directory `pwdump` credential hygiene checks (`--check-ad-hygiene`, `--exclude-machines`, `ADHygieneFinding`, `EMPTY_LM_HASH`, `EMPTY_NTLM_HASH`, `parse_pwdump_records()`) to detect empty NTLM hashes (`31D6CFE0D16AE931B73C59D7E0C089C0`), present legacy LM hashes, and username-as-password matches (including case variants, `$` computer names, and UPN local-parts), plus `$` machine-account filtering across CLI, Python API, and local MCP `audit_vault`.
- Added custom organizational banned wordlist screening (`--custom-wordlist <file>`, `load_custom_wordlist()`, `WordlistFinding`) supporting `exact` and `case_insensitive` matches on plaintext vaults plus `exact` and `case_variant` (`lower`/`upper`/`capitalize`/`title`) matches on pre-hashed NTLM/SHA-1 dumps without exposing secrets, along with Markdown/HTML report sections, webhook exposure triggers, `--fail-if-pwned` exit code `8` support, and SARIF rules `HIBP005` (`ADCredentialHygiene`) and `HIBP006` (`BannedWordlistPassword`).
- Added live cloud vault CLI connectors (`--source bitwarden-cli` via `bw`/`rbw` and `--source 1password-cli` via `op`, `parse_bitwarden_cli()`, `parse_1password_cli()`) to audit unlocked Bitwarden and 1Password vaults directly in memory without writing plaintext exports across CLI, Python API, and local MCP `audit_vault`.
- Added vault breach and stealer-log correlation (`pwned audit --check-breaches`, `--include-stealer-logs`, `BreachCorrelationFinding`, `extract_domain()`) supporting zero-API-key site-domain catalog matching (`GET /breaches` with `--cache`), authenticated email breach lookups, Pro-tier stealer-log correlation, Markdown/HTML tables, SARIF rule `HIBP007` (`VaultBreachCorrelation`), `--fail-if-pwned` exit code `8` support, and local MCP `audit_vault` (`check_breaches`).
- Added a self-hosted HIBP-compatible *k*-anonymity HTTP server and caching proxy (`pwned serve`, `PwnedRangeServer`, `create_range_server()`, `ServerHealth`, `ServerMetrics`) serving `GET /range/<5-hex>` (with `?mode=sha1|ntlm` and `Add-Padding: true`), `GET /healthz`, and Prometheus `GET /metrics` backed by `--offline-db` or an upstream `--cache` proxy.
- Added SQLite exposure history and remediation tracking (`pwned monitor --db`, `db` in `pwned.toml`, `pwned domain-report --history-db`, `ExposureHistoryStore`, `ExposureRecord`, `HistoryTrendSummary`, `HistorySyncResult`) to persist first-seen, last-seen, and resolved timestamps across monitoring runs without falsely resolving errored or smart-precheck-skipped targets and surface remediation trends in Markdown, HTML, and JSON reports.
- Added compact offline hash indexes (`pwned offline compact` for ~50% smaller `PWNB` fixed-width binary files with an `O(1)` 1,048,576-prefix jump table and exact counts, plus `pwned offline build-bloom` for sub-1 GB mmap-able `PWNL` Bloom filters with zero false negatives; `build_compact_index()`, `build_bloom_filter()`, `CompactIndexReader`, `BloomFilterReader`, `CompactIndexStats`, `BloomIndexStats`, `OfflinePasswordsClient.format`), with transparent auto-detection across `password`, `audit`, `mcp`, `doctor`, and (for compact `PWNB` indexes) `serve`.
- Added expanded alert destinations: Microsoft Teams Adaptive Cards v1.4 (`--webhook-format teams` / auto-detected for `.webhook.office.com`, `.logic.azure.com`, and `.api.powerplatform.com` workflows URLs), PagerDuty Events API v2 (`--webhook-format pagerduty` / auto-detected for `events.pagerduty.com` & `events.eu.pagerduty.com`, `pagerduty_routing_key`, `pagerduty_severity`, `--pagerduty-routing-key` / `PAGERDUTY_ROUTING_KEY`), SMTP email (`[notify.email]`, `EmailNotifyConfig`, `send_email_notification()`), and GitHub Issue auto-creation/commenting (`[notify.github_issue]`, `GitHubIssueNotifyConfig`, `send_github_issue_notification()`, `MonitorReport.notifications_sent`).

## [0.5.0] - 2026-11-27

### Added
- Exported `ExitCode` (`IntEnum` mirroring official HIBP CLI codes `0`–`9` and `130`) and `BadRequestError` (HTTP `400` subclass of `HIBPError`) from `pwned`.
- Added `--fail-if-pwned` (exit `8`) to `pwned pastes` and `pwned stealer email|website|domain` for consistent CI scripting across all search commands.
- Added `pwned password-range <5-hex>` (alias `pr`) for raw Pwned Passwords *k*-anonymity range lookups and raw 6-character SHA-1 hex prefix support on `pwned account-range`.
- Added global `--outfile <path>` and `--force` options for atomic UTF-8 file output from data commands.
- Added global `--markdown` shorthand (for `--format markdown`), `--mode sha1|ntlm` and `-n` aliases (for `--ntlm`, including `pwned mcp`), and `--parallelism` / `-p` aliases (for `--concurrency`).
- Added non-interactive `pwned auth set --stdin` to read `HIBP_API_KEY` from standard input.
- Added `--full` alias (for `--no-truncate` on `account`/`search`) and `--fail-if-found` alias (for `--fail-if-pwned`).
- Added per-prefix offline dump directory mode (`00000.txt`–`FFFFF.txt` + `.pwned-index.json` hash-mode & ETag index with periodic checkpointing and atomic per-prefix writes) to `download_offline_db(..., directory=True)` and `pwned offline download` (`--single`/`-s` for merged sorted files, `--max-retries` with unlimited retries when omitted or `0` to disable, `--overwrite` / `-o`, `--force-refresh` ETag rebuild, `ranges_per_second` and `directory` fields in `DownloadStats`, and stderr TTY progress reporting), plus `O(1)` directory lookups with hash-mode validation in `OfflinePasswordsClient` and `--offline-db` across `password`, `audit`, and `mcp`.
- Added `pwned doctor` CLI subcommand and `run_doctor()` / `DoctorReport` / `DoctorCheck` Python API to verify HIBP API connectivity, subscription tier/RPM, active credential source, OS Keychain availability, local cache size, and optional `--offline-db` integrity (with `--no-network`, `--mode`, and `-n`/`--ntlm`).
- Added smart `GET /latestBreach` pre-check (`smart_precheck = true` in `pwned.toml` or `pwned monitor --smart-precheck`, plus `domains_skipped` on `MonitorReport`) to skip redundant `GET /breachedDomain/{domain}` queries when no new breach has been added since the last baseline snapshot.
- Added a compact CC BY 4.0 Have I Been Pwned attribution footer to `--format markdown` breach, paste, domain, vault audit, and monitor reports (matching `README.md` and `--format html`).
- Added `skip_empty: bool = True` parameter to `parse_input_lines()` and `load_input_file()`.

### Changed
- Mirrored official Have I Been Pwned CLI (`hibp`) exit codes: `0` success/clean search, `1` unexpected/schema failure, `2` invalid usage or HTTP `400` (`BadRequestError`), `3` missing/rejected API key (`401`), `4` permission/plan restriction (`403`), `5` rate limit exhausted (`429`), `6` network/timeout/upstream failure (`5xx`), `7` file/config/vault/credential-store failure, `8` findings with `--fail-if-pwned` (previously `1`), `9` missing resource or failed domain verification (`404`), and `130` cancelled (`Ctrl+C`/prompt abort).
- Enabled response padding (`Add-Padding: true`) by default on `pwned password`, `pwned audit` (`--pad/--no-pad`), and `PwnedPasswordsClient` / `AsyncPwnedPasswordsClient` (`pad: bool = True`).
- Routed all interactive CLI prompts (`password`, `auth set`, `audit` KeePass/Bitwarden) to `stderr` (`err=True`) so piped `--json`/`--format` stdout stays clean.
- Changed `pwned auth set` and `pwned auth clear` `--backend` default from `file` to `auto` (prefers OS Keychain when `pwned[keyring]` is installed and usable, falling back to `0600` `~/.config/pwned/.env`); saving to OS keyring now cleans up any stale `~/.config/pwned/.env` key, and `pwned auth clear` reports keyring errors with exit code `7`.
- Changed `pwned offline download` CLI default to per-prefix directory mode (`00000.txt`–`FFFFF.txt` + `.pwned-index.json`) for direct interoperability with official `hibp password download` (use `--single`/`-s` for a merged sorted file), backed by a bounded async worker pool for flat memory usage across 1,048,576 prefixes.
- Changed `pwned password --file` and multi-line `--stdin` to skip blank lines without hashing `""` while preserving exact 1-based line numbers (`skip_empty=False` in `load_input_file`/`parse_input_lines`).
- Changed no-match (`404`) search responses on `account`, `domain`, `pastes`, and `stealer` to exit `0` with clean status text (or empty `[]` / `{}` in JSON), reserving non-zero exits for `--fail-if-pwned`, unknown catalog breaches (`breach`), failed domain verification, and errors.
- Switched `README.md` zero-install `uvx` Quickstart to a pinned, zero-secret public lookup (`@v0.5.0 pwned breach Adobe`) and pinned `uv tool install` examples.

### Fixed
- Re-raised `BrokenPipeError` in `handle_errors` for clean Unix piping.

## [0.4.1] - 2026-11-26

### Added
- Comprehensive documentation guides in `docs/` (`cli-reference.md`, `hibp-api-coverage.md`, `python-api.md`, `vault-auditing.md`, `monitoring-and-ci.md`, `offline-and-mcp.md`, `roadmap.md`).
- Hosted MkDocs Material documentation site deployed to GitHub Pages (`mkdocs.yml`, `.github/workflows/docs.yml`) with `make docs` / `make docs-serve` targets.
- GitHub Marketplace `branding` (`shield` / `blue`) in `action.yml` and self-documenting `Makefile` targets (`help`, `install-all`, `build`, `clean`, enhanced `doctor`).

### Changed
- Organized repository root layout: moved community health files (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`) into `.github/`, moved `todos.md` to `docs/roadmap.md`, moved Homebrew formula template to `packaging/homebrew/pwned.rb`, and renamed `.env.sample` to `.env.example`.
- Defaulted `action.yml` `version` input to `github.action_ref` (falling back to `main`) so pinned workflow tags execute the matching `pwned` version.

### Fixed
- Configured `Settings` with `extra="ignore"` so unrelated keys in local `.env` files do not cause validation failures.
- Switched container release workflow from deprecated `qemu-user-static` to `qemu-user-binfmt` for Ubuntu 26.04 runners and added `workflow_dispatch` support.
- Removed `.clusterfuzzlite` from `.dockerignore` so ClusterFuzzLite PR fuzzing builds cleanly.
- Updated historical `CHANGELOG.md` link for `packaging/homebrew/pwned.rb`.

## [0.4.0] - 2026-11-26

### Added
- **Full HIBP API v3 Parity**:
  - `DELETE /subscribedDomains/{domain}` via `HIBPClient.remove_subscribed_domain()`, `AsyncHIBPClient.remove_subscribed_domain()`, and `pwned subscribed-domains remove <domain>` (retaining backwards-compatible `pwned subscribed-domains` / `pwned sd` listing alongside `subscribed-domains list`).
  - `includeUnverified=false` server-side filtering on `GET /breaches` via `get_breaches(include_unverified=False)` and `pwned breaches --no-include-unverified`.
  - Live integration test coverage for `breaches --no-include-unverified`, `opt-out-breach`, and `paste-sensitive-breach` test accounts, plus CC BY 4.0 HIBP data attribution in `README.md`.
- **Enterprise & Active Directory Auditing**:
  - `pwdump` / `secretsdump` / `NTDS` hash dump auditing (`pwned audit --source pwdump`) parsing NTLM hashes with `--check-reuse` support.
  - Built-in resumable Pwned Passwords dump downloader (`pwned offline download <output>`) supporting `--ntlm`, `--concurrency`, `--resume`, and ETag caching.
  - Bitwarden Argon2id encrypted JSON support (`kdfType=1`) using `cryptography>=44.0`.
- **Vault & Password Hygiene**:
  - Expanded password manager and browser support: LastPass CSV, Dashlane CSV, Proton Pass CSV, and live Unix `pass` / `gopass` store auditing.
  - Combined strength and risk scoring (`--check-strength`) utilizing zero-dependency heuristics or optional `zxcvbn` (`strength` extra).
  - Opt-in `--cache` support for Pwned Passwords range prefix queries (`/range/{prefix}`).
- **Monitoring, Reporting & Alerting**:
  - Markdown (`--format markdown`) and standalone HTML (`--format html`) report generation.
  - Declarative TOML exposure monitoring engine (`pwned monitor --config pwned.toml`).
  - Webhook notifications (`--notify-webhook <url>`, `--webhook-format auto|slack|discord|generic`) on newly discovered exposures.
  - Domain exposure risk summary (`pwned domain-report <domain>`).
- **Ecosystem & Distribution**:
  - Built-in zero-dependency local privacy-first stdio Model Context Protocol server (`pwned mcp`).
  - Async account batch checks (`async_batch_check_accounts`) with jittered 429 backoff (`retry_jitter`).
  - Multi-architecture container images published to GitHub Container Registry (`ghcr.io/domfahey/pwned`).

### Fixed
- Parsed JSON-string and `text/plain` HIBP error bodies (while still ignoring HTML/binary error pages) and surfaced endpoint-specific `401` and `404` details (such as `verifyMetaTag` diagnostics) in `UnauthorizedError`, `NotFoundError`, and CLI error output.

## [0.3.0] - 2026-11-26

### Added
- **Password Pre-Hashed Lookups & Offline Hash Files**:
  - Support pre-hashed 40-char SHA-1 or 32-char NTLM hashes via `--hashed` in `pwned password` and `check_hash()` across sync/async Pwned Passwords clients.
  - `OfflinePasswordsClient` for fast `O(log N)` binary search over official local Pwned Passwords SHA-1/NTLM text dumps (`--offline-db <path>`).
- **Expanded Vault & Browser Audit Formats**:
  - Vault and browser export auditing supporting 10 source formats: Bitwarden JSON, Bitwarden Encrypted JSON (`cryptography` extra), Bitwarden CSV, 1Password CSV, 1Password 1PUX, Chrome/Edge CSV, Firefox CSV, Apple Passwords CSV, generic CSV, and KeePass `.kdbx` (`pykeepass` extra).
  - Reused-password detection during vault audits (`--check-reuse`).
- **Async Concurrency & Performance**:
  - Bounded async concurrency (`--concurrency`) for vault audits and batch password checks.
- **Breach Filtering, Sorting & Monitoring**:
  - Client-side filtering and sorting for breaches and account checks (`--since YYYY-MM-DD`, `--data-class`, `--verified-only`, `--exclude-retired`, `--sort pwn-count|date|name`).
  - Exposure baseline snapshotting and diffing (`--baseline`, `--save-baseline`) for cron/CI monitoring.
- **SARIF & Batch Summary Stats**:
  - GitHub Code Scanning-compatible SARIF output (`--format sarif`).
  - Batch summary execution statistics on stderr (`--stats`).
- **Domain Verification & Shell Completions**:
  - HTML meta-tag domain ownership verification (`domain-verify meta-tag|meta-check`).
  - Shell tab-completion script generation (`completion bash|zsh|fish`).
- **OS Keychain & Short Aliases**:
  - Optional OS Keychain credential backend via `pwned auth set|clear --backend keyring` (`keyring` extra) with source reporting in `pwned auth show`.
  - Ergonomic short command aliases (`pw`, `ba`, `bar`, `pa`, `bd`, `sd`, `lb`, `dc`).
- **Framework Validators & CI Integration**:
  - Password validator factories and helpers for Pydantic, FastAPI, and Django (`pwned.validators`).
  - Reusable GitHub Action (`action.yml`) and pre-commit hook configuration (`.pre-commit-hooks.yaml`).
- **Expanded Integration Test Suite**:
  - Live API integration tests covering async clients, data class descriptions, password range/hash lookups, SARIF output, and `--fail-if-pwned`.

### Fixed
- Handled CPython `HTMLParser` `AssertionError` on malformed SGML marked sections in `strip_html` (discovered by ClusterFuzzLite).
- Wired automatic subscription RPM detection, TTY stderr progress, duplicate password line-index preservation, `--no-truncate` batch rejection, `NO_COLOR`/TTY status styling, and missing-home resilience in `auth show`.
- Fixed [packaging/homebrew/pwned.rb](packaging/homebrew/pwned.rb) Ruby syntax/URL and extracted standalone `_parsers.py` so ClusterFuzzLite builds without native Rust compilation.

## [0.2.0] - 2026-11-26

### Added
- **Async HIBP & Pwned Passwords Clients**: `AsyncHIBPClient` and `AsyncPwnedPasswordsClient` built on `httpx.AsyncClient` for async applications.
- **New HIBP API Endpoints & Features**:
  - Data class descriptions (`dataclasses --descriptions` / `client.get_data_class_descriptions()`).
  - k-Anonymity email breach check (`account-range <email>`).
  - Domain verification management (`domain-verify dns-token|dns-check|email`).
  - Composite search command (`search <account>` querying breaches, pastes, and stealer logs).
- **Batch Operations & Scripting Controls**:
  - Batch account and password audits via `--file` or multi-line `--stdin` with RPM rate limiting (`--rpm`).
  - Scripting exit codes and thresholds (`--fail-if-pwned`, `--threshold N`, `PwnedPasswordsClient.is_pwned()`).
- **Flexible Output Formats & Local Caching**:
  - Structured output formats (`--format text|json|jsonl|csv|table`).
  - File-based XDG TTL response caching for public endpoints (`--cache` / `--no-cache`, `pwned cache clear`).
- **Vault Auditing**:
  - Password manager export auditing (`pwned audit --source bitwarden-json|bitwarden-csv|csv|keepass`).
- **Global Configuration & XDG Credential Management**:
  - XDG config fallback (`~/.config/pwned/.env`) and `pwned auth set|show|clear` command with secure `0600` permissions.
- **Zero-Install & Packaging Improvements**:
  - `uvx` zero-install guidance and optional KeePass extras (`pwned[keepass]`).
- **Client Configuration**:
  - Custom `httpx.Client` / `httpx.AsyncClient` injection, `proxy` support, and configurable `max_retries` (including `0`) and `timeout`.
- **Security & Supply Chain**:
  - CodeQL and OpenSSF Scorecard workflows.
  - `SHA256SUMS.txt` checksums and changelog-based release notes on GitHub Releases.
  - ClusterFuzzLite fuzzing (`.github/workflows/cifuzz.yml`) of the zero-dependency parsers.

## [0.1.1] - 2026-11-26

### Added
- Official HIBP MCP server reference, Python library usage snippet, badges, and See Also section in `README.md`
- PEP 561 `py.typed` marker and full package metadata (including Python 3.14 classifier and `sdist` exclusions) in `pyproject.toml`
- Open-source community files (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue forms, PR template)
- Automated release workflow (`.github/workflows/release.yml`) with wheel/sdist uploads and SLSA build provenance attestations
- Grouped Dependabot configuration for `uv` and `github-actions`

### Changed
- Hardened CI with SHA-pinned actions (`persist-credentials: false`), Python 3.12–3.14 + Linux/macOS/Windows matrix, and 95% coverage floor
- Upgraded runtime and development dependencies (`pydantic` 2.14.4, `pydantic-settings` 2.16.3, `click` 8.5.1, `pytest` 9.2.0, `mypy` 2.4.1, `ruff` 0.17.6)

### Fixed
- Replaced deprecated `click.get_text_stream("stdin")` with `sys.stdin` when reading a password via `pwned password --stdin`.

## [0.1.0] - 2026-11-26

### Added
- CLI (`pwned`) and typed Python client (`HIBPClient`, `PwnedPasswordsClient`) for Have I Been Pwned API v3 and Pwned Passwords k-anonymity API
- Support for breaches, latest breach, data classes, account breaches, domain search, subscribed domains, pastes, stealer logs, subscription status, and password checks (SHA-1, NTLM via pure-Python MD4, `--pad`, `--stdin`, interactive prompt)
- Global CLI flags (`--api-key`, `--user-agent`, `--json`, `--version`) accepted before or after subcommands, with `pydantic-settings` env/`.env` configuration
- Structured error hierarchy (`HIBPError`, `NotFoundError`, `UnauthorizedError`, `ForbiddenError`, `RateLimitError`) and automatic 429 retry with capped `Retry-After`
- Strict `mypy`, `ruff` (including Bandit `S` rules), GitHub Actions CI, and unit + integration test suites

[Unreleased]: https://github.com/domfahey/pwned/compare/v0.13.0...HEAD
[0.13.0]: https://github.com/domfahey/pwned/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/domfahey/pwned/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/domfahey/pwned/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/domfahey/pwned/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/domfahey/pwned/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/domfahey/pwned/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/domfahey/pwned/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/domfahey/pwned/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/domfahey/pwned/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/domfahey/pwned/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/domfahey/pwned/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/domfahey/pwned/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/domfahey/pwned/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/domfahey/pwned/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/domfahey/pwned/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/domfahey/pwned/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/domfahey/pwned/releases/tag/v0.1.0
