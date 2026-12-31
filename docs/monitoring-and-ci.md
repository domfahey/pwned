# Monitoring, Webhooks & CI/CD

`pwned` supports continuous exposure monitoring through baseline diffing, declarative TOML configuration, multi-channel alerting (Slack, Discord, Microsoft Teams, PagerDuty, SMTP email, GitHub Issues, and generic webhooks), CI-native report formats (`sarif`, `markdown`, `html`), a reusable GitHub Action, a pre-commit hook, and multi-architecture container images.

## Declarative Monitoring (`pwned.toml`)

Define watched accounts, verified domains, baseline storage, output format, and webhook delivery in a version-controlled `pwned.toml`:

```toml
[monitor]
baseline_dir = ".pwned-baselines"
cache = true
smart_precheck = true
format = "markdown"
fail_if_pwned = true
rpm = 10

[notify]
webhook_url = "${PWNED_WEBHOOK_URL}"
format = "auto"

[[accounts]]
email = "security@example.com"
include_stealer_logs = true
include_unverified = false
exclude_retired = true

[[accounts]]
email = "ops@example.com"
since = "2025-01-01"
data_class = "Passwords"
verified_only = true

[[domains]]
domain = "example.com"
include_stealer_logs = true
```

Run monitoring:
```bash
export HIBP_API_KEY="..."
export PWNED_WEBHOOK_URL="https://hooks.slack.com/services/..."
pwned monitor --config pwned.toml --save-baselines
```

Key behaviors:
- **Secret-safe TOML:** `${ENV_VAR}` placeholders in `notify.webhook_url`, `notify.pagerduty_routing_key`, `notify.email.username`, `notify.email.password`, and `notify.github_issue.token` are expanded from environment variables at runtime so secrets never enter git.
- **Account baselines** track breaches by email and breach filters. Changing `truncate` or
  `include_stealer_logs` preserves the breach history. Targets with the same email share paste and
  stealer log history, so a shared finding triggers one alert per run. Turning off log checks keeps
  the last checked logs. A finding that disappears on a checked run and returns triggers a new alert.
- **Returning breaches** trigger a new alert under an older filter if a saved, unfiltered check
  found the breach absent. A complete check includes unverified breaches and sets no domain, date,
  data class, verification or retirement filter. If any successful check for that email still sees
  the breach in the same run, it stays active. Failed checks and runs without `--save-baselines`
  leave the corresponding snapshots unchanged.
- **Domain baselines** also keep the last checked stealer logs while log checks are off. Breach
  checks continue to update the domain baseline. Re-enabling log checks only alerts on new logs.
- **Baseline filenames** use the first 16 hexadecimal digits of SHA-256 hashes inside `baseline_dir`.
  Account files use `account_<email_hash16>_<scope_hash16>.json` for breaches,
  `account_<email_hash16>_pastes.json` for pastes and `account_<email_hash16>_stealer_logs.json` for
  logs. Domain files use `domain_<hash16>.json`.
- **Upgrading** uses the most recent eligible snapshot for each category. An old email-only file
  can supply breaches when the email has one target and no newer-format files. If equally recent
  files disagree, the monitor reports current findings again for that category. Unreadable snapshots
  stop migration only when they could still supply a requested category. The next successful
  `--save-baselines` run writes the new files and leaves older files in place.
- **Saving baselines** with `--save-baselines` stages snapshots before delivery. If another
  run changes a snapshot or is publishing in the same directory, the monitor stops without
  overwriting that run's files. A failed publication restores earlier snapshots and rolls back
  the SQLite run. With SQLite history enabled, the monitor also checks for baselines replaced
  during a lookup when running without `--save-baselines`. Retry after the other run finishes.
  A retry can repeat an alert already sent.
- **Recovery** is manual if the monitor cannot restore a snapshot or remove a new one during
  rollback. The error lists the affected paths and a private `.monitor-recovery-*` directory
  inside `baseline_dir`. Pause other writers, check the affected files against the backups in
  `previous/`, and reconcile them before retrying. Treat the recovery directory as sensitive.
- **Smart `latestBreach` pre-check:** Enable `smart_precheck = true` in `[monitor]` (or pass `--smart-precheck`) with `baseline_dir` configured to poll unauthenticated `GET /latestBreach` first and skip `GET /breachedDomain/{domain}` queries for already-baselined domains when no new breach has been published (stealer log checks and newly added domains still run).
- **Zero alert fatigue:** Webhooks, SMTP emails, and GitHub Issues fire **only** when `new_exposures > 0` (`MonitorReport.notifications_sent` records delivered channels).

## SQLite Exposure History & Remediation Tracking (`--db`)

Persist exposure lifecycles across monitoring runs in a zero-dependency stdlib SQLite database (WAL mode) to track newly discovered breaches, active exposures, and remediation rates over time.

Configure `db` in `[monitor]` of `pwned.toml` (relative paths resolve against the config file directory) or override it on the command line with `--db`:

```toml
[monitor]
baseline_dir = ".pwned-baselines"
db = "history.sqlite3"
smart_precheck = true
```

```bash
pwned monitor --config pwned.toml --db history.sqlite3 --save-baselines
```

How remediation tracking works:
- If another run commits a check of the same account or domain while a lookup is in progress,
  the monitor stops before sending alerts or saving stale results. Retry the interrupted run.
  This also applies without `--save-baselines`. Runs checking different targets can share a database.
  Upgrade every writer sharing the database so each one records the last run ID per target.
- Older databases can have several runs with the same timestamp. Reports use the recorded counts
  of account and domain checks to exclude targets the latest run could not have checked. If a
  change remains ambiguous, scoped reports warn and omit it. The global totals stay intact.
  Reports can calculate these counts directly from read-only history. For a standalone read-only
  copy, checkpoint the database before copying so it includes all committed changes.
- **Checked and failed counts:** Each run records how many accounts and domains were checked and how many lookups failed. Domains skipped by `--smart-precheck` count as checked. Runs recorded by v0.9.0 or earlier counted failed lookups as checked, and their failed counts are `NULL`.
- **Lifecycle timestamps:** Each observed exposure (`breach`, `paste`, `stealer_log`, `alias_breach`, `alias_stealer_log`) records UTC `first_seen_at`, `last_seen_at`, `times_seen`, and `resolved_at`.
- **Remediation rate:** When a previously active exposure is absent on a subsequent check of the same target, `resolved_at` is stamped and counted toward `resolved_exposures` and `remediation_rate` (`total_resolved / (active_exposures + total_resolved) * 100`). If the exposure reappears in a later run, `resolved_at` is cleared and it is tracked as active again.
- **No false resolutions:** Targets that fail with an API/network error (`status == "error"`) and domains skipped by `--smart-precheck` are excluded from `checked_targets`, so transient failures or pre-check skips never falsely resolve active exposures.

Feed per-domain history trends directly into `pwned domain-report` (`--history-db`) for Markdown, HTML, and JSON compliance reporting:

```bash
pwned domain-report example.com --history-db history.sqlite3 --format markdown
pwned domain-report example.com --history-db history.sqlite3 --format html > domain-report.html
```

Programmatic usage with `ExposureHistoryStore`:

```python
from pathlib import Path
from pwned import ExposureHistoryStore

with ExposureHistoryStore(Path("history.sqlite3")) as store:
    sync = store.record_snapshot(
        checked_targets=[("domain", "example.com")],
        observed_exposures=[
            ("domain", "example.com", "alias_breach", "alice:Adobe"),
        ],
        domains_checked=1,
    )
    trend = store.get_trend_summary(target_type="domain", target="example.com")
    active = store.list_exposures(target_type="domain", target="example.com")
    print(sync.run_id, trend.remediation_rate, len(active))
```

## Ad-Hoc Baseline Diffing

`account`, `domain`, and `search` also support standalone baseline files:

```bash
# First run: save snapshot
pwned domain example.com --save-baseline domain-baseline.json

# The URL comes from the environment, so it stays out of the process list
export PWNED_NOTIFY_WEBHOOK="https://hooks.slack.com/services/..."

# Subsequent cron/CI runs: alert and exit 8 only on newly discovered exposures
pwned domain example.com \
  --baseline domain-baseline.json \
  --save-baseline domain-baseline.json \
  --fail-if-pwned
```

The new baseline is saved last. If the report or the webhook alert cannot be delivered, the old baseline stays in place and the next run reports the same exposures again.

## Webhook & Alert Destinations

### HTTPS Webhooks (`--notify-webhook` & `[notify]`)

Supported on `account`, `domain`, `domain-report`, `search`, `audit`, and `monitor`:

- **URL from the environment (`PWNED_NOTIFY_WEBHOOK`):** A webhook URL is a credential, and anything on the command line shows up in process listings and shell history, even when written as `"$PWNED_NOTIFY_WEBHOOK"`. Set the variable and leave out `--notify-webhook`. While it is set, every command listed above sends alerts to it. It is separate from `PWNED_WEBHOOK_URL`, which the `pwned.toml` examples use for `monitor` only. An explicit `--notify-webhook` wins. On `monitor`, `notify.webhook_url` in `pwned.toml` also wins over the variable. A blank value counts as unset.

- **Formats (`--webhook-format`):** `auto` *(default)*, `slack`, `discord`, `teams`, `pagerduty`, `generic`.
  - **Slack (`slack`):** Auto-detected for `hooks.slack.com` and `hooks.gov.slack.com` (Slack Block Kit).
  - **Discord (`discord`):** Auto-detected for `discord.com/api/webhooks/...` (plus `discordapp.com`, `ptb.discord.com`, `canary.discord.com`) as a rich embed.
  - **Microsoft Teams (`teams`):** Emits **Adaptive Cards v1.4** (`application/vnd.microsoft.card.adaptive`). Select with `--webhook-format teams` or auto-detect via `*.webhook.office.com`, `*.logic.azure.com` (workflows URLs), and `*.api.powerplatform.com` (workflows URLs).
  - **PagerDuty Events API v2 (`pagerduty`):** Triggers an Events API v2 incident (`event_action = "trigger"`). Select with `--webhook-format pagerduty` or auto-detect via `https://events.pagerduty.com/v2/enqueue` and `https://events.eu.pagerduty.com/v2/enqueue`. Configure `pagerduty_routing_key = "${PAGERDUTY_ROUTING_KEY}"` and `pagerduty_severity = "error"` (`critical`, `error`, `warning`, or `info`) in `[notify]`, or pass `--pagerduty-routing-key` (or set the `PAGERDUTY_ROUTING_KEY` environment variable) on `pwned monitor`.
  - **Generic JSON (`generic`):** Fallback structured payload (`source`, `title`, `summary`, `data`).
- **Security:** Enforces `https://` URLs by default (non-HTTPS URLs or missing PagerDuty routing keys fail fast with exit code `2`), caps alert summaries safely for destination message limits, masks secrets via `repr=False`, and never includes HIBP API keys or plaintext passwords.

```toml
# Example PagerDuty Events API v2 configuration in pwned.toml
[notify]
webhook_url = "https://events.pagerduty.com/v2/enqueue"
format = "auto" # auto-detects PagerDuty (or set "pagerduty")
pagerduty_routing_key = "${PAGERDUTY_ROUTING_KEY}"
pagerduty_severity = "error" # critical | error | warning | info
```

```bash
# Override PagerDuty routing key via CLI flag or PAGERDUTY_ROUTING_KEY env var
PAGERDUTY_ROUTING_KEY="..." pwned monitor --config pwned.toml --save-baselines
pwned monitor --config pwned.toml --notify-webhook https://events.pagerduty.com/v2/enqueue \
  --pagerduty-routing-key "$PAGERDUTY_ROUTING_KEY"
```

### SMTP Email (`[notify.email]`)

Send UTF-8 plain-text exposure alerts over SMTP (`STARTTLS` or implicit `SMTPS`) using stdlib `smtplib` when `new_exposures > 0` (`EmailNotifyConfig` and `send_email_notification()`):

```toml
[notify.email]
host = "smtp.example.com"
port = 587
from_addr = "security-alerts@example.com"
to_addrs = ["soc@example.com", "secops@example.com"]
username = "alerts-bot"
password = "${SMTP_PASSWORD}"
use_tls = true   # STARTTLS (default: true; mutually exclusive with use_ssl)
use_ssl = false  # Implicit SMTPS on port 465 (default: false)
# allow_insecure_auth = false  # permit SMTP AUTH without TLS/SSL (default: false)
```

Both `username` and `password` support `${ENV_VAR}` expansion and must be provided together when SMTP authentication is enabled (omit both for unauthenticated internal relays). Authenticated SMTP requires `use_tls` or `use_ssl`. Cleartext login is rejected unless `allow_insecure_auth = true`. Unauthenticated cleartext SMTP (no username or password) is still allowed.

### GitHub Issue Auto-Creation & Commenting (`[notify.github_issue]`)

Automatically open or update GitHub Issues with Markdown exposure reports in CI monitoring pipelines (`GitHubIssueNotifyConfig` and `send_github_issue_notification()`):

```toml
[notify.github_issue]
repo = "org/security-alerts"
token = "${GITHUB_TOKEN}"
labels = ["security", "pwned"]
dedup_title = true
# allow_public_repo = true  # post even if anyone can read the issues
# api_base_url = "https://github.enterprise.local/api/v3"  # optional GHES endpoint
```

When `dedup_title = true` *(default)*, `pwned` checks open issues matching the configured `labels` and alert title (ignoring pull requests) and appends a Markdown comment to the existing open issue instead of creating duplicate issues. Set `dedup_title = false` to open a new issue on every run with new exposures.

Reports contain the monitored email addresses and their exposures, so `pwned` first checks that the repository is private. If it is public, or its visibility cannot be confirmed, nothing is posted and the notification fails. Set `allow_public_repo = true` to skip this check.

Multiple channels (`webhook_url`, `[notify.email]`, and `[notify.github_issue]`) can be enabled simultaneously in the same `pwned.toml`; `MonitorReport.notifications_sent` lists every channel that delivered an alert (`"webhook"`, `"email"`, `"github_issue"`).

## Reporting Formats (`--format`)

| Format | Best For |
|---|---|
| `markdown` | GitHub Actions `$GITHUB_STEP_SUMMARY`, pull request comments, security tickets (includes CC BY 4.0 HIBP attribution footer on breach, paste, domain, audit, and monitor reports) |
| `html` | Standalone zero-dependency HTML5 compliance reports (responsive light/dark CSS, strict `html.escape()` XSS defense, CC BY 4.0 attribution) |
| `sarif` | GitHub Code Scanning / Security tab (`HIBP001`–`HIBP007`, SARIF 2.1.0) |
| `json` / `jsonl` | Downstream automation, SIEM ingestion, `jq` pipelines |
| `csv` / `table` | Spreadsheets and interactive terminal inspection |

Example writing directly to a GitHub Actions job summary:
```bash
pwned domain-report example.com --cache --format markdown >> "$GITHUB_STEP_SUMMARY"
```

## GitHub Action (`action.yml`)

```yaml
name: Scheduled Exposure Monitor
on:
  schedule:
    - cron: "0 8 * * 1"

jobs:
  monitor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: domfahey/pwned@v0.10.0
        with:
          args: monitor --config pwned.toml --save-baselines --fail-if-pwned
          api-key: ${{ secrets.HIBP_API_KEY }}
```

## Pre-commit Hook (`.pre-commit-hooks.yaml`)

```yaml
repos:
  - repo: https://github.com/domfahey/pwned
    rev: v0.10.0
    hooks:
      - id: pwned-audit
```

`pwned-audit` defaults to `stages: [manual]` so vault files are audited on demand:

```bash
pre-commit run pwned-audit --hook-stage manual --files vault.json
```

## Multi-Arch Container Image (`ghcr.io/domfahey/pwned`)

Published for `linux/amd64` and `linux/arm64` on every release tag with SLSA build provenance attestations, running as non-root (`65532:65532`):

```bash
# Password check over stdin
printf 'hunter2\n' | docker run --rm -i ghcr.io/domfahey/pwned:0.10.0 password --stdin

# Mount a local vault or monitor config read-only
docker run --rm -v "$(pwd):/data:ro" \
  ghcr.io/domfahey/pwned:0.10.0 audit /data/vault.json --source bitwarden-json --check-reuse --format markdown
```
