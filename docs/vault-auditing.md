# Vault & Active Directory Auditing

`pwned audit` checks password-manager exports, browser exports, Active Directory NTLM hash dumps, live Unix password stores, and unlocked cloud vault CLIs (`bw`/`rbw`, `op`) **entirely locally** using *k*-anonymity (only 5-character hash prefixes leave the machine) or an air-gapped `--offline-db` dump. Plaintext passwords are never stored in output reports, logs, or webhook payloads.

## Supported Sources (`--source`)

| Source | Format | Optional Extra | Notes |
|---|---|---|---|
| `bitwarden-json` *(default)* | Bitwarden unencrypted JSON | None | Reads login `items[].login.password` |
| `bitwarden-encrypted-json` | Bitwarden password-protected encrypted JSON | `pwned[crypto]` (`cryptography>=44.0`) | Supports both **PBKDF2-SHA256 (`kdfType=0`)** and **Argon2id (`kdfType=1`)**; prompts for export password |
| `bitwarden-csv` | Bitwarden CSV | None | `name`, `login_username`, `login_password` |
| `bitwarden-cli` | Live Bitwarden CLI (`bw` / `rbw`) | None (`bw` or `rbw` CLI on `PATH`) | Reads unlocked vault entries in memory without plaintext exports (`PATH` optional; acts as a search filter) |
| `1password-csv` | 1Password CSV | None | `Title`/`URL`, `Username`, `Password` |
| `1password-1pux` | 1Password `.1pux` ZIP archive | None | Reads `export.data` across accounts and vaults |
| `1password-cli` | Live 1Password CLI (`op`) | None (`op` CLI on `PATH`) | Reads unlocked Login items in memory via `op item list`/`get` (`PATH` optional; specifies a vault name) |
| `lastpass-csv` | LastPass CSV | None | `name`/`url`, `username`, `password` |
| `dashlane-csv` | Dashlane `credentials.csv` | None | `title`/`domain`/`url`, `username`/`login`/`username2`, `password` |
| `protonpass-csv` | Proton Pass CSV | None | `name`/`url`, `username`/`email`, `password` |
| `chrome-csv` | Google Chrome / Edge CSV | None | `name`/`url`, `username`, `password` |
| `firefox-csv` | Mozilla Firefox CSV | None | `url`, `username`, `password` |
| `apple-csv` | Apple Passwords / Safari CSV | None | `Title`/`URL`, `Username`, `Password` |
| `csv` | Generic CSV | None | Case-insensitive `name`/`title`, `username`/`email`, `password` |
| `keepass` | KeePass `.kdbx` | `pwned[keepass]` | Prompts for master password |
| `pwdump` | Impacket `secretsdump.py` / NTDS / `pwdump` | None | Parses `[domain\]user:RID:LM:NT:::` lines directly without plaintext passwords; auto-enables `--ntlm` |
| `pass` | Unix `pass` store | None (`pass` CLI on `PATH`) | Reads entries in memory (`PATH` optional; defaults to `$PASSWORD_STORE_DIR` or `~/.password-store`) |
| `gopass` | `gopass` store | None (`gopass` CLI on `PATH`) | Lists via `gopass ls --flat` and reads in memory (`PATH` optional) |

## Common Examples

### Bitwarden Encrypted JSON (PBKDF2 or Argon2id) with Reuse & Strength Checks
```bash
pwned audit vault-encrypted.json \
  --source bitwarden-encrypted-json \
  --check-reuse \
  --check-strength \
  --cache \
  --format html > vault-audit.html
```

To stop a crafted file from hanging the audit or exhausting memory, the key-derivation settings in an encrypted export are limited. Larger values are rejected with exit code `7`:

| `kdfType` | `kdfIterations` | `kdfMemory` | `kdfParallelism` |
|---|---|---|---|
| `0` (PBKDF2) | 2,000,000 | not used | not used |
| `1` (Argon2id) | 10 | 1024 MiB | 16 |

For the same reason, `export.data` in a `.1pux` archive may be at most 256 MiB after decompression.

### Active Directory `secretsdump.py` / `pwdump` Audit (Air-Gapped)
Check corporate NTLM hashes against a local NTLM Pwned Passwords dump, detect shared hashes (`--check-reuse`), flag Active Directory credential hygiene issues (`--check-ad-hygiene`), exclude `$` computer accounts (`--exclude-machines`), and screen against a company-specific banned dictionary (`--custom-wordlist`):

```bash
pwned audit ntds.pwdump \
  --source pwdump \
  --offline-db /data/pwned-passwords-ntlm.txt \
  --exclude-machines \
  --check-reuse \
  --check-ad-hygiene \
  --custom-wordlist banned-org-passwords.txt \
  --format markdown \
  --fail-if-pwned
```

Notes for `pwdump` mode:
- `--ntlm` is automatically enabled.
- Entries are checked via `check_hash()` directly; no plaintext passwords are required or emitted.
- `--check-reuse` groups domain accounts sharing identical NTLM hashes without revealing the hashes.
- `--check-strength` skips irreversible hashes (character entropy cannot be measured on hashes).
- `--exclude-machines` filters Active Directory computer/trust accounts whose username ends with `$` (e.g., `DC01$`, `WS-001$`).

### Active Directory Hygiene Checks (`--check-ad-hygiene`)
When `--check-ad-hygiene` (or `check_ad_hygiene=True` in Python/MCP) is enabled, `AuditSummary.ad_findings` reports:
- **`empty_ntlm`** — Accounts storing the empty-password NTLM hash (`31D6CFE0D16AE931B73C59D7E0C089C0`).
- **`lm_hash_present`** — `pwdump` records storing a non-empty legacy LM hash (LM field present and not `AAD3B435B51404EEAAD3B435B51404EE`).
- **`username_as_password`** — Accounts whose password matches their `SamAccountName` (or computer name without `$`, or UPN local-part before `@`) across exact, lowercase, uppercase, capitalized, and title-case variants (checked locally via MD4/SHA-1 for pre-hashed entries and case-insensitively for plaintext vaults).

### Custom Organizational Wordlist (`--custom-wordlist FILE`)
Screen both plaintext password-manager vaults and pre-hashed `pwdump` / SHA-1 audits against an internal banned dictionary (company brand names, seasonal patterns, default onboarding passwords):

```bash
pwned audit vault.json \
  --source bitwarden-json \
  --custom-wordlist banned-org-passwords.txt \
  --format sarif \
  --fail-if-pwned
```

- Reads UTF-8 (including UTF-8 BOM) newline-delimited files, skipping blank lines and `#` comment lines.
- Reports matches in `AuditSummary.wordlist_findings` (`wordlist_matches` count) without emitting plaintext passwords or matched wordlist terms:
  - Plaintext vaults report `exact` and full `casefold()` `case_insensitive` matches.
  - Pre-hashed `pwdump` / SHA-1 dumps cannot be case-folded directly, so they report exact digest matches (`exact`) and common capitalization variants (`lower`, `upper`, `capitalize`, `title`) explicitly as `case_variant` — list any custom mixed-case organizational variants directly in your wordlist file for guaranteed hash coverage.
- For `--format sarif`, emits `HIBP005` (`ADCredentialHygiene`) and `HIBP006` (`BannedWordlistPassword`) alongside `HIBP002` (`CompromisedPassword`).
- With `--fail-if-pwned`, exits with code `8` if compromised entries, AD hygiene findings, custom wordlist matches, breach correlation findings, or rejected account lookups occur. A failed account lookup exits `5` or `6` instead (see below).

### Live Unix `pass` / `gopass` Store Audit (Zero Plaintext Exports)
```bash
pwned audit --source pass --check-reuse --check-strength --fail-if-pwned
pwned audit ~/.my-pass-store --source pass --format table
pwned audit --source gopass --check-reuse
```

### Live Cloud Vault Auditing (`bitwarden-cli` & `1password-cli`)
Audit unlocked Bitwarden (`bw` or `rbw`) and 1Password (`op`) vaults directly in memory without writing plaintext exports to disk:

```bash
# Audit all unlocked Bitwarden logins (prefers `bw`, falls back to `rbw`)
pwned audit --source bitwarden-cli

# Optionally filter Bitwarden items by a search term
pwned audit github --source bitwarden-cli --check-reuse --format table

# Audit a specific 1Password vault with reuse and breach correlation
pwned audit Work --source 1password-cli --check-reuse --check-breaches
```

## Vault Breach & Stealer-Log Correlation (`--check-breaches`, `--include-stealer-logs`)

Enable `--check-breaches` to cross-reference vault entry login domains and email usernames against Have I Been Pwned so compromised accounts are flagged even when the password itself has not yet appeared in Pwned Passwords:

```bash
# Zero-API-key domain catalog correlation (caches GET /breaches locally with --cache)
pwned audit vault.json --source bitwarden-json --check-breaches --cache --format markdown

# Authenticated email breach + Pro-tier stealer-log correlation in CI
export HIBP_API_KEY="..."
pwned audit Work --source 1password-cli \
  --check-breaches \
  --include-stealer-logs \
  --cache \
  --format sarif \
  --fail-if-pwned
```

- **Zero-API-key site-domain catalog correlation (`source="site_domain"`):** Extracts normalized login domains from vault entry URLs/URIs and matches them (exact hostname or parent domain) against HIBP's public `GET /breaches` catalog. Combine with `--cache` to reuse the catalog across runs without hitting the API repeatedly.
- **Authenticated account email breach correlation (`source="account_breach"`):** When `HIBP_API_KEY` is configured, deduplicates email usernames across vault entries and queries `GET /breachedAccount/{email}` (truncated) for each unique email.
- **Optional stealer-log correlation (`--include-stealer-logs`, `source="stealer_log"`):** Requires an HIBP Pro API key; additionally queries `GET /stealerLogsByEmail/{email}` to surface website domains captured by infostealers for each vault email.
- **Rate limit:** Account and stealer-log lookups are made one at a time, spaced to your subscription's requests-per-minute limit (read from `GET /subscription/status`), so a large vault takes a while. If the limit cannot be read, the lookups are not spaced.
- **Failed lookups:** If a lookup fails (`HTTP 429` after retries, a network error or a server error), the audit goes on with the other addresses. There is no limit on the number of failures. The report counts the affected accounts in `failed_accounts`, any configured webhook is sent only if there are findings, and `pwned audit` then exits with code **`5`** (rate limited) or **`6`** (network or server error), with or without `--fail-if-pwned`. A rejected API key or subscription (`HTTP 401` or `403`) stops the audit at once, with no report.
- **Reports, SARIF & CI exit codes:**
  - Reported in `AuditSummary.breach_findings` (`BreachCorrelationFinding`) and `breach_correlated_entries` without exposing plaintext passwords.
  - `--format markdown` and `--format html` render dedicated breach correlation tables alongside compromised, reused, weak, AD hygiene, and banned-wordlist tables.
  - `--format sarif` emits rule **`HIBP007`** (`VaultBreachCorrelation`).
  - If HIBP rejects an account or stealer-log lookup with HTTP 400, the audit continues and sends any configured webhook even if there are no findings. The report counts distinct affected accounts in `rejected_accounts` and redacts their addresses from findings and reuse labels.
  - If there are no failed lookups, `--fail-if-pwned` exits with code **`8`** for rejected lookups or breach correlation findings (as well as compromised passwords, AD hygiene findings, or custom wordlist matches).

## Reuse Detection & Strength Scoring

- **`--check-reuse`:** Groups duplicate passwords (or duplicate NTLM hashes for `pwdump`) across vault entries into `reused_groups`, sorted by reuse count and breach prevalence.
- **`--check-strength`:** Evaluates each plaintext entry with a built-in zero-dependency heuristic scorer (length `< 8` / `< 12`, character class diversity, Shannon entropy, repeated characters, keyboard/sequential runs, and username/title overlap) producing a `0..4` score and actionable reasons. When the optional `pwned[strength]` extra (`zxcvbn`) is installed, scores and feedback are automatically enhanced with `zxcvbn`.
- **Vault Risk Score (`risk_score`):** When `--check-strength` is enabled, `AuditSummary` includes a `0..100` composite risk score weighting compromised (`60%`), reused (`25%`), and weak (`15%`) entries.

## Evidence Records (`--evidence DIR`)

Save a small dated record of each audit, for example to show an auditor that checks ran:

```bash
pwned audit dc-dump.pwdump --source pwdump --offline-db ./ntlm-ranges \
  --evidence ./audit-evidence --evidence-scope "Production AD"
```

Each run adds one JSON file, such as `audit-20261230T225905Z-1a2b3c4d.json`. `pwned` never changes or deletes earlier records. On macOS and Linux, only your user account can read the file.

- **What it holds:** the `pwned` version, start and finish times (UTC), scope label, source type, password data used, hash mode, threshold, checks that were on, totals, and how the run ended.
- **What it never holds:** passwords, hashes, email addresses, usernames, entry names, file paths, or error messages. The scope label is saved exactly as you type it, so keep private details out of it.

| `outcome` | Meaning |
|---|---|
| `completed` | Every check that was on finished |
| `incomplete` | All passwords were checked, but with `--check-breaches` the breach catalog was unavailable or some account lookups failed or were rejected. `failed_accounts` and `rejected_accounts` give the numbers |
| `failed` | The audit stopped early. `error` gives the kind of failure, such as `network_error` or `cancelled` |

How to read the totals:

- `null` means that a check was off or did not finish. `0` means that it ran and found nothing.
- `hashed_entries` are entries that hold only a hash. `--check-strength` skips them.
- `checks` lists `account_breaches` only when an API key was set. Without one, `--check-breaches` looks up websites but not accounts.
- For `--offline-db`, `modified_at` is the modification time of the file or directory. Copying a dump can change it, so it does not prove how old the data is.
- `allow_partial` is true when `--allow-partial` was on, so passwords in ranges missing from the offline data counted as not breached. Records from v0.12.0 and earlier don't have this field, and those versions never reported missing ranges.
- `cache_enabled` is true when `--cache` was on, so some online answers may have come from the local cache.

Other behavior:

- The record is saved after the report and any webhook alert. If saving fails, you still get both, and the command exits with code `7`. If the audit had already failed, it keeps its own exit code and prints a warning.
- `pwned` creates the directory if needed, and stops before any lookup if it cannot write there.
- A command rejected before it starts, such as one with a missing export file, writes no record. Neither does a process that is killed. Both show up as a gap.
- A record supports a control but does not prove compliance, and anyone who can write to the directory can change it. Keep records in storage that prevents changes, for at least 12 months or for the audit period if that is longer.

## Performance & Privacy Tips

- Use `--cache` during online audits to cache 5-character `/range/{prefix}` buckets locally across repeated runs.
- Tune `--concurrency` (default `10`) for large vaults.
- Response padding (`Add-Padding: true`) is **enabled by default** on `pwned audit` via `--pad/--no-pad` (disable only if needed via `--no-pad`).
- Delete any plaintext CSV/JSON vault exports immediately after auditing; prefer `bitwarden-encrypted-json`, `bitwarden-cli`, `1password-cli`, `keepass`, `pass`, `gopass`, or `pwdump` whenever possible.
