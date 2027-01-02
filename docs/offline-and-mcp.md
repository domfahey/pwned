# Offline Lookups & Local MCP Server

## Resumable Offline Hash Dump Downloader

For air-gapped environments, high-scale Active Directory audits, or zero-latency local checks, `pwned offline download` fetches the complete Pwned Passwords corpus (`00000`–`FFFFF`, 1,048,576 prefixes).

By default, the CLI writes a **per-prefix range directory** (`00000.txt`–`FFFFF.txt`, `SUFFIX:COUNT` lines) alongside a `.pwned-index.json` ETag index for incremental `HTTP 304` refreshes and direct interoperability with the official Have I Been Pwned CLI (`hibp password download`). Pass `--single` / `-s` to merge all prefixes into one sorted `<HASH>:<COUNT>\r\n` file.

```bash
# Default: download full SHA-1 per-prefix range directory (00000.txt–FFFFF.txt + .pwned-index.json)
pwned offline download /data/pwned-sha1 --parallelism 32

# Re-run later to refresh only changed ranges via saved ETags (HTTP 304)
pwned offline download /data/pwned-sha1

# Ignore saved ETags and force a full rebuild of the directory and index
pwned offline download /data/pwned-sha1 --force-refresh

# Download NTLM corpus into a single merged sorted file
pwned offline download /data/pwned-passwords-ntlm.txt \
  --single \
  --mode ntlm \
  --concurrency 32 \
  --etag-cache /data/pwned-ntlm-etags.json \
  --overwrite
```

| Option | Default | Description |
|---|---|---|
| `-s`, `--single` | `False` | Write one merged sorted `HASH:COUNT` file instead of a per-prefix range directory (`00000.txt`–`FFFFF.txt`) |
| `--mode [sha1\|ntlm]` | `sha1` | Hash algorithm mode: `sha1` or `ntlm` |
| `-n`, `--ntlm` | `False` | Download NTLM hashes (`?mode=ntlm`) instead of SHA-1 (overrides `--mode`) |
| `--concurrency`, `--parallelism`, `-p INT` | `32` | Number of workers in the bounded async download pool |
| `--resume / --no-resume` | `True` | Resume an interrupted download by reusing existing files/shards and saved ETags |
| `--etag-cache FILE` | `None` | Custom JSON file storing ETags for conditional `If-None-Match` / `HTTP 304` refreshes (defaults to `<OUTPUT>/.pwned-index.json` in directory mode) |
| `--max-retries INT` | `None` | Maximum retry attempts per prefix on transient errors (omit for unlimited retries; `0` to disable) |
| `-o`, `--overwrite` | `False` | Permit replacing an existing single `OUTPUT` file or a non-empty directory without a saved index |
| `--force-refresh` | `False` | Ignore cached shards and saved ETags, forcing a full re-download and rebuilding the ETag index |

How it works:
- **Per-prefix directory mode** writes `00000.txt`–`FFFFF.txt` and checkpoints the hash mode and
  prefix ETags in `.pwned-index.json` or `--etag-cache`. Later refreshes use `If-None-Match`
  so unchanged ranges can return HTTP 304. Use `--overwrite` to update a nonempty directory
  without an index. Choose a separate filename for `--etag-cache`. It cannot point to a
  range file in the output directory.
- **Directory refreshes** prefer the first usable record in a range with an uppercase prefix
  when determining the stored hash mode. A lowercase prefix must pass a full range check.
  This takes precedence over stale index metadata left by older conversions. A matching refresh
  drops ETags from an incompatible index and corrects stale default metadata even when you use
  `--etag-cache`. Only one download can write to a dump at a time. Separate dumps in the same
  parent directory can refresh or convert concurrently. If a second download reports that the
  same dump is busy, retry after the first finishes. On a case-sensitive filesystem, check any
  conflicting spellings and keep one uppercase prefix with a lowercase `.txt` extension before
  refreshing. Move unrelated files outside the dump.
- **Changing hash modes** requires `--force-refresh` or `--no-resume` and enough space to stage
  the new directory alongside the old one. Run the conversion from the parent directory and
  pass the dump directory's name. The downloader rejects `.` before fetching any ranges.
  On case-sensitive filesystems, two names for one prefix, such as `0000A.txt` and `0000a.txt`,
  stop conversion before downloading. A filename with lowercase hex letters must contain at
  least one range record and no malformed rows. Move unrelated files outside the dump before
  retrying. Conversion preserves user extended attributes on macOS and Linux.
  During the switch, lookups may briefly be unavailable. If cleanup reports a change to the old
  directory, inspect the reported backup path for files added or edited during the switch.
  The converted dump may already be in place.
  If rollback fails or an external ETag write fails after the switch, the error identifies a
  private `.pwned-convert-*` directory. Inspect `previous/` and `new/` if present and compare
  them with the live dump before retrying. This protects files edited during the switch.
  A retained replacement can occupy as much space as a complete dump.
  Reopen clients or restart `pwned serve` with the new mode after conversion. A server still
  using the old directory, or reading a range with the wrong hash width, returns HTTP 503.
- **Single-file mode (`--single` / `-s`):** Atomically stages partial prefixes in 256 buckets under `.<output>.part/<00..FF>/<PREFIX>.txt` so filesystems (APFS/NTFS/ext4) never hold 1M staging files in a single directory, then merges shards in strict hexadecimal order (with zero-count entries stripped) into a temp file and atomically swaps it into `OUTPUT` via `os.replace()`. Pass `--overwrite` / `-o` when replacing an existing single file.
- **Bounded worker pool & TTY progress:** Uses a fixed-size async worker pool (`--concurrency` / `--parallelism` / `-p`) to keep memory flat across all 1,048,576 prefixes while reporting live progress to `stderr` when attached to a TTY (so `--json`/`--format` stdout stays clean).
- **Download statistics (`DownloadStats`):** Both CLI output and `download_offline_db()` return a `DownloadStats` model with `prefixes_total`, `prefixes_downloaded`, `prefixes_cached`, `hashes_written` (hashes written during that run, so unchanged ranges are not included), `elapsed_seconds`, `ranges_per_second`, `output_path`, `ntlm`, and `directory`. For the total number of hashes in a folder, see `record_count` in the output of `pwned offline compact`.

## Compact Offline Hash Indexes (`pwned offline compact` & `build-bloom`)

Once you have a local range directory or sorted text dump, `pwned` can compile it into two memory-mapped binary formats for faster lookups and dramatically smaller storage footprints:

| Format | Magic | Size vs. ASCII | Lookup | Exact Counts | `pwned serve` Support |
|---|---|---|---|---|---|
| Compact binary index (`compact`) | `PWNB` | ~40–45% smaller | `O(1)` prefix jump (`1,048,576` prefixes) + mmap binary search | Yes | Yes |
| Bloom filter (`bloom`) | `PWNL` | ~1.2 bytes per hash at 1% FPR | `O(k)` mmap bitset probes (zero false negatives) | No (`1` or `0`) | No (rejected) |

### Fixed-Width Compact Binary Index (`pwned offline compact`)

`pwned offline compact SOURCE OUTPUT` compiles a per-prefix range directory (`00000.txt`–`FFFFF.txt`) or sorted single-file text dump into a single memory-mapped `PWNB` binary file with an `O(1)` 1,048,576-prefix jump table and fixed-width sorted records (24 bytes/record for SHA-1; 20 bytes/record for NTLM). Exact breach prevalence counts are preserved (zero-count entries omitted) at ~55–60% of the ASCII dump size (about 39% smaller than a per-prefix directory and 46% smaller than a single sorted file), and the index is supported across `OfflinePasswordsClient`, `pwned password --offline-db`, `pwned audit --offline-db`, `pwned serve --offline-db`, `pwned mcp --offline-db`, and `pwned doctor --offline-db`.

```bash
# Compile a SHA-1 range directory or sorted text dump into a compact binary index
pwned offline compact /data/pwned-sha1 /data/pwned-sha1.pwnb --overwrite

# Compile an NTLM dump explicitly
pwned offline compact /data/pwned-passwords-ntlm.txt /data/pwned-ntlm.pwnb --mode ntlm -o
```

| Option | Default | Description |
|---|---|---|
| `--mode [sha1\|ntlm]` | Auto-detected | Hash algorithm mode (`sha1` or `ntlm`); auto-detected from `SOURCE` if omitted |
| `-n`, `--ntlm` | `False` | Compile as NTLM hashes (overrides `--mode`) |
| `-o`, `--overwrite` | `False` | Replace an existing `OUTPUT` file atomically |
| `--allow-partial` | `False` | Build from a source with [ranges missing](#incomplete-data) instead of stopping with an error |

### Mmap-able Bloom Filter (`pwned offline build-bloom`)

`pwned offline build-bloom SOURCE OUTPUT` compiles a compact binary index (fastest single-pass build), per-prefix range directory, or text dump into a memory-mapped `PWNL` probabilistic Bloom filter. At the default `--fpr 0.01` (1% false-positive rate) the filter needs about 1.2 bytes per hash (about 2.5 GB for the full 2.07 billion hashes); `--fpr 0.02` needs about 1 byte per hash (about 2.1 GB). Either way the filter has **zero false negatives** (`lookup_hash` returns `1` for a possible match or `0` for guaranteed absence).

!!! note "Bloom filter limitations"
    Bloom filters are probabilistic presence-only filters: they do **not** store exact breach counts (`lookup_hash` returns `1` or `0`, so `--threshold > 1` will never match) and they **cannot** enumerate suffix lists for `/range/<prefix>`. Bloom filters work with `OfflinePasswordsClient`, `pwned password --offline-db`, `pwned audit --offline-db`, `pwned mcp --offline-db`, and `pwned doctor --offline-db`, and are rejected by `pwned serve --offline-db`.

```bash
# Build a smaller Bloom filter (2% FPR) from a compact index (or directory/text dump)
pwned offline build-bloom /data/pwned-sha1.pwnb /data/pwned-sha1.bloom --fpr 0.02 --overwrite

# Build an NTLM Bloom filter with an explicit item-count hint (avoids counting pass on text/dir)
pwned offline build-bloom /data/pwned-ntlm /data/pwned-ntlm.bloom \
  --ntlm \
  --fpr 0.001 \
  --expected-items 2100000000 \
  --overwrite
```

| Option | Default | Description |
|---|---|---|
| `--mode [sha1\|ntlm]` | Auto-detected | Hash algorithm mode (`sha1` or `ntlm`); auto-detected from `SOURCE` if omitted |
| `-n`, `--ntlm` | `False` | Build an NTLM Bloom filter (overrides `--mode`) |
| `--fpr FLOAT` | `0.01` | Target false-positive rate (strictly between `0` and `1`) |
| `--expected-items INT` | Auto-counted | Optional expected item count to size the bitset in a single pass |
| `-o`, `--overwrite` | `False` | Replace an existing `OUTPUT` file atomically |
| `--allow-partial` | `False` | Build from a source with [ranges missing](#incomplete-data) instead of stopping with an error |

### Python Usage (`build_compact_index`, `build_bloom_filter` & `OfflinePasswordsClient.format`)

```python
from pathlib import Path
from pwned import OfflinePasswordsClient, build_bloom_filter, build_compact_index

compact_stats = build_compact_index(
    Path("/data/pwned-sha1"),
    Path("/data/pwned-sha1.pwnb"),
    overwrite=True,
)
bloom_stats = build_bloom_filter(
    Path("/data/pwned-sha1.pwnb"),
    Path("/data/pwned-sha1.bloom"),
    false_positive_rate=0.01,
    overwrite=True,
)
print(compact_stats.record_count, bloom_stats.bit_count, bloom_stats.num_hashes)

with OfflinePasswordsClient(Path("/data/pwned-sha1.pwnb")) as compact_client:
    assert compact_client.format == "compact"
    exact_count = compact_client.check_password("password")

with OfflinePasswordsClient(Path("/data/pwned-sha1.bloom")) as bloom_client:
    assert bloom_client.format == "bloom"
    probably_pwned = bloom_client.check_password("password")  # 1 or 0
```

## Offline Lookups (`--offline-db` & `OfflinePasswordsClient`)

`--offline-db PATH` (on `pwned password`, `pwned audit`, `pwned serve`, `pwned mcp`, and `pwned doctor`) and `OfflinePasswordsClient` transparently auto-detect all four offline storage formats:

- **Per-prefix range directory** (`format == "directory"`): `O(1)` direct prefix lookup over `00000.txt`–`FFFFF.txt`.
- **Compact binary index (`PWNB`)** (`format == "compact"`): `O(1)` prefix jump table + mmap binary search with exact counts.
- **Bloom filter (`PWNL`)** (`format == "bloom"`): mmap presence filter (~1.2 bytes per hash at 1% FPR) returning `1`/`0` (supported by lookup commands and `doctor`; rejected by `pwned serve`).
- **Single sorted text dump** (`format == "text"`): `O(log N)` binary search over `HASH:COUNT` lines. Blank lines, rows missing `:`, non-hex keys, and non-digit counts on other hashes are skipped so they cannot hide a later matching record. A matching hash with an unreadable count raises `OSError`. CRLF line endings are accepted.

### Incomplete data

Every range of the full data has hashes. If a password's range has none, part of the data is missing, and "not found" could be wrong. Lookups then fail instead:

- **Commands** (`password`, `audit`) stop with exit code `7`, without results. The MCP tools return an error.
- **`OfflinePasswordsClient`** raises `OSError`, so `password_status` returns `UNKNOWN`. The validators raise it too, even with `fail_open=True`.

To fix it, run the same `pwned offline download` command again. It downloads only what is missing, empty or has changed. To replace files that are damaged in other ways, add `--force-refresh`, which downloads everything again. Then rebuild any index you made from the data.

**If your data is partial on purpose**, such as your own list of banned passwords, pass `--allow-partial`, or `allow_partial=True` in Python. Passwords in ranges without data are then reported as not found.

**Indexes and Bloom filters** are also checked when they are built:

- `pwned offline compact` and `build-bloom` stop with an error if the source has ranges missing. `--allow-partial` builds from it anyway.
- A Bloom filter can't check single ranges, so it records how many it covers. If any are missing, opening it fails unless you pass `--allow-partial`.
- Filters built by v0.12.0 or earlier don't have that record. They still open, and `pwned doctor` suggests rebuilding them.

To check your data, run `pwned doctor --offline-db PATH`. It warns if a folder, compact index or Bloom filter has ranges missing, and says how many. It doesn't count them in a text file.

These checks can't detect old data, or a range that is missing only some of its hashes.

### CLI Usage

```bash
# Query a per-prefix range directory (O(1) lookup)
pwned password --offline-db /data/pwned-sha1 --stdin
pwned audit ntds.pwdump --source pwdump --offline-db /data/pwned-ntlm --check-reuse

# Query a compact binary index (PWNB) or mmap-able Bloom filter (PWNL)
pwned password --offline-db /data/pwned-sha1.pwnb --stdin
pwned audit vault.json --source bitwarden-json --offline-db /data/pwned-sha1.bloom
pwned doctor --offline-db /data/pwned-sha1.pwnb --no-network

# Query a single merged sorted dump file (O(log N) binary search)
pwned password --offline-db /data/pwned-passwords-sha1.txt --stdin
pwned audit ntds.pwdump --source pwdump --offline-db /data/pwned-passwords-ntlm.txt --check-reuse
```

### Python Usage (`OfflinePasswordsClient`)

```python
from pathlib import Path
from pwned import OfflinePasswordsClient

# O(1) direct prefix lookup against a per-prefix range directory (00000.txt–FFFFF.txt)
with OfflinePasswordsClient(Path("/data/pwned-sha1")) as dir_client:
    assert dir_client.format == "directory"
    assert dir_client.is_directory is True
    count = dir_client.check_password("password")

# Memory-mapped O(1) prefix jump lookup against a compact binary index (PWNB)
with OfflinePasswordsClient(Path("/data/pwned-sha1.pwnb")) as compact_client:
    assert compact_client.format == "compact"
    count = compact_client.check_password("password")

# O(log N) binary search against a single sorted dump file (HASH:COUNT)
with OfflinePasswordsClient(Path("/data/pwned-passwords-ntlm.txt"), ntlm=True) as file_client:
    assert file_client.format == "text"
    compromised = file_client.is_hash_pwned("8846F7EAEE8FB117AD06BDD830B7586C")
```

## Self-Hosted *k*-Anonymity HTTP Server & Caching Proxy (`pwned serve`)

To run it permanently with Docker Compose or Kubernetes, see [Deploying `pwned serve`](deploy-serve.md).

`pwned serve` runs a zero-dependency, drop-in HTTP server compatible with `https://api.pwnedpasswords.com/range/{prefix}` for air-gapped networks, internal authentication services, and high-QPS validation backends.

### CLI Usage

```bash
# Air-gapped / self-hosted mode backed by a compact binary index (PWNB), range directory, or sorted dump
pwned serve --offline-db /data/pwned-sha1.pwnb --host 127.0.0.1 --port 8080

# Serve an NTLM offline dump
pwned serve --offline-db /data/pwned-ntlm --ntlm --host 0.0.0.0 --port 8080

# Upstream caching proxy mode (caches range buckets locally via global --cache)
pwned --cache serve --port 8080
```

In proxy mode with `--cache`, expired entries are deleted about once an hour while new ranges are being stored, so the cache does not grow without limit. The request that triggers the cleanup waits for it; other requests carry on.

| Option | Default | Description |
|---|---|---|
| `--host TEXT` | `127.0.0.1` | Bind address for the HTTP server |
| `--port INT` | `8080` | Listening TCP port (`0` selects an ephemeral port) |
| `--offline-db PATH` | `None` | Local HIBP compact binary index (`PWNB`), per-prefix range directory (`00000.txt`–`FFFFF.txt`), or sorted text dump; disables upstream network calls when set (Bloom filters are rejected because they cannot list prefix suffixes) |
| `--mode [sha1\|ntlm]` | `sha1` | Offline database hash mode (`sha1` or `ntlm`; proxy mode serves both dynamically) |
| `-n`, `--ntlm` | `False` | Serve an NTLM `--offline-db` (overrides `--mode`) |
| `--pad / --no-pad` | `True` | Request `Add-Padding: true` on upstream HIBP proxy fetches |
| `--metrics / --no-metrics` | `True` | Expose Prometheus metrics on `GET /metrics` (returns `404` when disabled) |
| `--access-log` | `False` | Emit HTTP request access logs to `stderr` |
| `--allow-partial` | `False` | Answer ranges missing from `--offline-db` as "not breached" instead of `503`. Only for a partial dump you serve on purpose |

### HTTP Endpoints

- **`GET /range/<5-hex>`** — Returns sorted `SUFFIX:COUNT\r\n` lines with `Cache-Control: public, max-age=3600`:
  - Supports optional `?mode=sha1|ntlm` (defaults to `sha1`; offline mode enforces the configured DB mode and returns `400` on mismatch).
  - Supports the `Add-Padding: true` request header by deterministically padding responses to 800–1,000 lines with `0`-count suffixes and echoing `Add-Padding: true`.
  - Returns `503 Service Unavailable` if the offline data has no hashes for the range. Every range of the full dump has some, so the data is incomplete, and an empty answer would tell clients that the password is safe. Pass `--allow-partial` to serve a partial dump on purpose.
  - Returns `400 Bad Request` on invalid prefixes/modes, `502 Bad Gateway` on upstream proxy errors, and `405 Method Not Allowed` (`Allow: GET`) on non-`GET` methods.
- **`GET /healthz`** — Returns `200 OK` JSON (`ServerHealth`): `{"status": "ok", "backend": "offline" | "proxy", "mode": "sha1" | "ntlm" | "auto", "uptime_seconds": ...}`. It shows only that the server is running. To check the data too, request `/range/FFFFF`, the last range, which fails until the data has been downloaded.
- **`GET /metrics`** — Returns `200 OK` (`text/plain; version=0.0.4; charset=utf-8`) in Prometheus text exposition format (`pwned_range_requests_total`, `pwned_range_padded_responses_total`, `pwned_range_errors_total`, `pwned_range_upstream_errors_total`, and `pwned_server_uptime_seconds`), or `404 Not Found` when `--no-metrics` is set.

### Stopping and Updating

- `SIGTERM` (`docker stop`) or Ctrl-C stops the server. Requests still being answered may be cut off.
- A per-prefix directory can be refreshed while it is served, and each updated range is used at once. After replacing a compact index or text dump, restart the server: it keeps reading the old file until then.

### Connection Limits

- A connection that sends nothing for 30 seconds is closed, as is one whose response cannot be sent within 30 seconds.
- At most 128 connections are handled at once. Further connections are closed immediately, without an HTTP response, so clients should retry.
- These limits are fixed. They do not stop a client that sends one byte at a time: each byte restarts the idle timer, so such a client can keep its slot, and 128 of them can block everyone else. Before exposing the server to untrusted networks, put it behind a reverse proxy that limits request time and connections per client.

### Python Usage (`PwnedRangeServer` & `create_range_server`)

```python
from pathlib import Path
from pwned import PwnedRangeServer, ResponseCache, create_range_server

# Offline compact index (PWNB), range directory, or single-file range server
with PwnedRangeServer(
    offline_db=Path("/data/pwned-sha1.pwnb"),
    host="127.0.0.1",
    port=8080,
) as server:
    print(server.url, server.health())
    server.serve_forever()

# Upstream caching proxy via factory helper
with create_range_server(port=8080, cache=ResponseCache()) as proxy_server:
    proxy_server.serve_forever()
```

## Local Privacy-First Stdio MCP Server (`pwned mcp`)

Have I Been Pwned offers an [official remote MCP server](https://haveibeenpwned.com/Docs/MCP) (`https://haveibeenpwned.com/mcp`) for general breach intelligence. `pwned mcp` complements it with a **built-in, zero-dependency local JSON-RPC 2.0 stdio MCP server** specifically for workflows where plaintext passwords, password-manager files, or local baselines must never leave your machine.

### Client Configuration

Add `pwned mcp` to any MCP-compatible AI client (Claude Desktop, Cursor, Antigravity, etc.). `--offline-db` accepts a per-prefix range directory (`00000.txt`–`FFFFF.txt`), compact binary index (`PWNB`), Bloom filter (`PWNL`), or single sorted dump file. Add `--allow-partial` if that data is [partial on purpose](#incomplete-data):

```json
{
  "mcpServers": {
    "pwned-local": {
      "command": "pwned",
      "args": ["mcp", "--offline-db", "/path/to/pwned-passwords-sha1.txt", "--cache"]
    }
  }
}
```

Or run zero-install via `uvx`:

```json
{
  "mcpServers": {
    "pwned-local": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/domfahey/pwned.git", "pwned", "mcp", "--cache"]
    }
  }
}
```

### Exposed Local Tools

| Tool | Purpose | Privacy Guardrails |
|---|---|---|
| `check_password_hash` | Check a pre-computed 40-char SHA-1 or 32-char NTLM hash against `--offline-db` or online *k*-anonymity (`--cache` supported) | Accepts **hashes only** — never accepts plaintext passwords |
| `audit_vault` | Audit local plaintext vault exports, `pwdump` files, live `pass`/`gopass` stores, or unlocked `bitwarden-cli`/`1password-cli` vaults (`check_reuse`, `check_strength`, `check_ad_hygiene`, `exclude_machines`, `custom_wordlist_path`, `check_breaches`, `threshold`) | Returns sanitized findings/risk scores only (zero plaintext passwords); **rejects** `keepass` and `bitwarden-encrypted-json` so master passwords are never passed through an AI prompt. `check_breaches` is off by default; with an API key configured, enabling it sends the vault's email addresses to Have I Been Pwned in full |
| `diff_baseline` | Diff two local JSON snapshot files (`breaches`, `domain`, `search`, `account_batch`) | 100% local file comparison |
| `lookup_breach` | Look up public HIBP breach metadata by name or filtered list (with optional local `--cache`) | Public read-only catalog |
| `check_account_range` | Check an email address via HIBP's 6-char SHA-1 *k*-anonymity range API | Uses locally configured HIBP API key; never sends plaintext email to HIBP |

### Protocol Details

- Transport: newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` (`protocolVersion: "2024-11-05"`).
- Supported methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`.
- A failed tool call returns a normal tool result with `isError: true`, and the stdio loop keeps answering later requests. A line that is not valid JSON or not valid UTF-8 gets a JSON-RPC parse error (`-32700`).
- Tool error text names the file and the kind of failure. It can name entries and items, but does not quote file contents, passwords, or the values a validator rejected. Errors from an external store CLI (`pass`, `gopass`, `bw`, `rbw`, `op`) pass on that program's stderr.
- An unexpected exception returns `Internal error in <tool>.` and writes the exception class and stack frames to `stderr`, without the exception message.
- Without `--offline-db`, `audit_vault` checks up to 10 passwords at a time, as `pwned audit` does by default. If `MCPServer.handle_message` is called from a thread that is already running an asyncio event loop, it checks them one at a time.
- Programmatic usage: import `MCPServer` and `serve_stdio` directly from `pwned`.
