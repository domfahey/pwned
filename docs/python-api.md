# Python Library Guide

`pwned` ships a strictly typed (PEP 561 `py.typed`) synchronous and asynchronous Python API built on `httpx` and Pydantic v2. All public types and helpers are re-exported from the top-level `pwned` package.

## Response Cache (`ResponseCache`)

`ResponseCache` keeps each response in one file for `ttl_seconds` (default 3600). Storing a response also sweeps the directory, on the instance's first store and then at most once an hour, deleting expired or unreadable entries and temporary files older than an hour. Other files, symlinks and subdirectories are left alone. The sweep runs in the calling thread (for the async clients, on the event loop), so that one call takes longer when the cache is large.

## Synchronous HIBP Client (`HIBPClient`)

```python
from pwned import HIBPClient, NotFoundError, ResponseCache

with HIBPClient(
    api_key="your-32-char-api-key",
    user_agent="my-security-tool",
    cache=ResponseCache(ttl_seconds=3600),
    max_retries=3,
    retry_jitter=0.25,
    timeout=10.0,
) as client:
    # Public catalog (cached when ResponseCache is supplied)
    verified_breaches = client.get_breaches(include_unverified=False)
    latest = client.get_latest_breach()
    descriptions = client.get_data_class_descriptions()

    # Account & domain queries
    try:
        breaches = client.get_account_breaches("user@example.com", truncate=False)
    except NotFoundError:
        breaches = []

    # Composite search (breaches + pastes + optional stealer logs)
    summary = client.search_account("user@example.com", include_stealer_logs=True)

    # k-Anonymity account check (Pro / High RPM)
    site_names = client.check_account_range("user@example.com")

    # Domain verification & management (Pro)
    token = client.generate_dns_token("example.com")
    client.verify_dns_token("example.com")
    client.remove_subscribed_domain("old.example.com")
```

## Asynchronous HIBP Client (`AsyncHIBPClient`)

```python
import asyncio
from pwned import AsyncHIBPClient, async_batch_check_accounts

async def main() -> None:
    async with AsyncHIBPClient(
        api_key="your-32-char-api-key",
        user_agent="my-async-app",
        retry_jitter=0.25,
    ) as client:
        sub = await client.get_subscription_status()
        print(f"{sub.subscription_name}: {sub.rpm} RPM")

        results = await async_batch_check_accounts(
            ["alice@example.com", "bob@example.com"],
            client,
            auto_rpm=True,
        )
        for item in results:
            print(item.account, item.status, item.breaches)

asyncio.run(main())
```

## Pwned Passwords Clients (Sync, Async & Offline)

```python
import asyncio
from pathlib import Path
from pwned import (
    AsyncPwnedPasswordsClient,
    OfflinePasswordsClient,
    PwnedPasswordsClient,
    ResponseCache,
)

# Sync online with default response padding (Add-Padding: true) and optional range caching
with PwnedPasswordsClient(cache=ResponseCache()) as pw:
    count = pw.check_password("hunter2")
    compromised = pw.is_pwned("hunter2", threshold=10)
    ntlm_count = pw.check_hash("31D6CFE0D16AE931B73C59D7E0C089C0", ntlm=True)
    suffix_map = pw.get_password_range("5BAA6")

# Async online
async def check_async() -> int:
    async with AsyncPwnedPasswordsClient(cache=ResponseCache()) as pw:
        return await pw.check_password("hunter2")

asyncio.run(check_async())

# Air-gapped lookup over a text dump, range directory, compact index (PWNB), or Bloom filter (PWNL)
# Text dumps skip malformed rows; a matching hash with an unreadable count raises OSError.
with OfflinePasswordsClient(Path("/data/pwned-passwords-sha1.txt")) as offline:
    count = offline.check_password("hunter2")

# Build and query compact binary indexes (PWNB) and mmap-able Bloom filters (PWNL)
# Both builders raise OSError if ranges are missing, unless allow_partial=True.
from pwned import (
    BloomFilterReader,
    CompactIndexReader,
    build_bloom_filter,
    build_compact_index,
)

build_compact_index(Path("/data/pwned-sha1"), Path("/data/pwned-sha1.pwnb"), overwrite=True)
build_bloom_filter(
    Path("/data/pwned-sha1.pwnb"),
    Path("/data/pwned-sha1.bloom"),
    false_positive_rate=0.01,
    overwrite=True,
)
with CompactIndexReader(Path("/data/pwned-sha1.pwnb")) as compact:
    exact_count = compact.lookup_hash("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")
    bucket = compact.get_range("5BAA6")

with BloomFilterReader(Path("/data/pwned-sha1.bloom")) as bloom:
    maybe_present = bloom.might_contain_hash("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")

# Self-hosted /range/{prefix} HTTP server (offline DB or upstream caching proxy)
from pwned import PwnedRangeServer, create_range_server

with PwnedRangeServer(offline_db=Path("/data/pwned-sha1.pwnb"), host="127.0.0.1", port=8080) as srv:
    srv.serve_forever()
# Or: create_range_server(port=8080, cache=ResponseCache())
```

### Range request retries

`PwnedPasswordsClient` and `AsyncPwnedPasswordsClient` retry a failed range request up to 2 more times, waiting 0.5 s and then 1 s. This covers the validators, batch checks, vault audits and `pwned serve` proxy mode, which all use these clients.

- Retried: connection errors (failed or dropped connections) and HTTP `429`, `500`, `502`, `503` and `504`.
- Not retried: timeouts, other `4xx` responses and invalid or empty response bodies.
- On `429`, a `Retry-After` of up to 5 seconds replaces the wait. A longer one raises `RateLimitError` at once.

After the last attempt the same exception as for a single failure is raised.

## Vault Auditing, Live CLI Connectors & Breach Correlation

```python
from pwned import (
    HIBPClient,
    PwnedPasswordsClient,
    ResponseCache,
    audit_entries,
    parse_1password_cli,
    parse_bitwarden_cli,
)

# Read unlocked cloud vaults directly in memory (no plaintext export files)
bw_entries = parse_bitwarden_cli()
op_entries = parse_1password_cli("Work")

with (
    PwnedPasswordsClient(cache=ResponseCache()) as pw_client,
    HIBPClient(api_key="your-key", cache=ResponseCache()) as hibp_client,
):
    summary = audit_entries(
        op_entries,
        pw_client,
        check_reuse=True,
        check_breaches=True,
        hibp_client=hibp_client,
    )
    print(summary.compromised_entries, summary.breach_correlated_entries)
    if summary.failed_accounts:
        print(f"Incomplete: {summary.failed_accounts} account lookup(s) failed")
```

With `check_breaches=True` and an API key, `audit_entries` and `async_audit_entries` space the account and stealer-log lookups to the subscription's requests-per-minute limit, one at a time (`concurrency` then applies only to password checks), so a large vault takes a while. If the limit cannot be read, they are not spaced. A lookup that fails (`HTTP 429` after retries, a network or server error) does not raise: the address is counted in `AuditSummary.failed_accounts`, `catalog_warning` says the correlation is incomplete, and the optional `on_lookup_error` callback receives each `HIBPError`. `UnauthorizedError` and `ForbiddenError` are still raised.

## Framework Password Validators (Pydantic / FastAPI / Django)

```python
from typing import Annotated

from pydantic import BaseModel, SecretStr
from pwned import (
    SafePassword,
    SafePasswordCheck,
    async_validate_password_not_pwned,
    validate_password_not_pwned,
)

# Pydantic v2 / FastAPI request model. The field is a SecretStr; errors raised by
# this field's breach check record "**********" instead of the submitted password.
class SignupRequest(BaseModel):
    email: str
    password: SafePassword

# Optional: customize the breach threshold, length limits, or inject a client.
StrictPassword = Annotated[
    SecretStr,
    SafePasswordCheck(threshold=1, pad=True, min_length=12, max_length=128),
]

class StrictSignupRequest(BaseModel):
    email: str
    password: StrictPassword

# Direct sync or async validation (raises ValueError if breached)
validate_password_not_pwned("my-candidate-password", threshold=1)
# await async_validate_password_not_pwned("my-candidate-password", threshold=1)

# Read the accepted password with get_secret_value()
# SignupRequest.model_validate({"email": "a@example.com", "password": "..."}).password.get_secret_value()
```

What the redaction covers:

- Only errors raised by this field's own checks: the breach lookup, `min_length`/`max_length`, and passwords that cannot be encoded. Their error types are `password_breached`, `password_check_failed`, `password_too_short`, `password_too_long` and `password_not_encodable`, and their `input` is the string `"**********"`.
- Not errors from anything else you attach to the field. A failing `AfterValidator` or `@field_validator`, or a length limit from `StringConstraints` or `Field`, records the submitted password in `errors()[...]["input"]`.
- Not type errors. A non-string value, such as `["hunter2"]` or `{"value": "hunter2"}`, is recorded as submitted.
- Not errors on other fields or in model validators. Pydantic records the whole input for those, so a request with a valid password and a missing `email` has the password in `errors()` and in FastAPI's default 422 body. No field type can prevent this.
- Set length limits with `SafePasswordCheck(min_length=..., max_length=...)`. Do not add `Field(min_length=...)` or `Field(max_length=...)` to the same field: depending on the pydantic version, its error includes the password or the constraint is ignored.

`fail_open=True` accepts the password only when the lookup raises `HIBPError`. If an injected client raises `ValueError` or `AssertionError`, the field fails with `password_check_failed`, without the exception's message.

To keep submitted input out of FastAPI's 422 bodies, covering all the cases above, replace the default handler with one that drops `input` and `ctx` from each error:

```python
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

app = FastAPI()

@app.exception_handler(RequestValidationError)
async def hide_validation_input(request: Request, exc: RequestValidationError) -> JSONResponse:
    detail = [
        {key: value for key, value in error.items() if key not in ("input", "ctx")}
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": detail})
```

### Checking passwords locally

By default the validators ask `api.pwnedpasswords.com`. To keep checks on your own systems, pass a `client`. Create it once when the app starts, not once per request.

```python
from typing import Annotated

from pydantic import SecretStr
from pwned import OfflinePasswordsClient, PwnedPasswordsClient, SafePasswordCheck

# Ask your own `pwned serve`, or another server with the same API
server = PwnedPasswordsClient(base_url="http://127.0.0.1:8080")
ServerPassword = Annotated[SecretStr, SafePasswordCheck(client=server)]

# Or read a file, with no network calls
offline = OfflinePasswordsClient("/data/pwned-sha1.bloom")
OfflinePassword = Annotated[SecretStr, SafePasswordCheck(client=offline)]
```

`validate_password_not_pwned` and `make_password_validator` accept the same clients. `async_validate_password_not_pwned` accepts an `AsyncPwnedPasswordsClient`, which also has `base_url`, or an `OfflinePasswordsClient`, which it reads in a worker thread.

- **`base_url`** must be an `http://` or `https://` address. Use `https://` unless the server is on the same machine or a network you trust. Test the address with a password you know is breached, such as `password`. `pwned serve` returns an error for ranges missing from its data, but another server might return an empty range, which counts as "not breached".
- **An offline file** can be any format that [`pwned offline`](offline-and-mcp.md) creates. A Bloom filter is the smallest, but has two limits:
    - It sometimes rejects a password that was never breached: about 1 in 100 at the default setting. For signup or login checks, build it with `--fpr 0.0001` (about 1 in 10,000), which takes about 2.4 bytes per hash instead of 1.2. It never misses a password that is in the file.
    - It has no breach counts, so `threshold` must be 1. Use a compact index (`PWNB`) for exact results or a higher threshold.
- **`fail_open=True`** covers a server that cannot be reached. It does not cover problems with an offline file, such as [missing data](offline-and-mcp.md#incomplete-data).

For Django forms or `AUTH_PASSWORD_VALIDATORS`, wrap `validate_password_not_pwned(password)` and re-raise `ValueError` as `django.core.exceptions.ValidationError`. See [Have I Been Pwned's NIST SP 800-63B guidance](https://haveibeenpwned.com/NIST) for compromised-password screening compliance details.

### Checking passwords at login

`password_status(password, client=...)` and `async_password_status` return `PasswordStatus.NOT_FOUND`, `BREACHED` or `UNKNOWN`. Unlike the validators, they don't raise when a lookup fails, so an outage never stops a login. See [Checking Passwords at Login](login-checks.md) for tested Django, Flask and FastAPI recipes.

## Reporting, Notifications, Monitoring & Formatting

```python
from pathlib import Path
from pwned import (
    EmailNotifyConfig,
    ExposureHistoryStore,
    GitHubIssueNotifyConfig,
    HIBPClient,
    ResponseCache,
    format_output,
    generate_domain_report,
    load_monitor_config,
    run_monitor,
    send_email_notification,
    send_github_issue_notification,
    send_webhook_notification,
)

with HIBPClient(api_key="your-key", cache=ResponseCache()) as client:
    # Domain risk summary
    report = generate_domain_report(client, "example.com", include_stealer_logs=True)
    markdown = format_output(report, fmt="markdown")
    html = format_output(report, fmt="html")

    # Send webhooks only if exposures exist (auto-detects Slack, Discord, Teams, PagerDuty, generic)
    send_webhook_notification(
        "https://hooks.slack.com/services/...",
        report,
        fmt="auto",
        title="Domain Exposure Report",
    )
    send_webhook_notification(
        "https://org.webhook.office.com/webhookb2/...",
        report,
        fmt="teams",
        title="Domain Exposure Report",
    )
    send_webhook_notification(
        "https://events.pagerduty.com/v2/enqueue",
        report,
        fmt="pagerduty",
        routing_key="your-pd-routing-key",
        severity="error",
        title="Domain Exposure Report",
    )

    # Send SMTP email alert or open/comment on a GitHub Issue
    email_cfg = EmailNotifyConfig(
        host="smtp.example.com",
        port=587,
        from_addr="alerts@example.com",
        to_addrs=["soc@example.com"],
        username="alerts-bot",
        password="smtp-password",
        # use_tls defaults to True. Authenticated SMTP without TLS/SSL is rejected
        # unless allow_insecure_auth=True. Unauthenticated cleartext is allowed.
        # send_email_notification checks this again before it connects.
    )
    send_email_notification(email_cfg, report, title="Domain Exposure Report")

    gh_cfg = GitHubIssueNotifyConfig(
        repo="org/security-alerts",
        token="ghp_...",
        labels=["security", "pwned"],
        dedup_title=True,
    )
    issue = send_github_issue_notification(gh_cfg, report, title="Domain Exposure Report")

    # Declarative TOML monitor with SQLite exposure history tracking
    cfg = load_monitor_config(Path("pwned.toml"))
    mon_report = run_monitor(
        cfg,
        client,
        save_baselines=True,
        db_path_override=Path("history.sqlite3"),
    )

# Inspect persisted SQLite exposure trends directly
with ExposureHistoryStore(Path("history.sqlite3")) as store:
    trend = store.get_trend_summary(target_type="domain", target="example.com")
    print(trend.active_exposures, trend.remediation_rate)
```

## Custom `httpx` Client & Proxy Injection

All HTTP clients (`HIBPClient`, `AsyncHIBPClient`, `PwnedPasswordsClient`, `AsyncPwnedPasswordsClient`) and `download_offline_db` accept `proxy="http://..."` or an externally managed `client=` (`httpx.Client` / `httpx.AsyncClient`) for connection pooling, custom TLS roots, corporate proxies, and deterministic testing. `send_webhook_notification` and `send_github_issue_notification` accept `client=` only (not `proxy=`). Externally injected clients are never closed by `pwned`.

## Exception Hierarchy

| Exception | Cause |
|---|---|
| `HIBPError` | Base exception for all HTTP, network, and webhook failures |
| `BadRequestError` | HTTP `400` (rejected request, invalid domain/parameter, or already-verified domain) |
| `UnauthorizedError` | HTTP `401` (missing, malformed, or invalid `hibp-api-key`) |
| `ForbiddenError` | HTTP `403` (missing `User-Agent`, unverified domain, or plan tier restriction) |
| `NotFoundError` | HTTP `404` (no results found, or endpoint-specific detail such as `verifyMetaTag`) |
| `RateLimitError` | HTTP `429` after any retries (`max_retries` for the HIBP clients); exposes `.retry_after: int \| None` |
