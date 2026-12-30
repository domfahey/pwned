"""Pacing and per-email failures in `audit --check-breaches`."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from click.testing import CliRunner
from pytest_httpx import HTTPXMock

from pwned.audit import AuditEntry, AuditSummary, async_audit_entries, audit_entries
from pwned.cli import cli
from pwned.client import (
    ForbiddenError,
    HIBPError,
    NotFoundError,
    RateLimitError,
    UnauthorizedError,
)
from pwned.formatting import OUTPUT_FORMATS, format_output
from pwned.models import Breach, Subscription
from pwned.notify import has_exposures

EMAILS = ["a@example.test", "b@example.test", "c@example.test"]


def _subscription(rpm: int) -> Subscription:
    return Subscription(
        SubscriptionName="Test",
        Description="Test",
        SubscribedUntil=datetime(2030, 1, 1, tzinfo=UTC),
        Rpm=rpm,
        IncludesStealerLogs=True,
    )


class _Lookups:
    """Shared script for the fake clients; `log` records requests and sleeps in order."""

    def __init__(self, rpm: int | HIBPError = 30) -> None:
        self.rpm = rpm
        self.log: list[object] = []
        self.account_errors: dict[str, Exception] = {}
        self.stealer_errors: dict[str, Exception] = {}

    def subscription(self) -> Subscription:
        self.log.append("subscription")
        if isinstance(self.rpm, HIBPError):
            raise self.rpm
        return _subscription(self.rpm)

    def account(self, email: str) -> list[Breach]:
        self.log.append(f"account:{email}")
        if email in self.account_errors:
            raise self.account_errors[email]
        return [Breach(Name="Demo")]

    def stealer(self, email: str) -> list[str]:
        self.log.append(f"stealer:{email}")
        if email in self.stealer_errors:
            raise self.stealer_errors[email]
        return ["shop.test"]


class _SyncHIBP:
    api_key = "fake-key"

    def __init__(self, script: _Lookups) -> None:
        self.script = script

    def get_subscription_status(self) -> Subscription:
        return self.script.subscription()

    def get_account_breaches(self, email: str, *, truncate: bool = True) -> list[Breach]:
        return self.script.account(email)

    def get_stealer_logs_by_email(self, email: str) -> list[str]:
        return self.script.stealer(email)


class _AsyncHIBP:
    api_key = "fake-key"

    def __init__(self, script: _Lookups) -> None:
        self.script = script

    async def get_subscription_status(self) -> Subscription:
        return self.script.subscription()

    async def get_account_breaches(self, email: str, *, truncate: bool = True) -> list[Breach]:
        return self.script.account(email)

    async def get_stealer_logs_by_email(self, email: str) -> list[str]:
        return self.script.stealer(email)


class _SyncPasswords:
    def check_password(self, password: str, *, ntlm: bool = False, pad: bool = True) -> int:
        return 3

    def check_hash(self, hash_hex: str, *, ntlm: bool = False, pad: bool = True) -> int:
        return 3


class _AsyncPasswords:
    async def check_password(self, password: str, *, ntlm: bool = False, pad: bool = True) -> int:
        return 3


@pytest.fixture(params=["sync", "async"])
def run_audit(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Any:
    def run(script: _Lookups, emails: list[str] = EMAILS, **options: Any) -> AuditSummary:
        def sleep(seconds: float) -> None:
            script.log.append(seconds)

        async def async_sleep(seconds: float) -> None:
            script.log.append(seconds)

        monkeypatch.setattr(time, "sleep", sleep)
        monkeypatch.setattr(asyncio, "sleep", async_sleep)
        entries = [AuditEntry(name=e, username=e, password="fixture") for e in emails]
        if request.param == "sync":
            return audit_entries(
                entries,
                _SyncPasswords(),
                check_breaches=True,
                breach_catalog=[],
                hibp_client=_SyncHIBP(script),  # type: ignore[arg-type]
                **options,
            )
        return asyncio.run(
            async_audit_entries(
                entries,
                _AsyncPasswords(),  # type: ignore[arg-type]
                check_breaches=True,
                breach_catalog=[],
                hibp_client=_AsyncHIBP(script),  # type: ignore[arg-type]
                **options,
            )
        )

    return run


def test_lookups_are_paced_by_the_subscription_limit(run_audit: Any) -> None:
    script = _Lookups(rpm=30)
    summary = run_audit(script)
    a, b, c = EMAILS
    assert script.log == [
        "subscription",
        f"account:{a}",
        2.0,
        f"account:{b}",
        2.0,
        f"account:{c}",
    ]
    assert summary.breach_correlated_entries == 3
    assert "failed_accounts" not in summary.model_fields_set
    assert summary.failed_accounts == 0
    assert summary.catalog_warning is None


def test_stealer_log_requests_are_paced_too(run_audit: Any) -> None:
    script = _Lookups(rpm=30)
    a = EMAILS[0]
    run_audit(script, [a], include_stealer_logs=True)
    assert script.log == ["subscription", f"account:{a}", 2.0, f"stealer:{a}"]


@pytest.mark.parametrize("rpm", [0, HIBPError("down"), UnauthorizedError("no status")])
def test_unknown_limit_is_not_paced(run_audit: Any, rpm: int | HIBPError) -> None:
    script = _Lookups(rpm=rpm)
    run_audit(script)
    assert script.log == ["subscription", *(f"account:{e}" for e in EMAILS)]


@pytest.mark.parametrize("emails", [[], ["not-an-email"]])
def test_no_emails_means_no_requests(run_audit: Any, emails: list[str]) -> None:
    script = _Lookups()
    run_audit(script, emails, include_stealer_logs=True)
    assert script.log == []


@pytest.mark.parametrize(
    "error", [RateLimitError("429"), HIBPError("Request failed"), HIBPError("HTTP 503")]
)
@pytest.mark.parametrize("source", ["account", "stealer"])
def test_one_failed_lookup_does_not_abort_the_audit(
    run_audit: Any, error: HIBPError, source: str
) -> None:
    script = _Lookups()
    bad = EMAILS[1]
    getattr(script, f"{source}_errors")[bad] = error
    seen: list[HIBPError] = []
    summary = run_audit(script, include_stealer_logs=True, on_lookup_error=seen.append)

    assert seen == [error]
    assert summary.failed_accounts == 1
    assert summary.rejected_accounts == 0
    assert summary.compromised_entries == 3
    assert summary.catalog_warning == (
        "HIBP lookups failed for 1 vault account(s). Account correlations are incomplete."
    )
    other = "stealer" if source == "account" else "account"
    found = {(f.source.split("_")[0], f.username) for f in summary.breach_findings}
    assert found == {(source, e) for e in EMAILS if e != bad} | {(other, e) for e in EMAILS}


def test_an_email_is_counted_once_when_both_its_lookups_fail(run_audit: Any) -> None:
    script = _Lookups()
    script.account_errors[EMAILS[0]] = RateLimitError("429")
    script.stealer_errors[EMAILS[0]] = RateLimitError("429")
    assert run_audit(script, include_stealer_logs=True).failed_accounts == 1


def test_not_found_is_not_a_failure(run_audit: Any) -> None:
    script = _Lookups()
    script.account_errors = {e: NotFoundError("Not found") for e in EMAILS}
    summary = run_audit(script)
    assert summary.failed_accounts == 0
    assert summary.breach_findings == []


@pytest.mark.parametrize("error", [UnauthorizedError("bad key"), ForbiddenError("no plan")])
@pytest.mark.parametrize("source", ["account", "stealer"])
def test_key_errors_stop_at_once(run_audit: Any, error: HIBPError, source: str) -> None:
    script = _Lookups()
    getattr(script, f"{source}_errors")[EMAILS[0]] = error
    with pytest.raises(type(error)):
        run_audit(script, include_stealer_logs=True)
    assert not any(EMAILS[1] in str(item) for item in script.log)


def test_cancelling_during_a_pacing_delay_stops_the_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = _Lookups()

    async def run() -> None:
        sleeping = asyncio.Event()
        stopped = asyncio.Event()

        async def blocked_sleep(seconds: float) -> None:
            sleeping.set()
            try:
                await asyncio.Future[None]()
            finally:
                stopped.set()

        monkeypatch.setattr(asyncio, "sleep", blocked_sleep)
        entries = [AuditEntry(name=e, username=e, password="fixture") for e in EMAILS]
        task = asyncio.create_task(
            async_audit_entries(
                entries,
                _AsyncPasswords(),  # type: ignore[arg-type]
                check_breaches=True,
                breach_catalog=[],
                hibp_client=_AsyncHIBP(script),  # type: ignore[arg-type]
            )
        )
        await asyncio.wait_for(sleeping.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert stopped.is_set()

    asyncio.run(run())
    assert script.log == ["subscription", f"account:{EMAILS[0]}"]


@pytest.mark.parametrize("fmt", OUTPUT_FORMATS)
def test_failure_count_is_shown_like_the_rejected_count(fmt: Any) -> None:
    base: dict[str, Any] = {
        "total_entries": 1,
        "unique_passwords": 1,
        "compromised_entries": 0,
        "findings": [],
    }
    failed = format_output(AuditSummary(**base, failed_accounts=4), fmt=fmt)
    rejected = format_output(AuditSummary(**base, rejected_accounts=4), fmt=fmt)
    expected = rejected.replace("rejected_accounts", "failed_accounts")
    # The table pads columns to the longest field name, so ignore the padding.
    assert re.sub("[ -]+", " ", failed) == re.sub("[ -]+", " ", expected)
    # A rate limit or outage is not an exposure, so on its own it must not send an alert.
    assert not has_exposures(AuditSummary(**base, failed_accounts=4))


def _write_vault() -> list[str]:
    rows = "".join(f"{e},{e},fixture\n" for e in EMAILS)
    Path("data.csv").write_text("name,username,password\n" + rows)
    Path("dump").write_text(hashlib.sha1(b"fixture").hexdigest().upper() + ":7\n")
    return ["audit", "data.csv", "--source", "csv", "--offline-db", "dump", "--check-breaches"]


def _mock_hibp(httpx_mock: HTTPXMock, failures: dict[str, int]) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/subscription/status"):
            return httpx.Response(
                200, content=_subscription(600).model_dump_json(by_alias=True).encode()
            )
        for email, status in failures.items():
            if email in request.url.path:
                if status == 0:
                    raise httpx.ConnectError("offline", request=request)
                return httpx.Response(status, headers={"Retry-After": "0"})
        return httpx.Response(200, json=[{"Name": "Demo"}])

    httpx_mock.add_callback(respond, method="GET", is_reusable=True)


@pytest.fixture
def sleeps(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    recorded: list[float] = []

    async def async_sleep(seconds: float) -> None:
        recorded.append(seconds)

    monkeypatch.setattr(time, "sleep", recorded.append)
    monkeypatch.setattr(asyncio, "sleep", async_sleep)
    return recorded


@pytest.mark.parametrize("fail_flag", [False, True])
@pytest.mark.parametrize(
    ("statuses", "exit_code"),
    [((429,), 5), ((503,), 6), ((0,), 6), ((503, 429), 5)],
)
def test_cli_incomplete_audit_reports_notifies_and_fails(
    cli_runner: CliRunner,
    httpx_mock: HTTPXMock,
    sleeps: list[float],
    monkeypatch: pytest.MonkeyPatch,
    statuses: tuple[int, ...],
    exit_code: int,
    fail_flag: bool,
) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "fake-key")
    args = _write_vault()
    _mock_hibp(httpx_mock, dict(zip(EMAILS, statuses, strict=False)))
    httpx_mock.add_response(method="POST")
    if fail_flag:
        args.append("--fail-if-pwned")
    result = cli_runner.invoke(
        cli, [*args, "--json", "--notify-webhook", "https://hooks.example.test/events"]
    )

    assert result.exit_code == exit_code, result.output
    summary = json.loads(result.stdout)
    assert summary["failed_accounts"] == len(statuses)
    assert summary["compromised_entries"] == 3
    assert summary["breach_correlated_entries"] == 3 - len(statuses)
    assert f"failed for {len(statuses)} vault account(s)" in result.stderr
    assert len(httpx_mock.get_requests(method="POST")) == 1
    assert 0.1 in sleeps


@pytest.mark.parametrize(("status", "exit_code"), [(401, 3), (403, 4)])
def test_cli_key_errors_still_stop_the_audit(
    cli_runner: CliRunner,
    httpx_mock: HTTPXMock,
    sleeps: list[float],
    monkeypatch: pytest.MonkeyPatch,
    status: int,
    exit_code: int,
) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "fake-key")
    args = _write_vault()
    _mock_hibp(httpx_mock, {EMAILS[0]: status})
    result = cli_runner.invoke(cli, [*args, "--json"])
    assert result.exit_code == exit_code, result.output
    assert result.stdout == ""


def test_cli_online_audit_is_paced(
    cli_runner: CliRunner,
    httpx_mock: HTTPXMock,
    sleeps: list[float],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "fake-key")
    args = _write_vault()
    offline = args.index("--offline-db")
    del args[offline : offline + 2]

    digest = hashlib.sha1(b"fixture").hexdigest().upper()
    httpx_mock.add_response(
        url=f"https://api.pwnedpasswords.com/range/{digest[:5]}", text=f"{digest[5:]}:7"
    )
    httpx_mock.add_response(
        url="https://haveibeenpwned.com/api/v3/subscription/status",
        content=_subscription(600).model_dump_json(by_alias=True).encode(),
    )
    for email in EMAILS:
        httpx_mock.add_response(
            url=f"https://haveibeenpwned.com/api/v3/breachedaccount/{email.replace('@', '%40')}",
            status_code=404,
        )
    result = cli_runner.invoke(cli, [*args, "--json"])
    assert result.exit_code == 0, result.output
    assert sleeps == [0.1, 0.1]
    assert "failed_accounts" not in json.loads(result.stdout)
