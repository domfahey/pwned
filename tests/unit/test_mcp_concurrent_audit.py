"""The MCP ``audit_vault`` tool checks passwords concurrently when it is online."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re
import signal
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from pytest_httpx import HTTPXMock

from pwned.async_client import AsyncHIBPClient
from pwned.audit import DEFAULT_AUDIT_CONCURRENCY
from pwned.cli import cli
from pwned.client import HIBPError
from pwned.mcp_server import MCPServer, serve_stdio
from pwned.passwords import AsyncPwnedPasswordsClient

API = "https://haveibeenpwned.com/api/v3"
EMAILS = ("alice@example.com", "bob@example.com", "carol@example.com")
PASSWORDS = ("password", "password", "Summer2024", "Tr0ub4dor&3-xkcd-9f8e7d")


SUBSCRIPTION = {
    "SubscriptionName": "x",
    "Description": "x",
    "SubscribedUntil": "2030-01-01T00:00:00Z",
    "Rpm": 2,
    "IncludesStealerLogs": False,
}


def _vault(tmp_path: Path, rows: list[tuple[str, str, str]]) -> Path:
    path = tmp_path / "vault.csv"
    lines = [f"{name},{user},{password},https://adobe.com\n" for name, user, password in rows]
    path.write_text("name,username,password,url\n" + "".join(lines), encoding="utf-8")
    return path


def _many(tmp_path: Path, count: int = 25) -> Path:
    return _vault(tmp_path, [(f"site{i}", "u", f"pw-{i}") for i in range(count)])


def _request(arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "audit_vault", "arguments": arguments},
    }


def _call(server: MCPServer, arguments: dict[str, Any]) -> tuple[bool, str]:
    response = server.handle_message(_request(arguments))
    assert response is not None
    return response["result"]["isError"], response["result"]["content"][0]["text"]


def _call_in_loop(server: MCPServer, arguments: dict[str, Any]) -> tuple[bool, str]:
    """Call from a thread that already runs an event loop, which keeps the sync path."""

    async def main() -> tuple[bool, str]:
        return _call(server, arguments)

    return asyncio.run(main())


@pytest.fixture
def closed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record each async client that gets closed."""
    names: list[str] = []
    for cls in (AsyncPwnedPasswordsClient, AsyncHIBPClient):

        async def aclose(self: Any, _real: Any = cls.aclose, _name: str = cls.__name__) -> None:
            await _real(self)
            names.append(_name)

        monkeypatch.setattr(cls, "aclose", aclose)
    return names


BOTH_CLOSED = ["AsyncHIBPClient", "AsyncPwnedPasswordsClient"]


def _fake_lookup(monkeypatch: pytest.MonkeyPatch, lookup: Callable[[], Any]) -> None:
    async def check_password(self: AsyncPwnedPasswordsClient, password: str, **kwargs: Any) -> Any:
        return await lookup()

    monkeypatch.setattr(AsyncPwnedPasswordsClient, "check_password", check_password)


def test_lookups_overlap_up_to_the_cli_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, closed: list[str]
) -> None:
    running = 0
    peak = 0

    async def lookup() -> int:
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0)
        running -= 1
        return 0

    _fake_lookup(monkeypatch, lookup)
    is_error, text = _call(
        MCPServer(), {"path": str(_many(tmp_path)), "source": "csv", "check_breaches": False}
    )

    assert not is_error, text
    assert json.loads(text)["total_entries"] == 25
    assert 1 < peak <= DEFAULT_AUDIT_CONCURRENCY
    assert closed == ["AsyncPwnedPasswordsClient"]
    option = next(p for p in cli.commands["audit"].params if p.name == "concurrency")
    assert option.default == DEFAULT_AUDIT_CONCURRENCY


def _mock_hibp(httpx_mock: HTTPXMock, *, catalog_status: int = 200) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "pwnedpasswords" in url:
            prefix = request.url.path.rsplit("/", 1)[-1]
            lines = ["0" * 35 + ":0"]
            for password, count in (("password", 9), ("Summer2024", 2)):
                digest = hashlib.sha1(password.encode()).hexdigest().upper()
                if digest.startswith(prefix):
                    lines.append(f"{digest[5:]}:{count}")
            return httpx.Response(200, text="\r\n".join(lines))
        if url == f"{API}/subscription/status":
            return httpx.Response(200, json=SUBSCRIPTION)
        if "/breachedaccount/alice" in url:
            return httpx.Response(200, json=[{"Name": "Dropbox"}])
        if "/breachedaccount/bob" in url:
            return httpx.Response(400)
        if "/breachedaccount/carol" in url:
            return httpx.Response(503)
        adobe = {"Name": "Adobe", "Domain": "adobe.com", "DataClasses": ["Passwords"]}
        return httpx.Response(catalog_status, json=[adobe])

    httpx_mock.add_callback(respond, is_reusable=True)


@pytest.fixture
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record pacing waits instead of sleeping."""
    seconds: list[float] = []

    async def async_sleep(delay: float, result: Any = None) -> Any:
        seconds.append(delay)
        return result

    monkeypatch.setattr("asyncio.sleep", async_sleep)
    monkeypatch.setattr("time.sleep", seconds.append)
    return seconds


@pytest.mark.parametrize("catalog_status", [200, 500])
def test_async_and_sync_results_are_the_same(
    tmp_path: Path,
    httpx_mock: HTTPXMock,
    waits: list[float],
    closed: list[str],
    catalog_status: int,
) -> None:
    _mock_hibp(httpx_mock, catalog_status=catalog_status)
    users = (*EMAILS, "dave")
    rows = [(f"site{i}", u, p) for i, (u, p) in enumerate(zip(users, PASSWORDS, strict=True))]
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("summer2024\n", encoding="utf-8")
    arguments = {
        "path": str(_vault(tmp_path, rows)),
        "source": "csv",
        "check_breaches": True,
        "custom_wordlist_path": str(wordlist),
    }
    server = MCPServer(api_key="k")

    concurrent = _call(server, arguments)
    assert closed == BOTH_CLOSED
    # Three account lookups at 2 requests per minute stay paced.
    assert waits == [30.0, 30.0]

    sequential = _call_in_loop(server, arguments)

    assert concurrent == sequential
    assert closed == BOTH_CLOSED  # the sync path opened no async client
    assert not concurrent[0], concurrent[1]
    result = json.loads(concurrent[1])
    for key in ("reused_groups", "strength_findings", "wordlist_findings", "breach_findings"):
        assert bool(result.get(key)) or (key == "breach_findings" and catalog_status != 200), key
    assert result["rejected_accounts"] == 1
    assert result["failed_accounts"] == 1
    assert ("catalog" in result["catalog_warning"]) == (catalog_status != 200)
    assert "bob@example.com" not in concurrent[1]


@pytest.mark.parametrize(
    "error",
    [
        HIBPError("HTTP 500"),
        ValueError("bad value"),
        OSError("disk trouble"),
        RuntimeError("runtime trouble"),
        AttributeError("s3cret-password"),
        ExceptionGroup("s3cret-group", [KeyError("s3cret-password")]),
    ],
    ids=lambda exc: type(exc).__name__,
)
def test_errors_read_the_same_as_on_the_sync_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    closed: list[str],
    error: Exception,
) -> None:
    async def lookup() -> int:
        await asyncio.sleep(0)
        raise error

    def check_password(self: Any, password: str, **kwargs: Any) -> int:
        raise error

    _fake_lookup(monkeypatch, lookup)
    monkeypatch.setattr("pwned.passwords.PwnedPasswordsClient.check_password", check_password)
    arguments = {"path": str(_many(tmp_path)), "source": "csv", "check_breaches": True}

    concurrent = _call(MCPServer(), arguments)
    async_err = capsys.readouterr().err
    assert closed == BOTH_CLOSED
    sequential = _call_in_loop(MCPServer(), arguments)
    sync_err = capsys.readouterr().err

    assert concurrent == sequential
    assert concurrent[0]
    # Only the stack frames differ between the two paths.
    assert async_err.split("\n")[0] == sync_err.split("\n")[0]
    assert bool(async_err) == bool(sync_err)
    # Stack frames name source files, including asyncio's own; no message text may appear.
    messages = "\n".join(line for line in async_err.splitlines() if not line.startswith("  File "))
    for output in (concurrent[1], messages):
        assert "s3cret" not in output
        assert not re.search("asyncio|TaskGroup|sub-exception|Task exception", output)


@pytest.mark.parametrize("check_breaches", [False, True])
def test_offline_audit_stays_on_the_sync_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, httpx_mock: HTTPXMock, check_breaches: bool
) -> None:
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("async path used for an offline audit")

    monkeypatch.setattr("pwned.mcp_server.async_audit_entries", refuse)
    if check_breaches:
        httpx_mock.add_response(url=f"{API}/breaches", json=[])
    dump = tmp_path / "dump.txt"
    dump.write_text("0" * 40 + ":1\n", encoding="ascii")

    is_error, text = _call(
        MCPServer(offline_db=dump, allow_partial=True),
        {"path": str(_many(tmp_path)), "source": "csv", "check_breaches": check_breaches},
    )

    assert not is_error, text


def test_ctrl_c_stops_the_server_and_closes_both_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, closed: list[str]
) -> None:
    async def lookup() -> int:
        signal.raise_signal(signal.SIGINT)
        await asyncio.Event().wait()
        return 0

    _fake_lookup(monkeypatch, lookup)
    arguments = {"path": str(_many(tmp_path)), "source": "csv", "check_breaches": True}
    output = io.StringIO()

    # A background job starts with SIGINT ignored, and the lookup above would then never end.
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        with pytest.raises(KeyboardInterrupt):
            serve_stdio(
                MCPServer(),
                in_stream=io.StringIO(json.dumps(_request(arguments)) + "\n"),
                out_stream=output,
            )
    finally:
        signal.signal(signal.SIGINT, previous)

    assert output.getvalue() == ""
    assert closed == BOTH_CLOSED
