"""Credential validation, and keeping header values out of transport errors.

pytest-httpx skips h11's header validation, so the leak tests use a real socket on 127.0.0.1.
"""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import traceback
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from click.testing import CliRunner
from pytest_httpx import HTTPXMock

from pwned.async_client import AsyncHIBPClient
from pwned.cli import cli
from pwned.client import HIBPClient, HIBPError
from pwned.config import get_api_key_source, load_settings, save_api_key
from pwned.doctor import run_doctor
from pwned.mcp_server import MCPServer
from pwned.notify import (
    GitHubIssueNotifyConfig,
    build_webhook_payload,
    send_github_issue_notification,
)
from pwned.offline_download import download_offline_db
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient

MARKER = "SECRETKEY0123"
BAD_VALUES = [
    f"{MARKER} x",
    f"{MARKER}\nx",
    f"{MARKER}\x00x",
    f"{MARKER}\tx",
    f"{MARKER}\x7fx",
    f"{MARKER}é",
]
EXPOSED = [{"Name": "Adobe"}]


class _Recorder(BaseHTTPRequestHandler):
    seen: list[str | None] = []

    def do_GET(self) -> None:  # noqa: N802
        self.seen.append(self.headers.get("hibp-api-key"))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"[]")

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def local_url(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    _Recorder.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _assert_hidden(exc: BaseException) -> None:
    """The secret is in neither the message nor the traceback a surface would print."""
    assert MARKER not in str(exc)
    assert MARKER not in "".join(traceback.format_exception(exc))


# --- Validation where credentials enter ---


@pytest.mark.parametrize("client_cls", [HIBPClient, AsyncHIBPClient])
def test_client_strips_api_key(client_cls: type, local_url: str) -> None:
    raw = f"  {MARKER} \n"
    if client_cls is HIBPClient:
        with HIBPClient(api_key=raw, base_url=local_url) as client:
            client.get_breaches()
    else:

        async def run() -> None:
            async with AsyncHIBPClient(api_key=raw, base_url=local_url) as client:
                await client.get_breaches()

        asyncio.run(run())
    assert _Recorder.seen == [MARKER]


def test_injected_client_gets_stripped_api_key(local_url: str) -> None:
    with httpx.Client(base_url=local_url) as transport:
        HIBPClient(api_key=f"{MARKER} ", client=transport).get_breaches()
    assert _Recorder.seen == [MARKER]


@pytest.mark.parametrize("client_cls", [HIBPClient, AsyncHIBPClient])
@pytest.mark.parametrize("injected", [False, True])
@pytest.mark.parametrize("bad", BAD_VALUES)
def test_client_rejects_bad_api_key(client_cls: type, injected: bool, bad: str) -> None:
    transport: object = None
    if injected:
        transport = httpx.Client() if client_cls is HIBPClient else httpx.AsyncClient()
    with pytest.raises(ValueError, match="API key must not contain") as info:
        client_cls(api_key=bad, client=transport)
    _assert_hidden(info.value)


@pytest.mark.parametrize("blank", ["", "  \n"])
def test_client_treats_blank_api_key_as_unset(blank: str, local_url: str) -> None:
    with HIBPClient(api_key=blank, base_url=local_url) as client:
        client.get_breaches()
    assert _Recorder.seen == [None]


def test_settings_strip_api_key_from_argument() -> None:
    assert load_settings(api_key=f" {MARKER} ").get_api_key() == MARKER


def test_settings_strip_api_key_and_user_agent_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HIBP_API_KEY", f" {MARKER}\t")
    monkeypatch.setenv("HIBP_USER_AGENT", " my agent ")
    settings = load_settings()
    assert settings.get_api_key() == MARKER
    assert settings.user_agent == "my agent"


def test_settings_strip_api_key_from_dotenv(tmp_path: Path) -> None:
    Path(".env").write_text(f'HIBP_API_KEY=" {MARKER} "\n', encoding="utf-8")
    assert load_settings().get_api_key() == MARKER


def _fake_keyring(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    fake = SimpleNamespace(get_password=lambda service, user: value)
    monkeypatch.setitem(sys.modules, "keyring", fake)


def test_settings_strip_api_key_from_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_keyring(monkeypatch, f" {MARKER}\n")
    assert load_settings().get_api_key() == MARKER


def test_blank_keyring_and_env_values_are_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_keyring(monkeypatch, "  ")
    assert load_settings().get_api_key() is None
    assert get_api_key_source() == "none"
    monkeypatch.setenv("HIBP_API_KEY", "  ")
    assert load_settings().get_api_key() is None
    assert get_api_key_source() == "none"
    assert get_api_key_source(api_key=" ") == "none"


def test_save_api_key_strips_value(tmp_path: Path) -> None:
    target = save_api_key(f" {MARKER} \n", path=tmp_path / "key.env")
    assert target.read_text(encoding="utf-8") == f"HIBP_API_KEY={MARKER}\n"


@pytest.mark.parametrize("bad", BAD_VALUES)
def test_save_api_key_rejects_bad_value(bad: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="API key must not contain") as info:
        save_api_key(bad, path=tmp_path / "key.env")
    _assert_hidden(info.value)


@pytest.mark.parametrize("args", [["pastes", "a@example.com"], ["subscription"]])
def test_cli_reports_bad_api_key_without_value(cli_runner: CliRunner, args: list[str]) -> None:
    result = cli_runner.invoke(cli, ["--api-key", f"{MARKER}é", *args])
    assert result.exit_code == 2
    assert "API key must not contain" in result.output
    assert MARKER not in result.output


def test_doctor_reports_bad_api_key_without_value() -> None:
    report = run_doctor(api_key=f"{MARKER} x", api_key_source="env", check_network=False)
    check = next(c for c in report.checks if c.name == "credentials")
    assert check.status == "error"
    assert "API key must not contain" in check.detail
    assert MARKER[:4] not in report.model_dump_json()


def _call_account_range(server: MCPServer) -> dict[str, object]:
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "check_account_range", "arguments": {"email": "a@example.com"}},
        }
    )
    assert response is not None
    result: dict[str, object] = response["result"]
    return result


def test_mcp_sends_stripped_api_key(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(json=[])
    result = _call_account_range(MCPServer(api_key=f"{MARKER} "))
    assert result["isError"] is False
    request = httpx_mock.get_request()
    assert request is not None
    assert request.headers["hibp-api-key"] == MARKER


def test_mcp_reports_bad_api_key_without_value() -> None:
    result = _call_account_range(MCPServer(api_key=f"{MARKER} x"))
    assert result["isError"] is True
    assert "API key must not contain" in json.dumps(result)
    assert MARKER not in json.dumps(result)


@pytest.mark.parametrize("bad", BAD_VALUES)
def test_github_token_rejected_without_value(bad: str) -> None:
    with pytest.raises(ValueError, match="GitHub token must not contain") as info:
        GitHubIssueNotifyConfig(repo="o/r", token=bad)
    _assert_hidden(info.value)


def test_github_config_errors_hide_the_token() -> None:
    with pytest.raises(ValueError) as info:
        GitHubIssueNotifyConfig.model_validate({"token": MARKER})  # repo is missing
    _assert_hidden(info.value)


@pytest.mark.parametrize("bad", BAD_VALUES)
def test_pagerduty_routing_key_rejected_without_value(bad: str) -> None:
    with pytest.raises(ValueError, match="routing_key must not contain") as info:
        build_webhook_payload(EXPOSED, fmt="pagerduty", routing_key=bad)
    _assert_hidden(info.value)


# --- Transport errors never carry header values (defence in depth) ---

BAD_HEADER = f"{MARKER} "  # h11 rejects the trailing space and quotes the whole value


def _assert_safe_transport_error(exc: BaseException) -> None:
    assert "LocalProtocolError" in str(exc)
    _assert_hidden(exc)


def test_h11_really_quotes_header_values(local_url: str) -> None:
    with pytest.raises(httpx.LocalProtocolError, match=MARKER):
        httpx.get(local_url, headers={"x-key": BAD_HEADER})


def test_client_transport_error_hides_header(local_url: str) -> None:
    with (
        httpx.Client(base_url=local_url, headers={"hibp-api-key": BAD_HEADER}) as transport,
        pytest.raises(HIBPError) as info,
    ):
        HIBPClient(client=transport).get_breaches()
    _assert_safe_transport_error(info.value)


def test_async_client_transport_error_hides_header(local_url: str) -> None:
    async def run() -> None:
        async with httpx.AsyncClient(
            base_url=local_url, headers={"hibp-api-key": BAD_HEADER}
        ) as transport:
            await AsyncHIBPClient(client=transport).get_breaches()

    with pytest.raises(HIBPError) as info:
        asyncio.run(run())
    _assert_safe_transport_error(info.value)


def test_passwords_transport_error_hides_header(local_url: str) -> None:
    with (
        httpx.Client(base_url=local_url, headers={"User-Agent": BAD_HEADER}) as transport,
        pytest.raises(HIBPError) as info,
    ):
        PwnedPasswordsClient(client=transport).get_password_range("5BAA6")
    _assert_safe_transport_error(info.value)


def test_async_passwords_transport_error_hides_header(local_url: str) -> None:
    async def run() -> None:
        async with httpx.AsyncClient(
            base_url=local_url, headers={"User-Agent": BAD_HEADER}
        ) as transport:
            await AsyncPwnedPasswordsClient(client=transport).get_password_range("5BAA6")

    with pytest.raises(HIBPError) as info:
        asyncio.run(run())
    _assert_safe_transport_error(info.value)


def test_download_transport_error_hides_header(local_url: str, tmp_path: Path) -> None:
    async def run() -> None:
        async with httpx.AsyncClient(
            base_url=local_url, headers={"User-Agent": BAD_HEADER}
        ) as transport:
            await download_offline_db(
                tmp_path / "dump",
                end_prefix=1,
                max_retries=0,
                client=transport,
            )

    with pytest.raises(HIBPError) as info:
        asyncio.run(run())
    _assert_safe_transport_error(info.value)


def test_github_transport_error_hides_token(local_url: str) -> None:
    # model_construct skips validation, standing in for any value the check misses.
    config = GitHubIssueNotifyConfig.model_construct(
        repo="o/r",
        token=f"{MARKER}\nx",
        labels=[],
        api_base_url=local_url,
        dedup_title=True,
    )
    with pytest.raises(HIBPError, match="GitHub issue notification failed") as info:
        send_github_issue_notification(config, EXPOSED, allow_insecure_http=True)
    _assert_safe_transport_error(info.value)


def test_connection_errors_keep_their_text(local_url: str) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    with (
        httpx.Client(base_url=local_url, transport=httpx.MockTransport(refuse)) as transport,
        pytest.raises(HIBPError, match="Request failed: connection refused") as info,
    ):
        HIBPClient(client=transport).get_breaches()
    assert isinstance(info.value.__cause__, httpx.ConnectError)
