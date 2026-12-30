"""PWNED_NOTIFY_WEBHOOK as an alternative to --notify-webhook."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from click.testing import CliRunner
from pytest_httpx import HTTPXMock

from pwned.cli import cli

BASE = "https://haveibeenpwned.com/api/v3"
PASSWORDS_BASE = "https://api.pwnedpasswords.com"
TEST_KEY = "0" * 32
ENVVAR = "PWNED_NOTIFY_WEBHOOK"
MARKER = "WEBHOOKSECRET99"
ENV_URL = f"https://env.example.test/{MARKER}"
FLAG_URL = "https://flag.example.test/hook"
TOML_URL = "https://toml.example.test/hook"

COMMANDS = ("account", "account-batch", "domain", "search", "audit", "domain-report", "monitor")


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.chdir(tmp_path)


def _write_monitor_config(webhook_url: str | None = None) -> None:
    notify = f"[notify]\nwebhook_url = '{webhook_url}'\n\n" if webhook_url is not None else ""
    Path("pwned.toml").write_text(
        f"{notify}[[accounts]]\nemail = 'user@example.com'\n", encoding="utf-8"
    )


def _prepare(command: str, httpx_mock: HTTPXMock) -> list[str]:
    """Mock one exposed lookup for the command and return its arguments."""
    breaches = [{"Name": "Adobe"}]
    account_url = f"{BASE}/breachedaccount/user%40example.com"
    if command in ("account", "account-batch", "search", "monitor"):
        httpx_mock.add_response(url=account_url, json=breaches)
    if command in ("search", "monitor"):
        httpx_mock.add_response(url=f"{BASE}/pasteaccount/user%40example.com", status_code=404)
    if command in ("domain", "domain-report"):
        httpx_mock.add_response(url=f"{BASE}/breacheddomain/example.com", json={"a": ["Adobe"]})
    if command == "domain-report":
        httpx_mock.add_response(url=f"{BASE}/breaches", json=[])
    if command == "audit":
        Path("vault.csv").write_text("name,username,password\nS,u,password\n", encoding="utf-8")
        digest = hashlib.sha1(b"password").hexdigest().upper()
        httpx_mock.add_response(
            url=f"{PASSWORDS_BASE}/range/{digest[:5]}", text=f"{digest[5:]}:55\n"
        )
        return ["audit", "vault.csv", "--source", "csv"]
    if command == "monitor":
        if not Path("pwned.toml").exists():
            _write_monitor_config()
        return ["monitor"]
    if command == "account-batch":
        Path("accounts.txt").write_text("user@example.com\n", encoding="utf-8")
        return ["account", "--file", "accounts.txt", "--rpm", "600"]
    target = "example.com" if command.startswith("domain") else "user@example.com"
    return [command, target]


def _posted(httpx_mock: HTTPXMock) -> list[str]:
    return [str(r.url) for r in httpx_mock.get_requests() if r.method == "POST"]


@pytest.mark.parametrize("command", COMMANDS)
def test_webhook_url_from_environment(
    command: str,
    httpx_mock: HTTPXMock,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(ENVVAR, f"  {ENV_URL}\n")
    args = _prepare(command, httpx_mock)
    httpx_mock.add_response(method="POST", url=ENV_URL, status_code=200)
    result = cli_runner.invoke(cli, ["--api-key", TEST_KEY, *args])
    assert result.exit_code == 0, result.output
    assert _posted(httpx_mock) == [ENV_URL]
    assert MARKER not in result.output


@pytest.mark.parametrize("command", COMMANDS)
def test_flag_wins_over_environment(
    command: str,
    httpx_mock: HTTPXMock,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(ENVVAR, ENV_URL)
    args = _prepare(command, httpx_mock)
    httpx_mock.add_response(method="POST", url=FLAG_URL, status_code=200)
    result = cli_runner.invoke(cli, ["--api-key", TEST_KEY, *args, "--notify-webhook", FLAG_URL])
    assert result.exit_code == 0, result.output
    assert _posted(httpx_mock) == [FLAG_URL]


@pytest.mark.parametrize("value", ["", " \t\n"])
@pytest.mark.parametrize("command", COMMANDS)
def test_blank_environment_is_unset(
    command: str,
    value: str,
    httpx_mock: HTTPXMock,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(ENVVAR, value)
    args = _prepare(command, httpx_mock)
    result = cli_runner.invoke(cli, ["--api-key", TEST_KEY, *args])
    assert result.exit_code == 0, result.output
    assert _posted(httpx_mock) == []


def test_variable_from_the_toml_examples_does_not_turn_on_alerts(
    httpx_mock: HTTPXMock, cli_runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The docs use this name for notify.webhook_url, so users already export it for monitor.
    monkeypatch.setenv("PWNED_WEBHOOK_URL", ENV_URL)
    args = _prepare("account", httpx_mock)
    result = cli_runner.invoke(cli, ["--api-key", TEST_KEY, *args])
    assert result.exit_code == 0, result.output
    assert _posted(httpx_mock) == []


def test_blank_flag_is_still_rejected(httpx_mock: HTTPXMock, cli_runner: CliRunner) -> None:
    args = _prepare("account", httpx_mock)
    result = cli_runner.invoke(cli, ["--api-key", TEST_KEY, *args, "--notify-webhook", " "])
    assert result.exit_code == 2
    assert "Webhook URL cannot be empty." in result.output


@pytest.mark.parametrize(
    ("toml_url", "flag", "expected"),
    [
        (TOML_URL, None, TOML_URL),
        (TOML_URL, FLAG_URL, FLAG_URL),
        ("", None, ENV_URL),
        (None, None, ENV_URL),
    ],
)
def test_monitor_precedence_is_flag_then_toml_then_environment(
    toml_url: str | None,
    flag: str | None,
    expected: str,
    httpx_mock: HTTPXMock,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(ENVVAR, ENV_URL)
    _write_monitor_config(toml_url)
    args = _prepare("monitor", httpx_mock)
    if flag is not None:
        args += ["--notify-webhook", flag]
    httpx_mock.add_response(method="POST", url=expected, status_code=200)
    result = cli_runner.invoke(cli, ["--api-key", TEST_KEY, *args])
    assert result.exit_code == 0, result.output
    assert _posted(httpx_mock) == [expected]


@pytest.mark.parametrize(
    "url",
    [f"http://env.example.test/{MARKER}", f"https://[{MARKER}", f"{MARKER}"],
)
@pytest.mark.parametrize("command", ["account", "monitor"])
def test_invalid_environment_url_is_not_echoed(
    command: str,
    url: str,
    httpx_mock: HTTPXMock,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(ENVVAR, url)
    args = _prepare(command, httpx_mock)
    result = cli_runner.invoke(cli, ["--api-key", TEST_KEY, *args])
    assert result.exit_code == 2, result.output
    assert "webhook url" in result.output.lower()
    assert MARKER not in result.output


@pytest.mark.parametrize("command", ["account", "monitor"])
def test_failed_delivery_does_not_echo_environment_url(
    command: str,
    httpx_mock: HTTPXMock,
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(ENVVAR, ENV_URL)
    args = _prepare(command, httpx_mock)
    httpx_mock.add_response(method="POST", url=ENV_URL, status_code=500)
    result = cli_runner.invoke(cli, ["--api-key", TEST_KEY, *args])
    assert result.exit_code == 6, result.output
    assert MARKER not in result.output


@pytest.mark.parametrize(
    "command", ["account", "domain", "search", "audit", "domain-report", "monitor"]
)
def test_help_names_the_variable_without_its_value(
    command: str, cli_runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENVVAR, ENV_URL)
    result = cli_runner.invoke(cli, [command, "--help"], terminal_width=200)
    assert result.exit_code == 0
    assert ENVVAR in result.output
    assert MARKER not in result.output
