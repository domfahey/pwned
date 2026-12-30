"""--save-baseline must not record an exposure whose report or alert was not delivered."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result
from pytest_httpx import HTTPXMock

from pwned.cli import cli

WEBHOOK = "https://hooks.example.test/alert"
COMMANDS = {
    "account": ["account", "a@example.com"],
    "account-batch": ["account", "--file", "accounts.txt", "--rpm", "600"],
    "domain": ["domain", "example.com"],
    "search": ["search", "a@example.com"],
}


@pytest.fixture(autouse=True)
def _workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, httpx_mock: HTTPXMock) -> None:
    monkeypatch.chdir(tmp_path)
    Path("accounts.txt").write_text("a@example.com\n", encoding="utf-8")
    replies: dict[str, dict[str, Any]] = {
        "breachedaccount": {"json": [{"Name": "Adobe"}]},
        "pasteaccount": {"status_code": 404},
        "breacheddomain": {"json": {"alice": ["Adobe"]}},
    }
    for endpoint, reply in replies.items():
        httpx_mock.add_response(
            url=re.compile(f".*/{endpoint}/.*"), is_reusable=True, is_optional=True, **reply
        )


def _run(command: str, *options: str) -> Result:
    args = ["--api-key", "0" * 32, *options, *COMMANDS[command]]
    return CliRunner().invoke(cli, [*args, "--save-baseline", "new.json"])


@pytest.mark.parametrize("command", COMMANDS)
def test_failed_webhook_is_sent_again_on_the_next_run(command: str, httpx_mock: HTTPXMock) -> None:
    empty = {"domain": "{}", "search": "{}"}.get(command, "[]")
    Path("state.json").write_text(empty, encoding="utf-8")
    args = ["--api-key", "0" * 32, *COMMANDS[command], "--notify-webhook", WEBHOOK]
    args += ["--baseline", "state.json", "--save-baseline", "state.json"]

    httpx_mock.add_response(method="POST", url=WEBHOOK, status_code=500)
    failed = CliRunner().invoke(cli, args)
    assert failed.exit_code == 6, failed.output
    assert Path("state.json").read_text(encoding="utf-8") == empty

    httpx_mock.add_response(method="POST", url=WEBHOOK, status_code=200)
    delivered = CliRunner().invoke(cli, args)
    assert delivered.exit_code == 0, delivered.output
    assert "Adobe" in Path("state.json").read_text(encoding="utf-8")

    # Nothing is new any more, so no further alert is sent.
    assert CliRunner().invoke(cli, args).exit_code == 0
    assert len(httpx_mock.get_requests(method="POST")) == 2


@pytest.mark.parametrize("command", COMMANDS)
def test_baseline_is_not_saved_when_the_report_cannot_be_written(command: str) -> None:
    Path("report.json").write_text("keep", encoding="utf-8")

    result = _run(command, "--json", "--outfile", "report.json")

    assert result.exit_code == 7, result.output
    assert not Path("new.json").exists()


@pytest.mark.parametrize("command", COMMANDS)
def test_baseline_keeps_known_exposures_that_the_report_leaves_out(command: str) -> None:
    assert _run(command).exit_code == 0
    full = Path("new.json").read_text(encoding="utf-8")

    args = ["--api-key", "0" * 32, "--json", *COMMANDS[command]]
    result = CliRunner().invoke(
        cli, [*args, "--baseline", "new.json", "--save-baseline", "new.json"]
    )

    assert result.exit_code == 0, result.output
    assert "Adobe" not in json.dumps(json.loads(result.stdout))
    assert Path("new.json").read_text(encoding="utf-8") == full
