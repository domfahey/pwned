"""A baseline error names its file whatever the file is called.

The rule is an attribute on the error (``BaselineError.path``), never a search of the message.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from click.testing import CliRunner
from pytest_httpx import HTTPXMock

from pwned.baseline import (
    BaselineError,
    apply_baseline,
    baseline_file_errors,
    diff_breaches,
    diff_domain_breaches,
    load_baseline,
    save_baseline,
)
from pwned.cli import cli
from pwned.client import HIBPClient
from pwned.mcp_server import MCPServer
from pwned.models import Breach, SearchResult
from pwned.monitor import (
    MonitorAccountTarget,
    MonitorConfig,
    MonitorDomainTarget,
    run_monitor,
)

BASE = "https://haveibeenpwned.com/api/v3"
TEST_KEY = "00000000000000000000000000000000"

# Relative names that occur inside the stock shape messages, or inside an alias they quote.
NAMES = ["a", "object", "./object", "Baseline", "array", "ops", "JSON", "in", "prev.json"]

STOCK_MESSAGES = [
    "Baseline breaches must be a JSON array.",
    "Baseline pastes must be a JSON array.",
    "Baseline search result must be a JSON object.",
    "Baseline stealer_logs must be a JSON array.",
    "Baseline account batch must be a JSON array.",
    "Baseline domain breaches must be a JSON object.",
    "Baseline breaches for alias 'ops' must be a JSON array.",
]


def _tricky_alias(path: Path) -> str:
    """An alias that makes the quoted message read as if it already named ``path``."""
    return f"x in {path}"


def _diff_tool(server: MCPServer, baseline: str, current: str, kind: str) -> tuple[bool, str]:
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "diff_baseline",
                "arguments": {"baseline_path": baseline, "current_path": current, "kind": kind},
            },
        }
    )
    assert response is not None
    result = response["result"]
    return result["isError"], result["content"][0]["text"]


# --- baseline_file_errors ---------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("message", STOCK_MESSAGES)
def test_stock_shape_error_is_named_for_any_relative_name(name: str, message: str) -> None:
    path = Path(name)
    with pytest.raises(BaselineError) as excinfo, baseline_file_errors(path):
        raise BaselineError(message)
    assert str(excinfo.value) == f"Invalid baseline {path}: {message}"
    assert excinfo.value.path == path


@pytest.mark.parametrize("name", NAMES)
def test_alias_that_reads_like_a_path_does_not_hide_the_file(name: str) -> None:
    path = Path(name)
    alias = _tricky_alias(path)
    with pytest.raises(BaselineError) as excinfo, baseline_file_errors(path):
        diff_domain_breaches({alias: ["Adobe"]}, {alias: "Adobe"})
    assert str(excinfo.value) == (
        f"Invalid baseline {path}: Baseline breaches for alias {alias!r} must be a JSON array."
    )


def test_absolute_path_is_named(tmp_path: Path) -> None:
    path = tmp_path / "object"
    with pytest.raises(BaselineError) as excinfo, baseline_file_errors(path):
        raise BaselineError("Baseline search result must be a JSON object.")
    assert str(excinfo.value) == (
        f"Invalid baseline {path}: Baseline search result must be a JSON object."
    )


def test_message_that_mentions_another_file_is_still_named() -> None:
    path = Path("prev.json")
    message = "Baseline copied from the one in prev.json.bak must be a JSON array."
    with pytest.raises(BaselineError) as excinfo, baseline_file_errors(path):
        raise BaselineError(message)
    assert str(excinfo.value) == f"Invalid baseline {path}: {message}"


def test_error_that_carries_its_path_is_left_alone(tmp_path: Path) -> None:
    path = tmp_path / "previous.json"
    message = f"Baseline search result in {path} must be a JSON object."
    with pytest.raises(BaselineError) as excinfo, baseline_file_errors(path):
        raise BaselineError(message, path=path)
    assert str(excinfo.value) == message
    assert excinfo.value.path == path


def test_error_that_carries_another_path_keeps_it(tmp_path: Path) -> None:
    other = tmp_path / "other.json"
    message = f"Invalid active breaches in {other}"
    with pytest.raises(BaselineError) as excinfo, baseline_file_errors(tmp_path / "previous.json"):
        raise BaselineError(message, path=other)
    assert str(excinfo.value) == message
    assert excinfo.value.path == other


def test_nested_blocks_name_the_file_once() -> None:
    path = Path("a")
    with (
        pytest.raises(BaselineError) as excinfo,
        baseline_file_errors(path),
        baseline_file_errors(path),
    ):
        raise BaselineError("Baseline breaches must be a JSON array.")
    assert str(excinfo.value) == "Invalid baseline a: Baseline breaches must be a JSON array."


def test_unmarked_error_has_no_path() -> None:
    assert BaselineError("Baseline breaches must be a JSON array.").path is None


def test_invalid_json_error_carries_its_path_and_is_not_renamed(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(BaselineError) as excinfo, baseline_file_errors(path):
        load_baseline(path)
    assert str(excinfo.value).startswith(f"Invalid baseline JSON in {path}: ")
    assert excinfo.value.path == path


@pytest.mark.parametrize("name", NAMES)
def test_apply_baseline_names_a_relative_file(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    path = Path(name)
    save_baseline(path, {"not": "a list"})
    with pytest.raises(BaselineError) as excinfo:
        apply_baseline([Breach(Name="Adobe")], path, None, diff_breaches)
    assert str(excinfo.value) == (
        f"Invalid baseline {path}: Baseline breaches must be a JSON array."
    )


# --- CLI --baseline ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
def test_cli_account_baseline_names_a_relative_file(
    name: str,
    httpx_mock: HTTPXMock,
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    Path(name).write_text(json.dumps({"not": "a list"}), encoding="utf-8")
    httpx_mock.add_response(
        url=f"{BASE}/breachedaccount/user%40example.com", json=[{"Name": "Adobe"}]
    )
    result = cli_runner.invoke(
        cli, ["--api-key", TEST_KEY, "account", "user@example.com", "--baseline", name]
    )
    assert result.exit_code == 7
    assert result.stderr == (
        f"Error: Invalid baseline {Path(name)}: Baseline breaches must be a JSON array.\n"
    )


def test_cli_account_baseline_names_an_absolute_file(
    httpx_mock: HTTPXMock, cli_runner: CliRunner, tmp_path: Path
) -> None:
    path = tmp_path / "a"
    path.write_text(json.dumps({"not": "a list"}), encoding="utf-8")
    httpx_mock.add_response(
        url=f"{BASE}/breachedaccount/user%40example.com", json=[{"Name": "Adobe"}]
    )
    result = cli_runner.invoke(
        cli, ["--api-key", TEST_KEY, "account", "user@example.com", "--baseline", str(path)]
    )
    assert result.exit_code == 7
    assert result.stderr == (
        f"Error: Invalid baseline {path}: Baseline breaches must be a JSON array.\n"
    )


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("tricky", [False, True], ids=["ops", "alias-reads-like-path"])
def test_cli_domain_baseline_names_a_relative_file(
    name: str,
    tricky: bool,
    httpx_mock: HTTPXMock,
    cli_runner: CliRunner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    alias = _tricky_alias(Path(name)) if tricky else "ops"
    Path(name).write_text(json.dumps({alias: "Adobe"}), encoding="utf-8")
    httpx_mock.add_response(url=f"{BASE}/breacheddomain/example.com", json={alias: ["Adobe"]})
    result = cli_runner.invoke(
        cli, ["--api-key", TEST_KEY, "domain", "example.com", "--baseline", name]
    )
    assert result.exit_code == 7
    assert result.stderr == (
        f"Error: Invalid baseline {Path(name)}: "
        f"Baseline breaches for alias {alias!r} must be a JSON array.\n"
    )


# --- MCP diff_baseline ------------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize(
    ("kind", "baseline", "current", "message"),
    [
        pytest.param(
            "breaches",
            {"not": "a list"},
            [],
            "Baseline breaches must be a JSON array.",
            id="breaches",
        ),
        pytest.param(
            "search",
            [],
            {"breaches": [], "pastes": []},
            "Baseline search result must be a JSON object.",
            id="search",
        ),
        pytest.param(
            "domain",
            {"ops": "Adobe"},
            {"ops": ["Adobe"]},
            "Baseline breaches for alias 'ops' must be a JSON array.",
            id="domain",
        ),
        pytest.param(
            "account_batch",
            {},
            [],
            "Baseline account batch must be a JSON array.",
            id="account-batch",
        ),
    ],
)
def test_mcp_diff_baseline_names_a_relative_file(
    name: str,
    kind: str,
    baseline: Any,
    current: Any,
    message: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    Path(name).write_text(json.dumps(baseline), encoding="utf-8")
    Path("current.json").write_text(json.dumps(current), encoding="utf-8")
    is_error, text = _diff_tool(MCPServer(), name, "current.json", kind)
    assert is_error
    assert f"Invalid baseline {Path(name)}: {message}" in text
    assert text.count("Invalid baseline") == 1


@pytest.mark.parametrize("name", NAMES)
def test_mcp_diff_baseline_alias_that_reads_like_a_path(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    alias = _tricky_alias(Path(name))
    Path(name).write_text(json.dumps({alias: "Adobe"}), encoding="utf-8")
    Path("current.json").write_text(json.dumps({alias: ["Adobe"]}), encoding="utf-8")
    is_error, text = _diff_tool(MCPServer(), name, "current.json", "domain")
    assert is_error
    assert (
        f"Invalid baseline {Path(name)}: "
        f"Baseline breaches for alias {alias!r} must be a JSON array."
    ) in text


def test_mcp_diff_baseline_names_an_absolute_file(tmp_path: Path) -> None:
    baseline = tmp_path / "object"
    baseline.write_text("[]", encoding="utf-8")
    current = tmp_path / "current.json"
    current.write_text(json.dumps({"breaches": [], "pastes": []}), encoding="utf-8")
    is_error, text = _diff_tool(MCPServer(), str(baseline), str(current), "search")
    assert is_error
    assert f"Invalid baseline {baseline}: Baseline search result must be a JSON object." in text


# --- monitor ----------------------------------------------------------------------------------


def _digest(identifier: str) -> str:
    return hashlib.sha256(identifier.lower().encode("utf-8")).hexdigest()[:16]


def _assert_named_once(error: BaselineError, path: Path, message: str) -> None:
    assert str(error) == message
    assert error.path == path
    # Passing through a naming block again, for this file or another, changes nothing.
    for outer in (path, Path("a")):
        with pytest.raises(BaselineError) as excinfo, baseline_file_errors(outer):
            raise error
        assert str(excinfo.value) == message


def test_monitor_domain_snapshot_error_is_named_once(tmp_path: Path) -> None:
    target = MonitorDomainTarget(domain="example.com")
    path = tmp_path / f"domain_{_digest(target.domain)}.json"
    save_baseline(path, [])
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {"ops": ["Adobe"]}
    with pytest.raises(BaselineError) as excinfo:
        run_monitor(MonitorConfig(baseline_dir=tmp_path, domains=[target]), client)
    _assert_named_once(
        excinfo.value, path, f"Baseline domain snapshot in {path} must be a JSON object."
    )


@pytest.mark.parametrize("tricky", [False, True], ids=["ops", "alias-reads-like-path"])
def test_monitor_domain_alias_error_is_named_once(tmp_path: Path, tricky: bool) -> None:
    target = MonitorDomainTarget(domain="example.com")
    path = tmp_path / f"domain_{_digest(target.domain)}.json"
    alias = _tricky_alias(path) if tricky else "ops"
    save_baseline(path, {"breaches": {alias: "Adobe"}})
    client = Mock(spec=HIBPClient)
    client.get_domain_breaches.return_value = {alias: ["Adobe"]}
    with pytest.raises(BaselineError) as excinfo:
        run_monitor(MonitorConfig(baseline_dir=tmp_path, domains=[target]), client)
    _assert_named_once(
        excinfo.value,
        path,
        f"Invalid baseline {path}: Baseline breaches for alias {alias!r} must be a JSON array.",
    )


def test_monitor_account_errors_are_named_once(tmp_path: Path) -> None:
    config = MonitorConfig(
        baseline_dir=tmp_path, accounts=[MonitorAccountTarget(email="alice@example.com")]
    )
    client = Mock(spec=HIBPClient)
    client.search_account.return_value = SearchResult(breaches=[Breach(Name="Demo")])
    run_monitor(config, client, save_baselines=True)
    (path,) = tmp_path.glob("account_*_pastes.json")

    path.write_text(json.dumps({"pastes": {"Source": "Demo"}}), encoding="utf-8")
    with pytest.raises(BaselineError) as excinfo:
        run_monitor(config, client)
    _assert_named_once(excinfo.value, path, f"Baseline pastes in {path} must be a JSON array.")

    path.write_text("[]", encoding="utf-8")
    with pytest.raises(BaselineError) as excinfo:
        run_monitor(config, client)
    _assert_named_once(
        excinfo.value, path, f"Baseline search result in {path} must be a JSON object."
    )
