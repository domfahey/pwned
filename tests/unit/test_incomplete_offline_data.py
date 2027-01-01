"""Offline data with a range missing must not report a password as not found."""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from pwned import (
    OfflinePasswordsClient,
    PasswordStatus,
    async_password_status,
    build_bloom_filter,
    build_compact_index,
    password_status,
    validate_password_not_pwned,
)
from pwned._parsers import _md4
from pwned.cli import cli
from pwned.mcp_server import MCPServer

MISSING = "incomplete"


def _digest(password: str, *, ntlm: bool = False) -> str:
    if ntlm:
        return _md4(password.encode("utf-16-le")).upper()
    return hashlib.sha1(password.encode()).hexdigest().upper()


def _write_data(root: Path, kind: str, digests: dict[str, int]) -> Path:
    """Write sorted hashes in one of the formats that keep their ranges."""
    if kind == "text":
        text = root / "data.txt"
        text.write_text("".join(f"{key}:{digests[key]}\n" for key in sorted(digests)))
        return text
    directory = root / "ranges"
    directory.mkdir()
    for key in sorted(digests):
        with (directory / f"{key[:5]}.txt").open("a") as handle:
            handle.write(f"{key[5:]}:{digests[key]}\n")
    if kind == "directory":
        return directory
    build_compact_index(directory, root / "data.pwnb")
    return root / "data.pwnb"


@pytest.fixture(params=["directory", "text", "compact"])
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def incomplete_db(kind: str, tmp_path: Path) -> Path:
    """Only the range of ``password`` has data."""
    return _write_data(tmp_path, kind, {_digest("password"): 7})


@pytest.mark.parametrize("ntlm", [False, True])
def test_a_missing_range_is_an_error(kind: str, tmp_path: Path, ntlm: bool) -> None:
    path = _write_data(tmp_path, kind, {_digest("password", ntlm=ntlm): 7})
    safe = _digest("unlisted", ntlm=ntlm)
    with OfflinePasswordsClient(path, ntlm=ntlm) as client:
        assert not client.allow_partial
        assert client.check_password("password") == 7
        checks: list[tuple[Callable[[str], int], str]] = [
            (client.check_password, "unlisted"),
            (client.is_pwned, "unlisted"),
            (client.check_hash, safe),
            (client.is_hash_pwned, safe),
        ]
        for check, value in checks:
            with pytest.raises(OSError, match=MISSING) as error:
                check(value)
            # The range is part of the password's hash.
            assert safe[:5] not in str(error.value)


def test_partial_data_can_be_allowed(incomplete_db: Path) -> None:
    with OfflinePasswordsClient(incomplete_db, allow_partial=True) as client:
        assert client.allow_partial
        assert client.check_password("password") == 7
        assert client.check_password("unlisted") == 0


@pytest.mark.parametrize("neighbor", ["0", "F"])
def test_one_hash_shows_that_a_range_has_data(kind: str, tmp_path: Path, neighbor: str) -> None:
    """The only other hash in the range can sort before or after the password's."""
    prefix = _digest("unlisted")[:5]
    data = {prefix + neighbor * 35: 1, "0" * 40: 1, "F" * 40: 1}
    with OfflinePasswordsClient(_write_data(tmp_path, kind, data)) as client:
        assert client.check_password("unlisted") == 0


def test_hashes_of_neighboring_ranges_do_not_count(kind: str, tmp_path: Path) -> None:
    prefix = int(_digest("unlisted")[:5], 16)
    data = {f"{prefix - 1:05X}" + "F" * 35: 1, f"{prefix + 1:05X}" + "0" * 35: 1}
    with (
        OfflinePasswordsClient(_write_data(tmp_path, kind, data)) as client,
        pytest.raises(OSError, match=MISSING),
    ):
        client.check_password("unlisted")


@pytest.mark.parametrize("position", range(0, 300, 23))
def test_every_gap_in_a_text_file_is_found(tmp_path: Path, position: int) -> None:
    """Search many layouts, including rows that give no ordering information."""
    rows = [f"{i:05X}{'8' * 35}:{i + 1}\n" for i in range(300) if i != position]
    rows[::7] = [f"{row}# not a hash\n\n" for row in rows[::7]]
    path = tmp_path / "data.txt"
    path.write_text("".join(rows))
    with OfflinePasswordsClient(path) as client:
        for i in range(300):
            for suffix in ("0" * 35, "F" * 35):
                if i == position:
                    with pytest.raises(OSError, match=MISSING):
                        client.check_hash(f"{i:05X}{suffix}")
                else:
                    assert client.check_hash(f"{i:05X}{suffix}") == 0


def test_a_range_of_padding_has_no_data(tmp_path: Path) -> None:
    (tmp_path / f"{_digest('unlisted')[:5]}.txt").write_text(f"{'0' * 35}:0\n")
    with OfflinePasswordsClient(tmp_path) as client, pytest.raises(OSError, match=MISSING):
        client.check_password("unlisted")


def test_an_empty_file_has_no_data(tmp_path: Path) -> None:
    (tmp_path / "data.txt").touch()
    with (
        OfflinePasswordsClient(tmp_path / "data.txt") as client,
        pytest.raises(OSError, match=MISSING),
    ):
        client.check_password("unlisted")


def test_bloom_filters_cannot_tell(tmp_path: Path) -> None:
    source = _write_data(tmp_path, "directory", {_digest("password"): 7})
    build_bloom_filter(source, tmp_path / "data.bloom")
    with OfflinePasswordsClient(tmp_path / "data.bloom") as client:
        assert client.check_password("unlisted") == 0


def test_login_checks_and_validators(incomplete_db: Path) -> None:
    with OfflinePasswordsClient(incomplete_db) as client:
        assert password_status("password", client=client) is PasswordStatus.BREACHED
        assert password_status("unlisted", client=client) is PasswordStatus.UNKNOWN
        status = asyncio.run(async_password_status("unlisted", client=client))
        assert status is PasswordStatus.UNKNOWN
        # fail_open covers a service that is down, not a problem with an offline file.
        with pytest.raises(OSError, match=MISSING):
            validate_password_not_pwned("unlisted", client=client, fail_open=True)


@pytest.mark.parametrize("passwords", ["unlisted\n", "password\nunlisted\n"])
def test_password_command(cli_runner: CliRunner, incomplete_db: Path, passwords: str) -> None:
    command = ["password", "--stdin", "--offline-db", str(incomplete_db)]
    result = cli_runner.invoke(cli, command, input=passwords)
    assert result.exit_code == 7
    assert result.stdout == ""
    assert MISSING in result.stderr
    assert "--allow-partial" in result.stderr

    assert cli_runner.invoke(cli, [*command, "--allow-partial"], input=passwords).exit_code == 0


def _vault(root: Path) -> Path:
    path = root / "vault.csv"
    path.write_text("name,url,username,password\nsite,https://site.test,me,unlisted\n")
    return path


def test_audit_command_and_its_record(
    cli_runner: CliRunner, incomplete_db: Path, tmp_path: Path
) -> None:
    command = ["audit", str(_vault(tmp_path)), "--source", "chrome-csv"]
    command += ["--offline-db", str(incomplete_db)]

    def run(name: str, *options: str) -> tuple[int, dict[str, Any]]:
        directory = tmp_path / name
        result = cli_runner.invoke(cli, [*command, "--evidence", str(directory), *options])
        [record] = directory.iterdir()
        return result.exit_code, json.loads(record.read_text())

    code, record = run("strict")
    assert (code, record["outcome"], record["error"]) == (7, "failed", "file_or_store_error")
    assert record["password_data"]["allow_partial"] is False

    code, record = run("partial", "--allow-partial")
    assert (code, record["outcome"]) == (0, "completed")
    assert record["password_data"]["allow_partial"] is True


def _call(server: MCPServer, name: str, arguments: dict[str, Any]) -> tuple[bool, str]:
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert response is not None
    result = response["result"]
    return result.get("isError", False), result["content"][0]["text"]


def test_mcp_tools(incomplete_db: Path, tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = [
        ("check_password_hash", {"hash_hex": _digest("unlisted")}),
        ("audit_vault", {"path": str(_vault(tmp_path)), "source": "chrome-csv"}),
    ]
    for name, arguments in calls:
        failed, text = _call(MCPServer(offline_db=incomplete_db), name, arguments)
        assert failed
        assert MISSING in text
        partial = MCPServer(offline_db=incomplete_db, allow_partial=True)
        assert not _call(partial, name, arguments)[0]


@pytest.mark.parametrize("options", [[], ["--allow-partial"]])
def test_mcp_command(
    cli_runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, options: list[str]
) -> None:
    failed: list[bool] = []

    def serve(server: MCPServer) -> None:
        arguments = {"hash_hex": _digest("unlisted")}
        failed.append(_call(server, "check_password_hash", arguments)[0])

    monkeypatch.setattr("pwned.cli_commands.serve_stdio", serve)
    result = cli_runner.invoke(cli, ["mcp", "--offline-db", str(tmp_path), *options])
    assert result.exit_code == 0
    assert failed == [not options]
