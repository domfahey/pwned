"""--outfile must not replace a file that the same command reads."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterator
from pathlib import Path

import click
import pytest
from click.testing import CliRunner, Result

from pwned.cli import cli
from pwned.cli_helpers import CommandPath

DUMP = hashlib.sha1(b"q").hexdigest().upper() + ":3\n"  # noqa: S324


def _run(outfile: Path | str, *args: str) -> Result:
    env = {"HIBP_API_KEY": "0" * 32}
    return CliRunner().invoke(cli, ["--outfile", str(outfile), "--force", *args], env=env)


@pytest.mark.parametrize(
    "args",
    [
        ["account", "a@example.com", "--baseline", "input"],
        ["account", "--file", "input"],
        ["domain", "example.com", "--baseline", "input"],
        ["search", "a@example.com", "--baseline", "input"],
        ["password", "--file", "input"],
        ["password", "x", "--offline-db", "input"],
        ["audit", "input"],
        ["audit", "vault.json", "--custom-wordlist", "input"],
        ["audit", "vault.json", "--offline-db", "input"],
        ["offline", "compact", "input", "new.bin"],
        ["offline", "build-bloom", "input", "new.bin"],
        ["domain-report", "example.com", "--history-db", "input"],
        ["monitor", "--config", "input"],
        ["doctor", "--no-network", "--offline-db", "input"],
    ],
    ids=lambda args: " ".join(args),
)
def test_outfile_cannot_replace_an_input_file(
    args: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("input").write_text(DUMP, encoding="utf-8")
    Path("vault.json").write_text('{"items": []}', encoding="utf-8")

    result = _run(tmp_path / "input", *args)

    assert result.exit_code == 2, result.output
    assert "--outfile conflicts with input" in result.output
    assert Path("input").read_text(encoding="utf-8") == DUMP
    assert not Path("new.bin").exists()


def test_outfile_cannot_replace_an_input_through_a_link(tmp_path: Path) -> None:
    dump = tmp_path / "dump.txt"
    dump.write_text(DUMP, encoding="utf-8")
    link = tmp_path / "link.txt"
    os.link(dump, link)

    result = _run(link, "password", "x", "--offline-db", str(dump))

    assert result.exit_code == 2
    assert "--outfile conflicts with" in result.output


@pytest.mark.parametrize("name", ["00000.txt", "0000a.txt", ".pwned-index.json"])
def test_outfile_cannot_replace_part_of_a_dump_directory(tmp_path: Path, name: str) -> None:
    (tmp_path / "00000.txt").write_text("A" * 35 + ":1\n", encoding="utf-8")

    result = _run(tmp_path / name, "password", "x", "--offline-db", str(tmp_path))

    assert result.exit_code == 2
    assert "--outfile cannot replace" in result.output


def test_outfile_cannot_replace_a_password_store_entry(tmp_path: Path) -> None:
    (tmp_path / "site").mkdir()
    entry = tmp_path / "site" / "login.gpg"
    entry.write_bytes(b"encrypted")

    result = _run(entry, "audit", str(tmp_path), "--source", "pass")

    assert result.exit_code == 2
    assert entry.read_bytes() == b"encrypted"


def test_report_with_another_name_may_be_kept_in_the_dump_directory(tmp_path: Path) -> None:
    (tmp_path / "00000.txt").write_text("A" * 35 + ":1\n", encoding="utf-8")
    report = tmp_path / "report.json"

    for _ in range(2):
        result = _run(
            report, "--json", "password", "x", "--allow-partial", "--offline-db", str(tmp_path)
        )
        assert result.exit_code == 0, result.output

    assert json.loads(report.read_text(encoding="utf-8")) == {"count": 0}


@pytest.mark.parametrize("name", [f"domain_{'0' * 16}.json", f"account_{'a' * 16}_{'b' * 16}.json"])
def test_outfile_cannot_replace_a_monitor_baseline(tmp_path: Path, name: str) -> None:
    baselines = tmp_path / "baselines"
    baselines.mkdir()
    (baselines / name).write_text("{}", encoding="utf-8")
    config = tmp_path / "m.toml"
    config.write_text(
        '[monitor]\nbaseline_dir = "baselines"\n[[accounts]]\nemail = "a@example.com"\n',
        encoding="utf-8",
    )

    result = _run(baselines / name, "monitor", "--config", str(config))

    assert result.exit_code == 2, result.output
    assert "--outfile cannot replace" in result.output
    assert (baselines / name).read_text(encoding="utf-8") == "{}"


def _path_params(command: click.Command, name: str = "") -> Iterator[tuple[str, click.Parameter]]:
    if isinstance(command, click.Group):
        for child_name, child in command.commands.items():
            yield from _path_params(child, f"{name} {child_name}")
    elif command is not cli:
        for param in command.params:
            if isinstance(param.type, click.Path):
                yield f"{name} {param.name}".strip(), param


def test_every_command_path_is_checked_against_outfile() -> None:
    params = dict(_path_params(cli))

    assert len(params) > 15
    assert [name for name, param in params.items() if not isinstance(param.type, CommandPath)] == []
