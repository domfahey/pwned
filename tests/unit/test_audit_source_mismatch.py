"""An encrypted vault read with the wrong --source must fail and name the right one."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from pwned.audit import ExportSource, load_export
from pwned.cli import cli

KDBX = bytes.fromhex("03d9a29a67fb4bb5") + b"\x00\x01" * 40
ITEM = {"type": 1, "name": "2.a|b|c", "login": {"username": "2.a|b|c", "password": "2.d|e|f"}}
ACCOUNT_ENCRYPTED: dict[str, Any] = {"encrypted": True, "folders": [], "items": [ITEM]}
PASSWORD_PROTECTED: dict[str, Any] = {
    "encrypted": True,
    "passwordProtected": True,
    "salt": "x",
    "data": "2.a|b|c",
}


@pytest.mark.parametrize(
    "source", ["bitwarden-json", "bitwarden-encrypted-json", "csv", "1password-1pux", "pwdump"]
)
def test_keepass_file_names_the_keepass_source(tmp_path: Path, source: ExportSource) -> None:
    vault = tmp_path / "vault.kdbx"
    vault.write_bytes(KDBX)

    with pytest.raises(ValueError, match="is a KeePass database.*--source keepass"):
        load_export(vault, source=source, master_password="x")


def test_password_protected_bitwarden_export_names_the_encrypted_source(tmp_path: Path) -> None:
    export = tmp_path / "export.json"
    export.write_text(json.dumps(PASSWORD_PROTECTED), encoding="utf-8")

    with pytest.raises(ValueError, match="--source bitwarden-encrypted-json"):
        load_export(export, source="bitwarden-json")


def test_account_encrypted_bitwarden_export_is_rejected(tmp_path: Path) -> None:
    export = tmp_path / "export.json"
    export.write_text(json.dumps(ACCOUNT_ENCRYPTED), encoding="utf-8")

    with pytest.raises(ValueError, match="password-protected") as info:
        load_export(export, source="bitwarden-json")
    assert "2.d|e|f" not in str(info.value)


def test_audit_does_not_report_an_encrypted_export_as_clean(tmp_path: Path) -> None:
    export = tmp_path / "export.json"
    export.write_text(json.dumps(ACCOUNT_ENCRYPTED), encoding="utf-8")
    dump = tmp_path / "dump.txt"
    dump.write_text("A" * 40 + ":1\n", encoding="utf-8")

    result = CliRunner().invoke(cli, ["audit", str(export), "--offline-db", str(dump)])

    assert result.exit_code == 7, result.output
    assert "compromised_entries" not in result.output


def test_unencrypted_bitwarden_export_still_loads(tmp_path: Path) -> None:
    export = tmp_path / "export.json"
    item = {"name": "Site", "login": {"username": "u", "password": "p"}}
    export.write_text(json.dumps({"encrypted": False, "items": [item]}), encoding="utf-8")

    assert [entry.password for entry in load_export(export, source="bitwarden-json")] == ["p"]
