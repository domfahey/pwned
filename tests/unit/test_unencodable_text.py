"""Lone surrogates in vault text: no crash, and no password in the error."""

from __future__ import annotations

import json
import traceback
from pathlib import Path

import pytest
from click.testing import CliRunner
from pytest_httpx import HTTPXMock

from pwned.audit import load_export
from pwned.batch import batch_check_passwords
from pwned.cli import cli
from pwned.passwords import PwnedPasswordsClient, _hash_password

UNENCODABLE = "SECRETpw\ud800"


def _vault(tmp_path: Path, *logins: dict[str, object]) -> Path:
    items = [
        {"type": 1, "name": login.pop("name", "site"), "login": {"username": "u", **login}}
        for login in logins
    ]
    path = tmp_path / "vault.json"
    path.write_text(json.dumps({"items": items}), encoding="utf-8")
    return path


@pytest.mark.parametrize("ntlm", [False, True])
def test_hash_error_does_not_carry_the_password(ntlm: bool) -> None:
    with pytest.raises(ValueError, match="cannot be encoded") as caught:
        _hash_password(UNENCODABLE, ntlm=ntlm)

    # A UnicodeEncodeError holds the whole password in its `object` attribute.
    assert not isinstance(caught.value, UnicodeError)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__
    shown = "".join(traceback.format_exception(caught.value))
    assert "ud800" not in shown


def test_batch_error_does_not_show_the_character() -> None:
    with PwnedPasswordsClient() as client:
        [item] = batch_check_passwords([UNENCODABLE], client)

    assert item.status == "error"
    assert "ud800" not in (item.error or "")


def test_audit_names_the_entry_with_an_unencodable_password(tmp_path: Path) -> None:
    path = _vault(tmp_path, {"password": "fine"}, {"password": UNENCODABLE})

    result = CliRunner().invoke(cli, ["audit", str(path)])

    assert result.exit_code == 7
    assert "entry 2 of 2" in result.output
    assert "SECRETpw" not in result.output
    assert "ud800" not in result.output


def test_audit_replaces_unencodable_characters_in_labels(
    tmp_path: Path, httpx_mock: HTTPXMock
) -> None:
    suffix = _hash_password("password", ntlm=False)[5:]
    httpx_mock.add_response(text=f"{suffix}:5")
    path = _vault(
        tmp_path,
        {
            "name": "si\ud800te",
            "username": "us\ud800er",
            "password": "password",
            "uris": [{"uri": "https://ex\ud800.com"}],
        },
    )

    entry = load_export(path, source="bitwarden-json")[0]
    result = CliRunner().invoke(cli, ["--no-cache", "--json", "audit", str(path)])

    assert (entry.name, entry.username, entry.domains) == ("si?te", "us?er", ("ex?.com",))
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["findings"][0]["name"] == "si?te"


def test_valid_non_ascii_text_is_unchanged(tmp_path: Path) -> None:
    path = _vault(tmp_path, {"name": "café 😀", "username": "ü", "password": "pässwörd😀"})

    entry = load_export(path, source="bitwarden-json")[0]

    assert (entry.name, entry.username, entry.password) == ("café 😀", "ü", "pässwörd😀")
