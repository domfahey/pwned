"""Tool errors leave the machine with the MCP response, so they must not quote file contents."""

from __future__ import annotations

import gc
import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from pytest_httpx import HTTPXMock

from pwned.mcp_server import MCPServer
from pwned.passwords import _hash_password

MARKER = "ZQLEAK7319"
# A fragment of the marker counts as a leak too, and so does the undecodable byte.
FORBIDDEN = ("zqleak", "leak7319", "0xff")

FILE_SOURCES = (
    "bitwarden-json",
    "bitwarden-csv",
    "1password-csv",
    "1password-1pux",
    "chrome-csv",
    "firefox-csv",
    "apple-csv",
    "csv",
    "pwdump",
    "lastpass-csv",
    "dashlane-csv",
    "protonpass-csv",
)


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _damaged_zip() -> bytes:
    """Give the member a different name in its local header than in the directory."""
    raw = _zip({"export.data": MARKER.encode()})
    return raw.replace(b"export.data", MARKER.encode() + b"X", 1)


def _json(value: Any) -> bytes:
    return json.dumps(value).encode()


M = MARKER.encode()

VAULT_FILES: dict[str, bytes] = {
    "invalid-json": b'{"items": [ ' + M,
    "json-array": _json([MARKER]),
    "json-string": _json(MARKER),
    "marker-as-key": _json({MARKER: MARKER}),
    "marker-for-items": _json({"items": MARKER}),
    "marker-for-accounts": _json({"accounts": MARKER}),
    "marker-for-login": _json({"items": [{"name": MARKER, "login": MARKER}]}),
    "encrypted-flag": _json({"encrypted": True, "data": MARKER}),
    "huge-number": b'{"' + M + b'": ' + b"9" * 5000 + b"}",
    "deep-nesting": b"[" * 100_000 + M,
    "csv-wrong-header": M + b"," + M + b"\n" + M + b"," + M + b"\n",
    "csv-open-quote": b'name,password,login_password\n"' + M,
    "csv-bad-quote": b'name,password,login_password\n"a"' + M + b",b,c\n",
    "csv-huge-field": b"password,login_password\n" + M * 20_000 + b",x\n",
    "pwdump-bad": M + b":" + M + b":" + M + b":" + M + b"\n",
    "not-utf8": b"password,login_password\n\xff" + M + b",\xff\n",
    "nul-bytes": b"\0" + M + b"\0\n",
    "zip-other-member": _zip({MARKER: M}),
    "zip-bad-json": _zip({"export.data": b"{" + M, MARKER: M}),
    "zip-not-utf8": _zip({"export.data": b"\xff" + M}),
    "zip-wrong-shape": _zip({"export.data": _json({MARKER: MARKER})}),
    "zip-bad-vaults": _zip({"export.data": _json({"accounts": [{"vaults": MARKER}]})}),
    "zip-damaged-header": _damaged_zip(),
    "zip-truncated": _zip({MARKER: M})[:40],
}

_BREACH_WITH_BAD_DATE = {"Name": MARKER, "BreachDate": MARKER, "PwnCount": MARKER}

SNAPSHOT_FILES: dict[str, bytes] = {
    "invalid-json": b"{" + M,
    "json-string": _json(MARKER),
    "json-array": _json([MARKER]),
    "marker-as-key": _json({MARKER: MARKER}),
    "bad-field-types": _json([_BREACH_WITH_BAD_DATE]),
    "object-of-lists": _json({MARKER: [MARKER]}),
    "search-wrong-types": _json({"breaches": MARKER, "pastes": MARKER, "stealer_logs": MARKER}),
    "account-wrong-types": _json([{"account": MARKER, "breaches": MARKER, "status": MARKER}]),
    "huge-number": b'{"' + M + b'": ' + b"9" * 5000 + b"}",
    "deep-nesting": b"[" * 100_000 + M,
    "not-utf8": b'{"' + M + b'": "\xff"}',
}

KINDS = ("breaches", "domain", "search", "account_batch")
VALID_SNAPSHOTS: dict[str, Any] = {
    "breaches": [],
    "domain": {"alias": ["Adobe"]},
    "search": {"breaches": [], "pastes": []},
    "account_batch": [],
}


def _server(tmp_path: Path, *, hex_length: int = 40) -> MCPServer:
    dump = tmp_path / "dump.txt"
    dump.write_text("0" * hex_length + ":1\n", encoding="ascii")
    return MCPServer(offline_db=dump, allow_partial=True)


def _call(server: MCPServer, tool: str, arguments: dict[str, Any]) -> tuple[bool, str]:
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }
    )
    assert response is not None
    result = response["result"]
    return result["isError"], result["content"][0]["text"]


def _assert_clean(is_error: bool, text: str, stderr: str) -> None:
    # A file that happens to parse returns findings, which may name entries.
    for output in (text if is_error else "", stderr):
        assert not [word for word in FORBIDDEN if word in output.lower()], output[:500]


@pytest.mark.parametrize("source", FILE_SOURCES)
@pytest.mark.parametrize("case", VAULT_FILES)
def test_audit_vault_error_does_not_quote_the_export(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], source: str, case: str
) -> None:
    export = tmp_path / "export"
    export.write_bytes(VAULT_FILES[case])

    is_error, text = _call(
        _server(tmp_path), "audit_vault", {"path": str(export), "source": source}
    )

    _assert_clean(is_error, text, capfd.readouterr().err)


@pytest.mark.parametrize("case", VAULT_FILES)
def test_audit_vault_error_does_not_quote_the_wordlist(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], case: str
) -> None:
    export = tmp_path / "export"
    export.write_text("password\n", encoding="utf-8")
    wordlist = tmp_path / "wordlist"
    wordlist.write_bytes(VAULT_FILES[case])

    is_error, text = _call(
        _server(tmp_path),
        "audit_vault",
        {"path": str(export), "source": "csv", "custom_wordlist_path": str(wordlist)},
    )

    _assert_clean(is_error, text, capfd.readouterr().err)


@pytest.mark.parametrize("role", ["baseline_path", "current_path"])
@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("case", SNAPSHOT_FILES)
def test_diff_baseline_error_does_not_quote_the_snapshot(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], case: str, kind: str, role: str
) -> None:
    valid = tmp_path / "valid.json"
    valid.write_bytes(_json(VALID_SNAPSHOTS[kind]))
    bad = tmp_path / "bad.json"
    bad.write_bytes(SNAPSHOT_FILES[case])
    arguments = {"baseline_path": str(valid), "current_path": str(valid), "kind": kind}
    arguments[role] = str(bad)

    is_error, text = _call(_server(tmp_path), "diff_baseline", arguments)

    _assert_clean(is_error, text, capfd.readouterr().err)


@pytest.mark.parametrize("source", ["bitwarden-cli", "1password-cli"])
@pytest.mark.parametrize("output", [MARKER, json.dumps({MARKER: MARKER}), "[" + MARKER])
def test_audit_vault_error_does_not_quote_store_cli_output(
    tmp_path: Path,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    output: str,
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: name)
    monkeypatch.setattr("pwned.audit._run_store_cli", lambda cmd, **kwargs: output)

    is_error, text = _call(_server(tmp_path), "audit_vault", {"source": source})

    assert is_error
    _assert_clean(is_error, text, capfd.readouterr().err)


@pytest.mark.parametrize("source", FILE_SOURCES)
def test_successful_audit_never_returns_a_password_or_hash(tmp_path: Path, source: str) -> None:
    password = "Unique-Passw0rd-zq81"  # noqa: S105
    nt_hash = hashlib.md5(b"not a real NT hash").hexdigest()
    login = {"username": "alice", "password": password}
    export = tmp_path / "export"
    if source == "bitwarden-json":
        export.write_bytes(_json({"items": [{"name": "Site", "login": login}] * 2}))
    elif source == "1password-1pux":
        fields = [{"designation": key, "value": value} for key, value in login.items()]
        item = {"overview": {"title": "Site"}, "details": {"loginFields": fields}}
        data = {"accounts": [{"vaults": [{"items": [item, item]}]}]}
        export.write_bytes(_zip({"export.data": _json(data)}))
    elif source == "pwdump":
        line = f"CORP\\alice:1001:{'a' * 32}:{nt_hash}:::\n"
        export.write_text(line * 2, encoding="utf-8")
    else:
        column = "login_password" if source == "bitwarden-csv" else "password"
        export.write_text(f"name,username,{column}\n" + f"Site,alice,{password}\n" * 2, "utf-8")

    is_error, text = _call(
        _server(tmp_path, hex_length=32 if source == "pwdump" else 40),
        "audit_vault",
        {"path": str(export), "source": source, "check_ad_hygiene": True},
    )

    assert not is_error, text
    assert json.loads(text)["total_entries"] == 2
    secrets = [password, _hash_password(password, ntlm=False), nt_hash, "a" * 32]
    assert not [secret for secret in secrets if secret.lower() in text.lower()]


@pytest.mark.parametrize("source", ["firefox-csv", "chrome-csv", "apple-csv", "lastpass-csv"])
def test_name_taken_from_a_url_does_not_include_its_credentials(
    tmp_path: Path, source: str
) -> None:
    export = tmp_path / "export"
    urls = [f"https://bob:{MARKER}@example.com/login?next=a@b", "https://example.org/@bob"]
    export.write_text("url,username,password\n" + "".join(f"{u},bob,q\n" for u in urls), "utf-8")

    is_error, text = _call(
        _server(tmp_path), "audit_vault", {"path": str(export), "source": source}
    )

    assert not is_error, text
    assert MARKER not in text
    assert "https://example.com/login?next=a@b" in text
    assert "https://example.org/@bob" in text


def test_tool_description_says_check_breaches_sends_email_addresses() -> None:
    tool = next(tool for tool in MCPServer().list_tools() if tool["name"] == "audit_vault")
    sentence = "sends the vault's email addresses to Have I Been Pwned"

    assert sentence in tool["description"]
    assert sentence in tool["inputSchema"]["properties"]["check_breaches"]["description"]


@pytest.mark.parametrize("failure", ["status", "transport", "unexpected"])
@pytest.mark.parametrize("target", ["pwnedpasswords", "breachedaccount", "subscription"])
def test_online_audit_error_does_not_quote_secrets(
    tmp_path: Path,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    httpx_mock: HTTPXMock,
    target: str,
    failure: str,
) -> None:
    password, api_key, email = f"{MARKER}-password", f"{MARKER}-key", f"{MARKER}@example.com"
    digest = _hash_password(password, ntlm=False)
    export = tmp_path / "export"
    rows = f"Site,{email},{password}\n" + f"Site,b-{email},{password}2\n"
    export.write_text("name,username,password\n" + rows, encoding="utf-8")

    def respond(request: httpx.Request) -> httpx.Response:
        if target in str(request.url):
            detail = f"{password} {digest} {api_key} {email}"
            if failure == "status":
                return httpx.Response(401, text=detail)
            if failure == "transport":
                raise httpx.LocalProtocolError(detail, request=request)
            raise KeyError(detail)
        if "pwnedpasswords" in str(request.url):
            return httpx.Response(200, text="0" * 35 + ":0")
        if "subscription" in str(request.url):
            return httpx.Response(200, json={"Rpm": 0})
        return httpx.Response(404)

    httpx_mock.add_callback(respond, is_reusable=True)
    # Transport errors on range requests are retried after a wait.
    with patch("pwned.passwords._async_sleep", AsyncMock()):
        is_error, text = _call(
            MCPServer(api_key=api_key),
            "audit_vault",
            {"path": str(export), "source": "csv", "check_breaches": True},
        )
    gc.collect()

    output = (text + capfd.readouterr().err + caplog.text).lower()
    # A successful audit names the accounts it could not check, so only errors are swept for email.
    secrets = [password, digest, api_key] + ([email] if is_error else [])
    assert not [secret for secret in secrets if secret.lower() in output], output[:500]
    assert "task exception" not in output
