from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac as std_hmac
import json
import subprocess
import sys
import zipfile
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, get_args
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from click.testing import CliRunner
from pytest_httpx import HTTPXMock

from pwned.async_client import AsyncHIBPClient
from pwned.audit import (
    EMPTY_LM_HASH,
    EMPTY_NTLM_HASH,
    ADHygieneFinding,
    AuditEntry,
    AuditFinding,
    AuditSummary,
    BreachCorrelationFinding,
    BreachCorrelationSource,
    ExportSource,
    ReuseGroup,
    StrengthFinding,
    WordlistFinding,
    _parse_pass_entry_output,
    async_audit_entries,
    audit_entries,
    extract_domain,
    load_custom_wordlist,
    load_export,
    parse_1password_1pux,
    parse_1password_cli,
    parse_1password_csv,
    parse_apple_csv,
    parse_bitwarden_cli,
    parse_bitwarden_csv,
    parse_bitwarden_encrypted_json,
    parse_bitwarden_json,
    parse_chrome_csv,
    parse_dashlane_csv,
    parse_firefox_csv,
    parse_generic_csv,
    parse_gopass_store,
    parse_keepass,
    parse_lastpass_csv,
    parse_pass_store,
    parse_protonpass_csv,
    parse_pwdump,
)
from pwned.cli import cli
from pwned.client import BadRequestError, ForbiddenError, HIBPClient, HIBPError, NotFoundError
from pwned.models import Breach, Subscription
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient, _hash_password


class TestAuditModels:
    def test_audit_entry_hides_password_in_repr(self) -> None:
        expected = "super-secret-value"
        entry = AuditEntry(name="GitHub", username="alice", password=expected)
        assert entry.name == "GitHub"
        assert entry.username == "alice"
        assert entry.password == expected
        assert entry.is_hash is False
        assert entry.hash_type is None
        assert expected not in repr(entry)

    def test_audit_entry_pre_hashed_fields(self) -> None:
        ntlm_hash = "8846F7EAEE8FB117AD06BDD830B7586C"
        entry = AuditEntry(
            name="CORP",
            username="alice",
            password=ntlm_hash,
            is_hash=True,
            hash_type="ntlm",
        )
        assert entry.is_hash is True
        assert entry.hash_type == "ntlm"
        assert ntlm_hash not in repr(entry)

    def test_audit_finding_has_no_password_field(self) -> None:
        finding = AuditFinding(name="GitHub", username="alice", pwn_count=42)
        assert finding.name == "GitHub"
        assert finding.username == "alice"
        assert finding.pwn_count == 42
        assert "password" not in AuditFinding.model_fields
        assert finding.model_dump() == {"name": "GitHub", "username": "alice", "pwn_count": 42}

    def test_strength_finding_fields_and_no_password(self) -> None:
        finding = StrengthFinding(
            name="GitHub",
            username="alice",
            score=1,
            reasons=["Shorter than 12 characters"],
        )
        assert finding.name == "GitHub"
        assert finding.username == "alice"
        assert finding.score == 1
        assert finding.reasons == ["Shorter than 12 characters"]
        assert "password" not in StrengthFinding.model_fields
        assert StrengthFinding(name="A", username="u", score=0).reasons == []

    def test_audit_summary_fields(self) -> None:
        finding = AuditFinding(name="GitHub", username="alice", pwn_count=10)
        summary = AuditSummary(
            total_entries=3,
            unique_passwords=2,
            compromised_entries=1,
            findings=[finding],
        )
        assert summary.total_entries == 3
        assert summary.unique_passwords == 2
        assert summary.compromised_entries == 1
        assert summary.findings == [finding]
        assert summary.reused_groups == []
        assert summary.weak_entries == 0
        assert summary.strength_findings == []
        assert summary.risk_score is None
        assert summary.model_dump(exclude_unset=True) == {
            "total_entries": 3,
            "unique_passwords": 2,
            "compromised_entries": 1,
            "findings": [{"name": "GitHub", "username": "alice", "pwn_count": 10}],
        }

    def test_reuse_group_fields_and_no_password_field(self) -> None:
        group = ReuseGroup(entries=["GitHub (alice)", "GitLab (alice)"], count=2, pwn_count=42)
        assert group.entries == ["GitHub (alice)", "GitLab (alice)"]
        assert group.count == 2
        assert group.pwn_count == 42
        assert "password" not in ReuseGroup.model_fields
        assert ReuseGroup(entries=["A", "B"], count=2).pwn_count == 0

    def test_export_source_literal_values(self) -> None:
        assert set(get_args(ExportSource)) == {
            "bitwarden-json",
            "bitwarden-encrypted-json",
            "bitwarden-csv",
            "bitwarden-cli",
            "1password-csv",
            "1password-1pux",
            "1password-cli",
            "chrome-csv",
            "firefox-csv",
            "apple-csv",
            "csv",
            "keepass",
            "pwdump",
            "lastpass-csv",
            "dashlane-csv",
            "protonpass-csv",
            "pass",
            "gopass",
        }


class TestParseBitwardenJson:
    def test_valid_export(self, tmp_path: Path) -> None:
        export_file = tmp_path / "bitwarden.json"
        payload = {
            "encrypted": False,
            "items": [
                {
                    "name": "GitHub",
                    "login": {"username": "alice@example.com", "password": "pw1"},
                },
                {
                    "name": None,
                    "login": {"username": None, "password": "pw2"},
                },
                {
                    "name": "Secure Note",
                    "login": None,
                },
                {
                    "name": "Empty Password",
                    "login": {"username": "bob", "password": ""},
                },
                {
                    "name": "Null Password",
                    "login": {"username": "carol", "password": None},
                },
                "not-a-dict-item",
                {
                    "name": "Bad Login Shape",
                    "login": "not-a-dict",
                },
            ],
        }
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        entries = parse_bitwarden_json(export_file)
        assert entries == [
            AuditEntry(name="GitHub", username="alice@example.com", password="pw1"),
            AuditEntry(name="", username="", password="pw2"),
        ]

    def test_invalid_json_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "bad.json"
        export_file.write_text("{not valid json", encoding="utf-8")

        with pytest.raises(ValueError, match="Invalid JSON"):
            parse_bitwarden_json(export_file)

    def test_non_dict_root_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "list.json"
        export_file.write_text("[]", encoding="utf-8")

        with pytest.raises(ValueError, match="items"):
            parse_bitwarden_json(export_file)

    def test_missing_items_list_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "no_items.json"
        export_file.write_text('{"items": "not-a-list"}', encoding="utf-8")

        with pytest.raises(ValueError, match="items"):
            parse_bitwarden_json(export_file)


class TestParseBitwardenCsv:
    def test_valid_csv(self, tmp_path: Path) -> None:
        export_file = tmp_path / "bitwarden.csv"
        export_file.write_text(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password\n"
            ",,login,GitHub,,,,https://github.com,alice,pw1\n"
            ",,note,Note,,,,,,\n"
            ",,login,,, ,,,bob,pw2\n",
            encoding="utf-8",
        )

        entries = parse_bitwarden_csv(export_file)
        assert entries == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
            AuditEntry(name="", username="bob", password="pw2"),
        ]

    def test_missing_login_password_column_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "missing.csv"
        export_file.write_text("name,login_username\nGitHub,alice\n", encoding="utf-8")

        with pytest.raises(ValueError, match="login_password"):
            parse_bitwarden_csv(export_file)

    def test_empty_file_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "empty.csv"
        export_file.write_text("", encoding="utf-8")

        with pytest.raises(ValueError, match="login_password"):
            parse_bitwarden_csv(export_file)


class TestParseGenericCsv:
    def test_case_insensitive_headers_and_aliases(self, tmp_path: Path) -> None:
        export_file = tmp_path / "generic.csv"
        export_file.write_text(
            "Title,Email,Password\nGitHub,alice@example.com,pw1\nEmpty,,\n,bob@example.com,pw2\n",
            encoding="utf-8",
        )

        entries = parse_generic_csv(export_file)
        assert entries == [
            AuditEntry(name="GitHub", username="alice@example.com", password="pw1"),
            AuditEntry(name="", username="bob@example.com", password="pw2"),
        ]

    def test_standard_headers_and_minimal_columns(self, tmp_path: Path) -> None:
        export_file = tmp_path / "minimal.csv"
        export_file.write_text("PASSWORD\nsecret1\nsecret2\n", encoding="utf-8")

        entries = parse_generic_csv(export_file)
        assert entries == [
            AuditEntry(name="", username="", password="secret1"),
            AuditEntry(name="", username="", password="secret2"),
        ]

    def test_missing_password_column_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "no_pw.csv"
        export_file.write_text("name,username\nGitHub,alice\n", encoding="utf-8")

        with pytest.raises(ValueError, match="password"):
            parse_generic_csv(export_file)

    def test_empty_file_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "empty.csv"
        export_file.write_text("", encoding="utf-8")

        with pytest.raises(ValueError, match="password"):
            parse_generic_csv(export_file)


class TestParseKeepass:
    def test_missing_dependency_raises_runtime_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setitem(sys.modules, "pykeepass", None)
        kdbx = tmp_path / "vault.kdbx"
        kdbx.write_bytes(b"fake")

        with pytest.raises(
            RuntimeError,
            match=(
                r"KeePass support requires the optional 'keepass' dependency: "
                r"uv pip install 'pwned\[keepass\]'"
            ),
        ):
            parse_keepass(kdbx, master_password="master")

    def test_mocked_pykeepass(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        kdbx = tmp_path / "vault.kdbx"
        kdbx.write_bytes(b"fake")

        fake_entries = [
            SimpleNamespace(title="GitHub", username="alice", password="pw1"),
            SimpleNamespace(title=None, username=None, password="pw2"),
            SimpleNamespace(title="Empty", username="bob", password=""),
            SimpleNamespace(title="NonePw", username="carol", password=None),
        ]
        fake_kp_instance = SimpleNamespace(entries=fake_entries)
        mock_cls = MagicMock(return_value=fake_kp_instance)

        fake_module = ModuleType("pykeepass")
        fake_module.PyKeePass = mock_cls  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pykeepass", fake_module)

        entries = parse_keepass(kdbx, master_password="master-secret")

        mock_cls.assert_called_once_with(str(kdbx), password="master-secret")
        assert entries == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
            AuditEntry(name="", username="", password="pw2"),
        ]

    def test_wrong_master_password_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        kdbx = tmp_path / "vault.kdbx"
        kdbx.write_bytes(b"fake")

        class CredentialsError(Exception):  # pykeepass's own class subclasses Exception
            pass

        fake_module = ModuleType("pykeepass")
        fake_module.PyKeePass = MagicMock(side_effect=CredentialsError)  # type: ignore[attr-defined]
        fake_exceptions = ModuleType("pykeepass.exceptions")
        fake_exceptions.CredentialsError = CredentialsError  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pykeepass", fake_module)
        monkeypatch.setitem(sys.modules, "pykeepass.exceptions", fake_exceptions)

        with pytest.raises(ValueError, match="master password") as excinfo:
            parse_keepass(kdbx, master_password="sentinel-master")
        assert "sentinel-master" not in str(excinfo.value)
        with pytest.raises(ValueError, match="master password"):
            load_export(kdbx, source="keepass", master_password="sentinel-master")

    def test_os_error_is_passed_through(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        error = PermissionError("vault is locked by another process")
        fake_module = ModuleType("pykeepass")
        fake_module.PyKeePass = MagicMock(side_effect=error)  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pykeepass", fake_module)

        with pytest.raises(PermissionError) as excinfo:
            parse_keepass(tmp_path / "vault.kdbx", master_password="master")
        assert excinfo.value is error

    def test_unreadable_database_names_only_the_error_type(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class CredentialsError(Exception):
            pass

        fake_module = ModuleType("pykeepass")
        fake_module.PyKeePass = MagicMock(side_effect=KeyError("decrypted-secret"))  # type: ignore[attr-defined]
        fake_exceptions = ModuleType("pykeepass.exceptions")
        fake_exceptions.CredentialsError = CredentialsError  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pykeepass", fake_module)
        monkeypatch.setitem(sys.modules, "pykeepass.exceptions", fake_exceptions)
        kdbx = tmp_path / "vault.kdbx"

        with pytest.raises(ValueError) as excinfo:
            parse_keepass(kdbx, master_password="master")
        assert str(excinfo.value) == (
            f"Could not read {kdbx} as a KeePass database; the file may be corrupt (KeyError)."
        )


class TestLoadExport:
    def test_dispatches_bitwarden_json(self, tmp_path: Path) -> None:
        export_file = tmp_path / "bw.json"
        export_file.write_text(
            json.dumps({"items": [{"name": "Site", "login": {"username": "u", "password": "p"}}]}),
            encoding="utf-8",
        )
        entries = load_export(export_file, source="bitwarden-json")
        assert entries == [AuditEntry(name="Site", username="u", password="p")]

    def test_dispatches_bitwarden_csv(self, tmp_path: Path) -> None:
        export_file = tmp_path / "bw.csv"
        export_file.write_text("name,login_username,login_password\nSite,u,p\n", encoding="utf-8")
        entries = load_export(export_file, source="bitwarden-csv")
        assert entries == [AuditEntry(name="Site", username="u", password="p")]

    def test_dispatches_generic_csv(self, tmp_path: Path) -> None:
        export_file = tmp_path / "gen.csv"
        export_file.write_text("name,username,password\nSite,u,p\n", encoding="utf-8")
        entries = load_export(export_file, source="csv")
        assert entries == [AuditEntry(name="Site", username="u", password="p")]

    def test_dispatches_keepass(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        kdbx = tmp_path / "vault.kdbx"
        kdbx.write_bytes(b"fake")
        fake_module = ModuleType("pykeepass")
        fake_module.PyKeePass = MagicMock(  # type: ignore[attr-defined]
            return_value=SimpleNamespace(
                entries=[SimpleNamespace(title="KP", username="u", password="p")]
            )
        )
        monkeypatch.setitem(sys.modules, "pykeepass", fake_module)

        entries = load_export(kdbx, source="keepass", master_password="pw")
        assert entries == [AuditEntry(name="KP", username="u", password="p")]

    def test_keepass_without_master_password_raises_value_error(self, tmp_path: Path) -> None:
        kdbx = tmp_path / "vault.kdbx"
        kdbx.write_bytes(b"fake")

        with pytest.raises(ValueError, match="master_password"):
            load_export(kdbx, source="keepass", master_password=None)

    def test_unsupported_source_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "x.txt"
        export_file.write_text("", encoding="utf-8")

        with pytest.raises(ValueError, match="Unsupported export source"):
            load_export(export_file, source="unknown")  # type: ignore[arg-type]


class TestAuditEntries:
    def test_invalid_threshold_raises_value_error(self) -> None:
        client = MagicMock(spec=PwnedPasswordsClient)
        with pytest.raises(ValueError, match="threshold"):
            audit_entries([], client, threshold=0)

    def test_empty_entries(self) -> None:
        client = MagicMock(spec=PwnedPasswordsClient)
        summary = audit_entries([], client)

        assert summary == AuditSummary(
            total_entries=0,
            unique_passwords=0,
            compromised_entries=0,
            findings=[],
        )
        client.check_password.assert_not_called()

    def test_deduplication_threshold_sorting_and_no_password_leak(self) -> None:
        entries = [
            AuditEntry(name="Zeta", username="u1", password="reused-weak-password"),
            AuditEntry(name="Alpha", username="u2", password="reused-weak-password"),
            AuditEntry(name="Beta", username="u3", password="very-weak-password"),
            AuditEntry(name="Safe", username="u4", password="unique-strong-password"),
            AuditEntry(name="BelowThreshold", username="u5", password="rare-password"),
        ]
        counts = {
            "reused-weak-password": 100,
            "very-weak-password": 500,
            "unique-strong-password": 0,
            "rare-password": 4,
        }
        client = MagicMock(spec=PwnedPasswordsClient)
        client.check_password.side_effect = lambda pw, **_: counts[pw]

        summary = audit_entries(entries, client, threshold=5, ntlm=True, pad=False)

        assert client.check_password.call_count == 4
        for pw in counts:
            client.check_password.assert_any_call(pw, ntlm=True, pad=False)

        assert summary.total_entries == 5
        assert summary.unique_passwords == 4
        assert summary.compromised_entries == 3
        assert summary.findings == [
            AuditFinding(name="Beta", username="u3", pwn_count=500),
            AuditFinding(name="Alpha", username="u2", pwn_count=100),
            AuditFinding(name="Zeta", username="u1", pwn_count=100),
        ]

        serialized = summary.model_dump_json()
        for pw in counts:
            assert pw not in serialized

    def test_defaults_with_real_pwned_passwords_client(self, httpx_mock: HTTPXMock) -> None:
        import hashlib

        pw_hash = hashlib.sha1(b"password").hexdigest().upper()
        prefix, suffix = pw_hash[:5], pw_hash[5:]
        httpx_mock.add_response(
            url=f"https://api.pwnedpasswords.com/range/{prefix}",
            text=f"{suffix}:12345\n",
        )

        entries = [
            AuditEntry(name="Site1", username="a", password="password"),
            AuditEntry(name="Site2", username="b", password="password"),
        ]
        with PwnedPasswordsClient(user_agent="test-agent") as client:
            summary = audit_entries(entries, client)

        assert summary.total_entries == 2
        assert summary.unique_passwords == 1
        assert summary.compromised_entries == 2
        assert len(httpx_mock.get_requests()) == 1
        req = httpx_mock.get_requests()[0]
        assert req.headers["Add-Padding"] == "true"


def _xor_keystream(key: bytes, iv: bytes, data: bytes) -> bytes:
    out = bytearray()
    for block_idx, offset in enumerate(range(0, len(data), 16)):
        block = data[offset : offset + 16]
        pad_stream = hashlib.sha256(key + iv + block_idx.to_bytes(4, "big")).digest()[:16]
        out.extend(a ^ b for a, b in zip(block, pad_stream, strict=False))
    return bytes(out)


def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def _pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding bytes.")
    return data[:-pad_len]


def _install_fake_cryptography(
    monkeypatch: pytest.MonkeyPatch,
    *,
    force_bad_padding: bool = False,
) -> None:
    class _FakeSignatureError(Exception):
        pass

    class _FakeSHA256:
        pass

    class _FakePBKDF2HMAC:
        def __init__(
            self,
            *,
            algorithm: object,
            length: int,
            salt: bytes,
            iterations: int,
        ) -> None:
            self._length = length
            self._salt = salt
            self._iterations = iterations

        def derive(self, key_material: bytes) -> bytes:
            return hashlib.pbkdf2_hmac(
                "sha256",
                key_material,
                self._salt,
                self._iterations,
                dklen=self._length,
            )

    class _FakeArgon2id:
        def __init__(
            self,
            *,
            salt: bytes,
            length: int,
            iterations: int,
            lanes: int,
            memory_cost: int,
        ) -> None:
            self._salt = salt
            self._length = length
            self._iterations = iterations
            self._lanes = lanes
            self._memory_cost = memory_cost

        def derive(self, key_material: bytes) -> bytes:
            tag = f"{self._iterations}:{self._lanes}:{self._memory_cost}".encode("ascii")
            return hashlib.pbkdf2_hmac(
                "sha256",
                key_material,
                self._salt + tag,
                1,
                dklen=self._length,
            )

    class _FakeHKDFExpand:
        def __init__(self, *, algorithm: object, length: int, info: bytes) -> None:
            self._length = length
            self._info = info

        def derive(self, key_material: bytes) -> bytes:
            okm = b""
            prev = b""
            counter = 1
            while len(okm) < self._length:
                prev = std_hmac.new(
                    key_material,
                    prev + self._info + bytes([counter]),
                    hashlib.sha256,
                ).digest()
                okm += prev
                counter += 1
            return okm[: self._length]

    class _FakeHMAC:
        def __init__(self, key: bytes, algorithm: object) -> None:
            self._hmac = std_hmac.new(key, digestmod=hashlib.sha256)

        def update(self, data: bytes) -> None:
            self._hmac.update(data)

        def verify(self, signature: bytes) -> None:
            if not std_hmac.compare_digest(self._hmac.digest(), signature):
                raise _FakeSignatureError("Signature did not match digest.")

    class _FakeAES:
        def __init__(self, key: bytes) -> None:
            self.key = key

    class _FakeCBC:
        def __init__(self, iv: bytes) -> None:
            self.iv = iv

    class _FakeDecryptor:
        def __init__(self, key: bytes, iv: bytes) -> None:
            self._key = key
            self._iv = iv
            self._buf = bytearray()

        def update(self, data: bytes) -> bytes:
            self._buf.extend(data)
            return b""

        def finalize(self) -> bytes:
            return _xor_keystream(self._key, self._iv, bytes(self._buf))

    class _FakeCipher:
        def __init__(self, algorithm: _FakeAES, mode: _FakeCBC) -> None:
            self._algorithm = algorithm
            self._mode = mode

        def decryptor(self) -> _FakeDecryptor:
            return _FakeDecryptor(self._algorithm.key, self._mode.iv)

    class _FakeUnpadder:
        def __init__(self, block_size: int) -> None:
            self._block_size = block_size
            self._buf = bytearray()

        def update(self, data: bytes) -> bytes:
            self._buf.extend(data)
            return b""

        def finalize(self) -> bytes:
            if force_bad_padding:
                raise ValueError("Invalid padding bytes.")
            return _pkcs7_unpad(bytes(self._buf), self._block_size)

    class _FakePKCS7:
        def __init__(self, size: int) -> None:
            self._block_size = size // 8

        def unpadder(self) -> _FakeUnpadder:
            return _FakeUnpadder(self._block_size)

    def _mod(name: str, **attrs: object) -> ModuleType:
        mod = ModuleType(name)
        for key, value in attrs.items():
            setattr(mod, key, value)
        return mod

    hashes_mod = _mod("cryptography.hazmat.primitives.hashes", SHA256=_FakeSHA256)
    hmac_mod = _mod("cryptography.hazmat.primitives.hmac", HMAC=_FakeHMAC)
    pbkdf2_mod = _mod(
        "cryptography.hazmat.primitives.kdf.pbkdf2",
        PBKDF2HMAC=_FakePBKDF2HMAC,
    )
    argon2_mod = _mod(
        "cryptography.hazmat.primitives.kdf.argon2",
        Argon2id=_FakeArgon2id,
    )
    hkdf_mod = _mod(
        "cryptography.hazmat.primitives.kdf.hkdf",
        HKDFExpand=_FakeHKDFExpand,
    )
    kdf_mod = _mod(
        "cryptography.hazmat.primitives.kdf",
        pbkdf2=pbkdf2_mod,
        argon2=argon2_mod,
        hkdf=hkdf_mod,
    )
    alg_mod = _mod("cryptography.hazmat.primitives.ciphers.algorithms", AES=_FakeAES)
    modes_mod = _mod("cryptography.hazmat.primitives.ciphers.modes", CBC=_FakeCBC)
    ciphers_mod = _mod(
        "cryptography.hazmat.primitives.ciphers",
        Cipher=_FakeCipher,
        algorithms=alg_mod,
        modes=modes_mod,
    )
    padding_mod = _mod("cryptography.hazmat.primitives.padding", PKCS7=_FakePKCS7)
    primitives_mod = _mod(
        "cryptography.hazmat.primitives",
        hashes=hashes_mod,
        hmac=hmac_mod,
        kdf=kdf_mod,
        ciphers=ciphers_mod,
        padding=padding_mod,
    )
    hazmat_mod = _mod("cryptography.hazmat", primitives=primitives_mod)
    exceptions_mod = _mod("cryptography.exceptions", InvalidSignature=_FakeSignatureError)
    root_mod = _mod("cryptography", hazmat=hazmat_mod, exceptions=exceptions_mod)

    modules = {
        "cryptography": root_mod,
        "cryptography.exceptions": exceptions_mod,
        "cryptography.hazmat": hazmat_mod,
        "cryptography.hazmat.primitives": primitives_mod,
        "cryptography.hazmat.primitives.hashes": hashes_mod,
        "cryptography.hazmat.primitives.hmac": hmac_mod,
        "cryptography.hazmat.primitives.kdf": kdf_mod,
        "cryptography.hazmat.primitives.kdf.pbkdf2": pbkdf2_mod,
        "cryptography.hazmat.primitives.kdf.argon2": argon2_mod,
        "cryptography.hazmat.primitives.kdf.hkdf": hkdf_mod,
        "cryptography.hazmat.primitives.ciphers": ciphers_mod,
        "cryptography.hazmat.primitives.ciphers.algorithms": alg_mod,
        "cryptography.hazmat.primitives.ciphers.modes": modes_mod,
        "cryptography.hazmat.primitives.padding": padding_mod,
    }
    for name, mod in modules.items():
        monkeypatch.setitem(sys.modules, name, mod)


def _derive_bw_keys(master_password: str, salt: str, iterations: int) -> tuple[bytes, bytes]:
    master_key = hashlib.pbkdf2_hmac(
        "sha256",
        master_password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
        dklen=32,
    )
    enc_key = std_hmac.new(master_key, b"enc\x01", hashlib.sha256).digest()
    mac_key = std_hmac.new(master_key, b"mac\x01", hashlib.sha256).digest()
    return enc_key, mac_key


def _make_bw_cipher_string(
    plaintext: bytes,
    *,
    enc_key: bytes,
    mac_key: bytes,
    iv: bytes = b"0123456789abcdef",
) -> str:
    ct = _xor_keystream(enc_key, iv, _pkcs7_pad(plaintext))
    mac = std_hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    iv_b64 = base64.b64encode(iv).decode("ascii")
    ct_b64 = base64.b64encode(ct).decode("ascii")
    mac_b64 = base64.b64encode(mac).decode("ascii")
    return f"2.{iv_b64}|{ct_b64}|{mac_b64}"


def _make_bw_encrypted_payload(
    vault_obj: object,
    *,
    master_password: str | None = None,
    salt: str = "alice@example.com",
    iterations: int = 100,
) -> dict[str, object]:
    resolved = "correct-horse" if master_password is None else master_password
    enc_key, mac_key = _derive_bw_keys(resolved, salt, iterations)
    validation = _make_bw_cipher_string(b"validation-uuid", enc_key=enc_key, mac_key=mac_key)
    data = _make_bw_cipher_string(
        json.dumps(vault_obj).encode("utf-8"),
        enc_key=enc_key,
        mac_key=mac_key,
        iv=b"fedcba9876543210",
    )
    return {
        "encrypted": True,
        "passwordProtected": True,
        "kdfType": 0,
        "salt": salt,
        "kdfIterations": iterations,
        "encKeyValidation_DO_NOT_EDIT": validation,
        "data": data,
    }


def _derive_bw_argon2_keys(
    master_password: str,
    salt: str,
    iterations: int,
    memory_mib: int,
    parallelism: int,
) -> tuple[bytes, bytes]:
    salt_bytes = hashlib.sha256(salt.encode("utf-8")).digest()
    tag = f"{iterations}:{parallelism}:{memory_mib * 1024}".encode("ascii")
    master_key = hashlib.pbkdf2_hmac(
        "sha256",
        master_password.encode("utf-8"),
        salt_bytes + tag,
        1,
        dklen=32,
    )
    enc_key = std_hmac.new(master_key, b"enc\x01", hashlib.sha256).digest()
    mac_key = std_hmac.new(master_key, b"mac\x01", hashlib.sha256).digest()
    return enc_key, mac_key


def _make_bw_argon2_encrypted_payload(
    vault_obj: object,
    *,
    master_password: str | None = None,
    salt: str = "alice@example.com",
    iterations: int = 3,
    memory_mib: int = 64,
    parallelism: int = 4,
) -> dict[str, object]:
    resolved = "correct-horse" if master_password is None else master_password
    enc_key, mac_key = _derive_bw_argon2_keys(resolved, salt, iterations, memory_mib, parallelism)
    validation = _make_bw_cipher_string(b"validation-uuid", enc_key=enc_key, mac_key=mac_key)
    data = _make_bw_cipher_string(
        json.dumps(vault_obj).encode("utf-8"),
        enc_key=enc_key,
        mac_key=mac_key,
        iv=b"fedcba9876543210",
    )
    return {
        "encrypted": True,
        "passwordProtected": True,
        "kdfType": 1,
        "salt": salt,
        "kdfIterations": iterations,
        "kdfMemory": memory_mib,
        "kdfParallelism": parallelism,
        "encKeyValidation_DO_NOT_EDIT": validation,
        "data": data,
    }


class TestParse1PasswordCsv:
    def test_valid_csv_case_insensitive_and_url_fallback(self, tmp_path: Path) -> None:
        export_file = tmp_path / "1p.csv"
        export_file.write_text(
            "title,url,username,password\n"
            "GitHub,https://github.com,alice,pw1\n"
            ",https://gitlab.com,bob,pw2\n"
            ",,,pw3\n"
            "Empty,https://example.com,carol,\n",
            encoding="utf-8",
        )

        entries = parse_1password_csv(export_file)
        assert entries == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
            AuditEntry(name="https://gitlab.com", username="bob", password="pw2"),
            AuditEntry(name="", username="", password="pw3"),
        ]

    def test_missing_password_column_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "1p_missing.csv"
        export_file.write_text("Title,Url,Username\nGitHub,https://github.com,alice\n")

        with pytest.raises(ValueError, match="Password"):
            parse_1password_csv(export_file)

    def test_empty_file_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "empty.csv"
        export_file.write_text("", encoding="utf-8")

        with pytest.raises(ValueError, match="Password"):
            parse_1password_csv(export_file)


class TestParse1Password1Pux:
    def test_valid_1pux(self, tmp_path: Path) -> None:
        pux_file = tmp_path / "export.1pux"
        payload = {
            "accounts": [
                {
                    "vaults": [
                        {
                            "items": [
                                {
                                    "overview": {"title": "GitHub"},
                                    "details": {
                                        "loginFields": [
                                            {"designation": "username", "value": "alice"},
                                            {"designation": "password", "value": "pw1"},
                                        ]
                                    },
                                },
                                {
                                    "overview": {},
                                    "details": {
                                        "loginFields": [
                                            "not-a-dict",
                                            {"designation": "username", "value": None},
                                            {"designation": "other", "value": "ignored"},
                                            {"designation": "password", "value": "pw2"},
                                            {"designation": "password", "value": "ignored-dup"},
                                        ]
                                    },
                                },
                                {
                                    "overview": {"title": "Note"},
                                    "details": {"notesPlain": "hello"},
                                },
                                {
                                    "overview": {"title": "EmptyPw"},
                                    "details": {
                                        "loginFields": [
                                            {"designation": "username", "value": "bob"},
                                            {"designation": "password", "value": ""},
                                        ]
                                    },
                                },
                                {
                                    "overview": {"title": "NoDetails"},
                                    "details": "bad",
                                },
                                "not-a-dict",
                            ]
                        }
                    ]
                }
            ]
        }
        with zipfile.ZipFile(pux_file, "w") as zf:
            zf.writestr("export.data", json.dumps(payload))

        entries = parse_1password_1pux(pux_file)
        assert entries == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
            AuditEntry(name="", username="", password="pw2"),
        ]

    def test_bad_zip_raises_value_error(self, tmp_path: Path) -> None:
        bad_zip = tmp_path / "bad.1pux"
        bad_zip.write_bytes(b"not a zip")

        with pytest.raises(ValueError, match="ZIP"):
            parse_1password_1pux(bad_zip)

    def test_missing_export_data_raises_value_error(self, tmp_path: Path) -> None:
        pux_file = tmp_path / "no_data.1pux"
        with zipfile.ZipFile(pux_file, "w") as zf:
            zf.writestr("other.txt", "hi")

        with pytest.raises(ValueError, match="export.data"):
            parse_1password_1pux(pux_file)

    @pytest.mark.parametrize("raw_bytes", [b"\xff\xfe", b"{bad json"])
    def test_invalid_utf8_or_json_raises_value_error(
        self, tmp_path: Path, raw_bytes: bytes
    ) -> None:
        pux_file = tmp_path / "bad_json.1pux"
        with zipfile.ZipFile(pux_file, "w") as zf:
            zf.writestr("export.data", raw_bytes)

        with pytest.raises(ValueError, match="1PUX"):
            parse_1password_1pux(pux_file)

    @pytest.mark.parametrize(
        "payload",
        [
            [],
            {},
            {"accounts": "not-a-list"},
            {"accounts": ["not-a-dict"]},
            {"accounts": [{"vaults": "not-a-list"}]},
            {"accounts": [{"vaults": ["not-a-dict"]}]},
            {"accounts": [{"vaults": [{"items": "not-a-list"}]}]},
        ],
    )
    def test_malformed_structure_raises_value_error(self, tmp_path: Path, payload: object) -> None:
        pux_file = tmp_path / "malformed.1pux"
        with zipfile.ZipFile(pux_file, "w") as zf:
            zf.writestr("export.data", json.dumps(payload))

        with pytest.raises(ValueError, match="1PUX"):
            parse_1password_1pux(pux_file)


class TestParseBrowserAndAppleCsv:
    def test_chrome_csv_with_name_and_fallback(self, tmp_path: Path) -> None:
        export_file = tmp_path / "chrome.csv"
        export_file.write_text(
            "name,url,username,password\n"
            "GitHub,https://github.com,alice,pw1\n"
            ",https://gitlab.com,bob,pw2\n"
            "Empty,https://example.com,carol,\n",
            encoding="utf-8",
        )
        assert parse_chrome_csv(export_file) == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
            AuditEntry(name="https://gitlab.com", username="bob", password="pw2"),
        ]

    def test_chrome_csv_without_name_column(self, tmp_path: Path) -> None:
        export_file = tmp_path / "chrome_no_name.csv"
        export_file.write_text(
            "url,username,password\nhttps://github.com,alice,pw1\n",
            encoding="utf-8",
        )
        assert parse_chrome_csv(export_file) == [
            AuditEntry(name="https://github.com", username="alice", password="pw1"),
        ]

    def test_chrome_csv_missing_password_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "chrome_bad.csv"
        export_file.write_text("name,url,username\nGitHub,https://github.com,alice\n")
        with pytest.raises(ValueError, match="password"):
            parse_chrome_csv(export_file)

    def test_firefox_csv(self, tmp_path: Path) -> None:
        export_file = tmp_path / "firefox.csv"
        export_file.write_text(
            "url,username,password,httpRealm,formActionOrigin,guid\n"
            "https://github.com,alice,pw1,,,g1\n"
            "https://empty.com,bob,,,,g2\n",
            encoding="utf-8",
        )
        assert parse_firefox_csv(export_file) == [
            AuditEntry(name="https://github.com", username="alice", password="pw1"),
        ]

    def test_firefox_csv_missing_password_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "firefox_bad.csv"
        export_file.write_text("url,username\nhttps://github.com,alice\n")
        with pytest.raises(ValueError, match="password"):
            parse_firefox_csv(export_file)

    def test_apple_csv_with_title_and_url_fallback(self, tmp_path: Path) -> None:
        export_file = tmp_path / "apple.csv"
        export_file.write_text(
            "Title,URL,Username,Password,Notes,OTPAuth\n"
            "GitHub,https://github.com,alice,pw1,,\n"
            ",https://icloud.com,bob,pw2,,\n"
            "Blank,https://example.com,carol,,,\n",
            encoding="utf-8",
        )
        assert parse_apple_csv(export_file) == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
            AuditEntry(name="https://icloud.com", username="bob", password="pw2"),
        ]

    def test_apple_csv_missing_password_raises_value_error(self, tmp_path: Path) -> None:
        export_file = tmp_path / "apple_bad.csv"
        export_file.write_text("Title,URL,Username\nGitHub,https://github.com,alice\n")
        with pytest.raises(ValueError, match="Password"):
            parse_apple_csv(export_file)


class TestParseBitwardenEncryptedJson:
    def test_missing_cryptography_raises_runtime_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setitem(sys.modules, "cryptography", None)
        export_file = tmp_path / "bw_enc.json"
        export_file.write_text("{}", encoding="utf-8")

        with pytest.raises(RuntimeError, match=r"uv pip install 'pwned\[crypto\]'"):
            parse_bitwarden_encrypted_json(export_file, master_password="pw")

    def test_valid_encrypted_json_decrypts_and_parses_items(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        payload = _make_bw_encrypted_payload(
            {
                "items": [
                    {"name": "GitHub", "login": {"username": "alice", "password": "pw1"}},
                    {"name": "Note", "login": None},
                    {"name": "Empty", "login": {"username": "bob", "password": ""}},
                ]
            },
            master_password="secret-password",
        )
        export_file = tmp_path / "bw_enc.json"
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        entries = parse_bitwarden_encrypted_json(export_file, master_password="secret-password")
        assert entries == [AuditEntry(name="GitHub", username="alice", password="pw1")]

    def test_invalid_json_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        export_file = tmp_path / "bad.json"
        export_file.write_text("{invalid", encoding="utf-8")

        with pytest.raises(ValueError, match="Invalid JSON"):
            parse_bitwarden_encrypted_json(export_file, master_password="pw")

    @pytest.mark.parametrize(
        "mutator",
        [
            lambda d: [],
            lambda d: {**d, "encrypted": False},
            lambda d: {**d, "passwordProtected": False},
            lambda d: {**d, "kdfType": 2},
            lambda d: {**d, "kdfType": False},
            lambda d: {**d, "salt": ""},
            lambda d: {**d, "kdfIterations": 0},
            lambda d: {**d, "kdfIterations": True},
            lambda d: {**d, "encKeyValidation_DO_NOT_EDIT": ""},
            lambda d: {**d, "data": ""},
        ],
    )
    def test_invalid_metadata_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutator: object
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        base = _make_bw_encrypted_payload({"items": []})
        mutated = mutator(base)  # type: ignore[operator]
        export_file = tmp_path / "invalid_meta.json"
        export_file.write_text(json.dumps(mutated), encoding="utf-8")

        with pytest.raises(ValueError):
            parse_bitwarden_encrypted_json(export_file, master_password="correct-horse")

    @pytest.mark.parametrize(
        ("field", "value", "message"),
        [
            (
                "encKeyValidation_DO_NOT_EDIT",
                "S3CRET-hunter2.zzz",
                "Unsupported Bitwarden cipher type.",
            ),
            ("data", "31415926535.zzz", "Unsupported Bitwarden cipher type."),
            ("data", "7.zzz", "Unsupported Bitwarden cipher type: '7'."),
            ("kdfType", "S3CRET-hunter2", "Unsupported Bitwarden KDF type ("),
            ("kdfType", ["S3CRET-hunter2"], "Unsupported Bitwarden KDF type ("),
            ("kdfType", 31415926535, "Unsupported Bitwarden KDF type ("),
            ("kdfType", 2, "Unsupported Bitwarden KDF type: 2 ("),
        ],
    )
    def test_unsupported_type_errors_quote_only_small_integers(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        field: str,
        value: object,
        message: str,
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        payload = {**_make_bw_encrypted_payload({"items": []}), field: value}
        export_file = tmp_path / "bw_enc.json"
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(ValueError) as excinfo:
            parse_bitwarden_encrypted_json(export_file, master_password="correct-horse")

        text = str(excinfo.value)
        assert text.startswith(message)
        assert "S3CRET" not in text
        assert "31415926535" not in text

    def test_valid_argon2id_encrypted_json_decrypts_and_parses_items(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        payload = _make_bw_argon2_encrypted_payload(
            {
                "items": [
                    {"name": "GitHub", "login": {"username": "alice", "password": "pw1"}},
                ]
            },
            master_password="argon-password",
            iterations=3,
            memory_mib=64,
            parallelism=4,
        )
        export_file = tmp_path / "bw_argon2.json"
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        entries = parse_bitwarden_encrypted_json(export_file, master_password="argon-password")
        assert entries == [AuditEntry(name="GitHub", username="alice", password="pw1")]

    @pytest.mark.parametrize(
        "mutator",
        [
            lambda d: {**d, "kdfMemory": None},
            lambda d: {**d, "kdfMemory": 0},
            lambda d: {**d, "kdfMemory": -16},
            lambda d: {**d, "kdfMemory": True},
            lambda d: {**d, "kdfMemory": "64"},
            lambda d: {**d, "kdfParallelism": None},
            lambda d: {**d, "kdfParallelism": 0},
            lambda d: {**d, "kdfParallelism": -1},
            lambda d: {**d, "kdfParallelism": True},
            lambda d: {**d, "kdfParallelism": "4"},
        ],
    )
    def test_argon2id_invalid_parameters_raise_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutator: object
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        base = _make_bw_argon2_encrypted_payload({"items": []})
        mutated = mutator(base)  # type: ignore[operator]
        export_file = tmp_path / "invalid_argon2.json"
        export_file.write_text(json.dumps(mutated), encoding="utf-8")

        with pytest.raises(ValueError, match="kdfMemory|kdfParallelism"):
            parse_bitwarden_encrypted_json(export_file, master_password="correct-horse")

    def test_argon2id_wrong_master_password_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        payload = _make_bw_argon2_encrypted_payload({"items": []}, master_password="right-pw")
        export_file = tmp_path / "argon2_wrong_pw.json"
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(ValueError, match="password|corrupt"):
            parse_bitwarden_encrypted_json(export_file, master_password="wrong-pw")

    @pytest.mark.parametrize(
        "bad_cipher",
        [
            "no-dot",
            "0.AAAA|BBBB|CCCC",
            "2.only|two",
            "2.not!base64|BBBB|CCCC",
            "2.||",
        ],
    )
    def test_malformed_cipher_string_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_cipher: str
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        payload = _make_bw_encrypted_payload({"items": []})
        payload["encKeyValidation_DO_NOT_EDIT"] = bad_cipher
        export_file = tmp_path / "bad_cipher.json"
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(ValueError):
            parse_bitwarden_encrypted_json(export_file, master_password="correct-horse")

    def test_wrong_master_password_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        payload = _make_bw_encrypted_payload({"items": []}, master_password="right-password")
        export_file = tmp_path / "wrong_pw.json"
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(ValueError, match="^Invalid master password or corrupted"):
            parse_bitwarden_encrypted_json(export_file, master_password="wrong-password")

    def test_tampered_data_mac_mismatch_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        payload = _make_bw_encrypted_payload({"items": []})
        iv_b64, ct_b64, mac_b64 = str(payload["data"]).removeprefix("2.").split("|")
        tampered_mac = base64.b64encode(b"\x00" * 32).decode("ascii")
        assert tampered_mac != mac_b64
        payload["data"] = f"2.{iv_b64}|{ct_b64}|{tampered_mac}"
        export_file = tmp_path / "tampered.json"
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(ValueError, match="master password is correct, but the vault data"):
            parse_bitwarden_encrypted_json(export_file, master_password="correct-horse")

    def test_bad_padding_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch, force_bad_padding=True)
        payload = _make_bw_encrypted_payload({"items": []})
        export_file = tmp_path / "bad_pad.json"
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(ValueError, match="^Malformed encrypted data"):
            parse_bitwarden_encrypted_json(export_file, master_password="correct-horse")

    def test_unexpected_decryption_error_is_not_blamed_on_the_password(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch)

        def unsupported(*args: object) -> None:
            raise RuntimeError("AES is not available")

        monkeypatch.setattr(
            sys.modules["cryptography.hazmat.primitives.ciphers"], "Cipher", unsupported
        )
        export_file = tmp_path / "export.json"
        export_file.write_text(
            json.dumps(_make_bw_encrypted_payload({"items": []})), encoding="utf-8"
        )

        with pytest.raises(RuntimeError, match="AES is not available"):
            parse_bitwarden_encrypted_json(export_file, master_password="correct-horse")

    def test_invalid_decrypted_json_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        enc_key, mac_key = _derive_bw_keys("correct-horse", "alice@example.com", 100)
        payload = {
            "encrypted": True,
            "passwordProtected": True,
            "kdfType": 0,
            "salt": "alice@example.com",
            "kdfIterations": 100,
            "encKeyValidation_DO_NOT_EDIT": _make_bw_cipher_string(
                b"ok", enc_key=enc_key, mac_key=mac_key
            ),
            "data": _make_bw_cipher_string(
                b"{not-json", enc_key=enc_key, mac_key=mac_key, iv=b"fedcba9876543210"
            ),
        }
        export_file = tmp_path / "bad_inner.json"
        export_file.write_text(json.dumps(payload), encoding="utf-8")

        with pytest.raises(ValueError, match="Invalid JSON"):
            parse_bitwarden_encrypted_json(export_file, master_password="correct-horse")


class TestLoadExportNewSources:
    def test_dispatches_1password_csv(self, tmp_path: Path) -> None:
        p = tmp_path / "1p.csv"
        p.write_text("Title,Url,Username,Password\nSite,https://s.test,u,p\n", encoding="utf-8")
        assert load_export(p, source="1password-csv") == [
            AuditEntry(name="Site", username="u", password="p")
        ]

    def test_dispatches_1password_1pux(self, tmp_path: Path) -> None:
        p = tmp_path / "1p.1pux"
        payload = {
            "accounts": [
                {
                    "vaults": [
                        {
                            "items": [
                                {
                                    "overview": {"title": "Site"},
                                    "details": {
                                        "loginFields": [
                                            {"designation": "username", "value": "u"},
                                            {"designation": "password", "value": "p"},
                                        ]
                                    },
                                }
                            ]
                        }
                    ]
                }
            ]
        }
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("export.data", json.dumps(payload))
        assert load_export(p, source="1password-1pux") == [
            AuditEntry(name="Site", username="u", password="p")
        ]

    def test_dispatches_chrome_csv(self, tmp_path: Path) -> None:
        p = tmp_path / "chrome.csv"
        p.write_text("name,url,username,password\nSite,https://s.test,u,p\n", encoding="utf-8")
        assert load_export(p, source="chrome-csv") == [
            AuditEntry(name="Site", username="u", password="p")
        ]

    def test_dispatches_firefox_csv(self, tmp_path: Path) -> None:
        p = tmp_path / "firefox.csv"
        p.write_text("url,username,password\nhttps://s.test,u,p\n", encoding="utf-8")
        assert load_export(p, source="firefox-csv") == [
            AuditEntry(name="https://s.test", username="u", password="p")
        ]

    def test_dispatches_apple_csv(self, tmp_path: Path) -> None:
        p = tmp_path / "apple.csv"
        p.write_text("Title,URL,Username,Password\nSite,https://s.test,u,p\n", encoding="utf-8")
        assert load_export(p, source="apple-csv") == [
            AuditEntry(name="Site", username="u", password="p")
        ]

    def test_dispatches_bitwarden_encrypted_json(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_fake_cryptography(monkeypatch)
        p = tmp_path / "bw_enc.json"
        payload = _make_bw_encrypted_payload(
            {"items": [{"name": "Site", "login": {"username": "u", "password": "p"}}]},
            master_password="pw",
        )
        p.write_text(json.dumps(payload), encoding="utf-8")
        assert load_export(p, source="bitwarden-encrypted-json", master_password="pw") == [
            AuditEntry(name="Site", username="u", password="p")
        ]

    def test_bitwarden_encrypted_json_without_master_password_raises_value_error(
        self, tmp_path: Path
    ) -> None:
        p = tmp_path / "bw_enc.json"
        p.write_text("{}", encoding="utf-8")
        with pytest.raises(ValueError, match="master_password"):
            load_export(p, source="bitwarden-encrypted-json", master_password=None)


class TestPasswordReuseAndProtocol:
    def test_audit_entries_accepts_password_checker_protocol(self) -> None:
        class _OfflineChecker:
            def check_password(
                self, password: str, *, ntlm: bool = False, pad: bool = False
            ) -> int:
                return {"leaked": 7}.get(password, 0)

            def check_hash(self, hash_hex: str, *, ntlm: bool = False, pad: bool = False) -> int:
                return 0

        entries = [
            AuditEntry(name="SiteA", username="u1", password="leaked"),
            AuditEntry(name="SiteB", username="u2", password="safe"),
        ]
        summary = audit_entries(entries, _OfflineChecker())
        assert summary.findings == [AuditFinding(name="SiteA", username="u1", pwn_count=7)]

    def test_check_reuse_groups_labels_and_sorting(self) -> None:
        entries = [
            AuditEntry(name="Beta", username="b", password="pw_count2_pwn0"),
            AuditEntry(name="Alpha", username="a", password="pw_count2_pwn0"),
            AuditEntry(name="Gamma", username="", password="pw_count2_pwn50"),
            AuditEntry(name="", username="delta", password="pw_count2_pwn50"),
            AuditEntry(name="", username="", password="pw_count3_pwn10"),
            AuditEntry(name="One", username="u1", password="pw_count3_pwn10"),
            AuditEntry(name="Two", username="u2", password="pw_count3_pwn10"),
            AuditEntry(name="Unique", username="u3", password="unique_pw"),
        ]
        counts = {
            "pw_count2_pwn0": 0,
            "pw_count2_pwn50": 50,
            "pw_count3_pwn10": 10,
            "unique_pw": 0,
        }
        client = MagicMock(spec=PwnedPasswordsClient)
        client.check_password.side_effect = lambda pw, **_: counts[pw]

        summary = audit_entries(entries, client, check_reuse=True)

        assert summary.reused_groups == [
            ReuseGroup(
                entries=["<unnamed>", "One (u1)", "Two (u2)"],
                count=3,
                pwn_count=10,
            ),
            ReuseGroup(
                entries=["Gamma", "delta"],
                count=2,
                pwn_count=50,
            ),
            ReuseGroup(
                entries=["Beta (b)", "Alpha (a)"],
                count=2,
                pwn_count=0,
            ),
        ]
        serialized = summary.model_dump_json()
        for pw in counts:
            assert pw not in serialized

    def test_check_reuse_tiebreaker_by_entries(self) -> None:
        entries = [
            AuditEntry(name="Zebra", username="", password="pw1"),
            AuditEntry(name="Yak", username="", password="pw1"),
            AuditEntry(name="Apple", username="", password="pw2"),
            AuditEntry(name="Banana", username="", password="pw2"),
        ]
        client = MagicMock(spec=PwnedPasswordsClient)
        client.check_password.return_value = 0

        summary = audit_entries(entries, client, check_reuse=True)
        assert [g.entries for g in summary.reused_groups] == [
            ["Apple", "Banana"],
            ["Zebra", "Yak"],
        ]


class TestAsyncAuditEntries:
    def test_invalid_threshold_raises_value_error(self) -> None:
        client = MagicMock(spec=AsyncPwnedPasswordsClient)

        async def _run() -> None:
            with pytest.raises(ValueError, match="threshold"):
                await async_audit_entries([], client, threshold=0)

        asyncio.run(_run())

    def test_invalid_concurrency_raises_value_error(self) -> None:
        client = MagicMock(spec=AsyncPwnedPasswordsClient)

        async def _run() -> None:
            with pytest.raises(ValueError, match="concurrency"):
                await async_audit_entries([], client, concurrency=0)

        asyncio.run(_run())

    def test_empty_entries(self) -> None:
        client = MagicMock(spec=AsyncPwnedPasswordsClient)

        async def _run() -> None:
            summary = await async_audit_entries([], client)
            assert summary == AuditSummary(
                total_entries=0,
                unique_passwords=0,
                compromised_entries=0,
                findings=[],
                reused_groups=[],
            )

        asyncio.run(_run())

    def test_dedup_threshold_reuse_matches_sync(self) -> None:
        entries = [
            AuditEntry(name="Zeta", username="u1", password="reused-weak-password"),
            AuditEntry(name="Alpha", username="u2", password="reused-weak-password"),
            AuditEntry(name="Beta", username="u3", password="very-weak-password"),
            AuditEntry(name="Safe", username="u4", password="unique-strong-password"),
            AuditEntry(name="BelowThreshold", username="u5", password="rare-password"),
        ]
        counts = {
            "reused-weak-password": 100,
            "very-weak-password": 500,
            "unique-strong-password": 0,
            "rare-password": 4,
        }

        class _FakeAsyncClient:
            def __init__(self) -> None:
                self.calls: list[tuple[str, bool, bool]] = []

            async def check_password(
                self, password: str, *, ntlm: bool = False, pad: bool = False
            ) -> int:
                self.calls.append((password, ntlm, pad))
                return counts[password]

        async_client = _FakeAsyncClient()
        sync_client = MagicMock(spec=PwnedPasswordsClient)
        sync_client.check_password.side_effect = lambda pw, **_: counts[pw]

        async def _run() -> AuditSummary:
            return await async_audit_entries(
                entries,
                async_client,  # type: ignore[arg-type]
                threshold=5,
                ntlm=True,
                pad=False,
                check_reuse=True,
                concurrency=2,
            )

        async_summary = asyncio.run(_run())
        sync_summary = audit_entries(
            entries,
            sync_client,
            threshold=5,
            ntlm=True,
            pad=False,
            check_reuse=True,
        )
        assert async_summary == sync_summary
        assert len(async_client.calls) == 4

    def test_concurrency_bounded_by_semaphore(self) -> None:
        entries = [AuditEntry(name=f"S{i}", username="u", password=f"pw{i}") for i in range(6)]
        in_flight = 0
        max_in_flight = 0

        class _BoundedAsyncClient:
            async def check_password(
                self, password: str, *, ntlm: bool = False, pad: bool = False
            ) -> int:
                nonlocal in_flight, max_in_flight
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
                await asyncio.sleep(0.01)
                in_flight -= 1
                return 0

        async def _run() -> AuditSummary:
            return await async_audit_entries(
                entries,
                _BoundedAsyncClient(),  # type: ignore[arg-type]
                concurrency=2,
            )

        summary = asyncio.run(_run())
        assert summary.unique_passwords == 6
        assert max_in_flight <= 2
        assert max_in_flight == 2

    def test_with_real_async_pwned_passwords_client(self, httpx_mock: HTTPXMock) -> None:
        pw_hash = hashlib.sha1(b"password").hexdigest().upper()
        prefix, suffix = pw_hash[:5], pw_hash[5:]
        httpx_mock.add_response(
            url=f"https://api.pwnedpasswords.com/range/{prefix}",
            text=f"{suffix}:321\n",
        )
        entries = [
            AuditEntry(name="Site1", username="a", password="password"),
            AuditEntry(name="Site2", username="b", password="password"),
        ]

        async def _run() -> AuditSummary:
            async with AsyncPwnedPasswordsClient(user_agent="test-agent") as client:
                return await async_audit_entries(entries, client, check_reuse=True)

        summary = asyncio.run(_run())
        assert summary.total_entries == 2
        assert summary.unique_passwords == 1
        assert summary.compromised_entries == 2
        assert summary.reused_groups == [
            ReuseGroup(entries=["Site1 (a)", "Site2 (b)"], count=2, pwn_count=321)
        ]


class TestParsePwdump:
    def test_valid_pwdump_file(self, tmp_path: Path) -> None:
        dump_file = tmp_path / "hashes.txt"
        dump_file.write_text(
            "# comment\n"
            "[*] Dumping Domain Credentials\n"
            "\n"
            "CORP\\alice:1001:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n"
            "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
            "invalid:line\n",
            encoding="utf-8",
        )
        entries = parse_pwdump(dump_file)
        assert entries == [
            AuditEntry(
                name="CORP",
                username="alice",
                password="8846F7EAEE8FB117AD06BDD830B7586C",
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="",
                username="Administrator",
                password="31D6CFE0D16AE931B73C59D7E0C089C0",
                is_hash=True,
                hash_type="ntlm",
            ),
        ]

    def test_empty_pwdump_file(self, tmp_path: Path) -> None:
        dump_file = tmp_path / "empty.txt"
        dump_file.write_text("", encoding="utf-8")
        assert parse_pwdump(dump_file) == []


class TestParseLastPassDashlaneProtonPassCsv:
    def test_lastpass_csv_valid_and_missing_col(self, tmp_path: Path) -> None:
        lp_file = tmp_path / "lastpass.csv"
        lp_file.write_text(
            "url,username,password,extra,name,grouping,fav\n"
            "https://github.com,alice,pw1,,GitHub,Dev,0\n"
            "https://gitlab.com,bob,pw2,,,Dev,0\n"
            "https://empty.test,carol,, ,Empty,Dev,0\n",
            encoding="utf-8",
        )
        assert parse_lastpass_csv(lp_file) == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
            AuditEntry(name="https://gitlab.com", username="bob", password="pw2"),
        ]

        bad_file = tmp_path / "lp_bad.csv"
        bad_file.write_text("url,username,name\nhttps://a.test,alice,A\n", encoding="utf-8")
        with pytest.raises(ValueError, match="LastPass CSV"):
            parse_lastpass_csv(bad_file)

    def test_dashlane_csv_valid_and_missing_col(self, tmp_path: Path) -> None:
        dl_file = tmp_path / "dashlane.csv"
        dl_file.write_text(
            "username,username2,username3,title,password,note,url,domain\n"
            "alice,,,GitHub,pw1,,https://github.com,github.com\n"
            ",bob,, ,pw2,,https://gitlab.com,gitlab.com\n"
            ",,,GitLab,pw3,,https://b.test,b.test\n",
            encoding="utf-8",
        )
        # Ensure blank title falls back to domain, then url; username falls back to login/username2
        dl_fallback = tmp_path / "dashlane_fb.csv"
        dl_fallback.write_text(
            "title,domain,url,username,login,username2,password\n"
            ",example.com,https://example.com,,bob_login,,pw1\n"
            ",,https://onlyurl.test,,,carol2,pw2\n"
            "Site,site.com,https://site.com,alice,,,pw3\n"
            "Empty,e.com,https://e.com,dave,,,\n",
            encoding="utf-8",
        )
        assert parse_dashlane_csv(dl_fallback) == [
            AuditEntry(name="example.com", username="bob_login", password="pw1"),
            AuditEntry(name="https://onlyurl.test", username="carol2", password="pw2"),
            AuditEntry(name="Site", username="alice", password="pw3"),
        ]
        assert len(parse_dashlane_csv(dl_file)) == 3

        bad_file = tmp_path / "dl_bad.csv"
        bad_file.write_text("title,username\nSite,alice\n", encoding="utf-8")
        with pytest.raises(ValueError, match="Dashlane CSV"):
            parse_dashlane_csv(bad_file)

    def test_protonpass_csv_valid_and_missing_col(self, tmp_path: Path) -> None:
        pp_file = tmp_path / "protonpass.csv"
        pp_file.write_text(
            "type,name,url,email,username,password,note\n"
            "login,GitHub,https://github.com,alice@example.com,alice,pw1,\n"
            "login,,https://proton.me,bob@proton.me,,pw2,\n"
            "login,Empty,https://e.test,c@e.test,carol,,\n",
            encoding="utf-8",
        )
        assert parse_protonpass_csv(pp_file) == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
            AuditEntry(name="https://proton.me", username="bob@proton.me", password="pw2"),
        ]

        bad_file = tmp_path / "pp_bad.csv"
        bad_file.write_text("name,url,username\nSite,https://a.test,alice\n", encoding="utf-8")
        with pytest.raises(ValueError, match="Proton Pass CSV"):
            parse_protonpass_csv(bad_file)


class TestParsePassAndGopass:
    @pytest.mark.parametrize(
        ("output", "expected"),
        [
            ("", None),
            ("\r\nusername: alice\r\n", None),
            ("s3cr3t\n", AuditEntry(name="site", username="", password="s3cr3t")),
            (
                "s3cr3t\r\nurl: https://site.test\r\nUsername: alice\r\n",
                AuditEntry(name="site", username="alice", password="s3cr3t"),
            ),
            (
                "pw2\nlogin: bob\n",
                AuditEntry(name="site", username="bob", password="pw2"),
            ),
            (
                "pw3\nusername:\n  USER: carol \n",
                AuditEntry(name="site", username="carol", password="pw3"),
            ),
        ],
    )
    def test_parse_pass_entry_output(self, output: str, expected: AuditEntry | None) -> None:
        assert _parse_pass_entry_output("site", output) == expected

    def test_parse_pass_store_missing_cli_raises_runtime_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: None)
        with pytest.raises(RuntimeError, match="pass"):
            parse_pass_store()

    def test_parse_pass_store_missing_dir_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: "/usr/bin/pass")
        missing = tmp_path / "does-not-exist"
        with pytest.raises(ValueError, match="does not exist|directory"):
            parse_pass_store(missing)

        not_a_dir = tmp_path / "file.txt"
        not_a_dir.write_text("x", encoding="utf-8")
        with pytest.raises(ValueError, match="does not exist|directory"):
            parse_pass_store(not_a_dir)

    def test_parse_pass_store_reads_sorted_entries_and_env_resolution(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = tmp_path / "store"
        (store / "work").mkdir(parents=True)
        (store / ".git").mkdir()
        (store / ".gpg-id").write_text("KEYID\n", encoding="utf-8")
        (store / ".hidden.gpg").write_bytes(b"skip")
        (store / ".git" / "ignored.gpg").write_bytes(b"skip")
        (store / "-flag.gpg").write_bytes(b"skip")
        (store / "work" / "github.gpg").write_bytes(b"gpg1")
        (store / "empty.gpg").write_bytes(b"gpg2")
        (store / "alpha.gpg").write_bytes(b"gpg3")

        calls: list[tuple[list[str], str]] = []

        def _fake_run(
            cmd: list[str],
            *,
            capture_output: bool,
            text: bool,
            errors: str,
            check: bool,
            env: dict[str, str],
        ) -> SimpleNamespace:
            assert capture_output is True
            assert text is True
            assert check is False
            calls.append((cmd, env["PASSWORD_STORE_DIR"]))
            entry = cmd[2]
            outputs = {
                "alpha": "pw-alpha\nuser: a@example.com\n",
                "empty": "\nusername: ignored\n",
                "work/github": "pw-gh\nlogin: octocat\n",
            }
            return SimpleNamespace(returncode=0, stdout=outputs[entry], stderr="")

        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: "/usr/bin/pass")
        monkeypatch.setattr("pwned.audit.subprocess.run", _fake_run)
        monkeypatch.setenv("PASSWORD_STORE_DIR", str(store))

        entries = parse_pass_store()
        assert entries == [
            AuditEntry(name="alpha", username="a@example.com", password="pw-alpha"),
            AuditEntry(name="work/github", username="octocat", password="pw-gh"),
        ]
        assert calls == [
            (["/usr/bin/pass", "show", "alpha"], str(store)),
            (["/usr/bin/pass", "show", "empty"], str(store)),
            (["/usr/bin/pass", "show", "work/github"], str(store)),
        ]

    def test_parse_pass_store_default_home_dir_and_nonzero_exit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        default_store = tmp_path / ".password-store"
        default_store.mkdir()
        (default_store / "a.gpg").write_bytes(b"x")
        (default_store / "b.gpg").write_bytes(b"y")

        monkeypatch.delenv("PASSWORD_STORE_DIR", raising=False)
        monkeypatch.setattr("pwned.audit.Path.home", lambda: tmp_path)
        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: "/usr/bin/pass")

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(
                returncode=2,
                stdout="",
                stderr="gpg:\n decryption failed",
            ),
        )
        with pytest.raises(RuntimeError, match="gpg: decryption failed"):
            parse_pass_store()

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr=""),
        )
        with pytest.raises(RuntimeError, match="exit code 1"):
            parse_pass_store()

    def test_parse_gopass_store_missing_cli_raises_runtime_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: None)
        with pytest.raises(RuntimeError, match="gopass"):
            parse_gopass_store()

    def test_parse_gopass_store_lists_and_shows_entries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[tuple[list[str], str | None]] = []

        def _fake_run(
            cmd: list[str],
            *,
            capture_output: bool,
            text: bool,
            errors: str,
            check: bool,
            env: dict[str, str],
        ) -> SimpleNamespace:
            calls.append((cmd, env.get("PASSWORD_STORE_DIR")))
            if cmd[1] == "ls":
                return SimpleNamespace(
                    returncode=0,
                    stdout="\nwork/jira\n-bad\nempty\npersonal/mail\n",
                    stderr="",
                )
            entry = cmd[2]
            outputs = {
                "empty": "",
                "personal/mail": "mail-pw\nusername: alice@mail.test\n",
                "work/jira": "jira-pw\n",
            }
            return SimpleNamespace(returncode=0, stdout=outputs[entry], stderr="")

        monkeypatch.delenv("PASSWORD_STORE_DIR", raising=False)
        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: "/usr/bin/gopass")
        monkeypatch.setattr("pwned.audit.subprocess.run", _fake_run)

        entries = parse_gopass_store(tmp_path)
        assert entries == [
            AuditEntry(name="personal/mail", username="alice@mail.test", password="mail-pw"),
            AuditEntry(name="work/jira", username="", password="jira-pw"),
        ]
        assert calls == [
            (["/usr/bin/gopass", "ls", "--flat"], str(tmp_path)),
            (["/usr/bin/gopass", "show", "empty"], str(tmp_path)),
            (["/usr/bin/gopass", "show", "personal/mail"], str(tmp_path)),
            (["/usr/bin/gopass", "show", "work/jira"], str(tmp_path)),
        ]

        calls.clear()
        assert len(parse_gopass_store(None)) == 2
        assert calls[0] == (["/usr/bin/gopass", "ls", "--flat"], None)

    def test_parse_gopass_store_nonzero_exit_raises_runtime_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: "/usr/bin/gopass")

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="store locked\n"),
        )
        with pytest.raises(RuntimeError, match="store locked"):
            parse_gopass_store()

        def _ls_ok_show_fail(cmd: list[str], **kw: object) -> SimpleNamespace:
            if cmd[1] == "ls":
                return SimpleNamespace(returncode=0, stdout="item1\n", stderr="")
            return SimpleNamespace(returncode=3, stdout="", stderr="")

        monkeypatch.setattr("pwned.audit.subprocess.run", _ls_ok_show_fail)
        with pytest.raises(RuntimeError, match="exit code 3"):
            parse_gopass_store()

    @pytest.mark.parametrize("stream", ["stdout", "stderr"])
    def test_parse_gopass_store_undecodable_output_names_entry_without_bytes(
        self, monkeypatch: pytest.MonkeyPatch, stream: str
    ) -> None:
        # 0x81 is invalid in both UTF-8 and cp1252, the usual Windows locale encoding.
        script = (
            "import sys\n"
            "if sys.argv[1] == 'ls':\n"
            "    print('work/jira')\n"
            "else:\n"
            f"    sys.{stream}.buffer.write(b'hunter2\\x81\\n')\n"
        )
        real_run = subprocess.run

        def run_script(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return real_run([sys.executable, "-c", script, *cmd[1:]], **kwargs)

        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: "gopass")
        monkeypatch.setattr("pwned.audit.subprocess.run", run_script)

        with pytest.raises(ValueError) as excinfo:
            parse_gopass_store()

        assert type(excinfo.value) is ValueError
        assert str(excinfo.value) == "gopass show work/jira returned output that is not valid text."
        assert excinfo.value.__context__ is None


class TestLoadExportWave2A:
    def test_dispatches_new_file_sources(self, tmp_path: Path) -> None:
        pwd = tmp_path / "pwdump.txt"
        pwd.write_text(
            "D\\u:1000:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n",
            encoding="utf-8",
        )
        assert load_export(pwd, source="pwdump") == [
            AuditEntry(
                name="D",
                username="u",
                password="8846F7EAEE8FB117AD06BDD830B7586C",
                is_hash=True,
                hash_type="ntlm",
            )
        ]

        lp = tmp_path / "lp.csv"
        lp.write_text("name,username,password\nS,u,p\n", encoding="utf-8")
        assert load_export(lp, source="lastpass-csv") == [
            AuditEntry(name="S", username="u", password="p")
        ]

        dl = tmp_path / "dl.csv"
        dl.write_text("title,username,password\nS,u,p\n", encoding="utf-8")
        assert load_export(dl, source="dashlane-csv") == [
            AuditEntry(name="S", username="u", password="p")
        ]

        pp = tmp_path / "pp.csv"
        pp.write_text("name,username,password\nS,u,p\n", encoding="utf-8")
        assert load_export(pp, source="protonpass-csv") == [
            AuditEntry(name="S", username="u", password="p")
        ]

    def test_dispatches_pass_and_gopass(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "pwned.audit.parse_pass_store",
            lambda p=None: [AuditEntry(name="p", username="u", password=str(p))],
        )
        monkeypatch.setattr(
            "pwned.audit.parse_gopass_store",
            lambda p=None: [AuditEntry(name="g", username="u", password=str(p))],
        )
        assert load_export(None, source="pass") == [
            AuditEntry(name="p", username="u", password="None")
        ]
        assert load_export(tmp_path, source="pass") == [
            AuditEntry(name="p", username="u", password=str(tmp_path))
        ]
        assert load_export(None, source="gopass") == [
            AuditEntry(name="g", username="u", password="None")
        ]

    @pytest.mark.parametrize(
        "source",
        ["csv", "keepass", "bitwarden-encrypted-json", "pwdump"],
    )
    def test_none_path_for_file_source_raises_value_error(self, source: ExportSource) -> None:
        with pytest.raises(ValueError, match="A file path is required"):
            load_export(None, source=source)

    def test_none_path_with_unknown_source_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="Unsupported export source"):
            load_export(None, source="unknown")  # type: ignore[arg-type]


class TestPreHashedAndStrengthAudit:
    @pytest.mark.parametrize("bad_score", [-1, 5, True])
    def test_invalid_min_strength_score_raises_value_error(self, bad_score: int) -> None:
        sync_client = MagicMock(spec=PwnedPasswordsClient)
        with pytest.raises(ValueError, match="min_strength_score"):
            audit_entries([], sync_client, min_strength_score=bad_score)

        async_client = MagicMock(spec=AsyncPwnedPasswordsClient)

        async def _run() -> None:
            with pytest.raises(ValueError, match="min_strength_score"):
                await async_audit_entries([], async_client, min_strength_score=bad_score)

        asyncio.run(_run())

    def test_pre_hashed_entries_sync_and_async(self) -> None:
        ntlm_shared = "8846F7EAEE8FB117AD06BDD830B7586C"
        sha1_unique = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
        entries = [
            AuditEntry(
                name="CORP",
                username="alice",
                password=ntlm_shared,
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="CORP",
                username="bob",
                password=ntlm_shared,
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="Legacy",
                username="carol",
                password=sha1_unique,
                is_hash=True,
                hash_type="sha1",
            ),
            AuditEntry(name="Plain", username="dave", password="strong!UniquePassword99"),
        ]

        sync_client = MagicMock(spec=PwnedPasswordsClient)
        sync_client.check_hash.side_effect = lambda h, **kw: (
            42 if h == ntlm_shared and kw["ntlm"] else (7 if h == sha1_unique else 0)
        )
        sync_client.check_password.return_value = 0

        class _FakeAsyncClient:
            def __init__(self) -> None:
                self.hash_calls: list[tuple[str, bool, bool]] = []
                self.pw_calls: list[tuple[str, bool, bool]] = []

            async def check_hash(
                self, hash_hex: str, *, ntlm: bool = False, pad: bool = False
            ) -> int:
                self.hash_calls.append((hash_hex, ntlm, pad))
                if hash_hex == ntlm_shared and ntlm:
                    return 42
                return 7 if hash_hex == sha1_unique else 0

            async def check_password(
                self, password: str, *, ntlm: bool = False, pad: bool = False
            ) -> int:
                self.pw_calls.append((password, ntlm, pad))
                return 0

        async_client = _FakeAsyncClient()

        sync_summary = audit_entries(
            entries,
            sync_client,
            ntlm=False,
            pad=False,
            check_reuse=True,
            check_strength=True,
        )

        async def _run() -> AuditSummary:
            return await async_audit_entries(
                entries,
                async_client,  # type: ignore[arg-type]
                ntlm=False,
                pad=False,
                check_reuse=True,
                check_strength=True,
            )

        async_summary = asyncio.run(_run())

        assert sync_summary == async_summary
        assert sync_client.check_hash.call_count == 2
        sync_client.check_hash.assert_any_call(ntlm_shared, ntlm=True, pad=False)
        sync_client.check_hash.assert_any_call(sha1_unique, ntlm=False, pad=False)
        sync_client.check_password.assert_called_once_with(
            "strong!UniquePassword99", ntlm=False, pad=False
        )
        assert sync_summary.unique_passwords == 3
        assert sync_summary.compromised_entries == 3
        assert sync_summary.reused_groups == [
            ReuseGroup(
                entries=["CORP (alice)", "CORP (bob)"],
                count=2,
                pwn_count=42,
            )
        ]
        # Pre-hashed entries are skipped for strength evaluation; Plain is strong (score >= 3)
        assert sync_summary.weak_entries == 0
        assert sync_summary.strength_findings == []
        assert sync_summary.risk_score is not None

    def test_strength_and_risk_score_and_exclude_unset(self) -> None:
        entries = [
            AuditEntry(name="Zebra", username="alice", password="password"),
            AuditEntry(name="Alpha", username="bob", password="12345"),
            AuditEntry(name="Strong", username="carol", password="X9!kLm#7Qp$2Zv@8Rw"),
        ]
        sync_client = MagicMock(spec=PwnedPasswordsClient)
        sync_client.check_password.side_effect = lambda pw, **_: 10 if pw == "12345" else 0

        # Without check_strength / check_reuse: optional fields stay unset
        plain_summary = audit_entries(entries, sync_client)
        plain_dumped = plain_summary.model_dump(exclude_unset=True)
        assert "reused_groups" not in plain_dumped
        assert "weak_entries" not in plain_dumped
        assert "strength_findings" not in plain_dumped
        assert "risk_score" not in plain_dumped

        # With check_strength=True and check_reuse=False
        strength_summary = audit_entries(
            entries,
            sync_client,
            check_strength=True,
            min_strength_score=2,
        )
        strength_dumped = strength_summary.model_dump(exclude_unset=True)
        assert "reused_groups" not in strength_dumped
        assert "weak_entries" in strength_dumped
        assert "strength_findings" in strength_dumped
        assert "risk_score" in strength_dumped
        assert strength_summary.weak_entries == 2
        assert [(f.score, f.name) for f in strength_summary.strength_findings] == sorted(
            [(f.score, f.name) for f in strength_summary.strength_findings]
        )
        assert strength_summary.risk_score == 30  # round((1/3)*60 + 0 + (2/3)*15) = 30

        # With check_strength=True and check_reuse=True on reused weak passwords
        reused_entries = [
            AuditEntry(name="A", username="u1", password="123"),
            AuditEntry(name="B", username="u2", password="123"),
        ]
        reused_client = MagicMock(spec=PwnedPasswordsClient)
        reused_client.check_password.return_value = 500
        both_summary = audit_entries(
            reused_entries,
            reused_client,
            check_reuse=True,
            check_strength=True,
        )
        assert both_summary.risk_score == 100
        assert "reused_groups" in both_summary.model_dump(exclude_unset=True)
        assert "risk_score" in both_summary.model_dump(exclude_unset=True)


def _ntlm_upper(value: str) -> str:
    return _hash_password(value, ntlm=True)


def _sha1_upper(value: str) -> str:
    return _hash_password(value, ntlm=False)


class TestADHygieneAndCustomWordlist:
    def test_parse_pwdump_lm_hash_and_exclude_machines(self, tmp_path: Path) -> None:
        dump_file = tmp_path / "ad.pwdump"
        present_lm = "e52cac67419a9a224a3b108f3fa6cb6d"
        nt_hash = _ntlm_upper("Summer2026!")
        dump_file.write_text(
            f"CORP\\alice:1001:{present_lm}:{nt_hash}:::\n"
            f"CORP\\DC01$:1002:{EMPTY_LM_HASH.lower()}:{nt_hash}:::\n"
            f"WS02$:1003:NO PASSWORD*********************:{EMPTY_NTLM_HASH.lower()}:::\n",
            encoding="utf-8",
        )

        all_entries = parse_pwdump(dump_file)
        assert all_entries == [
            AuditEntry(
                name="CORP",
                username="alice",
                password=nt_hash,
                is_hash=True,
                hash_type="ntlm",
                has_lm_hash=True,
            ),
            AuditEntry(
                name="CORP",
                username="DC01$",
                password=nt_hash,
                is_hash=True,
                hash_type="ntlm",
                has_lm_hash=False,
            ),
            AuditEntry(
                name="",
                username="WS02$",
                password=EMPTY_NTLM_HASH,
                is_hash=True,
                hash_type="ntlm",
                has_lm_hash=False,
            ),
        ]

        filtered_entries = parse_pwdump(dump_file, exclude_machines=True)
        assert filtered_entries == [all_entries[0]]

        loaded_filtered = load_export(dump_file, source="pwdump", exclude_machines=True)
        assert loaded_filtered == [all_entries[0]]

        csv_file = tmp_path / "ad.csv"
        csv_file.write_text(
            "name,username,password\nCORP,alice,pw1\nCORP,DC01$,pw2\n",
            encoding="utf-8",
        )
        assert load_export(csv_file, source="csv", exclude_machines=True) == [
            AuditEntry(name="CORP", username="alice", password="pw1"),
        ]

    def test_load_custom_wordlist_bom_comments_dedup(self, tmp_path: Path) -> None:
        wl_file = tmp_path / "banned.txt"
        wl_file.write_bytes(
            b"\xef\xbb\xbf# Corporate banned list\r\n"
            b"\r\n"
            b"  AcmeCorp2026!  \r\n"
            b"Welcome123\n"
            b"AcmeCorp2026!\n"
            b"   # indented comment\n"
            b"Summer2026\n"
        )
        assert load_custom_wordlist(wl_file) == [
            "AcmeCorp2026!",
            "Welcome123",
            "Summer2026",
        ]
        assert load_custom_wordlist(wl_file, ignore_comments=False) == [
            "# Corporate banned list",
            "AcmeCorp2026!",
            "Welcome123",
            "# indented comment",
            "Summer2026",
        ]

    def test_ad_hygiene_checks_sync_and_async(self) -> None:
        entries = [
            AuditEntry(
                name="CORP",
                username="blank_user",
                password=EMPTY_NTLM_HASH,
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="CORP",
                username="LegacyUser",
                password=_ntlm_upper("Legacyuser"),
                is_hash=True,
                hash_type="ntlm",
                has_lm_hash=True,
            ),
            AuditEntry(
                name="CORP",
                username="john.doe",
                password=_ntlm_upper("John.Doe"),
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="CORP",
                username="DC01$",
                password=_ntlm_upper("dc01"),
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="CORP",
                username="upn.user@corp.local",
                password=_sha1_upper("UPN.USER"),
                is_hash=True,
                hash_type="sha1",
            ),
            AuditEntry(
                name="Portal",
                username="PlainUser",
                password="plainuser",
            ),
            AuditEntry(
                name="NoUser",
                username="",
                password="StrongPassword99!",
            ),
            AuditEntry(
                name="CleanAD",
                username="safe_user",
                password=_ntlm_upper("TotallyUnrelatedStrong!99"),
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="DollarOnly",
                username="$",
                password=_ntlm_upper("TotallyDifferent!"),
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="AtOnly",
                username="@corp.local",
                password=_ntlm_upper("AnotherDifferent!"),
                is_hash=True,
                hash_type="ntlm",
            ),
        ]

        sync_client = MagicMock(spec=PwnedPasswordsClient)
        sync_client.check_hash.return_value = 0
        sync_client.check_password.return_value = 0

        class _FakeAsyncClient:
            async def check_hash(
                self, hash_hex: str, *, ntlm: bool = False, pad: bool = False
            ) -> int:
                return 0

            async def check_password(
                self, password: str, *, ntlm: bool = False, pad: bool = False
            ) -> int:
                return 0

        # Off by default -> ad_findings omitted from exclude_unset dump
        plain_summary = audit_entries(entries, sync_client)
        assert "ad_findings" not in plain_summary.model_dump(exclude_unset=True)

        sync_summary = audit_entries(entries, sync_client, check_ad_hygiene=True)
        async_summary = asyncio.run(
            async_audit_entries(
                entries,
                _FakeAsyncClient(),  # type: ignore[arg-type]
                check_ad_hygiene=True,
            )
        )
        assert sync_summary == async_summary
        assert "ad_findings" in sync_summary.model_dump(exclude_unset=True)

        expected = [
            ADHygieneFinding(
                name="CORP",
                username="blank_user",
                issue="empty_ntlm",
                detail="Account has an empty NTLM password hash.",
            ),
            ADHygieneFinding(
                name="CORP",
                username="LegacyUser",
                issue="lm_hash_present",
                detail="Legacy LM hash is stored for this account.",
            ),
            ADHygieneFinding(
                name="CORP",
                username="DC01$",
                issue="username_as_password",
                detail="Password matches account username.",
            ),
            ADHygieneFinding(
                name="CORP",
                username="LegacyUser",
                issue="username_as_password",
                detail="Password matches account username.",
            ),
            ADHygieneFinding(
                name="CORP",
                username="john.doe",
                issue="username_as_password",
                detail="Password matches account username.",
            ),
            ADHygieneFinding(
                name="CORP",
                username="upn.user@corp.local",
                issue="username_as_password",
                detail="Password matches account username.",
            ),
            ADHygieneFinding(
                name="Portal",
                username="PlainUser",
                issue="username_as_password",
                detail="Password matches account username.",
            ),
        ]
        assert sync_summary.ad_findings == expected
        dumped_json = sync_summary.model_dump_json()
        assert "plainuser" not in dumped_json
        assert "StrongPassword99!" not in dumped_json

    def test_custom_wordlist_plaintext_ntlm_sha1_sync_and_async(self) -> None:
        wordlist = ["AcmeCorp2026!", "Welcome123", ""]
        entries = [
            AuditEntry(name="PlainExact", username="u1", password="AcmeCorp2026!"),
            AuditEntry(name="PlainCI", username="u2", password="acmecorp2026!"),
            AuditEntry(name="PlainSafe", username="u3", password="UniqueSafe!99"),
            AuditEntry(
                name="NtlmExact",
                username="u4",
                password=_ntlm_upper("AcmeCorp2026!"),
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="NtlmCI",
                username="u5",
                password=_ntlm_upper("WELCOME123"),
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="NtlmSafe",
                username="u6",
                password=_ntlm_upper("NotBanned!99"),
                is_hash=True,
                hash_type="ntlm",
            ),
            AuditEntry(
                name="Sha1Exact",
                username="u7",
                password=_sha1_upper("Welcome123"),
                is_hash=True,
                hash_type="sha1",
            ),
            AuditEntry(
                name="Sha1CI",
                username="u8",
                password=_sha1_upper("welcome123"),
                is_hash=True,
                hash_type="sha1",
            ),
            AuditEntry(
                name="Sha1Safe",
                username="u9",
                password=_sha1_upper("AlsoNotBanned!99"),
                is_hash=True,
                hash_type="sha1",
            ),
        ]

        sync_client = MagicMock(spec=PwnedPasswordsClient)
        sync_client.check_hash.return_value = 0
        sync_client.check_password.return_value = 0

        class _FakeAsyncClient:
            async def check_hash(
                self, hash_hex: str, *, ntlm: bool = False, pad: bool = False
            ) -> int:
                return 0

            async def check_password(
                self, password: str, *, ntlm: bool = False, pad: bool = False
            ) -> int:
                return 0

        # Without custom_wordlist -> fields stay unset
        no_wl = audit_entries(entries, sync_client)
        no_wl_dump = no_wl.model_dump(exclude_unset=True)
        assert "wordlist_matches" not in no_wl_dump
        assert "wordlist_findings" not in no_wl_dump

        # Empty custom_wordlist -> fields present with 0 / []
        empty_wl = audit_entries(entries, sync_client, custom_wordlist=[])
        empty_wl_dump = empty_wl.model_dump(exclude_unset=True)
        assert empty_wl_dump["wordlist_matches"] == 0
        assert empty_wl_dump["wordlist_findings"] == []

        # Populated custom_wordlist on empty entries -> 0 / []
        empty_entries = audit_entries([], sync_client, custom_wordlist=wordlist)
        assert empty_entries.wordlist_matches == 0
        assert empty_entries.wordlist_findings == []

        # Full sync vs async parity
        sync_summary = audit_entries(entries, sync_client, custom_wordlist=wordlist)
        async_summary = asyncio.run(
            async_audit_entries(
                entries,
                _FakeAsyncClient(),  # type: ignore[arg-type]
                custom_wordlist=wordlist,
            )
        )
        assert sync_summary == async_summary
        assert sync_summary.wordlist_matches == 6
        assert sync_summary.wordlist_findings == [
            WordlistFinding(name="NtlmCI", username="u5", match_type="case_variant"),
            WordlistFinding(name="NtlmExact", username="u4", match_type="exact"),
            WordlistFinding(name="PlainCI", username="u2", match_type="case_insensitive"),
            WordlistFinding(name="PlainExact", username="u1", match_type="exact"),
            WordlistFinding(name="Sha1CI", username="u8", match_type="case_variant"),
            WordlistFinding(name="Sha1Exact", username="u7", match_type="exact"),
        ]

        # Never leak plaintext passwords or wordlist terms into JSON output
        dumped_json = sync_summary.model_dump_json()
        assert "AcmeCorp2026!" not in dumped_json
        assert "Welcome123" not in dumped_json
        assert "acmecorp2026!" not in dumped_json

    def test_untyped_hash_entries_respect_ntlm_flag(self) -> None:
        entries = [
            AuditEntry(
                name="CORP",
                username="blank",
                password=EMPTY_NTLM_HASH,
                is_hash=True,
                hash_type=None,
            ),
            AuditEntry(
                name="CORP",
                username="jdoe",
                password=_ntlm_upper("Acme2026!"),
                is_hash=True,
                hash_type=None,
            ),
        ]
        client = MagicMock(spec=PwnedPasswordsClient)
        client.check_hash.return_value = 0

        summary = audit_entries(
            entries,
            client,
            ntlm=True,
            check_ad_hygiene=True,
            custom_wordlist=["Acme2026!"],
        )
        assert [f.issue for f in summary.ad_findings] == ["empty_ntlm"]
        assert summary.wordlist_findings == [
            WordlistFinding(name="CORP", username="jdoe", match_type="exact")
        ]


class TestExtractDomainAndParserDomains:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("", None),
            ("   ", None),
            ("https://www.GitHub.com:8443/login?next=/", "github.com"),
            ("https://sub.example.com./path", "sub.example.com"),
            ("//app.example.test/login", "app.example.test"),
            ("app.example.test:8443/login", "app.example.test"),
            ("http://WWW.Adobe.COM/", "adobe.com"),
            ("github.com/org/repo", "github.com"),
            ("www.example.com", "example.com"),
            ("  login.corp.example.co.uk  ", "login.corp.example.co.uk"),
            ("localhost", None),
            ("https://localhost/login", None),
            ("https://www.", None),
            ("https://www.com", None),
            ("https://.", None),
            ("foo bar.com", None),
            ("mailto:alice@example.com", None),
            ("not-a-domain", None),
            ("http://[invalid", None),
            ("[bad.host", None),
        ],
    )
    def test_extract_domain(self, raw: str, expected: str | None) -> None:
        assert extract_domain(raw) == expected

    def test_audit_entry_domains_default_and_equality(self) -> None:
        plain = AuditEntry(name="GitHub", username="alice", password="pw")
        with_domains = AuditEntry(
            name="GitHub",
            username="alice",
            password="pw",
            domains=("github.com",),
        )
        assert plain.domains == ()
        assert with_domains.domains == ("github.com",)
        assert plain == with_domains
        assert hash(plain) == hash(with_domains)

    def test_bitwarden_json_extracts_domains(self, tmp_path: Path) -> None:
        p = tmp_path / "bw.json"
        payload = {
            "items": [
                {
                    "name": "GitHub",
                    "login": {
                        "username": "alice",
                        "password": "pw1",
                        "uris": [
                            {"uri": "https://www.github.com/login"},
                            {"uri": "https://api.github.com"},
                            {"uri": "https://github.com/settings"},
                            {"uri": None},
                            "not-a-valid-host",
                            "gist.github.com",
                            123,
                        ],
                    },
                },
                {
                    "name": "NoUris",
                    "login": {"username": "bob", "password": "pw2", "uris": "invalid"},
                },
            ]
        }
        p.write_text(json.dumps(payload), encoding="utf-8")
        entries = parse_bitwarden_json(p)
        assert len(entries) == 2
        assert entries[0].domains == ("github.com", "api.github.com", "gist.github.com")
        assert entries[1].domains == ()

    def test_csv_parsers_extract_domains(self, tmp_path: Path) -> None:
        bw_csv = tmp_path / "bw.csv"
        bw_csv.write_text(
            "name,login_uri,login_username,login_password\n"
            "GitHub,https://www.github.com/login,alice,pw1\n"
            "Blank,,bob,pw2\n",
            encoding="utf-8",
        )
        bw_entries = parse_bitwarden_csv(bw_csv)
        assert bw_entries[0].domains == ("github.com",)
        assert bw_entries[1].domains == ()

        dl_csv = tmp_path / "dl.csv"
        dl_csv.write_text(
            "title,url,domain,username,password\n"
            "Adobe,https://login.adobe.com/auth,adobe.com,alice,pw1\n"
            "Same,https://www.example.com,example.com,bob,pw2\n",
            encoding="utf-8",
        )
        dl_entries = parse_dashlane_csv(dl_csv)
        assert dl_entries[0].domains == ("login.adobe.com", "adobe.com")
        assert dl_entries[1].domains == ("example.com",)

        gen_csv = tmp_path / "gen.csv"
        gen_csv.write_text(
            "name,url,domain,username,password\nSite,https://a.test,b.test,alice,pw1\n",
            encoding="utf-8",
        )
        assert parse_generic_csv(gen_csv)[0].domains == ("a.test", "b.test")

    def test_1pux_extracts_domains(self, tmp_path: Path) -> None:
        p = tmp_path / "export.1pux"
        payload = {
            "accounts": [
                {
                    "vaults": [
                        {
                            "items": [
                                {
                                    "overview": {
                                        "title": "Acme",
                                        "url": "https://www.acme.com/login",
                                        "urls": [
                                            {"url": "https://sso.acme.com"},
                                            {"url": "https://acme.com"},
                                            {"url": 42},
                                            "not-a-dict",
                                        ],
                                    },
                                    "details": {
                                        "loginFields": [
                                            {"designation": "username", "value": "alice"},
                                            {"designation": "password", "value": "pw1"},
                                        ]
                                    },
                                },
                                {
                                    "overview": {
                                        "title": "NoUrls",
                                        "url": None,
                                        "urls": "not-a-list",
                                    },
                                    "details": {
                                        "loginFields": [
                                            {"designation": "password", "value": "pw2"},
                                        ]
                                    },
                                },
                                {
                                    "overview": "bad-overview",
                                    "details": {
                                        "loginFields": [
                                            {"designation": "password", "value": "pw3"},
                                        ]
                                    },
                                },
                            ]
                        }
                    ]
                }
            ]
        }
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("export.data", json.dumps(payload))
        entries = parse_1password_1pux(p)
        assert [e.domains for e in entries] == [
            ("acme.com", "sso.acme.com"),
            (),
            (),
        ]

    def test_keepass_extracts_domains(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        kdbx = tmp_path / "vault.kdbx"
        kdbx.write_bytes(b"fake")
        fake_entries = [
            SimpleNamespace(
                title="GitHub",
                username="alice",
                password="pw1",
                url="https://www.github.com/login",
            ),
            SimpleNamespace(title="NoUrl", username="bob", password="pw2", url=None),
            SimpleNamespace(title="NoAttr", username="carol", password="pw3"),
        ]
        fake_module = ModuleType("pykeepass")
        fake_module.PyKeePass = MagicMock(  # type: ignore[attr-defined]
            return_value=SimpleNamespace(entries=fake_entries)
        )
        monkeypatch.setitem(sys.modules, "pykeepass", fake_module)
        entries = parse_keepass(kdbx, master_password="pw")
        assert [e.domains for e in entries] == [("github.com",), (), ()]

    def test_pass_entry_output_extracts_domains(self) -> None:
        output = (
            "s3cr3t\n"
            "username: alice@example.com\n"
            "login: ignored-second-user\n"
            "url: https://www.github.com/login\n"
            "Website: https://api.github.com\n"
            "site: \n"
            "SITE: example.org/auth\n"
            "note: unrelated\n"
        )
        entry = _parse_pass_entry_output("work/github", output)
        assert entry is not None
        assert entry.username == "alice@example.com"
        assert entry.domains == ("github.com", "api.github.com", "example.org")


class TestParseBitwardenCli:
    def test_missing_both_bw_and_rbw_raises_runtime_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: None)
        with pytest.raises(
            RuntimeError, match=r"Neither 'bw' nor 'rbw' CLI is installed or on PATH\."
        ):
            parse_bitwarden_cli()

    @pytest.mark.parametrize("bad_target", ["-flag", "--search", " -evil", Path("-x")])
    def test_invalid_target_starting_with_dash_raises_value_error(
        self, bad_target: Path | str
    ) -> None:
        with pytest.raises(ValueError, match="starting with '-'"):
            parse_bitwarden_cli(bad_target)

    def test_bw_preferred_lists_and_parses_items_with_and_without_target(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []
        items_payload = [
            {
                "name": "GitHub",
                "login": {
                    "username": "alice@example.com",
                    "password": "pw1",
                    "uris": [{"uri": "https://www.github.com/login"}],
                },
            },
            {"name": "Note", "login": None},
            {"name": "Empty", "login": {"username": "bob", "password": ""}},
        ]

        def _fake_which(name: str) -> str | None:
            return f"/usr/bin/{name}"

        def _fake_run(cmd: list[str], **kw: object) -> SimpleNamespace:
            calls.append(cmd)
            return SimpleNamespace(returncode=0, stdout=json.dumps(items_payload), stderr="")

        monkeypatch.setattr("pwned.audit.shutil.which", _fake_which)
        monkeypatch.setattr("pwned.audit.subprocess.run", _fake_run)

        entries = parse_bitwarden_cli()
        assert calls == [["/usr/bin/bw", "list", "items"]]
        assert entries == [AuditEntry(name="GitHub", username="alice@example.com", password="pw1")]
        assert entries[0].domains == ("github.com",)

        calls.clear()
        parse_bitwarden_cli("   ")
        assert calls == [["/usr/bin/bw", "list", "items"]]

        calls.clear()
        parse_bitwarden_cli(Path("github"))
        assert calls == [["/usr/bin/bw", "list", "items", "--search", "github"]]

    def test_bw_invalid_json_non_list_and_nonzero_exit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "pwned.audit.shutil.which", lambda n: "/usr/bin/bw" if n == "bw" else None
        )

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(returncode=0, stdout="{bad", stderr=""),
        )
        with pytest.raises(ValueError, match="Invalid JSON from bw list items"):
            parse_bitwarden_cli()

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(returncode=0, stdout='{"not": "list"}', stderr=""),
        )
        with pytest.raises(ValueError, match="JSON list"):
            parse_bitwarden_cli()

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="Vault is locked"),
        )
        with pytest.raises(RuntimeError, match="Vault is locked"):
            parse_bitwarden_cli()

    def test_rbw_fallback_lists_filters_and_parses_entries(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []
        list_stdout = (
            "\n"
            "   \n"
            "\tMissingId\talice\n"
            "-bad-id\tInjected\talice\n"
            "id-1\tGitHub\talice@example.com\n"
            "id-2\tGitLab\tbob@corp.test\n"
            "id-3\tNoUserOnlyName\n"
            "id-4\tNoteItem\tcarol\n"
            "id-5\tBadShape\tdave\n"
            "id-6\tEmptyPw\teve\n"
        )
        raw_items: dict[str, object] = {
            "id-1": {
                "name": "GitHub",
                "data": {
                    "username": "alice@example.com",
                    "password": "pw1",
                    "uris": [{"uri": "https://github.com"}, "api.github.com"],
                },
            },
            "id-2": {
                "name": None,
                "data": {
                    "username": None,
                    "password": "pw2",
                    "uris": None,
                },
            },
            "id-3": {
                "name": "NoUserOnlyName",
                "data": {"username": "", "password": "pw3", "uris": ["https://onlyname.test"]},
            },
            "id-4": {"name": "NoteItem", "data": "not-a-dict"},
            "id-5": ["not-a-dict"],
            "id-6": {"name": "EmptyPw", "data": {"username": "eve", "password": ""}},
        }

        def _fake_which(name: str) -> str | None:
            return "/usr/bin/rbw" if name == "rbw" else None

        def _fake_run(cmd: list[str], **kw: object) -> SimpleNamespace:
            calls.append(cmd)
            if cmd[1] == "list":
                return SimpleNamespace(returncode=0, stdout=list_stdout, stderr="")
            item_id = cmd[3]
            return SimpleNamespace(returncode=0, stdout=json.dumps(raw_items[item_id]), stderr="")

        monkeypatch.setattr("pwned.audit.shutil.which", _fake_which)
        monkeypatch.setattr("pwned.audit.subprocess.run", _fake_run)

        all_entries = parse_bitwarden_cli()
        assert all_entries == [
            AuditEntry(name="GitHub", username="alice@example.com", password="pw1"),
            AuditEntry(name="", username="", password="pw2"),
            AuditEntry(name="NoUserOnlyName", username="", password="pw3"),
        ]
        assert all_entries[0].domains == ("github.com", "api.github.com")
        assert all_entries[1].domains == ()
        assert all_entries[2].domains == ("onlyname.test",)
        assert calls[0] == ["/usr/bin/rbw", "list", "--fields", "id,name,user"]
        assert ["/usr/bin/rbw", "get", "--raw", "id-1"] in calls

        # Filter by name case-insensitively
        calls.clear()
        by_name = parse_bitwarden_cli("github")
        assert by_name == [AuditEntry(name="GitHub", username="alice@example.com", password="pw1")]
        assert calls == [
            ["/usr/bin/rbw", "list", "--fields", "id,name,user"],
            ["/usr/bin/rbw", "get", "--raw", "id-1"],
        ]

        # Filter by user case-insensitively
        calls.clear()
        by_user = parse_bitwarden_cli("CORP.TEST")
        assert by_user == [AuditEntry(name="", username="", password="pw2")]
        assert calls == [
            ["/usr/bin/rbw", "list", "--fields", "id,name,user"],
            ["/usr/bin/rbw", "get", "--raw", "id-2"],
        ]

    def test_rbw_invalid_json_and_nonzero_exit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "pwned.audit.shutil.which", lambda n: "/usr/bin/rbw" if n == "rbw" else None
        )

        def _bad_get(cmd: list[str], **kw: object) -> SimpleNamespace:
            if cmd[1] == "list":
                return SimpleNamespace(returncode=0, stdout="id-1\tGitHub\talice\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="{invalid", stderr="")

        monkeypatch.setattr("pwned.audit.subprocess.run", _bad_get)
        with pytest.raises(ValueError, match="Invalid JSON from rbw get id-1"):
            parse_bitwarden_cli()

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="rbw locked"),
        )
        with pytest.raises(RuntimeError, match="rbw locked"):
            parse_bitwarden_cli()

        def _get_fails(cmd: list[str], **kw: object) -> SimpleNamespace:
            if cmd[1] == "list":
                return SimpleNamespace(returncode=0, stdout="id-1\tGitHub\talice\n", stderr="")
            return SimpleNamespace(returncode=2, stdout="", stderr="item missing")

        monkeypatch.setattr("pwned.audit.subprocess.run", _get_fails)
        with pytest.raises(RuntimeError, match="item missing"):
            parse_bitwarden_cli()


class TestParse1PasswordCli:
    def test_missing_op_cli_raises_runtime_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: None)
        with pytest.raises(
            RuntimeError, match=r"The 'op' \(1Password\) CLI is not installed or not on PATH\."
        ):
            parse_1password_cli()

    @pytest.mark.parametrize("bad_vault", ["-v", "--vault", " -bad", Path("-x")])
    def test_invalid_vault_starting_with_dash_raises_value_error(
        self, bad_vault: Path | str
    ) -> None:
        with pytest.raises(ValueError, match="starting with '-'"):
            parse_1password_cli(bad_vault)

    def test_lists_and_parses_login_items_with_and_without_vault(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []
        list_payload: list[object] = [
            {"id": "item-1"},
            {"id": "  item-2  "},
            {"id": "-bad-id"},
            {"id": "   "},
            {"id": 123},
            "not-a-dict",
            {"id": "item-non-dict"},
            {"id": "item-no-fields"},
            {"id": "item-empty-pw"},
        ]
        detail_map: dict[str, object] = {
            "item-1": {
                "title": "GitHub",
                "fields": [
                    "not-a-dict",
                    {"purpose": "USERNAME", "value": 123},
                    {"purpose": "USERNAME", "value": "alice@example.com"},
                    {"id": "username", "value": "duplicate-ignored"},
                    {"purpose": "PASSWORD", "value": "pw1"},
                    {"id": "password", "value": "duplicate-pw-ignored"},
                    {"purpose": "NOTES", "value": "note"},
                ],
                "urls": [
                    {"href": "https://www.github.com/login"},
                    {"href": "https://api.github.com"},
                    {"href": None},
                    "bad-url-obj",
                ],
            },
            "item-2": {
                "title": None,
                "fields": [
                    {"id": "username", "value": "bob"},
                    {"id": "password", "value": "pw2"},
                ],
                "urls": "not-a-list",
            },
            "item-non-dict": ["not-a-dict"],
            "item-no-fields": {"title": "NoFields", "fields": None},
            "item-empty-pw": {
                "title": "EmptyPw",
                "fields": [
                    {"purpose": "USERNAME", "value": "carol"},
                    {"purpose": "PASSWORD", "value": ""},
                ],
            },
        }

        def _fake_run(cmd: list[str], **kw: object) -> SimpleNamespace:
            calls.append(cmd)
            if cmd[2] == "list":
                return SimpleNamespace(returncode=0, stdout=json.dumps(list_payload), stderr="")
            item_id = cmd[3]
            return SimpleNamespace(returncode=0, stdout=json.dumps(detail_map[item_id]), stderr="")

        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: "/usr/bin/op")
        monkeypatch.setattr("pwned.audit.subprocess.run", _fake_run)

        entries = parse_1password_cli()
        assert entries == [
            AuditEntry(name="GitHub", username="alice@example.com", password="pw1"),
            AuditEntry(name="", username="bob", password="pw2"),
        ]
        assert entries[0].domains == ("github.com", "api.github.com")
        assert entries[1].domains == ()
        assert calls[0] == [
            "/usr/bin/op",
            "item",
            "list",
            "--categories",
            "Login",
            "--format",
            "json",
        ]
        assert calls[1] == ["/usr/bin/op", "item", "get", "item-1", "--format", "json"]

        # Whitespace-only vault omits --vault
        calls.clear()
        parse_1password_cli("   ")
        assert calls[0] == [
            "/usr/bin/op",
            "item",
            "list",
            "--categories",
            "Login",
            "--format",
            "json",
        ]

        # With explicit vault name (also test Path)
        calls.clear()
        parse_1password_cli(Path("Private"))
        assert calls[0] == [
            "/usr/bin/op",
            "item",
            "list",
            "--categories",
            "Login",
            "--format",
            "json",
            "--vault",
            "Private",
        ]
        assert calls[1] == [
            "/usr/bin/op",
            "item",
            "get",
            "item-1",
            "--format",
            "json",
            "--vault",
            "Private",
        ]

    def test_invalid_json_non_list_and_nonzero_exit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("pwned.audit.shutil.which", lambda _: "/usr/bin/op")

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(returncode=0, stdout="{bad", stderr=""),
        )
        with pytest.raises(ValueError, match="Invalid JSON from op item list"):
            parse_1password_cli()

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(returncode=0, stdout='{"not": "list"}', stderr=""),
        )
        with pytest.raises(ValueError, match="JSON list"):
            parse_1password_cli()

        def _bad_get(cmd: list[str], **kw: object) -> SimpleNamespace:
            if cmd[2] == "list":
                return SimpleNamespace(returncode=0, stdout='[{"id": "i1"}]', stderr="")
            return SimpleNamespace(returncode=0, stdout="{bad", stderr="")

        monkeypatch.setattr("pwned.audit.subprocess.run", _bad_get)
        with pytest.raises(ValueError, match="Invalid JSON from op item get i1"):
            parse_1password_cli()

        monkeypatch.setattr(
            "pwned.audit.subprocess.run",
            lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="not signed in"),
        )
        with pytest.raises(RuntimeError, match="not signed in"):
            parse_1password_cli()


class TestLoadExportCliSources:
    def test_dispatches_bitwarden_cli_and_1password_cli_with_exclude_machines(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bw_calls: list[Path | str | None] = []
        op_calls: list[Path | str | None] = []

        def _fake_bw(target: Path | str | None = None) -> list[AuditEntry]:
            bw_calls.append(target)
            return [
                AuditEntry(name="GitHub", username="alice", password="pw1"),
                AuditEntry(name="AD", username="DC01$", password="pw2"),
            ]

        def _fake_op(vault: Path | str | None = None) -> list[AuditEntry]:
            op_calls.append(vault)
            return [
                AuditEntry(name="GitLab", username="bob", password="pw3"),
                AuditEntry(name="AD", username="SRV01$", password="pw4"),
            ]

        monkeypatch.setattr("pwned.audit.parse_bitwarden_cli", _fake_bw)
        monkeypatch.setattr("pwned.audit.parse_1password_cli", _fake_op)

        assert load_export(None, source="bitwarden-cli") == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
            AuditEntry(name="AD", username="DC01$", password="pw2"),
        ]
        assert load_export(Path("work"), source="bitwarden-cli", exclude_machines=True) == [
            AuditEntry(name="GitHub", username="alice", password="pw1"),
        ]
        assert bw_calls == [None, Path("work")]

        assert load_export(None, source="1password-cli") == [
            AuditEntry(name="GitLab", username="bob", password="pw3"),
            AuditEntry(name="AD", username="SRV01$", password="pw4"),
        ]
        assert load_export(Path("Private"), source="1password-cli", exclude_machines=True) == [
            AuditEntry(name="GitLab", username="bob", password="pw3"),
        ]
        assert op_calls == [None, Path("Private")]


class TestBreachCorrelation:
    def test_breach_correlation_model_and_exclude_unset(self) -> None:
        assert set(get_args(BreachCorrelationSource)) == {
            "site_domain",
            "account_breach",
            "stealer_log",
        }
        finding = BreachCorrelationFinding(
            name="Adobe",
            username="alice@example.com",
            source="site_domain",
            domain="adobe.com",
            breaches=["Adobe"],
        )
        assert "password" not in BreachCorrelationFinding.model_fields
        assert finding.model_dump() == {
            "name": "Adobe",
            "username": "alice@example.com",
            "source": "site_domain",
            "domain": "adobe.com",
            "breaches": ["Adobe"],
        }

        pw_client = MagicMock(spec=PwnedPasswordsClient)
        pw_client.check_password.return_value = 0
        entries = [
            AuditEntry(
                name="Adobe",
                username="alice@example.com",
                password="secret-pw-value",
                domains=("adobe.com",),
            )
        ]

        # Off by default -> fields stay unset
        plain = audit_entries(entries, pw_client)
        assert plain.breach_findings == []
        assert plain.breach_correlated_entries == 0
        plain_dumped = plain.model_dump(exclude_unset=True)
        assert "breach_findings" not in plain_dumped
        assert "breach_correlated_entries" not in plain_dumped

        # Enabled with no catalog / no hibp_client -> fields present with [] / 0
        empty_corr = audit_entries(entries, pw_client, check_breaches=True)
        empty_dumped = empty_corr.model_dump(exclude_unset=True)
        assert empty_dumped["breach_findings"] == []
        assert empty_dumped["breach_correlated_entries"] == 0

    def test_site_domain_correlation_catalog_subdomains_dedup_and_sorting(self) -> None:
        catalog = [
            Breach(Name="Adobe2", Domain="www.Adobe.com"),
            Breach(Name="Adobe", Domain="adobe.com"),
            Breach(Name="SubPortal", Domain="auth.adobe.com"),
            Breach(Name="Dropbox", Domain="dropbox.com"),
            Breach(Name="Collection1", Domain=""),
        ]
        entries = [
            AuditEntry(
                name="Adobe Login",
                username="alice",
                password="pw1",
                domains=(
                    "login.adobe.com",
                    "account.adobe.com",
                    "https://www.dropbox.com/home",
                    "not-a-domain",
                ),
            ),
            AuditEntry(
                name="Adobe Auth",
                username="bob",
                password="pw2",
                domains=("auth.adobe.com",),
            ),
            AuditEntry(
                name="Safe Site",
                username="carol",
                password="pw3",
                domains=("safe.example.org",),
            ),
            AuditEntry(
                name="Adobe Auth",
                username="bob",
                password="pw4",
                domains=("auth.adobe.com",),
            ),
        ]

        pw_client = MagicMock(spec=PwnedPasswordsClient)
        pw_client.check_password.return_value = 0
        hibp_client = MagicMock(spec=HIBPClient)
        hibp_client.api_key = None

        summary = audit_entries(
            entries,
            pw_client,
            check_breaches=True,
            breach_catalog=catalog,
            hibp_client=hibp_client,
        )
        # Explicit breach_catalog must not call get_breaches()
        hibp_client.get_breaches.assert_not_called()
        hibp_client.get_account_breaches.assert_not_called()
        # 3 distinct entries by index (including two with identical name/username)
        assert summary.breach_correlated_entries == 3
        assert summary.breach_findings == [
            BreachCorrelationFinding(
                name="Adobe Auth",
                username="bob",
                source="site_domain",
                domain="auth.adobe.com",
                breaches=["SubPortal"],
            ),
            BreachCorrelationFinding(
                name="Adobe Auth",
                username="bob",
                source="site_domain",
                domain="auth.adobe.com",
                breaches=["SubPortal"],
            ),
            BreachCorrelationFinding(
                name="Adobe Login",
                username="alice",
                source="site_domain",
                domain="adobe.com",
                breaches=["Adobe", "Adobe2"],
            ),
            BreachCorrelationFinding(
                name="Adobe Login",
                username="alice",
                source="site_domain",
                domain="dropbox.com",
                breaches=["Dropbox"],
            ),
        ]

    def test_sync_and_async_full_correlation_parity_and_errors(self) -> None:
        catalog = [
            Breach(Name="Adobe", Domain="adobe.com"),
        ]
        entries = [
            AuditEntry(
                name="Adobe",
                username="Alice@Example.com",
                password="pw-super-secret-1",
                domains=("login.adobe.com",),
            ),
            AuditEntry(
                name="GitHub",
                username="  alice@example.com ",
                password="pw-super-secret-2",
                domains=("github.com",),
            ),
            AuditEntry(
                name="CleanMail",
                username="clean@example.com",
                password="pw-super-secret-3",
            ),
            AuditEntry(
                name="Router",
                username="admin",
                password="pw-super-secret-4",
            ),
            AuditEntry(
                name="BadAt1",
                username="@example.com",
                password="pw-super-secret-5",
            ),
            AuditEntry(
                name="BadAt2",
                username="alice@",
                password="pw-super-secret-6",
            ),
            AuditEntry(
                name="SpaceEmail",
                username="a b@example.com",
                password="pw-super-secret-7",
            ),
        ]

        sync_pw = MagicMock(spec=PwnedPasswordsClient)
        sync_pw.check_password.return_value = 0

        class _FakeSyncHIBP:
            def __init__(self) -> None:
                self.api_key = "test-key"
                self.breach_calls: list[tuple[str, bool]] = []
                self.stealer_calls: list[str] = []
                self.catalog_calls = 0

            def get_subscription_status(self) -> Subscription:
                raise HIBPError("unknown limit")

            def get_breaches(self) -> list[Breach]:
                self.catalog_calls += 1
                return list(catalog)

            def get_account_breaches(self, email: str, *, truncate: bool = True) -> list[Breach]:
                self.breach_calls.append((email, truncate))
                if email == "alice@example.com":
                    return [Breach(Name="LinkedIn"), Breach(Name="Adobe")]
                raise NotFoundError("not found")

            def get_stealer_logs_by_email(self, email: str) -> list[str]:
                self.stealer_calls.append(email)
                if email == "alice@example.com":
                    return ["shop.test", "adobe.com", "shop.test"]
                raise NotFoundError("not found")

        class _FakeAsyncPW:
            async def check_password(
                self, password: str, *, ntlm: bool = False, pad: bool = True
            ) -> int:
                return 0

        class _FakeAsyncHIBP:
            def __init__(self) -> None:
                self.api_key = "test-key"
                self.breach_calls: list[tuple[str, bool]] = []
                self.stealer_calls: list[str] = []
                self.catalog_calls = 0

            async def get_subscription_status(self) -> Subscription:
                raise HIBPError("unknown limit")

            async def get_breaches(self) -> list[Breach]:
                self.catalog_calls += 1
                return list(catalog)

            async def get_account_breaches(
                self, email: str, *, truncate: bool = True
            ) -> list[Breach]:
                self.breach_calls.append((email, truncate))
                if email == "alice@example.com":
                    return [Breach(Name="LinkedIn"), Breach(Name="Adobe")]
                raise NotFoundError("not found")

            async def get_stealer_logs_by_email(self, email: str) -> list[str]:
                self.stealer_calls.append(email)
                if email == "alice@example.com":
                    return ["shop.test", "adobe.com", "shop.test"]
                raise NotFoundError("not found")

        sync_hibp = _FakeSyncHIBP()
        async_hibp = _FakeAsyncHIBP()

        sync_summary = audit_entries(
            entries,
            sync_pw,
            check_breaches=True,
            hibp_client=sync_hibp,  # type: ignore[arg-type]
            include_stealer_logs=True,
        )
        async_summary = asyncio.run(
            async_audit_entries(
                entries,
                _FakeAsyncPW(),  # type: ignore[arg-type]
                check_breaches=True,
                hibp_client=async_hibp,  # type: ignore[arg-type]
                include_stealer_logs=True,
            )
        )

        assert sync_summary == async_summary
        assert sync_hibp.catalog_calls == 1
        assert async_hibp.catalog_calls == 1
        # Deduplicated emails: alice@example.com and clean@example.com only
        assert sync_hibp.breach_calls == [
            ("alice@example.com", True),
            ("clean@example.com", True),
        ]
        assert async_hibp.breach_calls == [
            ("alice@example.com", True),
            ("clean@example.com", True),
        ]
        assert sync_hibp.stealer_calls == ["alice@example.com", "clean@example.com"]
        assert async_hibp.stealer_calls == ["alice@example.com", "clean@example.com"]

        # Distinct entries correlated: Adobe (index 0) and GitHub (index 1)
        assert sync_summary.breach_correlated_entries == 2
        assert sync_summary.breach_findings == [
            BreachCorrelationFinding(
                name="Adobe",
                username="Alice@Example.com",
                source="account_breach",
                domain="",
                breaches=["Adobe", "LinkedIn"],
            ),
            BreachCorrelationFinding(
                name="GitHub",
                username="  alice@example.com ",
                source="account_breach",
                domain="",
                breaches=["Adobe", "LinkedIn"],
            ),
            BreachCorrelationFinding(
                name="Adobe",
                username="Alice@Example.com",
                source="site_domain",
                domain="adobe.com",
                breaches=["Adobe"],
            ),
            BreachCorrelationFinding(
                name="Adobe",
                username="Alice@Example.com",
                source="stealer_log",
                domain="",
                breaches=["adobe.com", "shop.test"],
            ),
            BreachCorrelationFinding(
                name="GitHub",
                username="  alice@example.com ",
                source="stealer_log",
                domain="",
                breaches=["adobe.com", "shop.test"],
            ),
        ]

        # Never leak plaintext passwords
        dumped_json = sync_summary.model_dump_json()
        for idx in range(1, 8):
            assert f"pw-super-secret-{idx}" not in dumped_json

    def test_get_breaches_error_fallback_and_stealer_logs_disabled_or_forbidden(self) -> None:
        entries = [
            AuditEntry(
                name="Adobe",
                username="alice@example.com",
                password="pw1",
                domains=("adobe.com",),
            ),
        ]
        sync_pw = MagicMock(spec=PwnedPasswordsClient)
        sync_pw.check_password.return_value = 0

        # MagicMock(spec=HIBPClient) has no api_key or _client -> treated as authenticated
        sync_hibp = MagicMock(spec=HIBPClient)
        sync_hibp.get_breaches.side_effect = HIBPError("catalog down")
        sync_hibp.get_subscription_status.side_effect = HIBPError("unknown limit")
        sync_hibp.get_account_breaches.return_value = []

        summary = audit_entries(
            entries,
            sync_pw,
            check_breaches=True,
            hibp_client=sync_hibp,
            include_stealer_logs=False,
        )
        assert summary.breach_findings == []
        assert summary.breach_correlated_entries == 0
        assert summary.catalog_warning
        sync_hibp.get_stealer_logs_by_email.assert_not_called()

        # ForbiddenError from get_stealer_logs_by_email propagates
        sync_hibp.get_stealer_logs_by_email.side_effect = ForbiddenError("requires Pwned Pro")
        with pytest.raises(ForbiddenError, match="requires Pwned Pro"):
            audit_entries(
                entries,
                sync_pw,
                check_breaches=True,
                hibp_client=sync_hibp,
                include_stealer_logs=True,
            )

        # Async: get_breaches HIBPError fallback, include_stealer_logs=False, and ForbiddenError
        class _AsyncPW:
            async def check_password(
                self, password: str, *, ntlm: bool = False, pad: bool = True
            ) -> int:
                return 0

        class _FailingAsyncHIBP:
            async def get_subscription_status(self) -> Subscription:
                raise HIBPError("unknown limit")

            async def get_breaches(self) -> list[Breach]:
                raise HIBPError("catalog down")

            async def get_account_breaches(
                self, email: str, *, truncate: bool = True
            ) -> list[Breach]:
                return []

            async def get_stealer_logs_by_email(self, email: str) -> list[str]:
                raise ForbiddenError("requires Pwned Pro")

        async_summary = asyncio.run(
            async_audit_entries(
                entries,
                _AsyncPW(),  # type: ignore[arg-type]
                check_breaches=True,
                hibp_client=_FailingAsyncHIBP(),  # type: ignore[arg-type]
                include_stealer_logs=False,
            )
        )
        assert async_summary.breach_findings == []
        assert async_summary.breach_correlated_entries == 0
        assert async_summary.catalog_warning

        with pytest.raises(ForbiddenError, match="requires Pwned Pro"):
            asyncio.run(
                async_audit_entries(
                    entries,
                    _AsyncPW(),  # type: ignore[arg-type]
                    check_breaches=True,
                    hibp_client=_FailingAsyncHIBP(),  # type: ignore[arg-type]
                    include_stealer_logs=True,
                )
            )

    @pytest.mark.parametrize("is_async", [False, True])
    def test_explicit_key_with_injected_client(self, httpx_mock: HTTPXMock, is_async: bool) -> None:
        entries = [AuditEntry(name="Site", username="user@example.test", password="fixture")]
        httpx_mock.add_response(json=[{"Name": "Demo"}], is_optional=True)

        async def check() -> AuditSummary:
            passwords = MagicMock(spec=AsyncPwnedPasswordsClient)
            passwords.check_password.return_value = 0
            async with httpx.AsyncClient(base_url="https://api.test") as raw:
                client = AsyncHIBPClient(client=raw, api_key="explicit")
                result = await async_audit_entries(
                    entries, passwords, check_breaches=True, hibp_client=client
                )
                assert "hibp-api-key" not in raw.headers
                return result

        if is_async:
            summary = asyncio.run(check())
        else:
            passwords = MagicMock(spec=PwnedPasswordsClient)
            passwords.check_password.return_value = 0
            with httpx.Client(base_url="https://api.test") as raw:
                client = HIBPClient(client=raw, api_key="explicit")
                summary = audit_entries(entries, passwords, check_breaches=True, hibp_client=client)
                assert "hibp-api-key" not in raw.headers
        assert summary.breach_correlated_entries == 1
        assert httpx_mock.get_requests()[0].headers["hibp-api-key"] == "explicit"

    def test_real_unauthenticated_and_authenticated_hibp_clients(
        self, httpx_mock: HTTPXMock
    ) -> None:
        entries = [
            AuditEntry(
                name="Adobe",
                username="alice@example.com",
                password="pw1",
                domains=("adobe.com",),
            ),
        ]
        sync_pw = MagicMock(spec=PwnedPasswordsClient)
        sync_pw.check_password.return_value = 0

        # 1) Unauthenticated sync HIBPClient: fetches /breaches, skips /breachedaccount
        httpx_mock.add_response(
            url="https://haveibeenpwned.com/api/v3/breaches",
            json=[{"Name": "Adobe", "Domain": "adobe.com"}],
        )
        with HIBPClient(api_key=None, user_agent="test-agent") as unauthed_sync:
            unauthed_summary = audit_entries(
                entries,
                sync_pw,
                check_breaches=True,
                hibp_client=unauthed_sync,
                include_stealer_logs=True,
            )
        assert unauthed_summary.breach_findings == [
            BreachCorrelationFinding(
                name="Adobe",
                username="alice@example.com",
                source="site_domain",
                domain="adobe.com",
                breaches=["Adobe"],
            )
        ]
        assert unauthed_summary.breach_correlated_entries == 1

        # 2) Unauthenticated async AsyncHIBPClient: fetches /breaches, skips /breachedaccount
        httpx_mock.add_response(
            url="https://haveibeenpwned.com/api/v3/breaches",
            json=[{"Name": "Adobe", "Domain": "adobe.com"}],
        )

        class _AsyncPW:
            async def check_password(
                self, password: str, *, ntlm: bool = False, pad: bool = True
            ) -> int:
                return 0

        async def _run_unauthed_async() -> AuditSummary:
            async with AsyncHIBPClient(api_key=None, user_agent="test-agent") as unauthed_async:
                return await async_audit_entries(
                    entries,
                    _AsyncPW(),  # type: ignore[arg-type]
                    check_breaches=True,
                    hibp_client=unauthed_async,
                    include_stealer_logs=True,
                )

        assert asyncio.run(_run_unauthed_async()) == unauthed_summary

        # 3) Authenticated sync HIBPClient with no-domain entries skips /breaches
        no_domain_entries = [
            AuditEntry(name="Mail", username="alice@example.com", password="pw1"),
        ]
        httpx_mock.add_response(
            url="https://haveibeenpwned.com/api/v3/breachedaccount/alice%40example.com",
            json=[{"Name": "LinkedIn"}],
        )
        with HIBPClient(api_key="live-key", user_agent="test-agent") as authed_sync:
            authed_summary = audit_entries(
                no_domain_entries,
                sync_pw,
                check_breaches=True,
                hibp_client=authed_sync,
            )
        assert authed_summary.breach_findings == [
            BreachCorrelationFinding(
                name="Mail",
                username="alice@example.com",
                source="account_breach",
                domain="",
                breaches=["LinkedIn"],
            )
        ]

        # 4) Authenticated async AsyncHIBPClient with explicit breach_catalog skips /breaches
        httpx_mock.add_response(
            url="https://haveibeenpwned.com/api/v3/breachedaccount/alice%40example.com",
            json=[{"Name": "LinkedIn"}],
        )

        async def _run_authed_async() -> AuditSummary:
            async with AsyncHIBPClient(api_key="live-key", user_agent="test-agent") as authed_async:
                return await async_audit_entries(
                    no_domain_entries,
                    _AsyncPW(),  # type: ignore[arg-type]
                    check_breaches=True,
                    breach_catalog=[],
                    hibp_client=authed_async,
                )

        assert asyncio.run(_run_authed_async()) == authed_summary

        # 5) Async with check_breaches=True, no breach_catalog, no hibp_client -> 0 findings
        async_empty = asyncio.run(
            async_audit_entries(
                no_domain_entries,
                _AsyncPW(),  # type: ignore[arg-type]
                check_breaches=True,
            )
        )
        assert async_empty.breach_findings == []
        assert async_empty.breach_correlated_entries == 0
        assert "breach_findings" in async_empty.model_dump(exclude_unset=True)


@pytest.mark.parametrize(
    ("rejected", "accepted"),
    [
        ("a@b", "ana@bob.com"),
        ("admin@localhost", "admin@localhost.corp.com"),
        ("a@example.com", "user+a@example.com"),
    ],
)
def test_rejected_lookup_redacts_only_whole_addresses(rejected: str, accepted: str) -> None:
    def lookup(email: str, *, truncate: bool = True) -> list[Breach]:
        if email == rejected:
            raise BadRequestError("Bad request")
        return [Breach(Name="Demo")]

    hibp = MagicMock(spec=HIBPClient)
    hibp.get_subscription_status.side_effect = HIBPError("unknown limit")
    hibp.get_account_breaches.side_effect = lookup
    passwords = MagicMock(spec=PwnedPasswordsClient)
    passwords.check_password.return_value = 7
    entries = [
        AuditEntry(
            name=f"Login <{rejected}>.",
            username=f" {rejected.upper()} ",
            password="fixture",
            has_lm_hash=True,
            domains=("demo.test",),
        ),
        AuditEntry(name=accepted, username=accepted, password="fixture"),
    ]
    summary = audit_entries(
        entries,
        passwords,
        check_reuse=True,
        check_strength=True,
        min_strength_score=4,
        check_ad_hygiene=True,
        custom_wordlist=["fixture"],
        check_breaches=True,
        breach_catalog=[Breach(Name="Demo", Domain="demo.test")],
        hibp_client=hibp,
    )
    hidden = ("Login <[redacted]>.", "[redacted]")
    for findings in (
        summary.findings,
        summary.strength_findings,
        summary.wordlist_findings,
        summary.breach_findings,
    ):
        assert {(f.name, f.username) for f in findings} == {hidden, (accepted, accepted)}
    assert [(f.name, f.username) for f in summary.ad_findings] == [hidden]
    assert summary.reused_groups[0].entries == [
        "Login <[redacted]>. ( [redacted] )",
        f"{accepted} ({accepted})",
    ]


@pytest.mark.parametrize(
    "username",
    ["rejected@example.test (legacy)", "rejected@example.test.", "old: rejected@example.test"],
)
def test_rejected_address_inside_a_longer_username_is_redacted(username: str) -> None:
    def lookup(email: str, *, truncate: bool = True) -> list[Breach]:
        if email == "rejected@example.test":
            raise BadRequestError("Bad request")
        return []

    hibp = MagicMock(spec=HIBPClient)
    hibp.get_subscription_status.side_effect = HIBPError("unknown limit")
    hibp.get_account_breaches.side_effect = lookup
    passwords = MagicMock(spec=PwnedPasswordsClient)
    passwords.check_password.return_value = 7
    entries = [
        AuditEntry(name="Work", username="rejected@example.test", password="fixture"),
        AuditEntry(name="Old", username=username, password="fixture"),
    ]
    summary = audit_entries(
        entries, passwords, check_reuse=True, check_breaches=True, hibp_client=hibp
    )
    dumped = summary.model_dump_json()
    assert "rejected@example.test" not in dumped
    old = next(f for f in summary.findings if f.name == "Old")
    assert old.username == username.replace("rejected@example.test", "[redacted]")


@pytest.mark.parametrize("rejected", [set(), {"bob@example.com"}], ids=["accepted", "rejected"])
def test_rejected_account_lookups_are_reported_not_treated_as_clean(rejected: set[str]) -> None:
    entries = [
        AuditEntry(name="Malformed", username="a@b@c", password="pw-1"),
        AuditEntry(name="Bob", username="bob@example.com", password="pw-2"),
        AuditEntry(name="Good", username="alice@example.com", password="pw-3"),
    ]
    requested: list[str] = []

    def lookup(email: str) -> list[Breach]:
        requested.append(email)
        if email in rejected:
            raise BadRequestError("Bad request")
        return [Breach(Name="Adobe")]

    def stealer(email: str) -> list[str]:
        requested.append(email)
        if email in rejected:
            raise BadRequestError("Bad request")
        return ["shop.test"]

    class _SyncHIBP:
        api_key = "test-key"

        def get_subscription_status(self) -> Subscription:
            raise HIBPError("unknown limit")

        def get_account_breaches(self, email: str, *, truncate: bool = True) -> list[Breach]:
            return lookup(email)

        def get_stealer_logs_by_email(self, email: str) -> list[str]:
            return stealer(email)

    class _AsyncHIBP:
        api_key = "test-key"

        async def get_subscription_status(self) -> Subscription:
            raise HIBPError("unknown limit")

        async def get_account_breaches(self, email: str, *, truncate: bool = True) -> list[Breach]:
            return lookup(email)

        async def get_stealer_logs_by_email(self, email: str) -> list[str]:
            return stealer(email)

    class _AsyncPW:
        async def check_password(
            self, password: str, *, ntlm: bool = False, pad: bool = True
        ) -> int:
            return 0

    sync_pw = MagicMock(spec=PwnedPasswordsClient)
    sync_pw.check_password.return_value = 0
    options: dict[str, Any] = {
        "check_breaches": True,
        "breach_catalog": [],
        "include_stealer_logs": True,
    }
    sync_summary = audit_entries(
        entries,
        sync_pw,
        hibp_client=_SyncHIBP(),  # type: ignore[arg-type]
        **options,
    )
    async_summary = asyncio.run(
        async_audit_entries(
            entries,
            _AsyncPW(),  # type: ignore[arg-type]
            hibp_client=_AsyncHIBP(),  # type: ignore[arg-type]
            **options,
        )
    )
    assert sync_summary == async_summary
    # A malformed username is not an email address, so it is never sent.
    assert set(requested) == {"bob@example.com", "alice@example.com"}
    names = ["Good"] if rejected else ["Bob", "Good"]
    assert [(f.source, f.name) for f in sync_summary.breach_findings] == [
        (source, name) for source in ("account_breach", "stealer_log") for name in names
    ]
    assert sync_summary.breach_correlated_entries == len(names)
    assert sync_summary.rejected_accounts == len(rejected)
    if rejected:
        # The warning is sent to notification webhooks, so it must not name vault accounts.
        assert sync_summary.catalog_warning == (
            "HIBP rejected lookups (HTTP 400) for 1 vault account(s). "
            "Account correlations are incomplete."
        )
    else:
        assert sync_summary.catalog_warning is None


def test_global_ntlm_does_not_override_explicit_sha1_hash_type() -> None:
    sha1_hash = _sha1_upper("typed-sha1")
    untyped_hash = _ntlm_upper("untyped")
    entries = [
        AuditEntry(name="Typed", username="u1", password=sha1_hash, is_hash=True, hash_type="sha1"),
        AuditEntry(name="Untyped", username="u2", password=untyped_hash, is_hash=True),
    ]
    expected = {sha1_hash: False, untyped_hash: True}

    sync_client = MagicMock(spec=PwnedPasswordsClient)
    sync_client.check_hash.return_value = 0
    audit_entries(entries, sync_client, ntlm=True)
    sync_calls = {c.args[0]: c.kwargs["ntlm"] for c in sync_client.check_hash.call_args_list}
    assert sync_calls == expected

    async_calls: dict[str, bool] = {}

    class _AsyncClient:
        async def check_hash(self, hash_hex: str, *, ntlm: bool = False, pad: bool = False) -> int:
            async_calls[hash_hex] = ntlm
            return 0

    asyncio.run(async_audit_entries(entries, _AsyncClient(), ntlm=True))  # type: ignore[arg-type]
    assert async_calls == expected


@pytest.mark.parametrize("correlation", [False, True])
def test_failed_vault_lookup_drains_siblings(correlation: bool) -> None:
    async def run() -> None:
        started = asyncio.Event()
        stopped = asyncio.Event()

        async def lookup(value: str, **kwargs: bool) -> int:
            if not correlation and "@" in value:
                pytest.fail("Unexpected correlation")
            if correlation and "@" not in value:
                return 0
            if value.startswith("first"):
                await started.wait()
                raise RuntimeError("lookup failed")
            started.set()
            try:
                await asyncio.Future[None]()
                pytest.fail("Blocked lookup unexpectedly resumed")
            finally:
                stopped.set()

        client = MagicMock()
        client.check_password = lookup
        client.get_account_breaches = lookup
        client.get_subscription_status = AsyncMock(side_effect=HIBPError("unknown limit"))
        entries = [
            AuditEntry(name=s, username=f"{s}@example.com", password=s) for s in ("first", "second")
        ]
        with pytest.raises(RuntimeError, match="lookup failed"):
            await asyncio.wait_for(
                async_audit_entries(
                    entries, client, check_breaches=correlation, hibp_client=client
                ),
                timeout=2,
            )
        assert stopped.is_set()

    asyncio.run(run())


def test_large_vault_limits_tasks_in_both_lookup_phases() -> None:
    async def run() -> None:
        baseline = len(asyncio.all_tasks())
        peaks = {False: 0, True: 0}

        async def lookup(value: str, **kwargs: bool) -> int | list[str]:
            email = "@" in value
            peaks[email] = max(peaks[email], len(asyncio.all_tasks()) - baseline)
            await asyncio.sleep(0)
            return [] if email else int(value)

        client = MagicMock()
        client.check_password = lookup
        client.get_account_breaches = lookup
        client.get_subscription_status = AsyncMock(side_effect=HIBPError("unknown limit"))
        entries = [
            AuditEntry(name=str(i), username=f"{i}@example.com", password=str(i))
            for i in range(100)
        ]
        summary = await async_audit_entries(
            entries, client, concurrency=3, check_breaches=True, hibp_client=client
        )
        assert peaks == {False: 3, True: 3}
        assert [(f.name, f.pwn_count) for f in summary.findings] == [
            (str(i), i) for i in range(99, 0, -1)
        ]

    asyncio.run(run())


@pytest.mark.parametrize("archive", [False, True])
def test_deep_vault_json_is_an_export_error(tmp_path: Path, archive: bool) -> None:
    path = tmp_path / "vault"
    malformed = "[" * 50_000
    if archive:
        with zipfile.ZipFile(path, "w") as output:
            output.writestr("export.data", malformed)
    else:
        path.write_text(malformed, encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid .*JSON"):
        (parse_1password_1pux if archive else parse_bitwarden_json)(path)


def test_long_hostname_correlation_skips_impossible_suffixes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    catalog = {"example.com": ["Example"], "auth.example.com": ["Portal"]}
    index = MagicMock(wraps=catalog)
    index.__iter__.return_value = iter(catalog)
    monkeypatch.setattr("pwned.audit._index_breach_catalog", lambda _: index)
    host = "a." * 2000 + "auth.example.com"
    entry = AuditEntry(name="test", username="name", password="pw", domains=(host,))
    client = MagicMock()
    client.check_password.return_value = 0
    summary = audit_entries([entry], client, check_breaches=True, breach_catalog=[])
    assert [f.domain for f in summary.breach_findings or []] == ["auth.example.com"]
    assert index.get.call_count == 1


def test_csv_rejects_unterminated_field_instead_of_merging_rows(tmp_path: Path) -> None:
    path = tmp_path / "export.csv"
    path.write_bytes(b'name,password\r\na,"one\r\nb,two\r\n')
    with pytest.raises(ValueError, match="Invalid CSV export"):
        load_export(path, source="csv")

    path.write_bytes('name,password\r\na,"雪\r\n""two"""\r\n'.encode())
    assert load_export(path, source="csv") == [AuditEntry("a", "", '雪\r\n"two"')]


def test_1pux_corrupt_deflate_stream_reports_invalid_archive(tmp_path: Path) -> None:
    path = tmp_path / "export.1pux"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("export.data", '{"accounts":[]}')
    data = bytearray(path.read_bytes())
    # The compressed stream follows the local header and filename. Block type 3 is invalid.
    data[data.index(b"export.data") + len(b"export.data")] |= 0b110
    path.write_bytes(data)
    with pytest.raises(ValueError, match="Invalid 1PUX ZIP archive"):
        load_export(path, source="1password-1pux")


def _stored_1pux(path: Path, payload: bytes, compression: int = zipfile.ZIP_STORED) -> bytearray:
    with zipfile.ZipFile(path, "w", compression=compression) as archive:
        archive.writestr("export.data", payload)
    return bytearray(path.read_bytes())


def test_1pux_corrupt_local_header_does_not_echo_file_data(tmp_path: Path) -> None:
    path = tmp_path / "export.1pux"
    data = _stored_1pux(path, b'{"accounts":[],"password":"S3CRET-hunter2"}')
    # A longer local-header name length makes zipfile quote file data as the "name".
    data[26:28] = (70).to_bytes(2, "little")
    path.write_bytes(data)
    with pytest.raises(ValueError, match="Invalid 1PUX ZIP archive") as excinfo:
        load_export(path, source="1password-1pux")
    message = str(excinfo.value)
    assert "S3CRET" not in message
    assert "accounts" not in message
    assert str(path) in message
    assert isinstance(excinfo.value.__cause__, zipfile.BadZipFile)


def test_1pux_corrupt_lzma_stream_reports_invalid_archive(tmp_path: Path) -> None:
    path = tmp_path / "export.1pux"
    data = _stored_1pux(path, b'{"accounts":[]}' + b"x" * 200, zipfile.ZIP_LZMA)
    start = data.index(b"export.data") + len(b"export.data")
    data[start : start + 8] = b"\x00" * 8
    path.write_bytes(data)
    with pytest.raises(ValueError, match="Invalid 1PUX ZIP archive") as excinfo:
        load_export(path, source="1password-1pux")
    assert str(path) in str(excinfo.value)


def test_1pux_unsupported_compression_reports_invalid_archive(tmp_path: Path) -> None:
    path = tmp_path / "export.1pux"
    data = _stored_1pux(path, b'{"accounts":[]}')
    central = data.index(b"PK\x01\x02")
    data[8:10] = data[central + 10 : central + 12] = (99).to_bytes(2, "little")
    path.write_bytes(data)
    with pytest.raises(ValueError, match="Invalid 1PUX ZIP archive"):
        load_export(path, source="1password-1pux")


@pytest.mark.parametrize(
    ("source", "payload"),
    [
        ("bitwarden-json", b'{"items":[],"password":"s3cret-\xff"}'),
        ("csv", b"name,password\ns3cret-\xff,x\n"),
        ("pwdump", b"user:1:aa:s3cret-\xff:::\n"),
    ],
)
def test_undecodable_export_error_names_file_without_quoting_bytes(
    tmp_path: Path,
    source: ExportSource,
    payload: bytes,
) -> None:
    path = tmp_path / "export.dat"
    path.write_bytes(payload)
    with pytest.raises(ValueError, match="UTF-8") as excinfo:
        load_export(path, source=source)
    message = str(excinfo.value)
    assert str(path) in message
    assert "0xff" not in message
    assert "position" not in message
    assert isinstance(excinfo.value.__cause__, UnicodeDecodeError)


def test_1pux_undecodable_json_error_does_not_quote_bytes(tmp_path: Path) -> None:
    path = tmp_path / "export.1pux"
    path.write_bytes(_stored_1pux(path, b'{"accounts":[],"password":"s3cret-\xff"}'))
    with pytest.raises(ValueError, match="Invalid 1PUX JSON") as excinfo:
        load_export(path, source="1password-1pux")
    assert "0xff" not in str(excinfo.value)
    assert str(path) in str(excinfo.value)


def test_invalid_json_export_error_gives_position_only(tmp_path: Path) -> None:
    path = tmp_path / "export.json"
    path.write_text('{"items": [\n  {"password": "s3cret" oops}\n]}', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON") as excinfo:
        load_export(path, source="bitwarden-json")
    message = str(excinfo.value)
    assert message.endswith(": syntax error at line 2 column 25.")
    assert "s3cret" not in message
    assert isinstance(excinfo.value.__cause__, json.JSONDecodeError)


def test_json_export_with_oversized_integer_reports_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "export.json"
    path.write_text('{"items": ' + "9" * 5000 + "}", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON") as excinfo:
        load_export(path, source="bitwarden-json")
    assert str(excinfo.value) == f"Invalid JSON in {path}: not valid JSON."


class _DerivationReachedError(Exception):
    pass


def _forbid_key_derivation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fake cryptography whose KDFs report being called instead of deriving anything."""

    class _NoKDF:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def derive(self, _key_material: bytes) -> bytes:
            raise _DerivationReachedError

    _install_fake_cryptography(monkeypatch)
    primitives = "cryptography.hazmat.primitives"
    monkeypatch.setattr(sys.modules[f"{primitives}.kdf.pbkdf2"], "PBKDF2HMAC", _NoKDF)
    monkeypatch.setattr(sys.modules[f"{primitives}.kdf.argon2"], "Argon2id", _NoKDF)


def _write_bw_kdf_export(path: Path, kdf_type: int, **fields: int) -> Path:
    payload = {
        "encrypted": True,
        "passwordProtected": True,
        "kdfType": kdf_type,
        "salt": "alice@example.com",
        "kdfIterations": 3,
        "kdfMemory": 64,
        "kdfParallelism": 4,
        "encKeyValidation_DO_NOT_EDIT": "2.a|b|c",
        "data": "2.a|b|c",
        **fields,
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


_BW_KDF_LIMITS = [
    pytest.param(0, "kdfIterations", 2_000_000, id="pbkdf2-iterations"),
    pytest.param(1, "kdfIterations", 10, id="argon2id-iterations"),
    pytest.param(1, "kdfMemory", 1024, id="argon2id-memory"),
    pytest.param(1, "kdfParallelism", 16, id="argon2id-parallelism"),
]


@pytest.mark.parametrize(("kdf_type", "field", "limit"), _BW_KDF_LIMITS)
def test_bitwarden_kdf_value_above_limit_is_rejected_before_derivation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kdf_type: int, field: str, limit: int
) -> None:
    _forbid_key_derivation(monkeypatch)
    path = _write_bw_kdf_export(tmp_path / "export.json", kdf_type, **{field: limit + 1})
    with pytest.raises(ValueError, match=f"'{field}' above the limit of {limit}"):
        parse_bitwarden_encrypted_json(path, master_password="pw")


@pytest.mark.parametrize(("kdf_type", "field", "limit"), _BW_KDF_LIMITS)
def test_bitwarden_kdf_value_at_limit_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kdf_type: int, field: str, limit: int
) -> None:
    _forbid_key_derivation(monkeypatch)
    path = _write_bw_kdf_export(tmp_path / "export.json", kdf_type, **{field: limit})
    with pytest.raises(_DerivationReachedError):
        parse_bitwarden_encrypted_json(path, master_password="pw")


def test_cli_audit_kdf_value_above_limit_exits_7(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cli_runner: CliRunner
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setattr("pwned.config.get_keyring_api_key", lambda: None)
    monkeypatch.chdir(tmp_path)
    _forbid_key_derivation(monkeypatch)
    path = _write_bw_kdf_export(tmp_path / "export.json", 0, kdfIterations=2_000_001)

    result = cli_runner.invoke(
        cli, ["audit", str(path), "--source", "bitwarden-encrypted-json"], input="pw\n"
    )

    assert result.exit_code == 7
    assert "'kdfIterations' above the limit of 2000000" in result.output


_1PUX_LIMIT = 100


def _padded_1pux(path: Path, size: int, compression: int) -> Path:
    path.write_bytes(_stored_1pux(path, b'{"accounts":[]}'.ljust(size), compression))
    return path


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_1pux_export_data_at_size_limit_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, compression: int
) -> None:
    monkeypatch.setattr("pwned.audit._MAX_1PUX_EXPORT_DATA_BYTES", _1PUX_LIMIT)
    path = _padded_1pux(tmp_path / "export.1pux", _1PUX_LIMIT, compression)
    assert parse_1password_1pux(path) == []


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_1pux_export_data_above_size_limit_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, compression: int
) -> None:
    monkeypatch.setattr("pwned.audit._MAX_1PUX_EXPORT_DATA_BYTES", _1PUX_LIMIT)
    path = _padded_1pux(tmp_path / "export.1pux", _1PUX_LIMIT + 1, compression)
    with pytest.raises(ValueError, match=f"'export.data' .* limit of {_1PUX_LIMIT} bytes"):
        parse_1password_1pux(path)


def test_1pux_read_is_bounded_whatever_the_zip_header_says(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("pwned.audit._MAX_1PUX_EXPORT_DATA_BYTES", _1PUX_LIMIT)
    path = _padded_1pux(tmp_path / "export.1pux", 10_000, zipfile.ZIP_DEFLATED)
    requested: list[int | None] = []
    real_read = zipfile.ZipExtFile.read

    def _spy(member: zipfile.ZipExtFile, n: int | None = -1) -> bytes:
        requested.append(n)
        return real_read(member, n)

    monkeypatch.setattr(zipfile.ZipExtFile, "read", _spy)
    with pytest.raises(ValueError, match="limit"):
        parse_1password_1pux(path)
    assert requested == [_1PUX_LIMIT + 1]
