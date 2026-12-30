"""Checks against the real optional packages, which the other tests replace with fakes.

Excluded by default. Run with ``make test-extras``; a missing package fails instead of skipping.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest

from pwned.audit import parse_bitwarden_encrypted_json, parse_keepass
from pwned.config import (
    clear_api_key_keyring,
    get_keyring_api_key,
    save_api_key_keyring,
)
from pwned.strength import _zxcvbn_evaluate

pytestmark = pytest.mark.extras

MASTER = "correct-horse"


def test_keepass_reads_a_real_database(tmp_path: Path) -> None:
    path = tmp_path / "vault.kdbx"
    database = import_module("pykeepass").create_database(str(path), password=MASTER)
    database.add_entry(
        database.root_group, "Example", "alice", "hunter2", url="https://example.com/login"
    )
    database.save()

    (entry,) = parse_keepass(path, master_password=MASTER)
    assert (entry.name, entry.username, entry.password) == ("Example", "alice", "hunter2")
    assert entry.domains == ("example.com",)


@pytest.mark.parametrize("damage", ["empty", "truncated", "header", "payload"])
def test_keepass_corrupt_file_is_a_value_error(tmp_path: Path, damage: str) -> None:
    path = tmp_path / "vault.kdbx"
    import_module("pykeepass").create_database(str(path), password=MASTER).save()
    data = bytearray(path.read_bytes())
    if damage == "empty":
        data.clear()
    elif damage == "truncated":
        del data[len(data) // 2 :]
    else:
        data[0 if damage == "header" else -40] ^= 0xFF
    path.write_bytes(data)

    with pytest.raises(ValueError, match="Could not read .* as a KeePass database"):
        parse_keepass(path, master_password=MASTER)


def test_keepass_wrong_password_is_a_value_error(tmp_path: Path) -> None:
    path = tmp_path / "vault.kdbx"
    import_module("pykeepass").create_database(str(path), password=MASTER).save()

    with pytest.raises(ValueError, match="master password"):
        parse_keepass(path, master_password="wrong-" + MASTER)


def _bitwarden_export(kdf_type: int, damage: str = "") -> dict[str, object]:
    """Encrypt a vault the way Bitwarden does, independently of the code under test."""
    primitives = "cryptography.hazmat.primitives"
    ciphers = import_module(f"{primitives}.ciphers")
    salt, iterations, memory_mib, lanes = "alice@example.com", 3, 16, 2
    if kdf_type == 0:
        key = hashlib.pbkdf2_hmac("sha256", MASTER.encode(), salt.encode(), iterations, 32)
    else:
        key = (
            import_module(f"{primitives}.kdf.argon2")
            .Argon2id(
                salt=hashlib.sha256(salt.encode()).digest(),
                length=32,
                iterations=iterations,
                lanes=lanes,
                memory_cost=memory_mib * 1024,
            )
            .derive(MASTER.encode())
        )
    enc_key = hmac.digest(key, b"enc\x01", "sha256")
    mac_key = hmac.digest(key, b"mac\x01", "sha256")

    def encrypt(plaintext: bytes, damage: str = "") -> str:
        iv = b"0123456789abcdef"
        padding = 16 - len(plaintext) % 16
        cipher = ciphers.Cipher(ciphers.algorithms.AES(enc_key), ciphers.modes.CBC(iv)).encryptor()
        end = b"\0" if damage == "padding" else bytes([padding])
        body = cipher.update(plaintext + end * padding) + cipher.finalize()
        if damage == "length":
            body = body[:-1]
        mac = hmac.digest(mac_key, iv + body, "sha256")
        if damage == "data":
            body = bytes([body[0] ^ 1]) + body[1:]
        parts = (iv, body, mac)
        return "2." + "|".join(base64.b64encode(part).decode() for part in parts)

    login = {"username": "alice", "password": "hunter2", "uris": [{"uri": "https://example.com"}]}
    vault = {"items": [{"type": 1, "name": "Example", "login": login}]}
    return {
        "encrypted": True,
        "passwordProtected": True,
        "kdfType": kdf_type,
        "salt": salt,
        "kdfIterations": iterations,
        "kdfMemory": memory_mib,
        "kdfParallelism": lanes,
        "encKeyValidation_DO_NOT_EDIT": encrypt(b"validation"),
        "data": encrypt(json.dumps(vault).encode(), damage),
    }


@pytest.mark.parametrize("kdf_type", [pytest.param(0, id="pbkdf2"), pytest.param(1, id="argon2id")])
def test_crypto_decrypts_a_bitwarden_export(tmp_path: Path, kdf_type: int) -> None:
    path = tmp_path / "export.json"
    path.write_text(json.dumps(_bitwarden_export(kdf_type)), encoding="utf-8")

    (entry,) = parse_bitwarden_encrypted_json(path, master_password=MASTER)
    assert (entry.name, entry.username, entry.password) == ("Example", "alice", "hunter2")
    with pytest.raises(ValueError, match="Invalid master password"):
        parse_bitwarden_encrypted_json(path, master_password="wrong")


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        ("data", "The master password is correct, but the vault data"),
        ("padding", "Malformed encrypted data"),
        ("length", "Malformed encrypted data"),
    ],
)
def test_crypto_damaged_bitwarden_export_is_not_blamed_on_the_password(
    tmp_path: Path, damage: str, message: str
) -> None:
    path = tmp_path / "export.json"
    path.write_text(json.dumps(_bitwarden_export(0, damage)), encoding="utf-8")
    with pytest.raises(ValueError, match=f"^{message}"):
        parse_bitwarden_encrypted_json(path, master_password=MASTER)


def test_strength_uses_zxcvbn() -> None:
    weak = _zxcvbn_evaluate("password", [])
    strong = _zxcvbn_evaluate("vK9#mQ2!xL7$wR4z", [])
    assert weak is not None and strong is not None
    assert weak[0] == 0 and weak[1]
    assert strong[0] == 4


def test_keyring_round_trip_in_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    # Name a harmless backend before importing, so keyring never looks for the OS store (ADR 0004).
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")
    monkeypatch.delitem(sys.modules, "keyring")
    keyring: Any = import_module("keyring")
    base: Any = import_module("keyring.backend").KeyringBackend
    stored: dict[tuple[str, str], str] = {}

    class MemoryKeyring(base):  # type: ignore[misc]
        priority = 1

        def get_password(self, service: str, username: str) -> str | None:
            return stored.get((service, username))

        def set_password(self, service: str, username: str, password: str) -> None:
            stored[service, username] = password

        def delete_password(self, service: str, username: str) -> None:
            del stored[service, username]

    keyring.set_keyring(MemoryKeyring())
    assert isinstance(keyring.get_keyring(), MemoryKeyring)
    key = "0" * 32
    save_api_key_keyring(key)
    assert list(stored.values()) == [key]
    assert get_keyring_api_key() == key
    assert clear_api_key_keyring()
    assert get_keyring_api_key() is None
