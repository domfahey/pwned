"""``password_status`` and ``async_password_status``, for checks at login."""

from __future__ import annotations

import asyncio
import hashlib
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from pytest_httpx import HTTPXMock

from pwned import (
    AsyncPwnedPasswordsClient,
    OfflinePasswordsClient,
    PasswordStatus,
    PwnedPasswordsClient,
    async_password_status,
    password_status,
)
from pwned.offline_index import build_bloom_filter, build_compact_index

DIGEST = hashlib.sha1(b"password").hexdigest().upper()
NTLM_DIGEST = "8846F7EAEE8FB117AD06BDD830B7586C"


@pytest.fixture(params=["sync", "async"])
def is_async(request: pytest.FixtureRequest) -> bool:
    return bool(request.param == "async")


def _online(is_async: bool, password: str = "password", **options: Any) -> PasswordStatus:  # noqa: S107
    if not is_async:
        with PwnedPasswordsClient(timeout=2) as client:
            return password_status(password, client=client, **options)

    async def check() -> PasswordStatus:
        async with AsyncPwnedPasswordsClient(timeout=2) as client:
            return await async_password_status(password, client=client, **options)

    return asyncio.run(check())


def _offline(
    is_async: bool,
    client: OfflinePasswordsClient,
    password: str = "password",  # noqa: S107
    **options: Any,
) -> PasswordStatus:
    if is_async:
        return asyncio.run(async_password_status(password, client=client, **options))
    return password_status(password, client=client, **options)


@pytest.fixture
def dump(tmp_path: Path) -> Path:
    path = tmp_path / "dump.txt"
    path.write_text(f"{DIGEST}:500\n", encoding="ascii")
    return path


@pytest.fixture
def bloom(dump: Path, tmp_path: Path) -> Iterator[OfflinePasswordsClient]:
    path = tmp_path / "dump.pwnl"
    build_bloom_filter(dump, path, false_positive_rate=1e-6, allow_partial=True)
    with OfflinePasswordsClient(path, allow_partial=True) as client:
        yield client


def test_values_are_plain_strings() -> None:
    # FastAPI and json.dumps can then return a status as it is.
    assert [str(status) for status in PasswordStatus] == ["not_found", "breached", "unknown"]


@pytest.mark.parametrize(
    ("count", "threshold", "expected"),
    [
        (0, 1, PasswordStatus.NOT_FOUND),
        (1, 1, PasswordStatus.BREACHED),
        (9, 10, PasswordStatus.NOT_FOUND),
        (10, 10, PasswordStatus.BREACHED),
    ],
)
def test_online_answers(
    is_async: bool, count: int, threshold: int, expected: PasswordStatus, httpx_mock: HTTPXMock
) -> None:
    httpx_mock.add_response(text=f"{DIGEST[5:]}:{count}\n")
    assert _online(is_async, threshold=threshold) is expected


def test_ntlm(is_async: bool, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        url=f"https://api.pwnedpasswords.com/range/{NTLM_DIGEST[:5]}?mode=ntlm",
        text=f"{NTLM_DIGEST[5:]}:3\n",
    )
    assert _online(is_async, ntlm=True) is PasswordStatus.BREACHED


def test_failed_requests_are_unknown(is_async: bool, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(httpx.ReadTimeout("slow"))
    assert _online(is_async) is PasswordStatus.UNKNOWN
    httpx_mock.add_response(status_code=403)
    assert _online(is_async) is PasswordStatus.UNKNOWN
    httpx_mock.add_response(text="<html>captive portal</html>")
    assert _online(is_async) is PasswordStatus.UNKNOWN


def test_password_that_cannot_be_encoded_is_unknown(is_async: bool) -> None:
    assert _online(is_async, password="\ud800") is PasswordStatus.UNKNOWN


def test_offline_answers(is_async: bool, bloom: OfflinePasswordsClient) -> None:
    assert _offline(is_async, bloom) is PasswordStatus.BREACHED
    assert _offline(is_async, bloom, "fresh") is PasswordStatus.NOT_FOUND


def test_damaged_file_is_unknown(is_async: bool, dump: Path) -> None:
    dump.write_text(f"{DIGEST}:many\n", encoding="ascii")
    with OfflinePasswordsClient(dump) as client:
        assert _offline(is_async, client) is PasswordStatus.UNKNOWN


def test_file_reads_stay_off_the_event_loop(bloom: OfflinePasswordsClient) -> None:
    threads: list[int] = []

    def check(*_: Any, **__: Any) -> int:
        threads.append(threading.get_ident())
        return 0

    with patch.object(bloom, "check_password", check):
        assert _offline(True, bloom) is PasswordStatus.NOT_FOUND
    assert len(threads) == 1
    assert threads[0] != threading.get_ident()


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"threshold": 0}, "threshold must be at least 1"),
        ({"threshold": 2}, "Bloom filter has no breach counts"),
        ({"ntlm": True}, "configured for SHA-1 mode"),
    ],
)
def test_wrong_settings_raise(
    is_async: bool, bloom: OfflinePasswordsClient, options: dict[str, Any], message: str
) -> None:
    # As UNKNOWN, a wrong setting would turn the check off without anyone noticing.
    with pytest.raises(ValueError, match=message):
        _offline(is_async, bloom, **options)


def test_threshold_with_a_compact_index(is_async: bool, dump: Path, tmp_path: Path) -> None:
    path = tmp_path / "dump.pwnb"
    build_compact_index(dump, path, allow_partial=True)
    with OfflinePasswordsClient(path) as client:
        assert _offline(is_async, client, threshold=500) is PasswordStatus.BREACHED
        assert _offline(is_async, client, threshold=501) is PasswordStatus.NOT_FOUND
