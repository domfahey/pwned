"""Password checks against your own range server or an offline file."""

from __future__ import annotations

import asyncio
import hashlib
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any
from unittest.mock import patch

import httpx
import pytest
from pydantic import SecretStr, TypeAdapter, ValidationError
from pytest_httpx import HTTPXMock

from pwned.cache import ResponseCache
from pwned.offline import OfflinePasswordsClient
from pwned.offline_index import build_bloom_filter
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient
from pwned.validators import (
    SafePasswordCheck,
    async_validate_password_not_pwned,
    make_password_validator,
    validate_password_not_pwned,
)

DIGEST = hashlib.sha1(b"password").hexdigest().upper()
CLIENTS = [PwnedPasswordsClient, AsyncPwnedPasswordsClient]
BLOOM_MESSAGE = "Password appears in a list of breached passwords."


def _check(client_type: type[Any], **options: Any) -> int:
    if client_type is PwnedPasswordsClient:
        with PwnedPasswordsClient(**options) as client:
            return client.check_password("password")

    async def check() -> int:
        async with AsyncPwnedPasswordsClient(**options) as client:
            return await client.check_password("password")

    return asyncio.run(check())


@pytest.mark.parametrize("client_type", CLIENTS)
class TestBaseUrl:
    @pytest.mark.parametrize(
        ("base_url", "expected"),
        [
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080/range/"),
            ("https://pwned.example.com/hibp/", "https://pwned.example.com/hibp/range/"),
        ],
    )
    def test_requests_go_to_the_given_server(
        self, client_type: type[Any], base_url: str, expected: str, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(url=expected + DIGEST[:5], text=f"{DIGEST[5:]}:7\n")
        assert _check(client_type, base_url=base_url) == 7

    def test_cached_answers_are_kept_apart_by_server(
        self, client_type: type[Any], tmp_path: Path, httpx_mock: HTTPXMock
    ) -> None:
        cache = ResponseCache(cache_dir=tmp_path)
        for host, count in (("one", 1), ("two", 2)):
            httpx_mock.add_response(
                url=f"http://{host}/range/{DIGEST[:5]}", text=f"{DIGEST[5:]}:{count}\n"
            )
        for _ in range(2):
            assert _check(client_type, base_url="http://one", cache=cache) == 1
            assert _check(client_type, base_url="http://two", cache=cache) == 2
        assert len(httpx_mock.get_requests()) == 2

    @pytest.mark.parametrize(
        "base_url",
        [
            "",
            "localhost:8080",
            "pwned.example.com",
            "ftp://pwned.example.com",
            "http://",
            "http://pwned.example.com?mode=ntlm",
            "http://pwned.example.com#range",
            "http://pwned.example.com:port",
        ],
    )
    def test_unusable_address_is_rejected_at_once(
        self, client_type: type[Any], base_url: str
    ) -> None:
        # Failing only at lookup time would accept every password under fail_open.
        with pytest.raises(ValueError, match="base_url must be an http:// or https:// address"):
            client_type(base_url=base_url)

    def test_cannot_be_combined_with_a_client(self, client_type: type[Any]) -> None:
        http_client: Any = (
            httpx.Client() if client_type is PwnedPasswordsClient else httpx.AsyncClient()
        )
        with pytest.raises(ValueError, match="Set base_url on the client"):
            client_type(client=http_client, base_url="http://127.0.0.1:8080")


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


class TestOfflineValidation:
    def test_bloom_filter_does_not_claim_a_count(self, bloom: OfflinePasswordsClient) -> None:
        assert validate_password_not_pwned("fresh", client=bloom) == "fresh"
        with pytest.raises(ValueError) as excinfo:
            validate_password_not_pwned("password", client=bloom)
        assert str(excinfo.value) == BLOOM_MESSAGE

    def test_safe_password_with_a_bloom_filter(self, bloom: OfflinePasswordsClient) -> None:
        field: TypeAdapter[SecretStr] = TypeAdapter(
            Annotated[SecretStr, SafePasswordCheck(client=bloom)]
        )
        assert field.validate_python("fresh").get_secret_value() == "fresh"
        with pytest.raises(ValidationError) as excinfo:
            field.validate_python("password")
        (error,) = excinfo.value.errors()
        assert (error["type"], error["msg"]) == ("password_breached", BLOOM_MESSAGE)

    def test_async_validator_with_a_bloom_filter(self, bloom: OfflinePasswordsClient) -> None:
        assert asyncio.run(async_validate_password_not_pwned("fresh", client=bloom)) == "fresh"
        with pytest.raises(ValueError, match=BLOOM_MESSAGE):
            asyncio.run(async_validate_password_not_pwned("password", client=bloom))

    def test_async_validator_keeps_file_reads_off_the_event_loop(
        self, bloom: OfflinePasswordsClient
    ) -> None:
        threads: list[int] = []

        def check(*_: Any, **__: Any) -> int:
            threads.append(threading.get_ident())
            return 0

        with patch.object(bloom, "check_password", check):
            asyncio.run(async_validate_password_not_pwned("fresh", client=bloom))
        assert len(threads) == 1
        assert threads[0] != threading.get_ident()

    def test_files_with_counts_support_thresholds(self, dump: Path) -> None:
        with OfflinePasswordsClient(dump) as client:
            assert validate_password_not_pwned("password", client=client, threshold=501)
            with pytest.raises(ValueError, match="appeared 500 times"):
                validate_password_not_pwned("password", client=client, threshold=500)

    @pytest.mark.parametrize(
        ("options", "message"),
        [
            # A Bloom filter only answers 1 or 0, so a higher threshold would accept everything.
            ({"threshold": 2}, "Bloom filter has no breach counts"),
            ({"ntlm": True}, "configured for SHA-1 mode"),
        ],
    )
    def test_options_the_file_cannot_support_are_rejected_at_once(
        self, bloom: OfflinePasswordsClient, options: dict[str, Any], message: str
    ) -> None:
        with pytest.raises(ValueError, match=message):
            SafePasswordCheck(client=bloom, **options)
        with pytest.raises(ValueError, match=message):
            make_password_validator(client=bloom, **options)
        with pytest.raises(ValueError, match=message):
            validate_password_not_pwned("password", client=bloom, **options)
        with pytest.raises(ValueError, match=message):
            asyncio.run(async_validate_password_not_pwned("password", client=bloom, **options))
