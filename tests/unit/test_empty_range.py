"""An empty range from the official service is a failed lookup, not a clean result."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner
from pytest_httpx import HTTPXMock

from pwned.cache import ResponseCache
from pwned.cli import cli
from pwned.client import HIBPError
from pwned.offline_download import download_offline_db
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient, _range_cache_key

PADDING = "0" * 35 + ":0\n"
RANGE_PREFIX = "5BAA6"


@pytest.mark.parametrize("pad", [True, False])
@pytest.mark.parametrize("body", ["", "\r\n"])
def test_sync_client_rejects_an_empty_range(httpx_mock: HTTPXMock, body: str, pad: bool) -> None:
    httpx_mock.add_response(text=body)

    with (
        PwnedPasswordsClient() as client,
        pytest.raises(HIBPError, match="Empty password range response"),
    ):
        client.check_password("password", pad=pad)


def test_async_client_rejects_an_empty_range(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(text="")

    async def check() -> int:
        async with AsyncPwnedPasswordsClient() as client:
            return await client.check_password("password")

    with pytest.raises(HIBPError, match="Empty password range response"):
        asyncio.run(check())


def test_padding_only_range_is_clean(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(text=PADDING)

    with PwnedPasswordsClient() as client:
        assert client.check_password("password") == 0


def test_self_hosted_server_may_return_an_empty_range() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text=""))
    with httpx.Client(base_url="http://127.0.0.1:8080", transport=transport) as http:
        assert PwnedPasswordsClient(client=http).check_password("password") == 0


def test_empty_range_is_not_cached_and_an_old_entry_is_refetched(
    httpx_mock: HTTPXMock, tmp_path: Path
) -> None:
    cache = ResponseCache(tmp_path)
    with PwnedPasswordsClient(cache=cache) as client:
        key = _range_cache_key(client._client.base_url, RANGE_PREFIX, ntlm=False)
        httpx_mock.add_response(text="")
        with pytest.raises(HIBPError):
            client.check_password("password")
        assert cache.get(key) is None

        cache.set(key, b"")
        httpx_mock.add_response(text="1E4C9B93F3F0682250B6CF8331B7EE68FD8:7\n")
        assert client.check_password("password") == 7


def test_cli_exits_with_a_failure(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(text="")

    result = CliRunner().invoke(cli, ["--no-cache", "password", "--stdin"], input="password\n")

    assert result.exit_code == 6
    assert "Empty password range response" in result.output


@pytest.mark.parametrize("directory", [False, True])
def test_download_does_not_store_an_empty_range(
    httpx_mock: HTTPXMock, tmp_path: Path, directory: bool
) -> None:
    httpx_mock.add_response(text="")

    with pytest.raises(HIBPError, match="Empty password range response for prefix 00000"):
        asyncio.run(
            download_offline_db(tmp_path / "dump", directory=directory, end_prefix=1, max_retries=0)
        )

    assert not list(tmp_path.rglob("00000.txt"))
