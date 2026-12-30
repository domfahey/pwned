from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path

import httpx
import pytest
from pytest_httpx import HTTPXMock

from pwned import passwords
from pwned.cache import ResponseCache
from pwned.client import HIBPError, RateLimitError
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient
from pwned.server import PwnedRangeServer

PREFIX = "5BAA6"
URL = f"https://api.pwnedpasswords.com/range/{PREFIX}"
SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
BODY = f"{SUFFIX}:7\r\n"
# Read at import time, before the autouse fixture replaces them.
REAL_SLEEPS = (getattr(passwords, "_sleep", None), getattr(passwords, "_async_sleep", None))


@pytest.fixture(params=["sync", "async"])
def kind(request: pytest.FixtureRequest) -> str:
    return str(request.param)


def fetch(kind: str, cache: ResponseCache | None = None) -> dict[str, int]:
    if kind == "sync":
        with PwnedPasswordsClient(cache=cache) as client:
            return client.get_password_range(PREFIX)

    async def run() -> dict[str, int]:
        async with AsyncPwnedPasswordsClient(cache=cache) as client:
            return await client.get_password_range(PREFIX)

    return asyncio.run(run())


def fail(httpx_mock: HTTPXMock, failure: int | type[httpx.RequestError]) -> None:
    if isinstance(failure, int):
        httpx_mock.add_response(url=URL, status_code=failure)
    else:
        httpx_mock.add_exception(failure("boom"), url=URL)


RETRIED = [
    429,
    500,
    502,
    503,
    504,
    httpx.ConnectError,
    httpx.ReadError,
    httpx.WriteError,
    httpx.RemoteProtocolError,
]


def test_default_sleeps_are_the_standard_ones() -> None:
    assert (time.sleep, asyncio.sleep) == REAL_SLEEPS


@pytest.mark.parametrize("failure", RETRIED)
def test_success_after_one_failure(
    httpx_mock: HTTPXMock,
    retry_delays: list[float],
    kind: str,
    failure: int | type[httpx.RequestError],
) -> None:
    fail(httpx_mock, failure)
    httpx_mock.add_response(url=URL, text=BODY)

    assert fetch(kind) == {SUFFIX: 7}
    assert retry_delays == [0.5]


def test_success_after_two_failures_is_cached_once(
    httpx_mock: HTTPXMock, retry_delays: list[float], kind: str, tmp_path: Path
) -> None:
    cache = ResponseCache(cache_dir=tmp_path)
    fail(httpx_mock, 503)
    fail(httpx_mock, httpx.ConnectError)
    httpx_mock.add_response(url=URL, text=BODY)

    assert fetch(kind, cache) == {SUFFIX: 7}
    assert fetch(kind, cache) == {SUFFIX: 7}
    assert retry_delays == [0.5, 1.0]
    assert len(httpx_mock.get_requests()) == 3


@pytest.mark.parametrize("status", [429, 500, 503])
def test_gives_up_after_three_attempts_with_the_status_error(
    httpx_mock: HTTPXMock, retry_delays: list[float], kind: str, status: int
) -> None:
    for _ in range(3):
        fail(httpx_mock, status)

    with pytest.raises(HIBPError) as info:
        fetch(kind)

    assert type(info.value) is (RateLimitError if status == 429 else HIBPError)
    assert str(info.value) == f"HTTP {status}"
    assert PREFIX not in str(info.value)
    assert isinstance(info.value.__cause__, httpx.HTTPStatusError)
    assert retry_delays == [0.5, 1.0]
    assert len(httpx_mock.get_requests()) == 3


def test_gives_up_after_three_attempts_with_the_last_transport_error(
    httpx_mock: HTTPXMock, retry_delays: list[float], kind: str
) -> None:
    errors = [httpx.ConnectError("first"), httpx.ReadError("second"), httpx.ConnectError("last")]
    for error in errors:
        httpx_mock.add_exception(error, url=URL)

    with pytest.raises(HIBPError) as info:
        fetch(kind)

    assert type(info.value) is HIBPError
    assert str(info.value) == "Request failed: last"
    assert info.value.__cause__ is errors[-1]
    assert retry_delays == [0.5, 1.0]


@pytest.mark.parametrize(
    "failure",
    [
        400,
        401,
        403,
        404,
        501,
        505,
        httpx.ConnectTimeout,
        httpx.ReadTimeout,
        httpx.WriteTimeout,
        httpx.PoolTimeout,
        httpx.LocalProtocolError,
        httpx.ProxyError,
        httpx.UnsupportedProtocol,
        httpx.DecodingError,
    ],
)
def test_other_failures_are_not_retried(
    httpx_mock: HTTPXMock,
    retry_delays: list[float],
    kind: str,
    failure: int | type[httpx.RequestError],
) -> None:
    fail(httpx_mock, failure)

    with pytest.raises(HIBPError):
        fetch(kind)

    assert len(httpx_mock.get_requests()) == 1
    assert retry_delays == []


@pytest.mark.parametrize("status, body", [(200, "not a range"), (200, ""), (206, BODY)])
def test_unusable_responses_are_not_retried(
    httpx_mock: HTTPXMock, retry_delays: list[float], kind: str, status: int, body: str
) -> None:
    httpx_mock.add_response(url=URL, status_code=status, text=body)

    with pytest.raises(HIBPError):
        fetch(kind)

    assert len(httpx_mock.get_requests()) == 1
    assert retry_delays == []


@pytest.mark.parametrize(
    "header, delay",
    [
        ("0", 0),
        ("3", 3),
        ("5", 5),
        (None, 0.5),
        ("soon", 0.5),
        ("-1", 0.5),
        ("Wed, 21 Oct 2026 07:28:00 GMT", 0.5),
    ],
)
def test_429_waits_for_a_short_retry_after(
    httpx_mock: HTTPXMock,
    retry_delays: list[float],
    kind: str,
    header: str | None,
    delay: float,
) -> None:
    headers = {} if header is None else {"Retry-After": header}
    httpx_mock.add_response(url=URL, status_code=429, headers=headers)
    httpx_mock.add_response(url=URL, text=BODY)

    assert fetch(kind) == {SUFFIX: 7}
    assert retry_delays == [delay]


@pytest.mark.parametrize("seconds", [6, 3600])
def test_429_with_a_long_retry_after_raises_at_once(
    httpx_mock: HTTPXMock, retry_delays: list[float], kind: str, seconds: int
) -> None:
    httpx_mock.add_response(url=URL, status_code=429, headers={"Retry-After": str(seconds)})

    with pytest.raises(RateLimitError) as info:
        fetch(kind)

    assert info.value.retry_after == seconds
    assert len(httpx_mock.get_requests()) == 1
    assert retry_delays == []


def test_retry_after_is_ignored_for_503(
    httpx_mock: HTTPXMock, retry_delays: list[float], kind: str
) -> None:
    httpx_mock.add_response(url=URL, status_code=503, headers={"Retry-After": "3600"})
    httpx_mock.add_response(url=URL, text=BODY)

    assert fetch(kind) == {SUFFIX: 7}
    assert retry_delays == [0.5]


def test_cancellation_during_the_wait_propagates_at_once(
    httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    fail(httpx_mock, 503)

    async def run() -> None:
        waiting = asyncio.Event()

        async def long_wait(delay: float) -> None:
            waiting.set()
            await asyncio.sleep(3600)

        monkeypatch.setattr(passwords, "_async_sleep", long_wait)
        async with AsyncPwnedPasswordsClient() as client:
            task = asyncio.create_task(client.get_password_range(PREFIX))
            await asyncio.wait_for(waiting.wait(), 5)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 5)

    asyncio.run(run())
    assert len(httpx_mock.get_requests()) == 1


@pytest.mark.parametrize(
    "statuses, expected, errors", [([503, 200], 200, 0), ([503, 503, 503], 502, 1)]
)
def test_proxy_server_counts_errors_per_request(
    statuses: list[int], expected: int, errors: int
) -> None:
    remaining = list(statuses)

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(remaining.pop(0), text=BODY)

    http_client = httpx.Client(base_url=passwords.BASE_URL, transport=httpx.MockTransport(upstream))
    with http_client, PwnedRangeServer(port=0, http_client=http_client) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            response = httpx.get(f"{server.url}/range/{PREFIX}", trust_env=False)
        finally:
            server.shutdown()
            thread.join()

    assert response.status_code == expected
    assert remaining == []
    assert server.metrics.snapshot()["pwned_range_errors_total"] == errors
    assert server.metrics.snapshot()["pwned_range_upstream_errors_total"] == errors


def test_proxy_server_serves_other_requests_during_a_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    waiting, release = threading.Event(), threading.Event()
    remaining = [503, 200, 200]

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(remaining.pop(0), text=BODY)

    def wait(delay: float) -> None:
        waiting.set()
        assert release.wait(5)

    monkeypatch.setattr(passwords, "_sleep", wait)
    http_client = httpx.Client(base_url=passwords.BASE_URL, transport=httpx.MockTransport(upstream))
    with http_client, PwnedRangeServer(port=0, http_client=http_client) as server:
        url = f"{server.url}/range/{PREFIX}"
        statuses: list[int] = []
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        first = threading.Thread(
            target=lambda: statuses.append(httpx.get(url, trust_env=False).status_code)
        )
        thread.start()
        try:
            first.start()
            assert waiting.wait(5)
            assert httpx.get(url, trust_env=False).status_code == 200
            assert statuses == []
        finally:
            release.set()
            first.join()
            server.shutdown()
            thread.join()

    assert statuses == [200]
