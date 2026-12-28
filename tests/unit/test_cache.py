from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from pytest_httpx import HTTPXMock

from pwned.async_client import AsyncHIBPClient
from pwned.cache import DEFAULT_TTL_SECONDS, ResponseCache, get_cache_dir
from pwned.client import HIBPClient
from pwned.passwords import AsyncPwnedPasswordsClient, PwnedPasswordsClient


@pytest.mark.parametrize("ranges", [True, False])
def test_cache_separates_service_origins_and_paths(httpx_mock: HTTPXMock, ranges: bool) -> None:
    cache = ResponseCache()
    origins = ["https://a.test/v1", "https://b.test/v1", "https://b.test/v2"]
    for i, origin in enumerate(origins):
        if ranges:
            httpx_mock.add_response(url=f"{origin}/range/AAAAA", text="A" * 35 + f":{i + 1}\n")
        else:
            httpx_mock.add_response(url=f"{origin}/breaches", json=[{"Name": str(i)}])

    with httpx.Client(base_url=origins[0]) as raw:
        if ranges:
            assert PwnedPasswordsClient(client=raw, cache=cache).check_hash("A" * 40) == 1
        else:
            assert HIBPClient(client=raw, cache=cache).get_breaches()[0].name == "0"

    async def check() -> None:
        for i, origin in enumerate(origins):
            async with httpx.AsyncClient(base_url=origin) as raw:
                if ranges:
                    pw = AsyncPwnedPasswordsClient(client=raw, cache=cache)
                    assert await pw.check_hash("A" * 40) == i + 1
                else:
                    api = AsyncHIBPClient(client=raw, cache=cache)
                    assert (await api.get_breaches())[0].name == str(i)

    asyncio.run(check())


def test_cache_separates_distinct_encoded_range_base_paths(tmp_path: Path) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if b"%2F" in request.url.raw_path:
            if b"//range/" in request.url.raw_path:
                return httpx.Response(200, text="A" * 35 + ":9\n")
            return httpx.Response(200, text="")
        return httpx.Response(200, text="A" * 35 + ":7\n")

    cache = ResponseCache(cache_dir=tmp_path / "cache")
    for path, expected in [("one%2Ftwo", 0), ("one/two", 7), ("a%2Fb/", 0), ("a%2Fb//", 9)]:
        transport = httpx.MockTransport(respond)
        with httpx.Client(base_url=f"https://example.test/{path}", transport=transport) as raw:
            assert PwnedPasswordsClient(client=raw).check_hash("A" * 40) == expected
            assert PwnedPasswordsClient(client=raw, cache=cache).check_hash("A" * 40) == expected


@pytest.mark.parametrize("ranges", [True, False])
def test_cache_separates_query_bearing_base_urls(tmp_path: Path, ranges: bool) -> None:
    cache = ResponseCache(cache_dir=tmp_path / "cache")
    requests = []

    def transport(client: str) -> httpx.MockTransport:
        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(client)
            if ranges:
                return httpx.Response(200, text="" if client == "query" else "A" * 35 + ":3\n")
            return httpx.Response(200, json=[{"Name": client}])

        return httpx.MockTransport(respond)

    with httpx.Client(base_url="https://example.test/a?foo=1", transport=transport("query")) as raw:
        if ranges:
            assert PwnedPasswordsClient(client=raw, cache=cache).check_hash("A" * 40) == 0
        else:
            assert HIBPClient(client=raw, cache=cache).get_breaches()[0].name == "query"

    async def check_plain_base() -> None:
        async with httpx.AsyncClient(
            base_url="https://example.test/a", transport=transport("plain")
        ) as raw:
            for _ in range(2):
                if ranges:
                    pw = AsyncPwnedPasswordsClient(client=raw, cache=cache)
                    assert await pw.check_hash("A" * 40) == 3
                else:
                    api = AsyncHIBPClient(client=raw, cache=cache)
                    assert (await api.get_breaches())[0].name == "plain"

    asyncio.run(check_plain_base())
    assert requests == ["query", "plain"]


def test_cache_upgrade_does_not_reuse_legacy_decoded_custom_path_key(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path / "cache")
    old_base = httpx.URL("https://range.test/one%252Ftwo/")
    legacy_service = (
        f"{old_base.scheme}://{old_base.netloc.decode('ascii')}{old_base.path.rstrip('/')}"
    )
    cache.set(
        legacy_service + "|pwnedpasswords:/range/AAAAA?mode=sha1",
        b"A" * 35 + b":2\n",
    )

    def respond(request: httpx.Request) -> httpx.Response:
        assert request.url.raw_path == b"/one%2Ftwo/range/AAAAA"
        return httpx.Response(200, text="A" * 35 + ":7\n")

    with httpx.Client(
        base_url="https://range.test/one%2Ftwo", transport=httpx.MockTransport(respond)
    ) as raw:
        assert PwnedPasswordsClient(client=raw, cache=cache).check_hash("A" * 40) == 7


@pytest.mark.parametrize(
    "legacy_base_url",
    [
        "https://api.pwnedpasswords.com/%2F",
        "https://api.pwnedpasswords.com//",
        "https://api.pwnedpasswords.com/?foo=1",
    ],
)
def test_cache_upgrade_ignores_legacy_envelope_in_default_slot(
    tmp_path: Path, legacy_base_url: str
) -> None:
    cache = ResponseCache(cache_dir=tmp_path / "cache")
    legacy_base = httpx.URL(legacy_base_url)
    legacy_service = (
        f"{legacy_base.scheme}://{legacy_base.netloc.decode('ascii')}{legacy_base.path.rstrip('/')}"
    )
    assert legacy_service == "https://api.pwnedpasswords.com"
    old_default_key = "pwnedpasswords:/range/AAAAA?mode=sha1"
    legacy_path = cache._key_path(old_default_key)
    legacy_path.parent.mkdir(parents=True)
    envelope: dict[str, object] = {"expires_at": 9999999999.0, "payload": "A" * 35 + ":2\n"}
    if legacy_base.query:
        envelope["cache_version"] = "v2"
    legacy_path.write_text(json.dumps(envelope), encoding="utf-8")

    def respond(request: httpx.Request) -> httpx.Response:
        assert request.url.raw_path == b"/range/AAAAA"
        return httpx.Response(200, text="A" * 35 + ":7\n")

    with httpx.Client(
        base_url="https://api.pwnedpasswords.com", transport=httpx.MockTransport(respond)
    ) as raw:
        assert PwnedPasswordsClient(client=raw, cache=cache).check_hash("A" * 40) == 7


def test_default_ttl_seconds() -> None:
    assert DEFAULT_TTL_SECONDS == 3600


def test_get_cache_dir_uses_xdg_cache_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    xdg_dir = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_dir))

    assert get_cache_dir() == xdg_dir / "pwned"


def test_get_cache_dir_falls_back_to_home_when_unset(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    assert get_cache_dir() == tmp_path / ".cache" / "pwned"


def test_get_cache_dir_falls_back_to_home_when_empty(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", "")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    assert get_cache_dir() == tmp_path / ".cache" / "pwned"


def test_init_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    cache = ResponseCache()

    assert cache.cache_dir == tmp_path / "pwned"
    assert cache.ttl_seconds == DEFAULT_TTL_SECONDS
    assert cache.enabled is True


def test_init_negative_ttl_raises_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="ttl_seconds"):
        ResponseCache(cache_dir=tmp_path, ttl_seconds=-1)


def test_key_path_uses_sha256_hex(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path)
    key = "https://haveibeenpwned.com/api/v3/breaches"
    expected_digest = hashlib.sha256(key.encode("utf-8")).hexdigest()

    assert cache._key_path(key) == tmp_path / f"{expected_digest}.json"


def test_set_and_get_roundtrip(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path / "nested", ttl_seconds=60)
    payload = b'[{"Name": "Adobe"}]'

    cache.set("breaches", payload)

    assert cache.get("breaches") == payload
    cached_file = cache._key_path("breaches")
    assert cached_file.is_file()
    raw = json.loads(cached_file.read_text(encoding="utf-8"))
    assert raw["cache_version"] == "v3"
    assert raw["payload"] == payload.decode("utf-8")
    assert isinstance(raw["expires_at"], float)


def test_get_missing_key_returns_none(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path)
    assert cache.get("missing") is None


def test_get_expired_entry_returns_none(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path, ttl_seconds=10)
    with patch("pwned.cache.time.time", return_value=1000.0):
        cache.set("breaches", b"[]")

    with patch("pwned.cache.time.time", return_value=1010.0):
        assert cache.get("breaches") is None


def test_get_unexpired_entry_returns_bytes(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path, ttl_seconds=10)
    with patch("pwned.cache.time.time", return_value=1000.0):
        cache.set("breaches", b'["email"]')

    with patch("pwned.cache.time.time", return_value=1009.9):
        assert cache.get("breaches") == b'["email"]'


def test_disabled_cache_skips_get_and_set(tmp_path: Path) -> None:
    cache_dir = tmp_path / "disabled"
    cache = ResponseCache(cache_dir=cache_dir, enabled=False)

    cache.set("breaches", b"[]")
    assert not cache_dir.exists()
    assert cache.get("breaches") is None


def test_zero_ttl_skips_set(tmp_path: Path) -> None:
    cache_dir = tmp_path / "zero_ttl"
    cache = ResponseCache(cache_dir=cache_dir, ttl_seconds=0)

    cache.set("breaches", b"[]")
    assert not cache_dir.exists()
    assert cache.get("breaches") is None


@pytest.mark.parametrize(
    "raw_content",
    [
        "{not-valid-json",
        "[]",
        json.dumps({"expires_at": "invalid", "payload": "[]"}),
        json.dumps({"expires_at": True, "payload": "[]"}),
        json.dumps({"expires_at": 9999999999.0, "payload": 123}),
        json.dumps({"payload": "[]"}),
    ],
)
def test_get_corrupt_or_malformed_json_returns_none(tmp_path: Path, raw_content: str) -> None:
    cache = ResponseCache(cache_dir=tmp_path)
    path = cache._key_path("corrupt")
    path.write_text(raw_content, encoding="utf-8")

    assert cache.get("corrupt") is None


def test_get_oserror_returns_none(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path)
    path = cache._key_path("unreadable")
    path.write_text("{}", encoding="utf-8")

    with patch.object(Path, "read_text", side_effect=OSError("permission denied")):
        assert cache.get("unreadable") is None


def test_get_invalid_utf8_returns_none(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path)
    path = cache._key_path("binary")
    path.write_bytes(b"\xff\xfe")

    assert cache.get("binary") is None


def test_set_writes_atomically_via_os_replace(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path)
    replace_calls: list[tuple[str | os.PathLike[str], str | os.PathLike[str]]] = []
    real_replace = os.replace

    def spy_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        replace_calls.append((src, dst))
        real_replace(src, dst)

    with patch("pwned.cache.os.replace", side_effect=spy_replace):
        cache.set("atomic", b'{"ok": true}')

    assert len(replace_calls) == 1
    src, dst = replace_calls[0]
    assert Path(src) != Path(dst)
    assert Path(dst) == cache._key_path("atomic")
    assert list(tmp_path.glob("*.tmp*")) == []


def test_set_cleans_up_temp_file_and_swallows_oserror(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path)

    with patch("pwned.cache.os.replace", side_effect=OSError("disk full")):
        cache.set("fail", b"[]")

    assert not cache._key_path("fail").exists()
    assert list(tmp_path.iterdir()) == []


def test_set_swallows_mkdir_oserror(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path / "unwritable")

    with patch.object(Path, "mkdir", side_effect=OSError("read-only")):
        cache.set("fail", b"[]")

    assert not cache.cache_dir.exists()


def test_clear_deletes_json_files_and_returns_count(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path)
    cache.set("one", b"1")
    cache.set("two", b"2")
    non_json = tmp_path / "notes.txt"
    non_json.write_text("keep", encoding="utf-8")
    json_dir = tmp_path / "nested.json"
    json_dir.mkdir()

    deleted = cache.clear()

    assert deleted == 2
    assert cache.get("one") is None
    assert cache.get("two") is None
    assert non_json.exists()
    assert json_dir.is_dir()


def test_clear_missing_directory_returns_zero(tmp_path: Path) -> None:
    cache = ResponseCache(cache_dir=tmp_path / "does-not-exist")
    assert cache.clear() == 0


@pytest.mark.parametrize("expiry", ["NaN", "1e999"])
def test_nonfinite_expiry_is_a_miss(tmp_path: Path, expiry: str) -> None:
    cache = ResponseCache(tmp_path)
    cache.set("key", b"stale")
    path = cache._key_path("key")
    envelope = json.loads(path.read_text())
    path.write_text(json.dumps(envelope).replace(str(envelope["expires_at"]), expiry))
    assert cache.get("key") is None


@pytest.mark.parametrize(
    "bad_value",
    ['"\\ud800"', "[" * 20000 + "]" * 20000, "9" * 10000],
    ids=["surrogate", "deep", "huge"],
)
def test_unreadable_envelope_is_a_cache_miss(tmp_path: Path, bad_value: str) -> None:
    cache = ResponseCache(tmp_path)
    cache.set("key", b"original")
    path = cache._key_path("key")
    path.write_text(path.read_text().replace('"original"', bad_value))
    assert cache.get("key") is None
    cache.set("key", "新".encode())
    assert cache.get("key") == "新".encode()


def test_concurrent_clear_counts_only_own_deletions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = ResponseCache(tmp_path)
    cache.set("one", b"1")
    cache.set("two", b"2")
    original = Path.unlink
    raced = False

    def unlink(path: Path, missing_ok: bool = False) -> None:
        nonlocal raced
        if not raced:
            raced = True
            original(path)  # A second clearer wins the first deletion.
        original(path, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", unlink)
    assert cache.clear() == 1
    assert cache.clear() == 0


@pytest.mark.parametrize("ttl", [float("nan"), float("inf"), 10**400], ids=["nan", "inf", "huge"])
def test_cache_rejects_ttl_that_cannot_produce_a_finite_expiry(tmp_path: Path, ttl: float) -> None:
    with pytest.raises(ValueError, match="ttl_seconds"):
        ResponseCache(tmp_path, ttl_seconds=ttl)
