from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from pwned.cache import ResponseCache

OLD = 3 * 3600  # Older than the default TTL and the temp-file limit.


def _age(path: Path, seconds: float = OLD) -> None:
    then = time.time() - seconds
    os.utime(path, (then, then))


def _write(path: Path, content: str | bytes, *, age: float = OLD) -> Path:
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    _age(path, age)
    return path


def _envelope(expires_at: object = 0, **changes: object) -> str:
    data = {"cache_version": "v3", "expires_at": expires_at, "payload": "[]", **changes}
    return json.dumps(data)


def _entry(directory: Path, char: str = "a") -> Path:
    return directory / f"{char * 64}.json"


def _sweep(directory: Path) -> None:
    """Sweep by making the first store of a new instance."""
    ResponseCache(directory).set("trigger", b"[]")


def test_sweep_removes_expired_and_keeps_unexpired(tmp_path: Path) -> None:
    expired = _write(_entry(tmp_path, "a"), _envelope(time.time() - 1))
    fresh = _write(_entry(tmp_path, "b"), _envelope(time.time() + 60))

    _sweep(tmp_path)

    assert not expired.exists()
    assert fresh.exists()
    assert ResponseCache(tmp_path).get("trigger") == b"[]"


def test_sweep_keeps_entry_of_a_longer_ttl_instance(tmp_path: Path) -> None:
    longer = ResponseCache(tmp_path, ttl_seconds=86400)
    longer.set("long", b"[1]")
    _age(longer._key_path("long"))

    ResponseCache(tmp_path, ttl_seconds=1).set("trigger", b"[]")

    assert longer.get("long") == b"[1]"


def test_sweep_does_not_open_recently_modified_files(tmp_path: Path) -> None:
    recent = _write(_entry(tmp_path), _envelope(0), age=60)
    original = Path.read_text
    opened: list[Path] = []

    def read_text(path: Path, *args: Any, **kwargs: Any) -> str:
        opened.append(path)
        return original(path, *args, **kwargs)

    with patch.object(Path, "read_text", read_text):
        _sweep(tmp_path)

    assert opened == []
    assert recent.exists()


UNREADABLE = {
    "syntax": "{nope",
    "not-object": "[]",
    "no-expiry": json.dumps({"cache_version": "v3", "payload": "[]"}),
    "bool-expiry": _envelope(True),
    "nan": _envelope(float("nan")),
    "infinity": _envelope(float("inf")),
    "too-many-digits": '{"expires_at": ' + "9" * 10000 + "}",
    "payload-type": _envelope(9999999999, payload=1),
    "old-version": _envelope(9999999999, cache_version="v2"),
    "surrogate": _envelope(9999999999, payload="\ud800"),
    "not-utf8": b"\xff\xfe",
    "deep": "[" * 20000 + "]" * 20000,
}


@pytest.mark.parametrize("content", UNREADABLE.values(), ids=UNREADABLE.keys())
def test_sweep_removes_unreadable_entry_only_when_old(tmp_path: Path, content: str | bytes) -> None:
    old = _write(_entry(tmp_path, "a"), content)
    recent = _write(_entry(tmp_path, "b"), content, age=60)

    _sweep(tmp_path)

    assert not old.exists()
    assert recent.exists()


@pytest.mark.parametrize(("expires_at", "kept"), [(10**400, True), (-(10**400), False)])
def test_sweep_compares_huge_integer_expiry(tmp_path: Path, expires_at: int, kept: bool) -> None:
    path = _write(_entry(tmp_path), _envelope(expires_at))

    _sweep(tmp_path)

    assert path.exists() is kept


@pytest.mark.parametrize(
    "name",
    [
        "notes.json",
        "a" * 63 + ".json",
        "A" * 64 + ".json",
        "a" * 64 + ".txt",
        "a" * 64 + ".json.bak",
        ".tmp-notes.txt",
        "tmp-notes.json",
    ],
)
def test_sweep_keeps_foreign_files(tmp_path: Path, name: str) -> None:
    path = _write(tmp_path / name, _envelope(0))

    _sweep(tmp_path)

    assert path.exists()


def test_sweep_keeps_directories_and_their_contents(tmp_path: Path) -> None:
    directory = _entry(tmp_path)
    directory.mkdir()
    nested = _write(_entry(directory, "b"), _envelope(0))
    _age(directory)

    _sweep(tmp_path)

    assert nested.exists()


@pytest.mark.parametrize("name", ["a" * 64 + ".json", ".tmp-link.json"])
def test_sweep_keeps_symlinks_and_their_targets(tmp_path: Path, name: str) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    target = _write(tmp_path / "target", _envelope(0))
    link = cache_dir / name
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks are not available")

    _sweep(cache_dir)

    assert link.is_symlink()
    assert target.exists()


def test_sweep_removes_only_old_temp_files(tmp_path: Path) -> None:
    orphan = _write(tmp_path / ".tmp-orphan.json", "partial", age=3700)
    active = _write(tmp_path / ".tmp-active.json", "partial", age=3500)

    # A temp file's age limit does not depend on the TTL.
    ResponseCache(tmp_path, ttl_seconds=1).set("trigger", b"[]")

    assert not orphan.exists()
    assert active.exists()


def test_sweep_runs_on_first_store_then_at_most_hourly(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path)
    path = _entry(tmp_path)

    def store(at: float) -> bool:
        _write(path, _envelope(0))
        with patch("pwned.cache.time.monotonic", return_value=at):
            cache.set("key", b"[]")
        return not path.exists()

    assert store(5.0)
    assert not store(5.0 + 3599)
    assert store(5.0 + 3600)
    assert not store(5.0 + 3601)


def test_concurrent_sweep_is_skipped_without_waiting(tmp_path: Path) -> None:
    _write(_entry(tmp_path), _envelope(0))
    cache = ResponseCache(tmp_path)
    listing = threading.Event()
    release = threading.Event()
    original = os.scandir
    calls = 0

    def scandir(path: Path) -> Any:
        nonlocal calls
        calls += 1
        listing.set()
        release.wait(10)
        return original(path)

    with patch("pwned.cache.os.scandir", scandir):
        first = threading.Thread(target=cache.set, args=("one", b"1"))
        second = threading.Thread(target=cache.set, args=("two", b"2"))
        first.start()
        try:
            assert listing.wait(10)
            assert cache.get("one") == b"1"  # Stored before the sweep.
            second.start()
            second.join(5)
            assert not second.is_alive()
        finally:
            release.set()
            first.join(10)

    assert calls == 1
    assert cache.get("two") == b"2"


def test_sweep_continues_after_unlink_error(tmp_path: Path) -> None:
    paths = [_write(_entry(tmp_path, char), _envelope(0)) for char in "abc"]
    original = os.unlink
    failed: list[str] = []

    def unlink(path: str) -> None:
        if not failed:
            failed.append(path)
            raise PermissionError("in use")
        original(path)

    cache = ResponseCache(tmp_path)
    with patch("pwned.cache.os.unlink", unlink):
        cache.set("key", b"[]")

    assert [str(p) for p in paths if p.exists()] == failed
    assert cache.get("key") == b"[]"


class _Listing:
    """Stand in for os.scandir so entry errors can be injected on every platform."""

    def __init__(self, entries: list[Any], error: OSError | None = None) -> None:
        self._entries = entries
        self._error = error

    def __enter__(self) -> Iterator[Any]:
        return self._iterate()

    def __exit__(self, *args: object) -> None:
        return None

    def _iterate(self) -> Iterator[Any]:
        yield from self._entries
        if self._error is not None:
            raise self._error


def test_sweep_continues_after_stat_error(tmp_path: Path) -> None:
    broken = _write(_entry(tmp_path, "a"), _envelope(0))
    expired = _write(_entry(tmp_path, "b"), _envelope(0))
    with os.scandir(tmp_path) as entries:
        real = {entry.name: entry for entry in entries}

    class Broken:
        name = broken.name
        path = str(broken)

        def is_file(self, *, follow_symlinks: bool) -> bool:
            return True

        def stat(self, *, follow_symlinks: bool) -> os.stat_result:
            raise OSError("stat failed")

    with patch("pwned.cache.os.scandir", return_value=_Listing([Broken(), real[expired.name]])):
        _sweep(tmp_path)

    assert broken.exists()
    assert not expired.exists()


def test_sweep_keeps_file_it_cannot_read(tmp_path: Path) -> None:
    path = _write(_entry(tmp_path), _envelope(0))

    with patch.object(Path, "read_text", side_effect=PermissionError("in use")):
        _sweep(tmp_path)

    assert path.exists()


@pytest.mark.parametrize(
    "scandir",
    [
        {"side_effect": OSError("cannot list")},
        {"return_value": _Listing([], OSError("listing failed midway"))},
    ],
    ids=["open", "iterate"],
)
def test_set_ignores_listing_errors(tmp_path: Path, scandir: dict[str, Any]) -> None:
    cache = ResponseCache(tmp_path)

    with patch("pwned.cache.os.scandir", **scandir) as listing:
        cache.set("key", b"[]")

    listing.assert_called_once()
    assert cache.get("key") == b"[]"


@pytest.mark.parametrize("options", [{"enabled": False}, {"ttl_seconds": 0}])
def test_disabled_or_zero_ttl_cache_never_sweeps(tmp_path: Path, options: dict[str, Any]) -> None:
    path = _write(_entry(tmp_path), _envelope(0))

    ResponseCache(tmp_path, **options).set("key", b"[]")

    assert path.exists()


def test_failed_store_does_not_sweep(tmp_path: Path) -> None:
    path = _write(_entry(tmp_path), _envelope(0))

    with patch("pwned.cache.os.replace", side_effect=OSError("disk full")):
        _sweep(tmp_path)

    assert path.exists()
