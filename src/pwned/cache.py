from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx

DEFAULT_TTL_SECONDS = 3600
_CACHE_VERSION = "v3"
_SWEEP_INTERVAL_SECONDS = 3600
_ORPHAN_TEMP_AGE_SECONDS = 3600
_ENTRY_NAME = re.compile(r"[0-9a-f]{64}\.json")
# Module-wide rather than per instance, so that ResponseCache can still be pickled and copied.
_SWEEP_LOCK = threading.Lock()


def _service_cache_key(key: str, base: httpx.URL, default: str) -> str:
    """Keep standard keys and isolate the complete base used by HTTPX for URL merging."""
    # A query changes where HTTPX appends a relative path, even with empty request params.
    wire_path = base.raw_path.decode("ascii")
    service = f"{base.scheme}://{base.netloc.decode('ascii')}{wire_path.removesuffix('/')}"
    return key if service == default else f"{_CACHE_VERSION}|{service}|{key}"


def get_cache_dir() -> Path:
    """Return the platform cache directory for pwned."""
    xdg_cache_home = os.environ.get("XDG_CACHE_HOME", "")
    if xdg_cache_home:
        return Path(xdg_cache_home) / "pwned"
    return Path.home() / ".cache" / "pwned"


def _read_entry(path: Path) -> tuple[float, bytes] | None:
    """Return an entry's expiry and payload, or None if this version can never use it."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError):
        return None

    if not isinstance(data, dict):
        return None

    expires_at = data.get("expires_at")
    payload = data.get("payload")
    if (
        isinstance(expires_at, bool)
        or not isinstance(expires_at, (int, float))
        or (isinstance(expires_at, float) and not math.isfinite(expires_at))
        or not isinstance(payload, str)
        # Older custom URL keys could collide with the default service.
        or data.get("cache_version") != _CACHE_VERSION
    ):
        return None

    try:
        return expires_at, payload.encode("utf-8")
    except UnicodeEncodeError:
        return None


class ResponseCache:
    """Lightweight file-based TTL cache for public HIBP JSON responses."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        *,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        enabled: bool = True,
    ) -> None:
        if not 0 <= ttl_seconds <= sys.float_info.max:
            raise ValueError("ttl_seconds must be non-negative and finite")
        self.cache_dir = cache_dir if cache_dir is not None else get_cache_dir()
        self.ttl_seconds = ttl_seconds
        self.enabled = enabled
        self._next_sweep = -math.inf

    def _key_path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def get(self, key: str) -> bytes | None:
        """Return cached UTF-8 payload bytes if present, valid, and unexpired."""
        if not self.enabled:
            return None

        try:
            entry = _read_entry(self._key_path(key))
        except OSError:
            return None

        if entry is None or time.time() >= entry[0]:
            return None
        return entry[1]

    def set(self, key: str, content: bytes) -> None:
        """Store UTF-8 payload bytes atomically with an expiration timestamp."""
        if not self.enabled or self.ttl_seconds == 0:
            return

        target = self._key_path(key)
        wrapper = json.dumps(
            {
                "cache_version": _CACHE_VERSION,
                "expires_at": time.time() + self.ttl_seconds,
                "payload": content.decode("utf-8"),
            }
        )
        tmp_path: Path | None = None
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                dir=self.cache_dir,
                prefix=".tmp-",
                suffix=".json",
            )
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(wrapper)
            os.replace(tmp_path, target)
        except OSError:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
        else:
            self._sweep_if_due()

    def _sweep_if_due(self) -> None:
        """Delete dead files, at most once per interval and never from two threads at once."""
        if not _SWEEP_LOCK.acquire(blocking=False):
            return
        try:
            started = time.monotonic()
            if started < self._next_sweep:
                return
            self._next_sweep = started + _SWEEP_INTERVAL_SECONDS
            now = time.time()
            with contextlib.suppress(OSError), os.scandir(self.cache_dir) as entries:
                for entry in entries:
                    with contextlib.suppress(OSError):
                        self._sweep_file(entry, now)
        finally:
            _SWEEP_LOCK.release()

    def _sweep_file(self, entry: os.DirEntry[str], now: float) -> None:
        """Delete one file if the cache created it and nobody can still use it."""
        is_temp = entry.name.startswith(".tmp-") and entry.name.endswith(".json")
        if not is_temp and not _ENTRY_NAME.fullmatch(entry.name):
            return
        # Users choose the directory, so leave symlinks and subdirectories alone.
        if not entry.is_file(follow_symlinks=False):
            return
        age = now - entry.stat(follow_symlinks=False).st_mtime
        if is_temp:
            # A newer temp file may still be in use by another process.
            if age > _ORPHAN_TEMP_AGE_SECONDS:
                os.unlink(entry.path)
            return
        # The age only saves opening new files: another process may use a longer TTL.
        if age < self.ttl_seconds:
            return
        cached = _read_entry(Path(entry.path))
        if cached is None or now >= cached[0]:
            # A fresh entry written since the read would be lost, which only costs a cache miss.
            os.unlink(entry.path)

    def clear(self) -> int:
        """Delete all cached JSON files in cache_dir and return the number removed."""
        if not self.cache_dir.exists():
            return 0

        removed = 0
        for path in self.cache_dir.glob("*.json"):
            if path.is_file():
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()
                    removed += 1
        return removed
