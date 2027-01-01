from __future__ import annotations

import hashlib
import os
import re
import stat
import threading
from pathlib import Path
from typing import BinaryIO

from pwned._parsers import _md4, _parse_range_response
from pwned.offline_index import (
    _PREFIX_FILE_RE,
    BLOOM_MAGIC,
    COMPACT_MAGIC,
    BloomFilterReader,
    CompactIndexReader,
    OfflineFormat,
    _read_directory_mode,
    _require_ranges,
    detect_offline_format,
)

_HEX_CHARS = frozenset("0123456789ABCDEF")
_SHA1_HEX_LEN = 40
_NTLM_HEX_LEN = 32
_BACKWARD_CHUNK_SIZE = 256
_HEX_BYTES = re.compile(rb"[0-9A-Fa-f]+")
_DIRECTORY_UNAVAILABLE = "Offline directory unavailable; reopen it to verify its hash mode"
_CONVERSION_PREFIX = ".pwned-convert-"


class _MissingDataError(OSError):
    """The data has no hashes for a password's range, so a lookup can't give an answer.

    The message leaves out the range, which is part of the password's hash.
    """

    def __init__(self) -> None:
        super().__init__(
            "The offline data is incomplete: it has no hashes for the range this password is in. "
            "Run 'pwned offline download' again to complete it. If you use partial data on "
            "purpose, pass --allow-partial (allow_partial=True in Python)."
        )


def _sample_mode(handle: BinaryIO, *, suffixes: bool) -> str | None:
    """Infer the mode from the first usable record."""
    for line in handle:
        key, sep, count = line.strip().partition(b":")
        if sep and count.isdigit() and _HEX_BYTES.fullmatch(key):
            width = len(key) + (5 if suffixes else 0)
            if width in (_NTLM_HEX_LEN, _SHA1_HEX_LEN):
                return "ntlm" if width == _NTLM_HEX_LEN else "sha1"
    return None


def _is_range_file(path: Path, suffix_length: int) -> bool:
    """Require at least one record and validate every row of a noncanonical shard."""
    found = False
    try:
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    _parse_range_response(line, suffix_length=suffix_length)
                    found = True
    except ValueError:
        return False
    return found


def _detect_directory_mode(directory: Path) -> str | None:
    # Old conversions with a custom ETag file could leave the default index stale.
    # Trust canonical shards first. A noncanonical filename may contain unrelated data.
    legacy_mode = None
    with os.scandir(directory) as entries:
        for entry in entries:
            if not _PREFIX_FILE_RE.fullmatch(entry.name) or not entry.is_file():
                continue
            path = Path(entry.path)
            if entry.name[:5] == entry.name[:5].upper():
                with path.open("rb") as shard:
                    mode = _sample_mode(shard, suffixes=True)
                if mode is not None:
                    return mode
            elif legacy_mode is None and not entry.is_symlink():
                with path.open("rb") as shard:
                    mode = _sample_mode(shard, suffixes=True)
                if mode is not None and _is_range_file(path, 27 if mode == "ntlm" else 35):
                    legacy_mode = mode
    return legacy_mode or _read_directory_mode(directory)


def _require_directory_identity(directory: Path, opened: os.stat_result) -> None:
    if not os.path.samestat(opened, directory.stat()):
        raise OSError(_DIRECTORY_UNAVAILABLE)


def _is_range_shard(shard: Path) -> bool:
    try:
        return stat.S_ISREG(shard.stat().st_mode)
    except FileNotFoundError:
        return False


def _read_directory_range(
    directory: Path, opened: os.stat_result, prefix: str, *, ntlm: bool
) -> dict[str, int]:
    """Never turn a missing or replaced database into a clean lookup."""
    shard = directory / f"{prefix}.txt"
    try:
        if not _is_range_shard(shard):
            _require_directory_identity(directory, opened)
            if _is_range_shard(shard):
                raise OSError(_DIRECTORY_UNAVAILABLE)
            _require_directory_identity(directory, opened)
            return {}

        with shard.open(encoding="utf-8") as handle:
            # A rollback may restore the directory after opening the replacement shard.
            _require_directory_identity(directory, opened)
            if not os.path.samestat(os.fstat(handle.fileno()), shard.stat()):
                raise OSError(_DIRECTORY_UNAVAILABLE)
            _require_directory_identity(directory, opened)
            counts = _parse_range_response(handle.read())
            # A partially converted dump may contain both widths in different shards.
            other_width = (_SHA1_HEX_LEN if ntlm else _NTLM_HEX_LEN) - len(prefix)
            if any(len(key) == other_width and _HEX_CHARS.issuperset(key) for key in counts):
                raise OSError(_DIRECTORY_UNAVAILABLE)
            return counts
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError) as exc:
        raise OSError(_DIRECTORY_UNAVAILABLE) from exc


def _hash_password(password: str, *, ntlm: bool) -> str:
    """Return the uppercase SHA-1 or NTLM hex digest for a password."""
    if ntlm:
        return _md4(password.encode("utf-16-le")).upper()
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324


def _validate_hash(hash_hex: str, *, ntlm: bool) -> str:
    """Normalize and validate a full SHA-1 (40-char) or NTLM (32-char) hex digest."""
    expected_len = _NTLM_HEX_LEN if ntlm else _SHA1_HEX_LEN
    normalized = hash_hex.strip()
    if len(normalized) != expected_len or any(
        ch not in "0123456789abcdefABCDEF" for ch in normalized
    ):
        kind = "NTLM" if ntlm else "SHA-1"
        raise ValueError(f"{kind} hash must be exactly {expected_len} hexadecimal characters")
    return normalized.upper()


def _validate_threshold(threshold: int) -> None:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")


def _valid_ordering_count(raw_count: bytes) -> bool:
    """Only use decimal counts within the integer conversion limit for ordering."""
    if not raw_count.strip().isdigit():
        return False
    try:
        int(raw_count)
    except ValueError:
        return False
    return True


def _parse_count(raw_count: bytes) -> int:
    try:
        count = int(raw_count)
    except ValueError:
        # The hash matched, so reporting it clean would be a false negative.
        raise OSError("Corrupt breach count for a matching hash in offline dump") from None
    return count if count > 0 else 0


def _find_line_start(file_handle: BinaryIO, pos: int) -> int:
    while pos > 0:
        start = max(0, pos - _BACKWARD_CHUNK_SIZE)
        file_handle.seek(start)
        chunk = file_handle.read(pos - start)
        newline_idx = chunk.rfind(b"\n")
        if newline_idx != -1:
            return start + newline_idx + 1
        pos = start
    return 0


class OfflinePasswordsClient:
    """Zero-dependency offline client for HIBP password dumps.

    Transparently detects and supports:
    - Per-prefix directories of range files (``00000.txt``..``FFFFF.txt`` containing
      ``SUFFIX:COUNT`` lines) using ``O(1)`` direct prefix lookup.
    - Compact fixed-width binary prefix-indexed dumps (``PWNB``) via ``mmap``.
    - Probabilistic mmap-able Bloom filters (``PWNL``) returning ``1``/``0``.
    - Single sorted text dump files (``HASH:COUNT`` lines) using ``O(log N)`` binary search.

    Every range of the full data has hashes. If a password's range has none, the data is
    incomplete and a lookup raises ``OSError``, because "not found" could be wrong. Set
    ``allow_partial`` to use partial data on purpose, such as your own list of passwords.
    A Bloom filter is checked when it is opened instead, using the number of ranges recorded
    when it was built. Filters built by v0.12.0 or earlier do not record it, and are accepted.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        ntlm: bool = False,
        allow_partial: bool = False,
    ) -> None:
        self._path = Path(path)
        self._ntlm = ntlm
        self._allow_partial = allow_partial
        self._file: BinaryIO | None = None
        self._compact: CompactIndexReader | None = None
        self._bloom: BloomFilterReader | None = None
        self._format: OfflineFormat = detect_offline_format(self._path)

        if self._format == "compact":
            self._compact = CompactIndexReader(self._path, ntlm=ntlm)
        elif self._format == "bloom":
            self._bloom = BloomFilterReader(self._path, ntlm=ntlm)
            range_count = self._bloom.range_count
            if range_count is not None:
                try:
                    _require_ranges(self._path, range_count, allow_partial=allow_partial)
                except OSError:
                    self._bloom.close()
                    raise
        else:
            if self.is_directory:
                # Keep the public spelling, but bind reads to the directory's name.
                # Relative paths (especially '.') can follow a renamed cwd inode.
                self._directory_path = self._path.absolute()
                _require_directory_identity(self._directory_path, self._path.stat())
                # A process inside a renamed directory can still open "." during cleanup.
                location = self._directory_path.resolve(strict=True)
                if location.name.casefold() in {"previous", "new"} and (
                    location.parent.name.casefold().startswith(_CONVERSION_PREFIX)
                ):
                    raise OSError(_DIRECTORY_UNAVAILABLE)
                # A rollback can restore the same directory during a mode probe.
                # Confirm the mode on both sides of the identity lookup.
                mode = _detect_directory_mode(self._directory_path)
                self._directory_stat = self._directory_path.stat()
                if _detect_directory_mode(self._directory_path) != mode:
                    raise OSError(_DIRECTORY_UNAVAILABLE)
            else:
                self._file_lock = threading.Lock()
                self._file = self._path.open("rb")
                try:
                    if self._file.read(4) in (COMPACT_MAGIC, BLOOM_MAGIC):
                        raise OSError("Offline dump format changed during open; reopen the dump")
                    self._file.seek(0)
                    mode = _sample_mode(self._file, suffixes=False)
                except BaseException:
                    self._file.close()
                    raise
            expected_mode = "ntlm" if ntlm else "sha1"
            if mode is not None and mode != expected_mode:
                self.close()
                kind = "directory" if self.is_directory else "file"
                raise ValueError(
                    f"Offline {kind} {self._path} contains {mode.upper()} hashes, "
                    f"but client was opened in {expected_mode.upper()} mode"
                )

    @property
    def path(self) -> Path:
        """Path to the opened HIBP password dump file, binary index, or range directory."""
        return self._path

    @property
    def ntlm(self) -> bool:
        """Whether this client expects an NTLM dump instead of SHA-1."""
        return self._ntlm

    @property
    def allow_partial(self) -> bool:
        """Whether passwords in ranges without data are reported as not found."""
        return self._allow_partial

    @property
    def format(self) -> OfflineFormat:
        """Detected storage format ('directory', 'compact', 'bloom', or 'text')."""
        return self._format

    @property
    def is_directory(self) -> bool:
        """Whether this client reads from a per-prefix directory of range files."""
        return self._format == "directory"

    def close(self) -> None:
        """Close the underlying dump file or binary index handle if open."""
        if self._file is not None:
            self._file.close()
        elif self._compact is not None:
            self._compact.close()
        elif self._bloom is not None:
            self._bloom.close()

    def __enter__(self) -> OfflinePasswordsClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _resolve_ntlm(self, ntlm: bool | None) -> bool:
        if ntlm is not None and ntlm != self._ntlm:
            expected = "NTLM" if self._ntlm else "SHA-1"
            raise ValueError(
                f"Client is configured for {expected} mode (ntlm={self._ntlm}); got ntlm={ntlm}"
            )
        return self._ntlm

    def _lookup_hash(self, normalized_hash: str) -> int:
        count = self._find_count(normalized_hash)
        if count is None:
            if not self._allow_partial:
                raise _MissingDataError
            return 0
        return count

    def _find_count(self, normalized_hash: str) -> int | None:
        """Return the breach count, or None if the data has no hashes for the range."""
        if self._compact is not None:
            count = self._compact.lookup_hash(normalized_hash)
            return count if count or self._compact._has_range(normalized_hash[:5]) else None
        if self._bloom is not None:
            return self._bloom.lookup_hash(normalized_hash)
        if self._file is None:
            counts = _read_directory_range(
                self._directory_path, self._directory_stat, normalized_hash[:5], ntlm=self._ntlm
            )
            return counts.get(normalized_hash[5:], 0) if counts else None

        with self._file_lock:
            return self._lookup_text(self._file, normalized_hash)

    @staticmethod
    def _lookup_text(file_handle: BinaryIO, normalized_hash: str) -> int | None:
        target = normalized_hash.encode("ascii")
        # The search ends between two neighboring entries, and reads both on the way. If the
        # range has any entries, at least one of them belongs to it.
        has_range = False
        file_size = os.fstat(file_handle.fileno()).st_size
        low = 0
        high = file_size

        while low < high:
            mid = (low + high) // 2
            line_start = _find_line_start(file_handle, mid)
            file_handle.seek(line_start)
            # A malformed probe gives no ordering information. Scan to the next
            # usable row, keeping the original probe as the upper bound if needed.
            while file_handle.tell() < high and (raw_line := file_handle.readline()):
                entry_hash, sep, raw_count = raw_line.rstrip(b"\r\n").partition(b":")
                normalized_entry = entry_hash.strip().upper()
                if (
                    sep
                    and len(normalized_entry) == len(target)
                    and _HEX_BYTES.fullmatch(normalized_entry)
                    and (normalized_entry == target or _valid_ordering_count(raw_count))
                ):
                    break
            else:
                high = line_start
                continue
            if normalized_entry == target:
                return _parse_count(raw_count)
            has_range = has_range or normalized_entry[:5] == target[:5]
            if normalized_entry < target:
                low = file_handle.tell()
            else:
                high = line_start

        return 0 if has_range else None

    def check_password(
        self,
        password: str,
        *,
        ntlm: bool | None = None,
        pad: bool = True,
    ) -> int:
        """Return the breach prevalence count for a password (0 if not found)."""
        _ = pad
        use_ntlm = self._resolve_ntlm(ntlm)
        digest = _hash_password(password, ntlm=use_ntlm)
        return self._lookup_hash(digest)

    def check_hash(
        self,
        hash_hex: str,
        *,
        ntlm: bool | None = None,
        pad: bool = True,
    ) -> int:
        """Return the breach prevalence count for a precomputed hash (0 if not found)."""
        _ = pad
        use_ntlm = self._resolve_ntlm(ntlm)
        normalized = _validate_hash(hash_hex, ntlm=use_ntlm)
        return self._lookup_hash(normalized)

    def is_pwned(
        self,
        password: str,
        *,
        threshold: int = 1,
        ntlm: bool | None = None,
        pad: bool = True,
    ) -> bool:
        """Return True if password appears at least `threshold` times in the dump."""
        _validate_threshold(threshold)
        return self.check_password(password, ntlm=ntlm, pad=pad) >= threshold

    def is_hash_pwned(
        self,
        hash_hex: str,
        *,
        threshold: int = 1,
        ntlm: bool | None = None,
        pad: bool = True,
    ) -> bool:
        """Return True if hash appears at least `threshold` times in the dump."""
        _validate_threshold(threshold)
        return self.check_hash(hash_hex, ntlm=ntlm, pad=pad) >= threshold
