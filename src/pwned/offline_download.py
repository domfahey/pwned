from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unicodedata
from array import array
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import IO

import httpx
from pydantic import Field

from pwned._parsers import _parse_range_response
from pwned._publication import try_exclusive_rename
from pwned.client import MAX_RETRIES, REQUEST_TIMEOUT, HIBPError, _describe_request_error
from pwned.config import DEFAULT_USER_AGENT, _clean_user_agent
from pwned.models import NonNegativeInt, _HIBPBase
from pwned.offline import _CONVERSION_PREFIX, _detect_directory_mode, _is_range_file
from pwned.offline_index import _PREFIX_FILE_RE, _read_directory_mode
from pwned.passwords import BASE_URL, _validated_range

MAX_PREFIX_EXCLUSIVE = 0x100000
DEFAULT_INDEX_FILENAME = ".pwned-index.json"
ETAG_CHECKPOINT_INTERVAL = 32_768


class _ExposedConversionRollbackError(OSError):
    """A published replacement was rolled back, but its exposed tree needs preserving."""


class DownloadStats(_HIBPBase):
    """Summary statistics returned by :func:`download_offline_db`."""

    prefixes_total: NonNegativeInt
    prefixes_downloaded: NonNegativeInt
    prefixes_cached: NonNegativeInt
    hashes_written: NonNegativeInt
    elapsed_seconds: float = Field(ge=0.0)
    ranges_per_second: float = Field(default=0.0, ge=0.0)
    output_path: str
    ntlm: bool = False
    directory: bool = False


def _validate_options(
    *,
    concurrency: int,
    max_retries: int | None,
    start_prefix: int,
    end_prefix: int,
) -> None:
    if concurrency < 1:
        raise ValueError("concurrency must be at least 1")
    if max_retries is not None and max_retries < 0:
        raise ValueError("max_retries must be non-negative")
    if start_prefix < 0 or end_prefix > MAX_PREFIX_EXCLUSIVE or start_prefix >= end_prefix:
        raise ValueError(
            "start_prefix and end_prefix must satisfy "
            f"0 <= start_prefix < end_prefix <= 0x{MAX_PREFIX_EXCLUSIVE:X}"
        )


def _load_index(path: Path) -> tuple[dict[str, str], str | None]:
    """Load (etags, mode) from an index/ETag JSON file, returning ({}, None) if invalid."""
    if not path.exists():
        return {}, None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}, None
    if not isinstance(raw, dict):
        return {}, None
    nested_etags = raw.get("etags")
    if isinstance(nested_etags, dict):
        raw_mode = raw.get("mode")
        mode = raw_mode if raw_mode in ("sha1", "ntlm") else None
        return {str(k): v for k, v in nested_etags.items() if isinstance(v, str)}, mode
    return {str(k): v for k, v in raw.items() if isinstance(v, str)}, None


def _load_etags(path: Path) -> dict[str, str]:
    """Load a prefix -> ETag mapping from JSON, returning {} if missing or invalid."""
    return _load_index(path)[0]


def _save_etags(path: Path, etags: dict[str, str], *, mode: str | None = None) -> None:
    """Atomically persist a prefix -> ETag mapping (with optional hash mode) as compact JSON."""
    sorted_etags = dict(sorted(etags.items()))
    payload: object = {"mode": mode, "etags": sorted_etags} if mode is not None else sorted_etags
    with _atomic_open(path) as handle:
        handle.write(json.dumps(payload, separators=(",", ":")))


def _retry_delay(attempt: int) -> float:
    """Compute capped exponential backoff delay without floating-point overflow."""
    return min(0.5 * (1 << min(attempt, 5)), 10.0)


@contextlib.contextmanager
def _atomic_open(
    target: Path,
    *,
    refresh: bool = False,
    exclusive: bool = False,
    original: os.stat_result | None = None,
) -> Iterator[IO[str]]:
    """Write a sibling temp file and atomically publish it on success."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=target.parent,
        prefix=".pwned-",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            yield handle
        if exclusive or (refresh and original is None):
            _publish_new_shard(tmp_path, target, locked=refresh)
        else:
            if original is not None:
                _check_refresh_file(target, original)
            os.replace(tmp_path, target)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _publish_new_shard(source: Path, destination: Path, *, locked: bool = True) -> None:
    """Publish a new range without clobbering a file that appeared during download."""
    if os.name == "nt":
        os.rename(source, destination)
        return
    try:
        os.link(source, destination)
    except OSError as exc:
        if exc.errno not in {errno.EPERM, errno.ENOSYS, errno.ENOTSUP}:
            raise
        if locked:
            _rename_without_replacement(source, destination)
        elif not try_exclusive_rename(source, destination):
            # Single-file downloads need a lock only for the non-atomic fallback.
            with _lock_directory_name(destination):
                _rename_if_absent(source, destination)
    else:
        source.unlink()


def _merge_shards(
    output_path: Path,
    work_dir: Path,
    start_prefix: int,
    end_prefix: int,
    *,
    ntlm: bool,
    overwrite: bool,
) -> int:
    """Merge sorted shards into `output_path` atomically and return total hashes written."""
    hashes_written = 0
    with _atomic_open(output_path, exclusive=not overwrite) as handle:
        for prefix_int in range(start_prefix, end_prefix):
            prefix = f"{prefix_int:05X}"
            shard_path = work_dir / prefix[:2] / f"{prefix}.txt"
            counts = _parse_range_response(
                shard_path.read_text(encoding="utf-8"), suffix_length=27 if ntlm else 35
            )
            for suffix, count in sorted(counts.items()):
                handle.write(f"{prefix}{suffix}:{count}\r\n")
                hashes_written += 1
    return hashes_written


def _directory_index_path(output: Path, index: Path) -> Path:
    """Validate and normalize an in-directory ETag destination."""
    range_name = _PREFIX_FILE_RE.fullmatch(index.name.lower()) is not None
    index_parent = index.parent.resolve()
    resolved_output = output.resolve()
    local = index_parent == resolved_output
    if not local:
        with contextlib.suppress(FileNotFoundError):
            local = index_parent.samefile(resolved_output)
    if not local:
        # Keep using the validated parent if a symlink is retargeted during a request.
        return index_parent / index.name
    if range_name:
        raise ValueError("ETag index cannot replace a hash range")
    return output / index.name


def _check_directory(directory: Path, opened: os.stat_result | None) -> None:
    """An older downloader may replace the locked directory while a request is in flight."""
    if opened is not None and not os.path.samestat(opened, directory.lstat()):
        raise OSError(f"Offline download directory changed: {directory}")


@contextlib.contextmanager
def _lock_directory(directory: Path) -> Iterator[None]:
    """Coordinate POSIX writers without creating files inside the dump."""
    if sys.platform == "win32":
        # The sibling marker held by _directory_writer also covers renames.
        yield
        return
    import fcntl

    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise OSError(f"Another offline download is in progress: {directory}") from exc
        _check_directory(directory, os.fstat(fd))
        yield
    finally:
        os.close(fd)


def _directory_marker(output: Path) -> Path:
    """Keep lock names within a filesystem component, including for multibyte names."""
    name = output.name
    if sys.platform in {"darwin", "win32"}:
        # The name can be missing during a swap, so stat cannot identify aliases.
        name = unicodedata.normalize("NFC", name.casefold())
    marker = f".{name}.pwned-download.lock"
    encoded = marker.encode("utf-8", errors="surrogatepass")
    if len(encoded) > 255:
        marker = f".pwned-download-{hashlib.sha256(encoded).hexdigest()}.lock"
    return output.parent / marker


@contextlib.contextmanager
def _lock_directory_name(output: Path) -> Iterator[None]:
    """Guard the missing name during creation or a swap, independently of sibling dumps."""
    if sys.platform == "win32":
        # _directory_writer already holds the name through publication.
        yield
        return

    marker = _directory_marker(output)
    created = False
    with contextlib.suppress(FileExistsError):
        marker.mkdir(mode=0o700)
        created = True
    # A crash may leave a marker. Its advisory lock is released by the OS.
    with _lock_directory(marker):
        try:
            yield
        finally:
            if created:
                marker.rmdir()


@contextlib.contextmanager
def _directory_writer(output: Path) -> Iterator[Path]:
    """Hold one writer per dump from mode detection through the last checkpoint."""
    if output.exists() and not output.is_dir():
        raise FileExistsError(f"Output path is an existing file: {output}")
    location = output.resolve()
    location.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        # A sibling marker survives replacement of the dump and closes on process exit.
        marker = _directory_marker(location)
        try:
            fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_TEMPORARY)
        except (FileExistsError, PermissionError) as exc:
            # A file pending deletion on Windows can also report access denied.
            if isinstance(exc, PermissionError) and not marker.exists():
                raise
            raise OSError(f"Another offline download is in progress: {output}") from exc
        try:
            output.mkdir(exist_ok=True)
            yield location
        finally:
            os.close(fd)
    else:
        if not output.exists():
            # The name may be temporarily absent during a directory swap.
            with _lock_directory_name(location):
                output.mkdir(exist_ok=True)
        with _lock_directory(location):
            yield location


def _discard_ranges(
    directory: Path,
    output: Path,
    index: Path,
    original: tuple[array[int], int] | None = None,
) -> None:
    """Remove only managed files. Never recursively delete a previously live tree."""
    with os.scandir(directory) as entries:
        for entry in entries:
            if not entry.is_file(follow_symlinks=False):
                continue
            if _PREFIX_FILE_RE.fullmatch(entry.name):
                if original is not None:
                    spellings, suffix_length = original
                    spelling = entry.name[:5].encode("ascii")
                    if spellings[int(spelling, 16)] != int.from_bytes(spelling):
                        continue  # A new file appeared in the parked directory.
                    # An in-place edit does not change the directory timestamp.
                    if spelling != spelling.upper() and not _is_range_file(
                        Path(entry.path), suffix_length
                    ):
                        raise OSError(f"Offline range changed, preserved at {entry.path}")
            elif entry.name != DEFAULT_INDEX_FILENAME and output / entry.name != index:
                continue
            os.unlink(entry.path)
    # If an unexpected entry appeared, retain it and report its location.
    directory.rmdir()


def _inspect_refresh_ranges(output: Path, prefixes: range, *, ntlm: bool) -> array[int]:
    """Check selected noncanonical names before a refresh can replace their contents."""
    # Keep one 64-bit fingerprint per selected prefix so queued workers also
    # detect changes. Zero marks a path that was absent before the refresh.
    fingerprints = array("q", [0]) * len(prefixes)
    has_noncanonical = False
    with os.scandir(output) as entries:
        for entry in entries:
            name = entry.name
            if not _PREFIX_FILE_RE.fullmatch(name.lower()):
                continue
            prefix = int(name[:5], 16)
            if prefix not in prefixes:
                continue
            if name == f"{prefix:05X}.txt":
                # Windows DirEntry.stat() does not supply the inode or device.
                original = (
                    os.lstat(entry.path) if os.name == "nt" else entry.stat(follow_symlinks=False)
                )
                fingerprints[prefix - prefixes.start] = _range_file_fingerprint(original)
            else:
                has_noncanonical = True
    if not has_noncanonical:
        return fingerprints

    # A second pass handles hard links without enumerating the dump per alias.
    # Only directories with selected noncanonical names reach this pass.
    with os.scandir(output) as entries:
        for entry in entries:
            if not _PREFIX_FILE_RE.fullmatch(entry.name.lower()):
                continue
            prefix = int(entry.name[:5], 16)
            canonical = f"{prefix:05X}.txt"
            if prefix not in prefixes or entry.name == canonical:
                continue
            offset = prefix - prefixes.start
            original = os.lstat(entry.path)
            same_file = False
            if not fingerprints[offset]:
                with contextlib.suppress(FileNotFoundError):
                    same_file = os.path.samestat(original, (output / canonical).lstat())
            if not entry.name.endswith(".txt"):
                if same_file:
                    raise ValueError(
                        f"Cannot replace unrecognized offline range file: {entry.path}"
                    )
                continue
            if not same_file:
                raise ValueError(
                    f"Conflicting offline range spelling: {entry.path}. "
                    f"Use a single canonical filename, {canonical}, before refreshing."
                )
            if not stat.S_ISREG(original.st_mode) or not _is_range_file(
                Path(entry.path), 27 if ntlm else 35
            ):
                raise ValueError(f"Cannot replace unrecognized offline range file: {entry.path}")
            fingerprints[offset] = _range_file_fingerprint(original)
    return fingerprints


def _range_file_identity(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _range_file_fingerprint(info: os.stat_result) -> int:
    return hash(_range_file_identity(info)) or 1


def _check_refresh_file(shard: Path, original: os.stat_result) -> None:
    try:
        current = shard.lstat()
    except FileNotFoundError as exc:
        raise OSError(f"Offline range changed during refresh: {shard}") from exc
    if _range_file_identity(original) != _range_file_identity(current):
        raise OSError(f"Offline range changed during refresh: {shard}")


@contextlib.contextmanager
def _stage_conversion(
    output: Path, prefixes: range, index: Path, etags: dict[str, str], mode: str
) -> Iterator[Path]:
    """Validate the live dump before downloading, then publish only a complete replacement."""
    inspected = output.stat()
    other_entries = []
    unrecognized = None
    old_suffix_length = 35 if mode == "ntlm" else 27
    # Preserve the five ASCII bytes of each spelling for cleanup. Indexing by numeric
    # prefix catches case aliases and uses 8 MiB even for a complete million-file dump.
    original = array("Q", [0]) * MAX_PREFIX_EXCLUSIVE
    with os.scandir(output) as entries:
        for entry in entries:
            is_range = _PREFIX_FILE_RE.fullmatch(entry.name)
            if not is_range and entry.name != DEFAULT_INDEX_FILENAME and Path(entry.path) != index:
                other_entries.append(entry.name)
                continue
            if not entry.is_file(follow_symlinks=False):
                raise OSError(f"Offline destination must be a regular file: {entry.path}")
            if is_range:
                spelling = entry.name[:5].encode("ascii")
                prefix = int(spelling, 16)
                if prefix not in prefixes:
                    raise ValueError("Mode conversion must replace all existing hash ranges")
                if original[prefix]:
                    raise ValueError(f"Duplicate offline range for prefix {prefix:05X}")
                original[prefix] = int.from_bytes(spelling)
                if spelling != spelling.upper() and not _is_range_file(
                    Path(entry.path), old_suffix_length
                ):
                    # Finish the scan so duplicate-name errors are independent of scan order.
                    unrecognized = entry.name
    if unrecognized is not None:
        raise ValueError(f"Cannot replace unrecognized offline range file: {unrecognized}")

    staging = Path(tempfile.mkdtemp(prefix=_CONVERSION_PREFIX, dir=output.parent))
    staged = staging / "new"
    keep_staged = False
    try:
        yield staged
        _publish_conversion(staged, output, inspected, other_entries, index, etags, mode)
        _discard_ranges(staging / "previous", output, index, (original, old_suffix_length))
    except _ExposedConversionRollbackError:
        keep_staged = True
        raise
    finally:
        # Preserve both trees if the filesystem refused a rollback.
        if not keep_staged and not (staging / "previous").exists():
            if staged.exists():
                _discard_ranges(staged, output, index)
            staging.rmdir()


def _copy_directory_metadata(source: Path, staged: Path) -> None:
    """Copy user attributes before restricting staged permissions or publishing it."""
    if sys.platform == "darwin":
        # Python's copystat doesn't copy macOS xattrs. Use the metadata-only
        # flags from <copyfile.h> so copyfile(3) never traverses the dump.
        import ctypes

        copyfile = ctypes.CDLL(None, use_errno=True).copyfile
        copyfile.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_uint32)
        flags = (1 << 2) | (1 << 0)  # COPYFILE_XATTR | COPYFILE_ACL
        if copyfile(os.fsencode(source), os.fsencode(staged), None, flags) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), source)
    elif sys.platform == "linux":
        # Don't silently drop user metadata if writing an attribute fails.
        try:
            attributes = os.listxattr(source)
        except OSError as exc:
            if exc.errno != errno.ENOTSUP:
                raise
            attributes = []
        for attr in attributes:
            if attr.startswith(("user.", "system.posix_acl_")):
                os.setxattr(staged, attr, os.getxattr(source, attr))
    shutil.copymode(source, staged)


def _rename_without_replacement(source: Path, destination: Path) -> None:
    """Move an entry only if its destination is still absent."""
    if not try_exclusive_rename(source, destination):
        _rename_if_absent(source, destination)


def _rename_if_absent(source: Path, destination: Path) -> None:
    """Fallback without an atomic guarantee; callers hold the publication lock."""
    if os.path.lexists(destination):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), destination)
    os.rename(source, destination)


def _publish_conversion(
    staged: Path,
    output: Path,
    inspected: os.stat_result,
    other_entries: list[str],
    index: Path,
    etags: dict[str, str],
    mode: str,
) -> None:
    """Switch complete directories so no live index can describe mixed shards."""
    local_index = index.parent == output
    if local_index:
        _save_etags(staged / index.name, etags, mode=mode)
    if (output / DEFAULT_INDEX_FILENAME).exists() and not (
        staged / DEFAULT_INDEX_FILENAME
    ).exists():
        _save_etags(staged / DEFAULT_INDEX_FILENAME, {}, mode=mode)

    for name in other_entries:
        if os.path.lexists(staged / name):
            raise OSError(f"Name collides with an offline database file: {output / name}")

    _copy_directory_metadata(output, staged)
    replacement = staged.stat()
    backup = staged.parent / "previous"
    moved = []
    exposed = False
    # The old lock follows its inode. Lock the replacement and guard the gap
    # between renames, including a possible rollback.
    with _lock_directory(staged), _lock_directory_name(output):
        output.replace(backup)
        try:
            parked = backup.stat()
            if (
                not os.path.samestat(inspected, parked)
                or inspected.st_mtime_ns != parked.st_mtime_ns
            ):
                raise OSError(f"Offline directory changed during conversion: {output}")
            for name in other_entries:
                (backup / name).replace(staged / name)
                moved.append(name)
            before_switch = backup.stat()
            staged.replace(output)
            exposed = True
            if not local_index:
                _save_etags(index, etags, mode=mode)
        except BaseException as publication_error:
            # Only restore the directory name once all unrelated entries are back.
            try:
                if not staged.exists():
                    _check_directory(output, replacement)
                    _rename_without_replacement(output, staged)
                _check_directory(staged, replacement)
                for name in moved:
                    _rename_without_replacement(staged / name, backup / name)
                _rename_without_replacement(backup, output)
            except OSError as rollback_error:
                raise OSError(
                    f"{publication_error}. Offline conversion rollback failed "
                    f"({rollback_error}); recovery files are at {staged.parent}"
                ) from rollback_error
            if exposed:
                raise _ExposedConversionRollbackError(
                    f"{publication_error}. Exposed conversion tree retained at {staged}"
                ) from publication_error
            raise
    # Publication succeeded. Retain the old tree if any new files appeared in it.
    remaining = backup.stat()
    if not os.path.samestat(before_switch, remaining) or (
        before_switch.st_mtime_ns != remaining.st_mtime_ns
    ):
        raise OSError(f"Offline backup changed during conversion, preserved at {backup}")


async def download_offline_db(
    output_path: Path,
    *,
    ntlm: bool = False,
    directory: bool = False,
    concurrency: int = 32,
    resume: bool = True,
    force: bool = False,
    overwrite: bool = True,
    etag_cache_path: Path | None = None,
    start_prefix: int = 0x00000,
    end_prefix: int = MAX_PREFIX_EXCLUSIVE,
    user_agent: str = DEFAULT_USER_AGENT,
    timeout: float = REQUEST_TIMEOUT,
    max_retries: int | None = MAX_RETRIES,
    proxy: str | None = None,
    client: httpx.AsyncClient | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    on_progress: Callable[[int, int], None] | None = None,
) -> DownloadStats:
    """Download an offline HIBP Pwned Passwords dump compatible with ``OfflinePasswordsClient``.

    In single-file mode (``directory=False``), downloads 5-character hash range shards into a
    resumable work directory (normally ``.<output_path.name>.part``) and merges them in ascending
    lexicographical order into ``output_path`` using an atomic file replacement.

    In directory mode (``directory=True``), writes flat ``00000.txt``..``FFFFF.txt`` range files
    directly under ``output_path`` and stores prefix ETags in ``DEFAULT_INDEX_FILENAME`` (or
    ``etag_cache_path`` if specified) so subsequent runs perform conditional HTTP 304 refreshes.

    Setting ``force=True`` ignores cached shards and saved ETags, forcing a full re-download and
    rebuilding any ETag index. Setting ``max_retries=None`` retries transient errors indefinitely.
    """
    _validate_options(
        concurrency=concurrency,
        max_retries=max_retries,
        start_prefix=start_prefix,
        end_prefix=end_prefix,
    )
    if client is None:
        user_agent = _clean_user_agent(user_agent)
    with _directory_writer(output_path) if directory else contextlib.nullcontext() as locked_dir:
        return await _download_offline_db(
            output_path,
            ntlm=ntlm,
            locked_dir=locked_dir,
            concurrency=concurrency,
            resume=resume,
            force=force,
            overwrite=overwrite,
            etag_cache_path=etag_cache_path,
            start_prefix=start_prefix,
            end_prefix=end_prefix,
            user_agent=user_agent,
            timeout=timeout,
            max_retries=max_retries,
            proxy=proxy,
            client=client,
            sleep=sleep,
            on_progress=on_progress,
        )


async def _download_offline_db(
    provided_output: Path,
    *,
    ntlm: bool,
    locked_dir: Path | None,
    concurrency: int,
    resume: bool,
    force: bool,
    overwrite: bool,
    etag_cache_path: Path | None,
    start_prefix: int,
    end_prefix: int,
    user_agent: str,
    timeout: float,
    max_retries: int | None,
    proxy: str | None,
    client: httpx.AsyncClient | None,
    sleep: Callable[[float], Awaitable[None]],
    on_progress: Callable[[int, int], None] | None,
) -> DownloadStats:
    directory = locked_dir is not None
    output_path = locked_dir if locked_dir is not None else provided_output
    opened = locked_dir.stat() if locked_dir is not None else None
    index_path: Path | None
    dir_index: Path | None = None
    if directory:
        resolved_index = (
            _directory_index_path(output_path, etag_cache_path)
            if etag_cache_path is not None
            else output_path / DEFAULT_INDEX_FILENAME
        )
        if not overwrite and not resolved_index.exists() and any(output_path.iterdir()):
            raise FileExistsError(
                f"Output directory is not empty and has no saved index: {output_path} "
                "(use --overwrite to replace)"
            )
        index_path = resolved_index
        dir_index = resolved_index
    else:
        if output_path.is_dir():
            raise IsADirectoryError(f"Output path is a directory: {output_path}")
        if not overwrite and output_path.exists():
            raise FileExistsError(
                f"Output file already exists: {output_path} (use --overwrite to replace)"
            )
        index_path = etag_cache_path
        if index_path is not None and (
            index_path.resolve() == output_path.resolve()
            or (output_path.exists() and index_path.exists() and index_path.samefile(output_path))
        ):
            raise ValueError("ETag index cannot replace the offline dump")

    requested_mode = "ntlm" if ntlm else "sha1"
    index_mode: str | None = requested_mode if directory else None
    existing_etags, existing_mode = (
        _load_index(index_path) if index_path is not None else ({}, None)
    )
    default_index = output_path / DEFAULT_INDEX_FILENAME
    default_mode = None
    if directory:
        detected = _detect_directory_mode(output_path)
        default_mode = (
            existing_mode if dir_index == default_index else _read_directory_mode(output_path)
        )
        if detected is None or existing_mode not in (None, detected):
            existing_etags = {}
        existing_mode = detected
    converting = directory and existing_mode is not None and existing_mode != requested_mode
    if converting and existing_mode is not None and resume and not force:
        raise ValueError(
            f"Offline directory {output_path} contains {existing_mode.upper()} hashes; "
            f"requested {requested_mode.upper()} mode "
            "(use --force-refresh or --no-resume to rebuild)"
        )
    if converting and provided_output == Path("."):
        raise ValueError(
            "Cannot convert offline output '.' in place. "
            "Run the download from the parent directory and pass the directory name."
        )
    if converting and provided_output.is_symlink():
        raise OSError(f"Cannot replace a symlinked offline directory: {provided_output}")

    prefixes = range(start_prefix, end_prefix)
    refresh = directory and not converting
    fingerprints = _inspect_refresh_ranges(output_path, prefixes, ntlm=ntlm) if refresh else None
    started = time.monotonic()
    work_dir = output_path.parent / f".{output_path.name}.part"
    if not directory and len(os.fsencode(work_dir.name)) > 255:
        # Preserve existing multibyte staging names on filesystems that accept them.
        try:
            work_dir.stat()
        except OSError as exc:
            # Windows reports an over-long staging name as ERROR_INVALID_NAME (123). NTFS
            # allows 255 UTF-16 units, so a longer destination name is invalid itself.
            staging_only = (
                getattr(exc, "winerror", None) == 123
                and len(output_path.name.encode("utf-16-le", "surrogatepass")) <= 510
            )
            if exc.errno not in (errno.ENOENT, errno.ENAMETOOLONG) and not staging_only:
                raise
            digest = hashlib.sha256(os.fsencode(output_path.name)).hexdigest()
            work_dir = output_path.parent / f".pwned-part-{digest}"
    if not directory and work_dir.exists():
        if not resume or force:
            shutil.rmtree(work_dir)
        else:
            # Legacy single-file staging directories carry no mode metadata.
            for bucket in work_dir.glob("??"):
                if bucket.is_dir() and (mode := _detect_directory_mode(bucket)):
                    if mode != requested_mode:
                        raise ValueError(
                            f"Staged {mode.upper()} hashes do not match {requested_mode.upper()} "
                            "mode (use --no-resume to rebuild)"
                        )
                    break

    etags: dict[str, str] = {} if (force or not resume) else existing_etags
    if converting:
        # Do not checkpoint the new mode or its ETags into the live directory.
        index_path = None
    elif dir_index is not None:
        if default_mode not in (None, requested_mode):
            # Readers use the default index even when this refresh uses a custom one.
            _save_etags(default_index, {}, mode=requested_mode)
        if not dir_index.exists() or force or not resume:
            _save_etags(dir_index, etags, mode=index_mode)
    params: dict[str, str] = {"mode": "ntlm"} if ntlm else {}
    total_prefixes = end_prefix - start_prefix

    prefixes_downloaded = 0
    prefixes_cached = 0
    hashes_written = 0
    dirty_etags = 0
    completed = 0

    owns_client = client is None
    active_client = (
        client
        if client is not None
        else httpx.AsyncClient(
            base_url=BASE_URL,
            headers={"User-Agent": user_agent},
            timeout=timeout,
            proxy=proxy,
        )
    )

    async def _process_prefix(prefix_int: int) -> None:
        nonlocal prefixes_downloaded, prefixes_cached, hashes_written, dirty_etags, completed
        prefix = f"{prefix_int:05X}"
        shard_path = (
            shard_dir / f"{prefix}.txt" if directory else work_dir / prefix[:2] / f"{prefix}.txt"
        )

        use_cache = resume and not force
        original = None
        if fingerprints is not None:
            expected = fingerprints[prefix_int - start_prefix]
            try:
                original = shard_path.lstat()
            except FileNotFoundError:
                if expected:
                    raise OSError(f"Offline range removed during refresh: {shard_path}") from None
            else:
                if expected != _range_file_fingerprint(original):
                    raise OSError(f"Offline range changed during refresh: {shard_path}")
                if not stat.S_ISREG(original.st_mode):
                    raise OSError(f"Offline destination must be a regular file: {shard_path}")
            # Every range has hashes, so an empty file must be downloaded again.
            shard_exists = original is not None and original.st_size > 0
        else:
            shard_exists = use_cache and shard_path.exists() and shard_path.stat().st_size > 0

        if use_cache and shard_exists and index_path is None:
            prefixes_cached += 1
        else:
            headers: dict[str, str] = {}
            if use_cache and shard_exists:
                cached_etag = etags.get(prefix)
                if cached_etag is not None:
                    headers["If-None-Match"] = cached_etag

            attempt = 0
            while True:
                try:
                    resp = await active_client.get(
                        f"/range/{prefix}",
                        headers=headers,
                        params=params,
                    )
                except httpx.RequestError as exc:
                    if max_retries is None or attempt < max_retries:
                        await sleep(_retry_delay(attempt))
                        attempt += 1
                        continue
                    detail, cause = _describe_request_error(exc)
                    raise HIBPError(f"Request failed for prefix {prefix}: {detail}") from cause

                if resp.status_code == 304 and "If-None-Match" in headers:
                    if original is not None:
                        _check_refresh_file(shard_path, original)
                    prefixes_cached += 1
                    break
                if resp.status_code == 429 or resp.status_code >= 500:
                    if max_retries is None or attempt < max_retries:
                        await sleep(_retry_delay(attempt))
                        attempt += 1
                        continue
                    raise HIBPError(f"HTTP {resp.status_code} for prefix {prefix}")
                if resp.status_code != 200:
                    raise HIBPError(f"HTTP {resp.status_code} for prefix {prefix}")

                try:
                    counts = _validated_range(resp.text, ntlm=ntlm, base=active_client.base_url)
                except HIBPError as exc:
                    raise HIBPError(f"{exc} for prefix {prefix}") from exc
                _check_directory(output_path, opened)
                with _atomic_open(shard_path, refresh=refresh, original=original) as handle:
                    handle.write(resp.text)
                if directory:
                    hashes_written += len(counts)
                new_etag = resp.headers.get("etag")
                if new_etag or prefix in etags:
                    if new_etag:
                        etags[prefix] = new_etag
                    else:
                        del etags[prefix]
                    dirty_etags += 1
                    if index_path is not None and dirty_etags >= ETAG_CHECKPOINT_INTERVAL:
                        _save_etags(index_path, etags, mode=index_mode)
                        dirty_etags = 0
                prefixes_downloaded += 1
                break

        completed += 1
        if on_progress is not None:
            on_progress(completed, total_prefixes)

    prefix_iter = iter(prefixes)

    async def _worker() -> None:
        for prefix_int in prefix_iter:
            await _process_prefix(prefix_int)

    async def _download() -> None:
        worker_count = min(concurrency, total_prefixes)
        workers = [asyncio.create_task(_worker()) for _ in range(worker_count)]
        try:
            await asyncio.gather(*workers)
        except BaseException:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            raise

    shard_dir = output_path
    try:
        if converting and dir_index is not None:
            with _stage_conversion(
                output_path, prefixes, dir_index, etags, requested_mode
            ) as shard_dir:
                await _download()
                _check_directory(output_path, opened)
        else:
            await _download()
    finally:
        if owns_client:
            await active_client.aclose()
        if index_path is not None:
            _check_directory(output_path, opened)
            _save_etags(index_path, etags, mode=index_mode)

    if not directory:
        hashes_written = _merge_shards(
            output_path, work_dir, start_prefix, end_prefix, ntlm=ntlm, overwrite=overwrite
        )
        if index_path is None:
            # Without ETag revalidation, shards are no longer needed once merged.
            shutil.rmtree(work_dir)

    elapsed = max(0.0, time.monotonic() - started)
    ranges_per_second = round(total_prefixes / elapsed, 2) if elapsed > 0.0 else 0.0

    return DownloadStats(
        prefixes_total=total_prefixes,
        prefixes_downloaded=prefixes_downloaded,
        prefixes_cached=prefixes_cached,
        hashes_written=hashes_written,
        elapsed_seconds=elapsed,
        ranges_per_second=ranges_per_second,
        output_path=str(provided_output),
        ntlm=ntlm,
        directory=directory,
    )
